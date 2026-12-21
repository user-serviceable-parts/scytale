//! AES-GCM-SIV (RFC 8452), which survives a repeated nonce.
//!
//! Every other construction here fails catastrophically if a nonce is
//! used twice: the keystream repeats and the messages leak into each
//! other, and for GCM an attacker can go on to forge tags at will.
//! GCM-SIV is built so that repeating a nonce reveals only whether
//! two messages were identical, and nothing else.
//!
//! It achieves that by deriving the tag from the message itself and
//! then using the tag as the starting counter, so the keystream
//! depends on what is being encrypted. Fresh keys are also derived
//! for every nonce, from the key given here.
//!
//! # One-shot only
//!
//! There is no incremental form, and there cannot be one for
//! encryption: the counter is the tag, the tag covers the whole
//! message, so nothing can be encrypted until every byte has been
//! seen. Decryption is kept one-shot to match, and because releasing
//! plaintext before the tag has been checked would give away the
//! property this mode exists for.
//!
//! # Using it safely
//!
//! - A repeated nonce is survivable here, not free: an observer still
//!   learns that two messages were the same. Fresh nonces remain
//!   worth having.
//! - The key is 16 or 32 bytes. RFC 8452 defines no 24-byte variant,
//!   so one is refused rather than quietly reinterpreted.
//! - The nonce is always 12 bytes and the tag always 16.
//!
//! # Example
//!
//! ```
//! use scytale::Context;
//! use scytale::Key;
//! use scytale::aead::{Aead, GcmSiv};
//! use scytale::cipher::aes::Aes128;
//!
//! # fn main() -> Result<(), scytale::Error> {
//! let ctx = Context::default();
//! let siv = GcmSiv::<Aes128>::new(ctx, &Key::from([0u8; 16]));
//! let nonce = [0u8; 12];
//!
//! let mut message = *b"hello";
//! let mut tag = [0u8; 16];
//! siv.encrypt(&nonce, b"header", &mut message, &mut tag)?;
//!
//! siv.decrypt(&nonce, b"header", &mut message, &tag)?;
//! assert_eq!(&message, b"hello");
//! # Ok(())
//! # }
//! ```

use core::fmt;

use super::Aead;
use super::gcm;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
use super::gcm::native::Forward;
use super::ghash::BLOCK;
use super::polyval::Polyval;
use crate::cipher::mode::{ByteOrder, counter_blocks, xor};
use crate::cipher::{BlockCipher, OneBlock};
use crate::constant_time;
use crate::features::{self, Dispatcher, Features};
use crate::kernel::Kernel;
use crate::{Context, Error, Key, KeyType};
use zeroize::Zeroize;

/// The nonce length, fixed by the standard.
const NONCE: usize = 12;

/// The tag length, fixed by the standard.
const TAG: usize = BLOCK;

/// The most bytes of message or additional data allowed: 2^36.
const MAX_FIELD: u64 = 1 << 36;

/// A key width GCM-SIV's key derivation is defined for: 16 or 32
/// bytes. Sealed.
///
/// RFC 8452 derives a 16-byte hashing key and an encrypting key of
/// the cipher's own width from successive counter blocks, and it
/// spells that out for those two widths only. A 24-byte key has no
/// derivation to follow, so AES-192 is not a GCM-SIV cipher and
/// `GcmSiv<Aes192>` does not compile.
/// ```
/// use scytale::Context;
/// use scytale::Key;
/// use scytale::aead::{Aead, GcmSiv};
/// use scytale::cipher::aes::{Aes128, Aes256};
/// let ctx = Context::default();
/// let _ = GcmSiv::<Aes128>::new(ctx, &Key::from([0u8; 16]));
/// let _ = GcmSiv::<Aes256>::new(ctx, &Key::from([0u8; 32]));
/// ```
///
/// ```compile_fail
/// use scytale::Key;
/// use scytale::cipher::aes::Aes192;
/// use scytale::aead::{Aead, GcmSiv};
/// // AES-192 is a cipher, but not one GCM-SIV is defined over.
/// let _ = GcmSiv::<Aes192>::new(&Key::from([0u8; 24]));
/// ```
pub trait SivKey: sealed::Sealed {}

impl SivKey for Key<[u8; 16]> {}
impl SivKey for Key<[u8; 32]> {}

mod sealed {
    use crate::Key;

    pub trait Sealed {}
    impl Sealed for Key<[u8; 16]> {}
    impl Sealed for Key<[u8; 32]> {}
}

/// GCM-SIV over a block cipher.
///
/// RFC 8452 defines the construction over AES-128 and AES-256, which
/// is what [`Aes128`](crate::cipher::aes::Aes128) and
/// [`Aes256`](crate::cipher::aes::Aes256) give. Any other 128-bit
/// block cipher taking a key of one of those widths satisfies the
/// construction and is allowed here, but it is outside the standard
/// and there are no vectors for it; that implementation is the caller's.
///
/// Every nonce gets its own pair of keys derived from the key here,
/// so the cipher this holds encrypts nothing but those derivations.
#[derive(Clone)]
pub struct GcmSiv<C: BlockCipher<Block = [u8; BLOCK], Key: SivKey>> {
    /// What the mode was built under, for the cipher and the hash
    /// each message derives.
    ctx: Context,
    cipher: C,
    key_len: usize,
    /// Set where this processor has loops that run over a derived
    /// cipher's round keys and `C` is a cipher they can read. Only
    /// that it is set is looked at: each message's keys are expanded
    /// for it apart from `C`, and nothing is reached through this.
    ///
    /// Encrypting, the counter runs on its own: the tag covers the
    /// plaintext and the counter comes from the tag, so the hash must
    /// finish before the cipher starts. Decrypting, the counter comes
    /// from the tag that arrived, so the cipher runs first and the
    /// hash covers what it produces, which is the one case here where
    /// the two can be the same loop.
    #[cfg_attr(
        not(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )),
        allow(dead_code)
    )]
    native: Option<Keys<C>>,
    /// Which one that is, so that the counter loop is told rather
    /// than asking the processor again per message.
    #[cfg_attr(
        not(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )),
        allow(dead_code)
    )]
    kernel: Kernel,
}

/// How to reach a cipher's round keys; see [`GcmSiv::native`].
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
type Keys<C> = gcm::native::Keys<C>;

/// Nothing reaches them on an architecture with no loop to feed.
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
)))]
type Keys<C> = core::marker::PhantomData<C>;

impl<C: BlockCipher<Block = [u8; BLOCK], Key: SivKey>> fmt::Debug
    for GcmSiv<C>
{
    /// Deliberately omits the cipher, which holds the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcmSiv").finish_non_exhaustive()
    }
}

/// Every kernel, best first, with what each needs: GCM's, since
/// GCM-SIV borrows GCM's loops.
#[cfg(test)]
pub(crate) const KERNELS: &[(Kernel, Features)] = gcm::KERNELS;

/// The kernels `C` can run with; see [`kernel::rows_for`].
fn kernels<C: BlockCipher<Block = [u8; BLOCK]>>()
-> &'static [(Kernel, Features)] {
    gcm::kernels::<C>()
}

impl<C: BlockCipher<Block = [u8; BLOCK], Key: SivKey>> features::sealed::Sealed
    for GcmSiv<C>
{
}

impl<C: BlockCipher<Block = [u8; BLOCK], Key: SivKey>> Dispatcher
    for GcmSiv<C>
{
    fn profiles() -> &'static [Features] {
        GcmSiv::<C>::profiles()
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK], Key: SivKey>> KeyType for GcmSiv<C> {
    type Key = C::Key;

    fn zero_key() -> Self::Key {
        C::zero_key()
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK], Key: SivKey>> Aead for GcmSiv<C> {
    type Nonce = [u8; NONCE];
    type Tag = [u8; TAG];

    fn new(ctx: Context, key: &Self::Key) -> Self {
        // The inherent constructor, which takes precedence here.
        GcmSiv::new(ctx, key)
    }

    fn encrypt(
        &self,
        nonce: &Self::Nonce,
        aad: &[u8],
        data: &mut [u8],
        tag: &mut Self::Tag,
    ) -> Result<(), Error> {
        check(aad, data.len())?;
        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        ))]
        if let Some(full) = self.forward(nonce, |hash_key, native| {
            native.encrypt(self.ctx, hash_key, nonce, aad, data)
        }) {
            *tag = full;
            return Ok(());
        }
        let (mut hash_key, cipher) = self.derive(nonce);

        // The tag covers the plaintext, so it is computed first. The
        // key is wiped before the result is looked at, so that a
        // refusal does not leave it behind.
        let full = authenticate(self.ctx, &hash_key, &cipher, nonce, aad, data);
        hash_key.zeroize();
        let full = full?;
        let mut counter = counter_of(&full);
        apply(&cipher, &mut counter, data);

        tag.copy_from_slice(&full);
        Ok(())
    }

    fn decrypt(
        &self,
        nonce: &Self::Nonce,
        aad: &[u8],
        data: &mut [u8],
        tag: &Self::Tag,
    ) -> Result<(), Error> {
        check(aad, data.len())?;
        // The counter comes from the tag, so the message can be
        // decrypted before the tag is known to be right; then the tag
        // is recomputed over the plaintext and compared.
        let mut counter = counter_of(tag);
        let full = self.open(nonce, aad, &mut counter, data);
        let ok = constant_time::equal(&full, tag);
        if ok {
            Ok(())
        } else {
            data.fill(0);
            Err(Error::AuthenticationFailed)
        }
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK], Key: SivKey>> GcmSiv<C> {
    /// Takes the key that all others are derived from.
    pub fn new(ctx: Context, key: &C::Key) -> Self {
        // The list ends in the portable row, which needs nothing, so
        // there is always one; the fallback is for the type checker.
        features::select(ctx, kernels::<C>())
            .and_then(|kernel| Self::with(ctx, key, kernel))
            .unwrap_or_else(|| Self::generic(ctx, key))
    }

    /// The feature profiles this mode tells apart, best first; see
    /// [`Dispatcher`]. For a cipher whose key schedule the AES
    /// instructions cannot read, the portable one alone.
    pub fn profiles() -> &'static [Features] {
        gcm::profiles::<C>()
    }

    /// Which kernel this mode was built with.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        self.kernel
    }

    /// The mode over the kernel named, or `None` where it is not
    /// written for this cipher. That the processor has its
    /// instructions is the caller's to have settled from the kernel's
    /// row, by the context or by what was detected.
    fn with(ctx: Context, key: &C::Key, kernel: Kernel) -> Option<Self> {
        match kernel {
            Kernel::Portable => Some(Self::generic(ctx, key)),
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            hardware => {
                let keys = gcm::native::keys::<C>()?;
                Some(GcmSiv {
                    native: Some(keys),
                    kernel: hardware,
                    ..Self::generic(ctx, key)
                })
            }
        }
    }

    /// The mode over the cipher's own calls, which every processor
    /// has.
    fn generic(ctx: Context, key: &C::Key) -> Self {
        GcmSiv {
            ctx,
            cipher: C::new(ctx, key),
            key_len: key.as_ref().len(),
            native: None,
            kernel: Kernel::Portable,
        }
    }

    /// A derived cipher's round keys with the loops this mode was
    /// built to run over them.
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    ))]
    fn over<'a>(&self, schedule: gcm::native::Schedule<'a>) -> Native<'a> {
        Native {
            kernel: self.kernel,
            schedule,
        }
    }

    /// Decrypts `data` and gives back the tag its plaintext has, for
    /// the caller to compare with the one that arrived.
    fn open(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        counter: &mut [u8; BLOCK],
        data: &mut [u8],
    ) -> [u8; BLOCK] {
        #[cfg(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        ))]
        if let Some(full) = self.forward(nonce, |hash_key, native| {
            native.decrypt(self.ctx, hash_key, nonce, aad, counter, data)
        }) {
            return full;
        }
        let (mut hash_key, cipher) = self.derive(nonce);
        apply(&cipher, counter, data);
        let full = seal(digest(self.ctx, &hash_key, aad, data), &cipher, nonce);
        // This message's authentication key, derived from the nonce.
        hash_key.zeroize();
        full
    }

    /// The key material for one nonce, as RFC 8452 section 4 has it:
    /// successive counters with the nonce through the cipher, keeping
    /// the first half of each result. The hashing key, and then the
    /// key the message is encrypted under.
    fn material(&self, nonce: &[u8; NONCE]) -> ([u8; BLOCK], C::Key) {
        let count = 2 + self.key_len / 8;
        // All of them in one call: none waits on another, so the
        // cipher takes them side by side.
        let mut blocks = [[0u8; BLOCK]; 6];
        for (i, block) in blocks.iter_mut().enumerate() {
            block[..4].copy_from_slice(&(i as u32).to_le_bytes());
            block[4..BLOCK].copy_from_slice(nonce);
        }
        self.cipher.encrypt(&mut blocks[..count]);
        // The first half of each is key material: two for the hash,
        // and the rest for the cipher.
        let mut hash_key = [0u8; BLOCK];
        let mut key = C::zero_key();
        let halves = hash_key
            .chunks_exact_mut(8)
            .chain(key.as_mut().chunks_exact_mut(8));
        for (half, block) in halves.zip(&blocks) {
            half.copy_from_slice(&block[..8]);
        }
        // Only the ones that went through the cipher hold any.
        blocks[..count].as_flattened_mut().zeroize();
        (hash_key, key)
    }

    /// The hashing key and the encrypting cipher for one nonce.
    fn derive(&self, nonce: &[u8; NONCE]) -> ([u8; BLOCK], C) {
        let (hash_key, mut key) = self.material(nonce);
        let cipher = C::new(self.ctx, &key);
        key.as_mut().zeroize();
        (hash_key, cipher)
    }

    /// Runs `run` under the hashing key and the cipher for one nonce,
    /// the cipher as its round keys alone, where this mode runs
    /// loops that want nothing else of it; `None`, with nothing run,
    /// where it does not.
    ///
    /// The cipher's own type is several times the size to build and
    /// to wipe, which every message would pay. The keys stay in this
    /// frame, and `run` comes to them, for the reason
    /// [`Forward::blank`] gives.
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    ))]
    #[inline(always)]
    fn forward<R>(
        &self,
        nonce: &[u8; NONCE],
        run: impl FnOnce(&[u8; BLOCK], Native<'_>) -> R,
    ) -> Option<R> {
        self.native?;
        let (mut hash_key, mut key) = self.material(nonce);
        let mut keys = Forward::blank();
        let ready = gcm::native::expand(self.kernel, key.as_ref(), &mut keys);
        key.as_mut().zeroize();
        let out = ready.then(|| run(&hash_key, self.over(keys.schedule())));
        // As a slice, which is wiped whole; an array is wiped an
        // element at a time.
        hash_key[..].zeroize();
        out
    }
}

/// Checks the size limits.
fn check(aad: &[u8], message: usize) -> Result<(), Error> {
    if aad.len() as u64 > MAX_FIELD || message as u64 > MAX_FIELD {
        return Err(Error::MessageTooLong);
    }
    Ok(())
}

/// The tag for a plaintext: POLYVAL over the additional data, the
/// message and their lengths, combined with the nonce and encrypted.
fn authenticate<C: BlockCipher<Block = [u8; BLOCK]>>(
    ctx: Context,
    hash_key: &[u8; BLOCK],
    cipher: &C,
    nonce: &[u8; NONCE],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<[u8; BLOCK], Error> {
    Ok(seal(digest(ctx, hash_key, aad, plaintext), cipher, nonce))
}

/// POLYVAL over the additional data, the message and their lengths.
fn digest(
    ctx: Context,
    hash_key: &[u8; BLOCK],
    aad: &[u8],
    plaintext: &[u8],
) -> [u8; BLOCK] {
    let (groups, rest) = plaintext.split_at(whole_groups(plaintext.len()));
    // All of it in one run, where it is short enough to be one and
    // there is a way to hash a run with nothing built first.
    #[cfg(target_arch = "x86_64")]
    if groups.is_empty() && fits(aad.len(), rest.len()) {
        let mut last = [0u8; LAST];
        let run = gather(&mut last, aad, rest, aad.len(), plaintext.len());
        let sum = Polyval::once(ctx, hash_key, &last[..run]);
        last[..run].zeroize();
        if let Some(sum) = sum {
            return sum;
        }
    }
    let mut hash =
        Polyval::new(ctx, hash_key, hashed(aad.len(), plaintext.len()));
    let held = begin(&mut hash, aad, rest.len());
    hash.update(groups);
    end(&mut hash, held, rest, aad.len(), plaintext.len());
    hash.finish()
}

/// How many blocks the hash takes in for these lengths: each field
/// padded to a block, and the block of lengths.
fn hashed(aad: usize, message: usize) -> usize {
    aad.div_ceil(BLOCK) + message.div_ceil(BLOCK) + 1
}

/// Blocks the hash takes at once, where it has a loop that takes
/// any: what is left of a message below this is hashed in one run
/// with the block of lengths.
const GROUP: usize = 8;

/// How much of a message of `len` bytes is whole groups of blocks.
fn whole_groups(len: usize) -> usize {
    len - len % (GROUP * BLOCK)
}

/// The most the hash's last run can be: a group and a block, since
/// the last of a message can be a block short of a group, and the
/// lengths follow it.
const LAST: usize = (GROUP + 1) * BLOCK;

/// Whether additional data of `aad` bytes, the last `rest` bytes of
/// a message, and the lengths, each padded, all fit one group.
fn fits(aad: usize, rest: usize) -> bool {
    let padded = aad.next_multiple_of(BLOCK) + rest.next_multiple_of(BLOCK);
    padded + BLOCK <= GROUP * BLOCK
}

/// The additional data into the hash, padded, ahead of a message
/// whose last part, less than a group, is `rest` bytes.
///
/// Where the padded data, that last part and the lengths all fit one
/// group, the data waits to go in with them and nothing is hashed
/// here: every run the hash takes ends in a reduction, and a short
/// message is otherwise three runs of a block or two. What comes
/// back is the data still to be hashed, for [`end`].
fn begin<'a>(hash: &mut Polyval, aad: &'a [u8], rest: usize) -> &'a [u8] {
    if fits(aad.len(), rest) {
        return aad;
    }
    hash.update(aad);
    hash.pad();
    &[]
}

/// The last of the hash: whatever [`begin`] held back, the last part
/// of the message, and the block of lengths, each field padded, as
/// one run where they fit a group.
fn end(
    hash: &mut Polyval,
    held: &[u8],
    rest: &[u8],
    aad: usize,
    message: usize,
) {
    let mut last = [0u8; LAST];
    let run = gather(&mut last, held, rest, aad, message);
    hash.update(&last[..run]);
    // It held plaintext, as far as it was filled.
    last[..run].zeroize();
}

/// Lays out the hash's last run in `last`, which is all zeros: the
/// additional data still to go in, the last part of the message,
/// and the block of lengths, each padded. Gives back how long the
/// run is.
fn gather(
    last: &mut [u8; LAST],
    held: &[u8],
    rest: &[u8],
    aad: usize,
    message: usize,
) -> usize {
    let at = held.len().next_multiple_of(BLOCK);
    last[..held.len()].copy_from_slice(held);
    last[at..at + rest.len()].copy_from_slice(rest);
    let at = at + rest.len().next_multiple_of(BLOCK);
    last[at..at + BLOCK].copy_from_slice(&lengths(aad, message));
    at + BLOCK
}

/// The length block the hash ends with: the two lengths in bits, the
/// little-endian way round.
fn lengths(aad: usize, message: usize) -> [u8; BLOCK] {
    let mut lengths = [0u8; BLOCK];
    lengths[..8].copy_from_slice(&((aad as u64) * 8).to_le_bytes());
    lengths[8..].copy_from_slice(&((message as u64) * 8).to_le_bytes());
    lengths
}

/// The tag from a finished hash: combined with the nonce and
/// encrypted.
fn seal<C: BlockCipher<Block = [u8; BLOCK]>>(
    hashed: [u8; BLOCK],
    cipher: &C,
    nonce: &[u8; NONCE],
) -> [u8; BLOCK] {
    let mut tag = masked(hashed, nonce);
    cipher.encrypt_one(&mut tag);
    tag
}

/// A finished hash combined with the nonce, as it goes into the
/// cipher to become the tag.
fn masked(tag: [u8; BLOCK], nonce: &[u8; NONCE]) -> [u8; BLOCK] {
    let mut pad = [0u8; BLOCK];
    pad[..NONCE].copy_from_slice(nonce);
    // As one integer, so that the block is made in registers: made a
    // byte at a time in memory, whatever then loads it whole waits
    // for the last byte to get there.
    let mixed = u128::from_le_bytes(tag) ^ u128::from_le_bytes(pad);
    // The top bit is cleared here and set again in the counter, which
    // keeps the tag out of the counter's own range.
    (mixed & !TOP).to_le_bytes()
}

/// The top bit of a block's last byte, which tells a counter from
/// what a tag is made from.
const TOP: u128 = 0x80 << 120;

/// The counter a message runs under, which is its tag with the top
/// bit set. In registers, for the reason [`masked`] gives.
fn counter_of(tag: &[u8; BLOCK]) -> [u8; BLOCK] {
    (u128::from_le_bytes(*tag) | TOP).to_le_bytes()
}

/// A derived cipher as the loops written out see it: which loops, and
/// the round keys.
///
/// Nothing here goes through the cipher's own calls, so it need not
/// be the cipher's own type that holds the keys.
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
struct Native<'a> {
    kernel: Kernel,
    schedule: gcm::native::Schedule<'a>,
}

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
impl Native<'_> {
    /// The counter over `blocks`, a whole number of them.
    fn counter(self, counter: &mut [u8; BLOCK], blocks: &mut [u8]) {
        gcm::native::siv_counter(self.kernel, self.schedule, counter, blocks);
    }

    /// One block through the cipher.
    fn encrypt_one(self, block: [u8; BLOCK]) -> [u8; BLOCK] {
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        {
            gcm::native::encrypt_one(self.kernel, self.schedule, block)
        }
        // The counter loop: a block of zeros under a counter is that
        // counter encrypted, which is all that is asked for here.
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            let mut counter = block;
            let mut out = [0u8; BLOCK];
            self.counter(&mut counter, &mut out);
            out
        }
    }

    /// The counter over the last part block, which no loop covers.
    fn steal(self, counter: &mut [u8; BLOCK], tail: &mut [u8]) {
        if !tail.is_empty() {
            let keystream = self.encrypt_one(*counter);
            increment(counter);
            xor(tail, &keystream);
        }
    }

    /// The tag from a finished hash.
    fn seal(self, hashed: [u8; BLOCK], nonce: &[u8; NONCE]) -> [u8; BLOCK] {
        self.encrypt_one(masked(hashed, nonce))
    }

    /// Encrypts `data` and gives back its tag.
    fn encrypt(
        self,
        ctx: Context,
        hash_key: &[u8; BLOCK],
        nonce: &[u8; NONCE],
        aad: &[u8],
        data: &mut [u8],
    ) -> [u8; BLOCK] {
        // The tag covers the plaintext and the counter comes from the
        // tag, so the hash must finish before the cipher starts.
        let tag = self.seal(digest(ctx, hash_key, aad, data), nonce);
        let mut counter = counter_of(&tag);
        // Stored whole where there is a way to. The tag has only now
        // left the cipher, in registers, and the counter loops load
        // the counter whole: from two halves they would wait for
        // both to reach the cache.
        #[cfg(target_arch = "x86_64")]
        gcm::native::whole(&mut counter);
        let (whole, tail) = data.as_chunks_mut::<BLOCK>();
        self.counter(&mut counter, whole.as_flattened_mut());
        self.steal(&mut counter, tail);
        tag
    }

    /// Decrypts `data` and gives back the tag its plaintext has,
    /// which here is one pass: the counter comes from the tag that
    /// arrived, so the cipher does not wait on the hash.
    fn decrypt(
        self,
        ctx: Context,
        hash_key: &[u8; BLOCK],
        nonce: &[u8; NONCE],
        aad: &[u8],
        counter: &mut [u8; BLOCK],
        data: &mut [u8],
    ) -> [u8; BLOCK] {
        let len = data.len();
        if whole_groups(len) == 0 {
            // Nothing for a loop that hashes beside the cipher: the
            // counter, and then the hash by itself, which has a
            // shorter way with a message this size.
            let (blocks, part) = data.as_chunks_mut::<BLOCK>();
            self.counter(counter, blocks.as_flattened_mut());
            self.steal(counter, part);
            return self.seal(digest(ctx, hash_key, aad, data), nonce);
        }
        let mut hash = Polyval::new(ctx, hash_key, hashed(aad.len(), len));
        let (whole, rest) = data.split_at_mut(whole_groups(len));
        // The additional data comes first, as it does in the tag's
        // definition, and is a field of its own.
        let held = begin(&mut hash, aad, rest.len());
        // One pass where there is a loop that decrypts and hashes
        // together, which so far is x86-64 alone.
        #[allow(unused_mut)]
        let mut fused = false;
        #[cfg(target_arch = "x86_64")]
        if let Some(native) = hash.native() {
            native.bulk(self.schedule, counter, whole);
            fused = true;
        }
        if !fused {
            // In turn: the counter written out, and then the hash
            // over what it produced.
            self.counter(counter, whole);
            hash.update(whole);
        }
        // What is left is less than a group: the counter over it, and
        // then it goes into the hash with the lengths.
        let (blocks, part) = rest.as_chunks_mut::<BLOCK>();
        self.counter(counter, blocks.as_flattened_mut());
        self.steal(counter, part);
        end(&mut hash, held, rest, aad.len(), len);
        self.seal(hash.finish(), nonce)
    }
}

/// Counter mode as GCM-SIV defines it: the counter is the first four
/// bytes, read the little-endian way round.
fn apply<C: BlockCipher<Block = [u8; BLOCK]>>(
    cipher: &C,
    counter: &mut [u8; BLOCK],
    data: &mut [u8],
) {
    // Whole blocks in one run: the four bytes this mode counts in wrap
    // inside themselves, which is what the counter loop does, so there
    // is no boundary to split at.
    let (whole, tail) = data.as_chunks_mut::<BLOCK>();
    counter_blocks(
        cipher,
        counter,
        ByteOrder::Little,
        whole.as_flattened_mut(),
    );
    if !tail.is_empty() {
        let mut keystream = *counter;
        increment(counter);
        cipher.encrypt_one(&mut keystream);
        xor(tail, &keystream);
    }
}

/// Adds one to the first four bytes, least significant first.
fn increment(counter: &mut [u8; BLOCK]) {
    for byte in counter[..4].iter_mut() {
        let (sum, carried) = byte.overflowing_add(1);
        *byte = sum;
        if !carried {
            break;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::cipher::aes::{Aes, Aes128, Aes256};

    /// Buffers big enough for every case below.
    const MAX: usize = 32;

    fn unhex<'a>(text: &str, buffer: &'a mut [u8]) -> &'a [u8] {
        let n = text.len() / 2;
        for i in 0..n {
            buffer[i] =
                u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
        }
        &buffer[..n]
    }

    /// RFC 8452 appendix C: key, nonce, additional data, plaintext,
    /// ciphertext, tag.
    const CASES: [[&str; 6]; 6] = [
        [
            "01000000000000000000000000000000",
            "030000000000000000000000",
            "",
            "0100000000000000",
            "b5d839330ac7b786",
            "578782fff6013b815b287c22493a364c",
        ],
        [
            "01000000000000000000000000000000",
            "030000000000000000000000",
            "",
            "010000000000000000000000",
            "7323ea61d05932260047d942",
            "a4978db357391a0bc4fdec8b0d106639",
        ],
        [
            "01000000000000000000000000000000",
            "030000000000000000000000",
            "01",
            "0200000000000000",
            "1e6daba35669f427",
            "3b0a1a2560969cdf790d99759abd1508",
        ],
        [
            "01000000000000000000000000000000",
            "030000000000000000000000",
            "010000000000000000000000",
            "02000000000000000000000000000000",
            "daf46cabd2e1ee43d52942c0f99a3309",
            "b4abb466c906a2777c93bdae563831e1",
        ],
        [
            "0100000000000000000000000000000000000000000000000000000000\
             000000",
            "030000000000000000000000",
            "",
            "0100000000000000",
            "c2ef328e5c71c83b",
            "843122130f7364b761e0b97427e3df28",
        ],
        [
            "0100000000000000000000000000000000000000000000000000000000\
             000000",
            "030000000000000000000000",
            "010000000000000000000000",
            "02000000000000000000000000000000",
            "a463fcad737f8a3069d2b7575e79c6b7",
            "feae1d0f24321df9ccf01f22033a0b30",
        ],
    ];

    #[test]
    fn rfc8452_test_cases() {
        for (i, case) in CASES.iter().enumerate() {
            let (mut kb, mut nb) = ([0u8; 32], [0u8; 12]);
            let (mut ab, mut pb) = ([0u8; MAX], [0u8; MAX]);
            let (mut cb, mut tb) = ([0u8; MAX], [0u8; 16]);
            let key = unhex(case[0], &mut kb);
            unhex(case[1], &mut nb);
            let nonce = &nb;
            let aad = unhex(case[2], &mut ab);
            let plain = unhex(case[3], &mut pb);
            let cipher = unhex(case[4], &mut cb);
            unhex(case[5], &mut tb);
            let want = &tb;

            match key.len() {
                16 => run_case::<16>(i, key, nonce, aad, plain, cipher, want),
                _ => run_case::<32>(i, key, nonce, aad, plain, cipher, want),
            }
        }
    }

    fn run_case<const K: usize>(
        i: usize,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plain: &[u8],
        cipher: &[u8],
        want: &[u8; 16],
    ) where
        Key<[u8; K]>: SivKey,
    {
        let key: &[u8; K] = key.try_into().unwrap();
        let siv = GcmSiv::<Aes<K>>::new(Context::default(), &Key::from(*key));
        let mut data = [0u8; MAX];
        let data = &mut data[..plain.len()];
        data.copy_from_slice(plain);
        let mut tag = [0u8; 16];

        siv.encrypt(nonce, aad, data, &mut tag).unwrap();
        assert_eq!(data, cipher, "case {i} ciphertext");
        assert_eq!(&tag, want, "case {i} tag");

        siv.decrypt(nonce, aad, data, want).unwrap();
        assert_eq!(data, plain, "case {i} plaintext");
    }

    fn siv() -> GcmSiv<Aes128> {
        GcmSiv::<Aes128>::new(Context::default(), &Key::from([0x42; 16]))
    }

    /// The point of the mode: a repeated nonce must not be a
    /// catastrophe. Two different messages under one nonce must not
    /// share a keystream, which is what would happen in GCM.
    #[test]
    fn a_repeated_nonce_is_survivable() {
        let siv = siv();
        let nonce = [1u8; 12];

        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        second[0] = 1; // differs in one byte only
        let original = second;
        let mut tag_a = [0u8; 16];
        let mut tag_b = [0u8; 16];
        siv.encrypt(&nonce, b"", &mut first, &mut tag_a).unwrap();
        siv.encrypt(&nonce, b"", &mut second, &mut tag_b).unwrap();

        // Under a shared keystream the two ciphertexts would differ
        // in exactly the byte the plaintexts differ in. Here they
        // differ throughout.
        let same: usize =
            first.iter().zip(&second).filter(|(a, b)| a == b).count();
        assert!(same < 8, "{same} bytes matched; keystream was reused");
        assert_ne!(tag_a, tag_b);

        // What it does reveal is that two identical messages are
        // identical.
        let mut third = original;
        let mut tag_c = [0u8; 16];
        siv.encrypt(&nonce, b"", &mut third, &mut tag_c).unwrap();
        assert_eq!(third, second);
        assert_eq!(tag_c, tag_b);
    }

    /// What goes into the cipher to become the tag has the nonce in
    /// it and its top bit clear, and the counter is the tag with
    /// that bit set: the two can never be the same block.
    #[test]
    fn the_tag_block_and_the_counter_differ_in_the_top_bit() {
        let hashed: [u8; BLOCK] = core::array::from_fn(|i| 0xf0 | i as u8);
        let nonce: [u8; NONCE] = core::array::from_fn(|i| 3 * i as u8 + 1);
        let block = masked(hashed, &nonce);
        for i in 0..BLOCK {
            let n = nonce.get(i).copied().unwrap_or(0);
            let top = if i == BLOCK - 1 { 0x80 } else { 0 };
            assert_eq!(block[i], (hashed[i] ^ n) & !top, "byte {i}");
        }
        let counter = counter_of(&block);
        assert_eq!(counter[..BLOCK - 1], block[..BLOCK - 1]);
        assert_eq!(counter[BLOCK - 1], block[BLOCK - 1] | 0x80);
    }

    /// One block by the loops written out is the cipher's own, under
    /// a key of each width, whatever its first bytes count up to.
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    ))]
    #[test]
    fn one_block_by_the_loops_is_the_ciphers() {
        fn check<C>(key: &C::Key)
        where
            C: BlockCipher<Block = [u8; BLOCK], Key: SivKey>,
        {
            let siv = GcmSiv::<C>::new(Context::default(), key);
            let Some(schedule) = siv.native.and_then(|keys| keys(&siv.cipher))
            else {
                // No loops written out on this processor.
                return;
            };
            for first in [0u8, 1, 0x7f, 0xfe, 0xff] {
                let block: [u8; BLOCK] =
                    core::array::from_fn(|i| first.wrapping_add(i as u8 * 7));
                let mut want = block;
                siv.cipher.encrypt_one(&mut want);
                assert_eq!(siv.over(schedule).encrypt_one(block), want);
            }
        }
        check::<Aes128>(&Key::from([0x21u8; 16]));
        check::<Aes256>(&Key::from([0x43u8; 32]));
    }

    #[test]
    fn rejects_and_wipes() {
        let siv = siv();
        let nonce = [7u8; 12];
        let plain = [9u8; 20];
        let mut sealed = plain;
        let mut tag = [0u8; 16];
        siv.encrypt(&nonce, b"head", &mut sealed, &mut tag).unwrap();

        let mut wrong = tag;
        wrong[0] ^= 1;
        let mut data = sealed;
        assert_eq!(
            siv.decrypt(&nonce, b"head", &mut data, &wrong).unwrap_err(),
            Error::AuthenticationFailed
        );
        assert_eq!(data, [0u8; 20], "buffer wiped");

        let mut data = sealed;
        assert_eq!(
            siv.decrypt(&nonce, b"HEAD", &mut data, &tag).unwrap_err(),
            Error::AuthenticationFailed
        );
    }

    /// GCM-SIV under one of GCM's kernels, whose loops it borrows,
    /// against the portable code, at every length around the group
    /// boundaries the loops work in. Run by GCM's meta test.
    pub(crate) fn agrees(under: &crate::features::Under) {
        // Past the length at which the hash starts working out the
        // powers of its key, so that the loop which runs the cipher
        // and the hash together is reached as well.
        const MAX: usize = 2 * 1024 + 5;
        let key = Key::from([0x21u8; 16]);
        let nonce = [0x37u8; NONCE];
        let aad = [0x5au8; 13];
        let mut message = [0u8; MAX];
        for (i, b) in message.iter_mut().enumerate() {
            *b = (i * 9 + 4) as u8;
        }

        let generic = { GcmSiv::<Aes128>::new(Context::portable(), &key) };
        let siv = GcmSiv::<Aes128>::new(under.ctx(), &key);
        for len in 0..MAX {
            let mut want = [0u8; MAX];
            want[..len].copy_from_slice(&message[..len]);
            let mut wanted_tag = [0u8; TAG];
            generic
                .encrypt(&nonce, &aad, &mut want[..len], &mut wanted_tag)
                .expect("encrypt");

            let mut got = [0u8; MAX];
            got[..len].copy_from_slice(&message[..len]);
            let mut tag = [0u8; TAG];
            siv.encrypt(&nonce, &aad, &mut got[..len], &mut tag)
                .unwrap();
            assert_eq!(got[..len], want[..len], "{len}");
            assert_eq!(tag, wanted_tag, "tag {len}");

            siv.decrypt(&nonce, &aad, &mut got[..len], &tag)
                .unwrap_or_else(|e| panic!("{len}: {e:?}"));
            assert_eq!(got[..len], message[..len], "{len}");
        }
    }

    /// The counter loops add to the counter as one 32-bit number, so
    /// a carry must go where it should wherever in a group it falls,
    /// at either width and in the tail after them, and however far up
    /// the counter it runs.
    ///
    /// The counter comes from the tag, which a test cannot choose
    /// when encrypting, so both directions are entered below that:
    /// decrypting from a counter given, and the counter alone, which
    /// is all that encrypting does with one.
    pub(crate) fn carries(under: &crate::features::Under) {
        // Past the length that gets the wider table: five runs of
        // the wider loop, a group of the narrower, a tail and a part
        // of a block.
        const N: usize = (5 * 32 + 8 + 5) * BLOCK + 7;
        let key = Key::from([0x65u8; 16]);
        let nonce = [0x0du8; NONCE];
        let aad = [0x71u8; 20];
        let message: [u8; N] = core::array::from_fn(|i| (i * 5 + 2) as u8);

        let generic = { GcmSiv::<Aes128>::new(Context::portable(), &key) };
        let siv = GcmSiv::<Aes128>::new(under.ctx(), &key);
        // The last byte, so that it overflows at every block of the
        // first three runs, and of the narrower group and the tail.
        let lasts = (0xa0..=0xffu32).chain(0x53..0x63);
        // The bytes above it: none that carry, then one, two and all
        // three, the last of which wraps the counter.
        for above in [0x1234u32, 0x12ff, 0xffff, 0x00ff_ffff] {
            for last in lasts.clone() {
                let field = above << 8 | last;
                let mut start = [0xc3u8; BLOCK];
                start[..4].copy_from_slice(&field.to_le_bytes());

                let (mut want, mut got) = (message, message);
                let (mut a, mut b) = (start, start);
                let wanted_tag = generic.open(&nonce, &aad, &mut a, &mut want);
                let tag = siv.open(&nonce, &aad, &mut b, &mut got);
                assert_eq!(got, want, "plaintext from {field:08x}");
                assert_eq!(tag, wanted_tag, "tag from {field:08x}");

                #[cfg(any(
                    target_arch = "aarch64",
                    target_arch = "riscv64",
                    target_arch = "x86_64"
                ))]
                {
                    let whole = N - N % BLOCK;
                    let mut got = message;
                    let mut counter = start;
                    let ran = siv.forward(&nonce, |_, native| {
                        native.counter(&mut counter, &mut got[..whole]);
                    });
                    if ran.is_some() {
                        let (_, cipher) = generic.derive(&nonce);
                        let mut want = message;
                        apply(&cipher, &mut start, &mut want[..whole]);
                        assert_eq!(got, want, "counter from {field:08x}");
                    }
                }
            }
        }
    }

    /// The same past the length at which a message's hash key gets
    /// the wider table of powers, either side of that length and of
    /// the wider loops' runs, and with additional data short enough
    /// to be hashed with the end of the message and too long to be.
    pub(crate) fn agrees_when_long(under: &crate::features::Under) {
        const MAX: usize = 9 * 1024 + 7;
        let key = Key::from([0x21u8; 16]);
        let nonce = [0x37u8; NONCE];
        let aad = [0x5au8; 200];
        let message: [u8; MAX] = core::array::from_fn(|i| (i * 9 + 4) as u8);

        let generic = { GcmSiv::<Aes128>::new(Context::portable(), &key) };
        let siv = GcmSiv::<Aes128>::new(under.ctx(), &key);
        for len in [
            0, 15, 16, 111, 112, 113, 127, 128, 129, 2351, 2528, 2529, 2544,
            2545, 2560, 3900, 4047, 4048, 4063, 4064, 4065, 4095, 4096, 4097,
            4575, 4576, 4577, 4608, 5001, 8192, MAX,
        ] {
            for field in [0, 1, 16, 95, 96, 97, 112, 113, 200] {
                let aad = &aad[..field];
                let mut want = message;
                let mut wanted_tag = [0u8; TAG];
                generic
                    .encrypt(&nonce, aad, &mut want[..len], &mut wanted_tag)
                    .expect("encrypt");

                let mut got = message;
                let mut tag = [0u8; TAG];
                siv.encrypt(&nonce, aad, &mut got[..len], &mut tag).unwrap();
                let at = aad.len();
                assert_eq!(got[..len], want[..len], "{len} {at}");
                assert_eq!(tag, wanted_tag, "tag {len} {at}");

                siv.decrypt(&nonce, aad, &mut got[..len], &tag)
                    .unwrap_or_else(|e| panic!("{len} {at}: {e:?}"));
                assert_eq!(got[..len], message[..len], "{len} {at}");
            }
        }
    }

    /// The same for a message short enough to be hashed in one run
    /// with nothing built first, under a key of each width, since
    /// that message's cipher is expanded here rather than by the
    /// cipher's own type: every length up to a group and a little,
    /// with additional data either side of what fits that run.
    pub(crate) fn agrees_when_short(under: &crate::features::Under) {
        short::<Aes128>(under, &Key::from([0x21u8; 16]));
        short::<Aes256>(under, &Key::from([0x43u8; 32]));
    }

    /// [`agrees_when_short`] for one cipher.
    fn short<C>(under: &crate::features::Under, key: &C::Key)
    where
        C: BlockCipher<Block = [u8; BLOCK], Key: SivKey>,
    {
        const MAX: usize = (GROUP + 1) * BLOCK + 3;
        let nonce = [0x37u8; NONCE];
        let aad = [0x5au8; 130];
        let message: [u8; MAX] = core::array::from_fn(|i| (i * 9 + 4) as u8);

        let generic = GcmSiv::<C>::new(Context::portable(), key);
        let siv = GcmSiv::<C>::new(under.ctx(), key);
        for len in 0..=MAX {
            for field in [0, 1, 15, 16, 17, 47, 48, 49, 96, 97, 112, 113, 130] {
                let aad = &aad[..field];
                let mut want = message;
                let mut wanted_tag = [0u8; TAG];
                generic
                    .encrypt(&nonce, aad, &mut want[..len], &mut wanted_tag)
                    .expect("encrypt");

                let mut got = message;
                let mut tag = [0u8; TAG];
                siv.encrypt(&nonce, aad, &mut got[..len], &mut tag).unwrap();
                let at = aad.len();
                assert_eq!(got[..len], want[..len], "{len} {at}");
                assert_eq!(tag, wanted_tag, "tag {len} {at}");

                siv.decrypt(&nonce, aad, &mut got[..len], &tag)
                    .unwrap_or_else(|e| panic!("{len} {at}: {e:?}"));
                assert_eq!(got[..len], message[..len], "{len} {at}");
            }
        }
    }

    #[test]
    fn round_trips_at_many_lengths() {
        let siv =
            GcmSiv::<Aes256>::new(Context::default(), &Key::from([0x5a; 32]));
        let nonce = [0x77u8; 12];
        let mut plain = [0u8; 70];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = (i * 7 + 1) as u8;
        }
        for n in [0, 1, 15, 16, 17, 31, 32, 33, 70] {
            let mut data = [0u8; 70];
            data[..n].copy_from_slice(&plain[..n]);
            let mut tag = [0u8; 16];
            siv.encrypt(&nonce, &plain[..n], &mut data[..n], &mut tag)
                .unwrap();
            siv.decrypt(&nonce, &plain[..n], &mut data[..n], &tag)
                .unwrap();
            assert_eq!(data[..n], plain[..n], "{n} bytes");
        }
    }

    /// Formatting the state must not print the key.
    #[test]
    fn debug_omits_the_key() {
        struct Buffer([u8; 256], usize);
        impl core::fmt::Write for Buffer {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let end = self.1 + s.len();
                self.0[self.1..end].copy_from_slice(s.as_bytes());
                self.1 = end;
                Ok(())
            }
        }
        let mut buffer = Buffer([0; 256], 0);
        core::fmt::write(
            &mut buffer,
            format_args!(
                "{:?}",
                GcmSiv::<Aes256>::new(
                    Context::default(),
                    &Key::from([0x5a; 32])
                )
            ),
        )
        .unwrap();
        let text = core::str::from_utf8(&buffer.0[..buffer.1]).unwrap();
        assert!(!text.contains("5a, 5a"), "{text}");
        assert!(text.starts_with("GcmSiv"));
    }
}

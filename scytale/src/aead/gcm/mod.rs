//! Galois/Counter Mode (NIST SP 800-38D).
//!
//! The default here, and a mode of operation in its own right: it
//! encrypts with counter mode and authenticates with GHASH, a hash
//! built on multiplication in a finite field, so a receiver learns
//! not just what the message says but that nobody altered it. Data
//! sent alongside in the clear, such as a header that must be
//! readable but must not be tampered with, can be authenticated too.
//!
//! # Speed
//!
//! GHASH, not the cipher, is what makes GCM slower than counter mode
//! alone, so what matters is how much of it can be got for nothing.
//!
//! Where the processor has both the AES instructions and the
//! carry-less multiply, this mode is one loop rather than two: the
//! counter blocks go through the rounds while the multiplications for
//! the message blocks are issued between them, on a port the cipher
//! is not using. Which of these the processor has is settled once,
//! when the mode is built, so no call pays to find out.
//!
//! Failing that, the counter loop and the hash run in turn, the hash
//! still taking whole groups of blocks at once where the architecture
//! offers a way. Failing even a carry-less multiply, the hash is
//! made of integer multiplies over masked operands, which is tens of
//! times slower; on such a processor
//! [`ChaCha20Poly1305`](super::ChaCha20Poly1305) is the faster
//! implementation.
//!
//! # Using it safely
//!
//! - **Never reuse a nonce with the same key.** For GCM this is worse
//!   than for the unauthenticated stream modes: as well as revealing
//!   the relationship between the two messages, it lets an attacker
//!   recover the hash key and then forge tags for any message at all.
//!   If nonces cannot be guaranteed unique, use a mode built to
//!   survive repeats.
//! - **Counting beats drawing.** [`Nonces`](crate::cipher::Nonces) makes a
//!   repeat impossible. A nonce drawn at random is allowed, but then
//!   the standard caps one key at 2^32 messages, and counting those
//!   messages is the caller's job.
//! - A 96-bit nonce is the usual implementation and the one the standard
//!   treats specially. Any other length is allowed and supported, but
//!   is hashed down to a counter block first, which costs a little
//!   and gains nothing.
//! - Do not use a decrypted message before the tag has been checked.
//!   The one-shot [`decrypt`](Gcm::decrypt) checks first and wipes the
//!   buffer on failure. The incremental form cannot: see
//!   [`Decryptor`].
//! - A shorter tag is a weaker one. Every method here takes the full
//!   sixteen bytes; a protocol that has decided to carry fewer keeps a
//!   prefix and checks it with [`Decryptor::verify_truncated`], so
//!   that the decision is visible where it is made.
//!
//! # Example
//!
//! ```
//! use scytale::Context;
//! use scytale::Key;
//! use scytale::aead::{Aead, Gcm};
//! use scytale::cipher::aes::Aes128;
//!
//! # fn main() -> Result<(), scytale::Error> {
//! let ctx = Context::default();
//! let gcm = Gcm::<Aes128>::new(ctx, &Key::from([0u8; 16]));
//! let nonce = [0u8; 12];
//! let header = b"to: alice";
//!
//! let mut message = *b"hello";
//! let mut tag = [0u8; 16];
//! gcm.encrypt(&nonce, header, &mut message, &mut tag)?;
//!
//! gcm.decrypt(&nonce, header, &mut message, &tag)?;
//! assert_eq!(&message, b"hello");
//! # Ok(())
//! # }
//! ```

#[cfg(target_arch = "aarch64")]
pub(crate) mod aarch64;
#[cfg(target_arch = "riscv64")]
pub(crate) mod riscv64;
#[cfg(target_arch = "x86_64")]
pub(crate) mod x86_64;

// The loops written out for this processor, whichever it is. Each
// architecture's module offers the same entry points for GCM itself,
// so the code below needs no conditionals beyond whether there is one
// at all. POLYVAL and GCM-SIV reach further into the x86-64 one and
// name it directly.
#[cfg(target_arch = "aarch64")]
pub(crate) use self::aarch64 as native;
#[cfg(target_arch = "riscv64")]
pub(crate) use self::riscv64 as native;
#[cfg(target_arch = "x86_64")]
pub(crate) use self::x86_64 as native;

use core::fmt;

use super::ghash::{self, BLOCK, Ghash};
use crate::aead::Aead;
use crate::cipher::mode::ctr::Counters;
use crate::cipher::mode::xor;
use crate::cipher::{BlockCipher, OneBlock};
use crate::constant_time;
use crate::features::{self, Chosen, Dispatcher, Features};
use crate::kernel::{self, Kernel};
use crate::{Context, Error, KeyType};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The most message bytes GCM may protect under one key and nonce:
/// 2^39 - 256 bits, the limit at which counter mode would repeat.
const MAX_MESSAGE: u64 = (1 << 36) - 32;

/// The shortest tag SP 800-38D allows, in bytes. Four and eight are
/// for applications the standard names, and are weaker than the rest.
const MIN_TAG: usize = 4;

/// The nonce length the standard singles out, in bytes.
pub(crate) const SHORT_NONCE: usize = 12;

/// The tag length, in bytes.
pub(crate) const TAG: usize = BLOCK;

/// Which way round the hash and the keystream go.
///
/// GHASH covers the ciphertext either way; the two directions differ
/// only in whether that is what arrived or what is about to be
/// produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    /// Hash what the keystream produces.
    Encrypt,
    /// Hash what arrived, then apply the keystream to it.
    Decrypt,
}

/// What the mode keeps for the key: how the bulk work will be done,
/// and whatever that way of doing it works out once.
///
/// Which arm this is is settled when the mode is built, because it is
/// the processor that decides and the processor does not change. On
/// one that has the AES instructions and the carry-less multiply,
/// [`x86_64::Engine`] is a single loop running the cipher and the
/// hash at once. On any other, the counter loop and the hash are
/// called in turn, each still as fast as that processor allows on its
/// own.
// The first arm is much the larger, since it carries the powers of
// the subkey for both of the widths it works in; there is no heap to
// put them on.
#[allow(clippy::large_enum_variant)]
enum Engine<C: BlockCipher<Block = [u8; BLOCK]>> {
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    ))]
    Native(native::Engine<C>),
    /// Counter mode's own loop and the hash, each as its module has
    /// it, taken a little of the message at a time in turn.
    Generic(Plain<C>),
}

/// What the generic engine works out once for a key: which of
/// counter mode's loops runs, and the hash subkey prepared.
struct Plain<C: BlockCipher<Block = [u8; BLOCK]>> {
    counters: Counters<C>,
    subkey: ghash::Subkey,
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Clone for Plain<C> {
    fn clone(&self) -> Self {
        Plain {
            counters: self.counters.clone(),
            subkey: self.subkey.clone(),
        }
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Plain<C> {
    fn new(ctx: Context, h: &[u8; BLOCK], cipher: &C) -> Self {
        Plain {
            counters: Counters::new(ctx, cipher),
            subkey: ghash::Subkey::new(ctx, h),
        }
    }
}

/// How much of a message the generic engine gives the counter and
/// the hash in turn.
///
/// Short enough that what one has just written is still close by
/// for the other, and long enough that the cost of going from one
/// to the other is spread thin. Measured for AES-128-GCM on x86-64
/// without AVX, sixteen kilobytes at a time: turns of eight blocks
/// cost a quarter more than turns of thirty-two, and the whole
/// message to one and then the other a tenth more.
const TURN: usize = 32 * BLOCK;

/// By hand rather than derived: an engine holds no cipher, only a
/// pointer to the loop written for one, so it clones whatever `C` is.
impl<C: BlockCipher<Block = [u8; BLOCK]>> Clone for Engine<C> {
    fn clone(&self) -> Self {
        match self {
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            Engine::Native(engine) => Engine::Native(engine.clone()),
            Engine::Generic(plain) => Engine::Generic(plain.clone()),
        }
    }
}

/// Every kernel, best first, with what each needs; see
/// [`crate::kernel::GCM`].
pub(crate) const KERNELS: &[(Kernel, Features)] = crate::kernel::GCM;

/// What the list publishes: the needs, without the names.
const PROFILES: [Features; KERNELS.len()] = features::profiles_of(KERNELS);

/// What the mode publishes: its rows joined with GHASH's, since the
/// multiply is chosen apart from the cipher loop; see
/// [`features::combined`].
const COMBINED: [Features;
    features::combined_len(&PROFILES, &ghash::PROFILES)] =
    features::combined(&PROFILES, &ghash::PROFILES);

/// The same over the portable cipher loop alone, for a cipher whose
/// schedule the AES instructions cannot read.
const COMBINED_PORTABLE: [Features; ghash::PROFILES.len()] =
    features::combined(&[Features::new()], &ghash::PROFILES);

/// Whether the kernels written for the AES instructions can read
/// `C`'s key schedule. Nothing can on an architecture without them,
/// and the list then has the portable row alone anyway, so `C` goes
/// unread there.
#[cfg_attr(
    not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )),
    allow(clippy::extra_unused_type_parameters)
)]
fn readable<C: BlockCipher<Block = [u8; BLOCK]>>() -> bool {
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    ))]
    {
        native::keys::<C>().is_some()
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )))]
    {
        true
    }
}

/// The kernels `C` can run with; see [`kernel::rows_for`]. GCM-SIV
/// borrows the same loops, so these are its rows too.
pub(crate) fn kernels<C: BlockCipher<Block = [u8; BLOCK]>>()
-> &'static [(Kernel, Features)] {
    kernel::rows_for(KERNELS, readable::<C>())
}

/// Their profiles, cut the same way, each joined with GHASH's.
pub(crate) fn profiles<C: BlockCipher<Block = [u8; BLOCK]>>()
-> &'static [Features] {
    if readable::<C>() {
        &COMBINED
    } else {
        &COMBINED_PORTABLE
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Engine<C> {
    /// The engine of the first kernel `ctx` allows that can read
    /// `cipher`'s schedule, under hash subkey `h`. The cipher chose
    /// its own kernel, which may be one the loops written out cannot
    /// read, and the generic engine is then the one.
    fn new(ctx: Context, h: &[u8; BLOCK], cipher: &C) -> Self {
        // The list ends in the portable row, which needs nothing, so
        // there is always one; the fallback is for the type checker.
        features::choose(ctx, kernels::<C>())
            .and_then(|chosen| Self::with(h, chosen))
            .flatten()
            .filter(|engine| engine.reads(cipher))
            .unwrap_or_else(|| Engine::Generic(Plain::new(ctx, h, cipher)))
    }

    /// The engine written out for the kernel `chosen` names: `None`
    /// where it is not written for this cipher, and `Some(None)` for
    /// the portable row, which has none and takes the generic one.
    /// That the processor has its instructions is the caller's to
    /// have settled from the kernel's row, by the set in force or by
    /// what was detected.
    fn with(h: &[u8; BLOCK], chosen: Chosen<Kernel>) -> Option<Option<Self>> {
        let _ = h;
        match chosen.kernel() {
            Kernel::Portable => Some(None),
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            _ => native::Engine::of(h, chosen).map(Engine::Native).map(Some),
        }
    }

    /// Whether this engine can read `cipher`'s schedule, which the
    /// generic one always can.
    #[cfg_attr(
        not(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )),
        allow(unused_variables)
    )]
    fn reads(&self, cipher: &C) -> bool {
        match self {
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            Engine::Native(_) => {
                native::keys::<C>().is_some_and(|keys| keys(cipher).is_some())
            }
            Engine::Generic(_) => true,
        }
    }

    /// Which kernel this engine runs.
    #[cfg(test)]
    fn kernel(&self) -> Kernel {
        match self {
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            Engine::Native(engine) => engine.kernel(),
            Engine::Generic(_) => Kernel::Portable,
        }
    }
}

/// What one message keeps: the running hash, and whatever else
/// changes as the message goes by.
///
/// Everything settled by the key it borrows from the engine, so
/// starting a message copies nothing that the key already worked out.
// The generic arm is the larger by the hash's own state, which a
// message has to have somewhere; boxed, every message on that arm
// would pay for an allocation, and there is no allocator to ask
// where this is built without one.
#[allow(clippy::large_enum_variant)]
enum Hash<'a, C: BlockCipher<Block = [u8; BLOCK]>> {
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    ))]
    Native(native::Hasher<'a, C>),
    Generic {
        hash: Ghash,
        /// Counter mode's loop, as the key settled it.
        counters: &'a Counters<C>,
    },
}

impl<'a, C: BlockCipher<Block = [u8; BLOCK]>> Hash<'a, C> {
    /// A hash at the start of a message.
    fn new(gcm: &'a Gcm<C>) -> Self {
        match &gcm.engine {
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            Engine::Native(engine) => Hash::Native(native::Hasher::new(engine)),
            Engine::Generic(plain) => Hash::Generic {
                hash: Ghash::under(&plain.subkey),
                counters: &plain.counters,
            },
        }
    }

    /// Adds more of the current field to the hash.
    fn hash(&mut self, data: &[u8]) {
        match self {
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            Hash::Native(hasher) => hasher.hash(data),
            Hash::Generic { hash, .. } => hash.update(data),
        }
    }

    /// Ends the current field, padding it with zeros to a block.
    fn pad(&mut self) {
        match self {
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            Hash::Native(hasher) => hasher.pad(),
            Hash::Generic { hash, .. } => hash.pad(),
        }
    }

    /// The hash so far. Every field must have been padded first.
    fn finish(&self) -> [u8; BLOCK] {
        match self {
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            Hash::Native(hasher) => hasher.finish(),
            Hash::Generic { hash, .. } => hash.finish(),
        }
    }

    /// The counter over `data`, which is a whole number of blocks,
    /// and the hash of it.
    fn bulk(
        &mut self,
        cipher: &C,
        counter: &mut [u8; BLOCK],
        direction: Direction,
        data: &mut [u8],
    ) {
        match self {
            #[cfg(any(
                target_arch = "aarch64",
                target_arch = "riscv64",
                target_arch = "x86_64"
            ))]
            Hash::Native(hasher) => {
                hasher.bulk(cipher, counter, direction, data)
            }
            Hash::Generic { hash, counters } => {
                for turn in data.chunks_mut(TURN) {
                    if direction == Direction::Decrypt {
                        hash.update(turn);
                    }
                    counters.wrapping(cipher, counter, turn);
                    if direction == Direction::Encrypt {
                        hash.update(turn);
                    }
                }
            }
        }
    }
}

/// GCM over a block cipher.
#[derive(Clone)]
pub struct Gcm<C: BlockCipher<Block = [u8; BLOCK]>> {
    cipher: C,
    /// The hash subkey, the cipher applied to a block of zeros.
    h: [u8; BLOCK],
    /// How the bulk work will be done, settled when the mode is
    /// built, along with whatever that way of doing it works out once
    /// for the key.
    engine: Engine<C>,
}

// The hash subkey is enough to forge a tag under this key, so it
// goes when the mode does. The cipher wipes its own schedule.
impl<C: BlockCipher<Block = [u8; BLOCK]>> Drop for Gcm<C> {
    fn drop(&mut self) {
        self.h.zeroize();
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]> + ZeroizeOnDrop> ZeroizeOnDrop
    for Gcm<C>
{
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> fmt::Debug for Gcm<C> {
    /// Deliberately omits the hash subkey, which is enough to forge
    /// tags, and the cipher.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gcm").finish_non_exhaustive()
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Gcm<C> {
    /// Takes the key the cipher runs under.
    pub fn new(ctx: Context, key: &C::Key) -> Self {
        let cipher = C::new(ctx, key);
        let mut h = [0u8; BLOCK];
        cipher.encrypt_one(&mut h);
        let engine = Engine::<C>::new(ctx, &h, &cipher);
        Gcm { engine, cipher, h }
    }

    /// The feature profiles this mode tells apart, best first; see
    /// [`Dispatcher`]. For a cipher whose key schedule the AES
    /// instructions cannot read, the portable one alone.
    pub fn profiles() -> &'static [Features] {
        profiles::<C>()
    }

    /// Which kernel this mode was built with.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        self.engine.kernel()
    }

    /// Starts encrypting a message that arrives in pieces.
    ///
    /// The nonce is a slice here, not the fixed
    /// [`Nonce`](Aead::Nonce) the one-shot calls take: GCM accepts one
    /// of any length, and this is the way to use one. Ninety-six bits
    /// is what the standard recommends and what everything else here
    /// assumes, so reach for another length only when a protocol
    /// dictates it.
    pub fn encryptor(&self, nonce: &[u8]) -> Result<Encryptor<'_, C>, Error> {
        check_nonce(nonce)?;
        Ok(Encryptor {
            core: Core::new(self, nonce),
        })
    }

    /// Starts decrypting a message that arrives in pieces.
    ///
    /// Takes a nonce of any length, as
    /// [`encryptor`](Self::encryptor) explains.
    pub fn decryptor(&self, nonce: &[u8]) -> Result<Decryptor<'_, C>, Error> {
        check_nonce(nonce)?;
        Ok(Decryptor {
            core: Core::new(self, nonce),
        })
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
impl<C: BlockCipher<Block = [u8; BLOCK]>> Gcm<C> {
    /// A whole message through the engine's own path for one, where
    /// it has one: the counter over `data`, and the tag, to hand out
    /// or to compare. `None`, with nothing done, where it has not,
    /// and the message then goes the way one in pieces does.
    ///
    /// The limits are the ones [`Core`] keeps, checked before
    /// anything is written.
    fn whole(
        &self,
        nonce: &[u8; SHORT_NONCE],
        aad: &[u8],
        data: &mut [u8],
        direction: Direction,
    ) -> Result<Option<[u8; TAG]>, Error> {
        let Engine::Native(engine) = &self.engine else {
            return Ok(None);
        };
        if (aad.len() as u64).checked_mul(8).is_none()
            || data.len() as u64 > MAX_MESSAGE
        {
            return Err(Error::MessageTooLong);
        }
        Ok(engine.whole(&self.cipher, nonce, aad, data, direction))
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> features::sealed::Sealed for Gcm<C> {}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Dispatcher for Gcm<C> {
    fn profiles() -> &'static [Features] {
        Gcm::<C>::profiles()
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> KeyType for Gcm<C> {
    type Key = C::Key;

    fn zero_key() -> Self::Key {
        C::zero_key()
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Aead for Gcm<C> {
    type Nonce = [u8; SHORT_NONCE];
    type Tag = [u8; TAG];

    fn new(ctx: Context, key: &Self::Key) -> Self {
        // The inherent constructor, which takes precedence here.
        Gcm::new(ctx, key)
    }

    fn encrypt(
        &self,
        nonce: &Self::Nonce,
        aad: &[u8],
        data: &mut [u8],
        tag: &mut Self::Tag,
    ) -> Result<(), Error> {
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        if let Some(made) = self.whole(nonce, aad, data, Direction::Encrypt)? {
            *tag = made;
            return Ok(());
        }
        // Built here rather than through `encryptor`: a 96-bit nonce
        // needs no checking, and without the `Result` to unwrap the
        // state is built where it is used instead of being built
        // and then copied, which a short message pays for in stalls
        // on the fields the copy reads back just after they were
        // written.
        let mut state = Encryptor {
            core: Core::new(self, nonce),
        };
        state.aad(aad)?;
        state.update(data)?;
        // The core's own tag rather than `finalize`, which takes the
        // state by value and so copies it.
        *tag = state.core.tag();
        Ok(())
    }

    fn decrypt(
        &self,
        nonce: &Self::Nonce,
        aad: &[u8],
        data: &mut [u8],
        tag: &Self::Tag,
    ) -> Result<(), Error> {
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        if let Some(made) = self.whole(nonce, aad, data, Direction::Decrypt)? {
            if constant_time::equal(&made, tag) {
                return Ok(());
            }
            data.fill(0);
            return Err(Error::AuthenticationFailed);
        }
        // As in `encrypt`.
        let mut state = Decryptor {
            core: Core::new(self, nonce),
        };
        state.aad(aad)?;
        state.update(data)?;
        // As in `encrypt`: checked in place rather than through
        // `verify`, which takes the state by value.
        match state.check(tag) {
            Ok(()) => Ok(()),
            Err(e) => {
                data.fill(0);
                Err(e)
            }
        }
    }
}

/// Refuses a nonce no counter can start from. An empty one is
/// refused: the standard allows it, and it makes every message share
/// a counter. One whose length in bits overflows the length block
/// could never be hashed.
fn check_nonce(nonce: &[u8]) -> Result<(), Error> {
    if nonce.is_empty() {
        return Err(Error::InvalidNonceLength(0));
    }
    if (nonce.len() as u64).checked_mul(8).is_none() {
        return Err(Error::MessageTooLong);
    }
    Ok(())
}

/// The first counter block, from which everything else follows, for
/// a nonce [`check_nonce`] accepted.
///
/// A 96-bit nonce becomes the counter directly, with a one in the
/// counter field. Any other length is hashed down to a block, which
/// is why that case costs more.
fn counter_start<C: BlockCipher<Block = [u8; BLOCK]>>(
    gcm: &Gcm<C>,
    nonce: &[u8],
) -> [u8; BLOCK] {
    if nonce.len() == SHORT_NONCE {
        let mut start = [0u8; BLOCK];
        start[..SHORT_NONCE].copy_from_slice(nonce);
        start[BLOCK - 1] = 1;
        return start;
    }
    let mut hash = Hash::new(gcm);
    hash.hash(nonce);
    hash.pad();
    // `check_nonce` refused any length this would overflow at.
    let bits = (nonce.len() as u64).wrapping_mul(8);
    let mut lengths = [0u8; BLOCK];
    lengths[8..].copy_from_slice(&bits.to_be_bytes());
    hash.hash(&lengths);
    hash.finish()
}

/// The tag mask, which is the first counter block encrypted, and the
/// counter the message begins at, for a nonce [`check_nonce`]
/// accepted.
fn start<C: BlockCipher<Block = [u8; BLOCK]>>(
    gcm: &Gcm<C>,
    nonce: &[u8],
    mask: &mut [u8; BLOCK],
    counter: &mut [u8; BLOCK],
) {
    // The native engine builds both blocks in registers and stores
    // each whole. The general path below cannot promise that: the
    // compiler may assemble the block a byte at a time, and a block
    // stored in pieces and then loaded whole stalls until the pieces
    // reach the cache, a third of a short message's cost.
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    if let (Engine::Native(engine), Ok(nonce)) =
        (&gcm.engine, <&[u8; SHORT_NONCE]>::try_from(nonce))
        && engine.start(&gcm.cipher, nonce, mask, counter)
    {
        return;
    }
    let block = counter_start(gcm, nonce);
    *mask = block;
    gcm.cipher.encrypt_one(mask);
    *counter = block;
    increment32(counter);
}

/// Adds one to the last four bytes of the counter, wrapping within
/// them. GCM increments only that field, not the whole block.
fn increment32(counter: &mut [u8; BLOCK]) {
    for byte in counter[BLOCK - 4..].iter_mut().rev() {
        let (sum, carried) = byte.overflowing_add(1);
        *byte = sum;
        if !carried {
            break;
        }
    }
}

/// What both directions share: the counter, the hash, and the lengths
/// that go into the tag.
struct Core<'a, C: BlockCipher<Block = [u8; BLOCK]>> {
    cipher: &'a C,
    /// The hash and the bulk loop, for this message.
    engine: Hash<'a, C>,
    counter: [u8; BLOCK],
    /// The keystream block a previous piece ended inside.
    keystream: [u8; BLOCK],
    used: usize,
    /// The cipher applied to the first counter block, which the tag
    /// is combined with at the end.
    mask: [u8; BLOCK],
    aad_bits: u64,
    message_bytes: u64,
    /// Whether the additional data is finished. It must all arrive
    /// before any of the message.
    started: bool,
}

// The mask is what stands between the hash and the tag, and the
// keystream block is this message's; neither outlives the message.
impl<C: BlockCipher<Block = [u8; BLOCK]>> Drop for Core<'_, C> {
    fn drop(&mut self) {
        self.counter.zeroize();
        self.keystream.zeroize();
        self.mask.zeroize();
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Core<'_, C> {
    /// Debug for whichever direction owns this core: the counts, and
    /// nothing derived from the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>, name: &str) -> fmt::Result {
        f.debug_struct(name)
            .field("aad_bits", &self.aad_bits)
            .field("message_bytes", &self.message_bytes)
            .finish_non_exhaustive()
    }
}

impl<'a, C: BlockCipher<Block = [u8; BLOCK]>> Core<'a, C> {
    /// The state for `nonce`, which [`check_nonce`] must have
    /// accepted.
    ///
    /// Infallible, and built in one expression, so that it can be
    /// built where the caller keeps it rather than built here and
    /// copied there: the copy reads the fields back in wide loads
    /// just after they were written in narrow stores, and the
    /// processor stalls on every one.
    #[inline]
    fn new(gcm: &'a Gcm<C>, nonce: &[u8]) -> Self {
        let mut mask = [0; BLOCK];
        let mut counter = [0; BLOCK];
        start(gcm, nonce, &mut mask, &mut counter);
        Core {
            cipher: &gcm.cipher,
            engine: Hash::new(gcm),
            counter,
            keystream: [0; BLOCK],
            used: BLOCK,
            mask,
            aad_bits: 0,
            message_bytes: 0,
            started: false,
        }
    }

    fn aad(&mut self, data: &[u8]) -> Result<(), Error> {
        // All additional data must come before any of the message.
        if self.started {
            return Err(Error::OutOfOrder);
        }
        let bits = (data.len() as u64)
            .checked_mul(8)
            .and_then(|b| self.aad_bits.checked_add(b))
            .ok_or(Error::MessageTooLong)?;
        self.aad_bits = bits;
        self.engine.hash(data);
        Ok(())
    }

    /// Ends the additional data and counts the message.
    fn begin(&mut self, len: usize) -> Result<(), Error> {
        if !self.started {
            self.engine.pad();
            self.started = true;
        }
        let total = (len as u64)
            .checked_add(self.message_bytes)
            .ok_or(Error::MessageTooLong)?;
        if total > MAX_MESSAGE {
            return Err(Error::MessageTooLong);
        }
        self.message_bytes = total;
        Ok(())
    }

    /// Applies the counter-mode keystream to `data` and hashes the
    /// ciphertext.
    ///
    /// Both are done here rather than by the caller because on a
    /// processor that has an engine for the pair they are one loop
    /// and not two; see [`Engine`].
    fn apply(
        &mut self,
        mut data: &mut [u8],
        direction: Direction,
    ) -> Result<(), Error> {
        // Finish the block a previous piece stopped inside. The bulk
        // loop starts on a block boundary, so this comes first.
        if self.used < BLOCK {
            let take = data.len().min(BLOCK - self.used);
            let (now, rest) = data.split_at_mut(take);
            if direction == Direction::Decrypt {
                self.engine.hash(now);
            }
            xor(now, &self.keystream[self.used..self.used + take]);
            if direction == Direction::Encrypt {
                self.engine.hash(now);
            }
            self.used += take;
            data = rest;
        }

        let (whole, tail) = data.as_chunks_mut::<BLOCK>();
        self.engine.bulk(
            self.cipher,
            &mut self.counter,
            direction,
            whole.as_flattened_mut(),
        );

        if !tail.is_empty() {
            self.keystream = self.counter;
            increment32(&mut self.counter);
            self.cipher.encrypt_one(&mut self.keystream);
            if direction == Direction::Decrypt {
                self.engine.hash(tail);
            }
            xor(tail, &self.keystream);
            if direction == Direction::Encrypt {
                self.engine.hash(tail);
            }
            self.used = tail.len();
        }
        Ok(())
    }

    /// The full-length tag.
    fn tag(&mut self) -> [u8; BLOCK] {
        if !self.started {
            self.engine.pad();
            self.started = true;
        }
        self.engine.pad();

        let mut lengths = [0u8; BLOCK];
        lengths[..8].copy_from_slice(&self.aad_bits.to_be_bytes());
        // `begin` refuses a message past `MAX_MESSAGE`, which is
        // under 2^36 bytes, so the bit count cannot pass 2^39 and
        // the multiply cannot overflow a `u64`.
        let Some(message_bits) = self.message_bytes.checked_mul(8) else {
            unreachable!("the message passed MAX_MESSAGE");
        };
        lengths[8..].copy_from_slice(&message_bits.to_be_bytes());
        self.engine.hash(&lengths);

        // One 128-bit xor rather than the byte loop: after the
        // hash's own byte swaps rustc 1.100 splits the loop into
        // sixteen byte xors and reassembles them, a twentieth of a
        // short message's encryption or decryption.
        let tag = u128::from_ne_bytes(self.engine.finish())
            ^ u128::from_ne_bytes(self.mask);
        tag.to_ne_bytes()
    }
}

/// Encrypts one message, a piece at a time.
///
/// All additional data must be given before any of the message.
pub struct Encryptor<'a, C: BlockCipher<Block = [u8; BLOCK]>> {
    core: Core<'a, C>,
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> fmt::Debug for Encryptor<'_, C> {
    /// Says how far along it is and nothing else.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.core.fmt(f, "Encryptor")
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Encryptor<'_, C> {
    /// Adds data that is authenticated but not encrypted.
    ///
    /// Returns [`Error::OutOfOrder`] if called after
    /// [`update`](Self::update): all of it must come first.
    pub fn aad(&mut self, data: &[u8]) -> Result<(), Error> {
        self.core.aad(data)
    }

    /// Encrypts the next piece of the message in place.
    pub fn update(&mut self, data: &mut [u8]) -> Result<(), Error> {
        self.core.begin(data.len())?;
        self.core.apply(data, Direction::Encrypt)
    }

    /// Finishes, returning the tag. A protocol that carries a shorter
    /// tag keeps the first bytes of this one; the receiver then checks
    /// it with [`Decryptor::verify_truncated`].
    pub fn finalize(mut self) -> [u8; TAG] {
        self.core.tag()
    }
}

/// Decrypts one message, a piece at a time.
///
/// **The pieces this hands back are not yet authenticated.** Nothing
/// can vouch for any of the message until [`verify`](Self::verify)
/// has checked the tag, so a caller must not act on the plaintext, or
/// let anyone else see it, before that succeeds. Where the whole
/// message fits in memory, use [`Gcm::decrypt`], which checks first.
pub struct Decryptor<'a, C: BlockCipher<Block = [u8; BLOCK]>> {
    core: Core<'a, C>,
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> fmt::Debug for Decryptor<'_, C> {
    /// Says how far along it is and nothing else.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.core.fmt(f, "Decryptor")
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Decryptor<'_, C> {
    /// Adds data that is authenticated but not encrypted.
    ///
    /// Returns [`Error::OutOfOrder`] if called after
    /// [`update`](Self::update): all of it must come first.
    pub fn aad(&mut self, data: &[u8]) -> Result<(), Error> {
        self.core.aad(data)
    }

    /// Decrypts the next piece of the message in place, yielding
    /// plaintext that is not yet authenticated.
    pub fn update(&mut self, data: &mut [u8]) -> Result<(), Error> {
        self.core.begin(data.len())?;
        self.core.apply(data, Direction::Decrypt)
    }

    /// Checks `tag`, in time that depends on nothing secret.
    ///
    /// Returns [`Error::AuthenticationFailed`] if it is not the tag
    /// of what was given, and never says more than that.
    pub fn verify(self, tag: &[u8; TAG]) -> Result<(), Error> {
        self.verify_truncated(tag)
    }

    /// Checks a tag that a protocol has cut to between four and
    /// sixteen bytes, the range SP 800-38D allows.
    ///
    /// A shorter tag is a weaker one: an attacker's chance of forging
    /// a message is one in 2^(8n), and the standard limits how many
    /// messages a key may protect under the short ones. That is a
    /// decision for a protocol to make, which is why this method is
    /// named for it rather than reached by handing
    /// [`verify`](Decryptor::verify) a shorter slice. Returns
    /// [`Error::InvalidTagLength`]
    /// outside the range and [`Error::AuthenticationFailed`] for a
    /// wrong tag.
    ///
    /// # The length is the protocol's, never the message's
    ///
    /// The length checked is `tag`'s own, and a GCM tag cut short is
    /// simply the first bytes of the full one: nothing binds the
    /// length to the key, the nonce or the message, as CCM's does by
    /// folding it into the first block. So a caller that takes the
    /// length from the wire and passes a slice of that length has
    /// let an attacker choose it, and a sixteen-byte tag replaced by
    /// a four-byte one is forged at one in 2^32 rather than one in
    /// 2^128. Compare `tag.len()` against the constant the protocol
    /// fixed before calling, or slice to that constant.
    pub fn verify_truncated(mut self, tag: &[u8]) -> Result<(), Error> {
        self.check(tag)
    }

    /// The work of [`verify_truncated`](Self::verify_truncated), on
    /// the state where it is.
    fn check(&mut self, tag: &[u8]) -> Result<(), Error> {
        if !(MIN_TAG..=TAG).contains(&tag.len()) {
            return Err(Error::InvalidTagLength(tag.len()));
        }
        let full = self.core.tag();
        if constant_time::equal(&full[..tag.len()], tag) {
            Ok(())
        } else {
            Err(Error::AuthenticationFailed)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;

    use super::*;
    use crate::Key;
    #[cfg(target_arch = "x86_64")]
    use crate::cipher::aes::portable;
    use crate::cipher::aes::{Aes, Aes128};

    /// Buffers big enough for every case below.
    const MAX: usize = 64;

    fn unhex<'a>(text: &str, buffer: &'a mut [u8]) -> &'a [u8] {
        let n = text.len() / 2;
        for i in 0..n {
            buffer[i] =
                u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
        }
        &buffer[..n]
    }

    /// The published GCM test cases: key, nonce, additional data,
    /// plaintext, ciphertext, tag.
    const CASES: [[&str; 6]; 7] = [
        // A nonce that is not 96 bits, so it is hashed first.
        [
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbad",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a\
             721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c74\
             2373806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",
            "3612d2e79e3b0785561be14aaca2fccb",
        ],
        // Empty message and no additional data.
        [
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "58e2fccefa7e3061367f1d57a4e7455a",
        ],
        // One block, still nothing to authenticate alongside.
        [
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "00000000000000000000000000000000",
            "0388dace60b6a392f328c2b971b2fe78",
            "ab6e47d42cec13bdf53a67b21257bddf",
        ],
        // Four whole blocks.
        [
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a\
             721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aaf\
             d255",
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca1\
             2e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f\
             5985",
            "4d5c2af327cd64a62cf35abd2ba6fab4",
        ],
        // Additional data, and a message that is not whole blocks.
        [
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a\
             721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca1\
             2e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
            "5bc94fbc3221a5db94fae95ae7121a47",
        ],
        // AES-192.
        [
            "feffe9928665731c6d6a8f9467308308feffe9928665731c",
            "cafebabefacedbaddecaf888",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a\
             721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e1\
             9c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710",
            "2519498e80f1478f37ba55bd6d27618c",
        ],
        // AES-256.
        [
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f94673083\
             08",
            "cafebabefacedbaddecaf888",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a\
             721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1\
             aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b",
        ],
    ];

    /// GCM under one kernel, built through the public type: the
    /// published cases, agreement with the portable code at every
    /// length around the group boundaries whole and in pieces, a
    /// nonce of another length, and GCM-SIV, which borrows the same
    /// loops. GHASH's rows run this too, for the multiply alone.
    pub(crate) fn kernel(under: &features::Under) {
        published_test_cases(under);
        the_engines_agree(under);
        the_engines_agree_on_a_long_nonce(under);
        one_call_matches_pieces(under);
        the_loops_carry(under);
        the_start_is_the_standards(under);
        crate::aead::gcm_siv::tests::agrees(under);
        crate::aead::gcm_siv::tests::agrees_when_long(under);
        crate::aead::gcm_siv::tests::agrees_when_short(under);
        crate::aead::gcm_siv::tests::carries(under);
    }

    /// A 96-bit nonce starts the message through whichever path the
    /// engine has, and that must give the mask and counter SP 800-38D
    /// gives: the nonce, then a counter of one encrypted, and of two.
    /// Nonces that end in ones would show a counter written into the
    /// wrong end of the block, or carried into the nonce.
    fn the_start_is_the_standards(under: &features::Under) {
        let key = Key::from([0x3cu8; 16]);
        let gcm = Gcm::<Aes128>::new(under.ctx(), &key);
        let cipher = Aes128::new(under.ctx(), &key);
        for nonce in
            [[0u8; 12], [0xffu8; 12], core::array::from_fn(|i| i as u8)]
        {
            let mut expected = [0u8; BLOCK];
            expected[..12].copy_from_slice(&nonce);
            expected[15] = 2;
            let counter = expected;
            expected[15] = 1;
            cipher.encrypt_one(&mut expected);

            let (mut mask, mut next) = ([0u8; BLOCK], [0u8; BLOCK]);
            start(&gcm, &nonce, &mut mask, &mut next);
            assert_eq!(mask, expected, "mask for {nonce:02x?}");
            assert_eq!(next, counter, "counter for {nonce:02x?}");
        }
    }

    fn published_test_cases(under: &features::Under) {
        for (i, case) in CASES.iter().enumerate() {
            let (mut kb, mut nb) = ([0u8; 32], [0u8; 32]);
            let (mut ab, mut pb) = ([0u8; MAX], [0u8; MAX]);
            let (mut cb, mut tb) = ([0u8; MAX], [0u8; 16]);
            let key = unhex(case[0], &mut kb);
            let nonce = unhex(case[1], &mut nb);
            let aad = unhex(case[2], &mut ab);
            let plain = unhex(case[3], &mut pb);
            let cipher = unhex(case[4], &mut cb);
            unhex(case[5], &mut tb);
            let tag = &tb;

            match key.len() {
                16 => run_case::<16>(
                    under, i, key, nonce, aad, plain, cipher, tag,
                ),
                24 => run_case::<24>(
                    under, i, key, nonce, aad, plain, cipher, tag,
                ),
                _ => run_case::<32>(
                    under, i, key, nonce, aad, plain, cipher, tag,
                ),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_case<const K: usize>(
        under: &features::Under,
        i: usize,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plain: &[u8],
        cipher: &[u8],
        tag: &[u8; 16],
    ) {
        let key: &[u8; K] = key.try_into().unwrap();
        let gcm = { Gcm::<Aes<K>>::new(under.ctx(), &Key::from(*key)) };
        let mut data = [0u8; MAX];
        let data = &mut data[..plain.len()];
        data.copy_from_slice(plain);
        let mut got = [0u8; 16];

        // The vectors carry nonces of several lengths. The one-shot
        // calls take the standard twelve bytes, so the others go
        // through the incremental form, which is where GCM's general
        // nonce lives.
        match <&[u8; SHORT_NONCE]>::try_from(nonce) {
            Ok(nonce) => gcm.encrypt(nonce, aad, data, &mut got).unwrap(),
            Err(_) => {
                let mut state = gcm.encryptor(nonce).unwrap();
                state.aad(aad).unwrap();
                state.update(data).unwrap();
                got = state.finalize();
            }
        }
        assert_eq!(data, cipher, "case {i} ciphertext");
        assert_eq!(&got, tag, "case {i} tag");

        match <&[u8; SHORT_NONCE]>::try_from(nonce) {
            Ok(nonce) => gcm.decrypt(nonce, aad, data, tag).unwrap(),
            Err(_) => {
                let mut state = gcm.decryptor(nonce).unwrap();
                state.aad(aad).unwrap();
                state.update(data).unwrap();
                state.verify(tag).unwrap();
            }
        }
        assert_eq!(data, plain, "case {i} plaintext");
    }

    fn gcm() -> Gcm<Aes128> {
        Gcm::new(Context::default(), &Key::from([0x42u8; 16]))
    }

    /// Anything altered must be rejected, and the buffer wiped rather
    /// than left holding plaintext that was never authenticated.
    #[test]
    fn rejects_an_empty_nonce() {
        let gcm = gcm();
        assert_eq!(
            gcm.encryptor(&[]).err(),
            Some(Error::InvalidNonceLength(0))
        );
    }

    #[test]
    fn rejects_and_wipes() {
        let gcm = gcm();
        let nonce = [7u8; 12];
        let aad = [1u8, 2, 3];
        let plain = [9u8; 20];

        let mut sealed = plain;
        let mut tag = [0u8; 16];
        gcm.encrypt(&nonce, &aad, &mut sealed, &mut tag).unwrap();

        // A wrong tag.
        let mut wrong = tag;
        wrong[0] ^= 1;
        let mut data = sealed;
        assert_eq!(
            gcm.decrypt(&nonce, &aad, &mut data, &wrong).unwrap_err(),
            Error::AuthenticationFailed
        );
        assert_eq!(data, [0u8; 20], "buffer wiped");

        // Altered ciphertext.
        let mut data = sealed;
        data[0] ^= 1;
        assert_eq!(
            gcm.decrypt(&nonce, &aad, &mut data, &tag).unwrap_err(),
            Error::AuthenticationFailed
        );

        // Altered additional data.
        let mut data = sealed;
        assert_eq!(
            gcm.decrypt(&nonce, &[1, 2, 4], &mut data, &tag)
                .unwrap_err(),
            Error::AuthenticationFailed
        );

        // A different nonce.
        let mut data = sealed;
        assert_eq!(
            gcm.decrypt(&[8u8; 12], &aad, &mut data, &tag).unwrap_err(),
            Error::AuthenticationFailed
        );
    }

    /// A truncated tag is a prefix of the full one, and only the
    /// lengths the standard allows are accepted.
    #[test]
    fn truncated_tags() {
        let gcm = gcm();
        let nonce = [3u8; 12];
        let mut full = [0u8; 16];
        gcm.encrypt(&nonce, b"", &mut [], &mut full).unwrap();

        for n in [4, 8, 12, 13, 14, 15, 16] {
            let d = gcm.decryptor(&nonce).unwrap();
            d.verify_truncated(&full[..n]).unwrap();
            let mut wrong = full;
            wrong[n - 1] ^= 1;
            let d = gcm.decryptor(&nonce).unwrap();
            assert_eq!(
                d.verify_truncated(&wrong[..n]).unwrap_err(),
                Error::AuthenticationFailed,
                "{n}-byte tag"
            );
        }
        let long = [0u8; 32];
        for n in [0, 1, 2, 3, 17, 32] {
            let d = gcm.decryptor(&nonce).unwrap();
            assert_eq!(
                d.verify_truncated(&long[..n]).unwrap_err(),
                Error::InvalidTagLength(n)
            );
        }
    }

    #[test]
    fn debug_shows_no_secrets() {
        struct Buffer([u8; 128], usize);
        impl core::fmt::Write for Buffer {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let end = self.1 + s.len();
                self.0[self.1..end].copy_from_slice(s.as_bytes());
                self.1 = end;
                Ok(())
            }
        }
        let gcm = gcm();
        let mut buffer = Buffer([0; 128], 0);
        core::fmt::write(&mut buffer, format_args!("{gcm:?}")).unwrap();
        let text = core::str::from_utf8(&buffer.0[..buffer.1]).unwrap();
        assert_eq!(text, "Gcm { .. }");
        let e = gcm.encryptor(&[0; 12]).unwrap();
        let mut buffer = Buffer([0; 128], 0);
        core::fmt::write(&mut buffer, format_args!("{e:?}")).unwrap();
        let text = core::str::from_utf8(&buffer.0[..buffer.1]).unwrap();
        assert!(text.starts_with("Encryptor {"));
        assert!(!text.contains("42"), "{text}");
    }

    /// Pieces must match one call, including additional data given in
    /// several parts and a message split inside a block.
    #[test]
    fn pieces_match_one_call() {
        let gcm = gcm();
        let nonce = [5u8; 12];
        let aad = [1u8; 25];
        let mut plain = [0u8; 50];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = (i * 3) as u8;
        }

        let mut whole = plain;
        let mut tag = [0u8; 16];
        gcm.encrypt(&nonce, &aad, &mut whole, &mut tag).unwrap();

        for split in [1, 7, 16, 17, 32, 49] {
            let mut pieces = plain;
            let mut e = gcm.encryptor(&nonce).unwrap();
            e.aad(&aad[..10]).unwrap();
            e.aad(&aad[10..]).unwrap();
            let (a, b) = pieces.split_at_mut(split);
            e.update(a).unwrap();
            e.update(b).unwrap();
            assert_eq!(e.finalize(), tag, "encrypt tag, split {split}");
            assert_eq!(pieces, whole, "encrypt, split {split}");

            let mut d = gcm.decryptor(&nonce).unwrap();
            d.aad(&aad).unwrap();
            let (a, b) = pieces.split_at_mut(split);
            d.update(a).unwrap();
            d.update(b).unwrap();
            d.verify(&tag).unwrap();
            assert_eq!(pieces, plain, "decrypt, split {split}");
        }

        // A byte at a time, which leaves both the keystream and the
        // hash part way through a block at every step.
        let mut pieces = plain;
        let mut e = gcm.encryptor(&nonce).unwrap();
        for byte in aad.iter() {
            e.aad(core::slice::from_ref(byte)).unwrap();
        }
        for byte in pieces.iter_mut() {
            e.update(core::slice::from_mut(byte)).unwrap();
        }
        assert_eq!(e.finalize(), tag, "encrypt tag, byte at a time");
        assert_eq!(pieces, whole, "encrypt, byte at a time");
    }

    /// The engine that runs the cipher and the hash together must
    /// agree with the two run in turn, at every length around the
    /// group boundaries it works in and with the pieces landing
    /// anywhere.
    ///
    /// The other side of the comparison is GCM over the portable
    /// cipher, whose key schedule the AES instructions cannot read,
    /// so it always gets the generic engine. AES is AES, so the two
    /// must produce the same ciphertext and the same tag.
    fn the_engines_agree(under: &features::Under) {
        const MAX: usize = 9 * 16 * BLOCK + 3;
        let key = [0x9du8; 16];
        let generic =
            { Gcm::<Aes128>::new(Context::portable(), &Key::from(key)) };
        let all = [{ Gcm::<Aes128>::new(under.ctx(), &Key::from(key)) }];
        let nonce = [0x33u8; 12];
        let aad = [0x77u8; 21];

        let mut message = [0u8; MAX];
        for (i, b) in message.iter_mut().enumerate() {
            *b = (i * 5 + 1) as u8;
        }

        // Every length either side of the first few group boundaries,
        // then a spread of longer ones.
        // Either side of both group widths, and well past both.
        let edges = [
            255, 256, 257, 383, 384, 385, 511, 512, 513, 639, 640, 641, 767,
            768, 1024, 1279, 1280, 2047, MAX,
        ];
        for len in (0..300).chain(edges) {
            let (mut a, mut b) = ([0u8; MAX], [0u8; MAX]);
            a[..len].copy_from_slice(&message[..len]);
            b[..len].copy_from_slice(&message[..len]);
            let (mut ta, mut tb) = ([0u8; TAG], [0u8; TAG]);
            generic
                .encrypt(&nonce, &aad, &mut b[..len], &mut tb)
                .expect("encrypt");
            for (i, native) in all.iter().enumerate() {
                a[..len].copy_from_slice(&message[..len]);
                native
                    .encrypt(&nonce, &aad, &mut a[..len], &mut ta)
                    .expect("encrypt");
                assert_eq!(a[..len], b[..len], "ciphertext, {len}, {i}");
                assert_eq!(ta, tb, "tag, {len} bytes, {i}");
                native.decrypt(&nonce, &aad, &mut a[..len], &ta).unwrap();
                assert_eq!(a[..len], message[..len], "plaintext, {len}, {i}");
            }

            // The same message in pieces, which leaves the hash and
            // the keystream part way through a block, where the bulk
            // loop cannot start and has to give way.
            for (piece, native) in
                [1, 17, 128, 129].into_iter().zip(all.iter().cycle())
            {
                let mut c = [0u8; MAX];
                c[..len].copy_from_slice(&message[..len]);
                let mut e = native.encryptor(&nonce).unwrap();
                e.aad(&aad).unwrap();
                for part in c[..len].chunks_mut(piece) {
                    e.update(part).unwrap();
                }
                assert_eq!(e.finalize(), tb, "tag, {len} in {piece}");
                assert_eq!(c[..len], b[..len], "{len} bytes in {piece}");

                let mut d = native.decryptor(&nonce).unwrap();
                d.aad(&aad).unwrap();
                for part in c[..len].chunks_mut(piece) {
                    d.update(part).unwrap();
                }
                d.verify(&tb).unwrap();
                assert_eq!(c[..len], message[..len], "{len} in {piece}");
            }
        }
    }

    /// A message given whole goes a way of its own where the engine
    /// has one, with the end of the additional data, the end of the
    /// message and the lengths hashed as one run. It must agree with
    /// the message given in pieces, which shares none of that: at
    /// every shape of additional data against every shape of message
    /// short of a group and around one, and either side of the place
    /// the counter's last byte first carries.
    fn one_call_matches_pieces(under: &features::Under) {
        const MAX: usize = 4200;
        let gcm = Gcm::<Aes128>::new(under.ctx(), &Key::from([0x5eu8; 16]));
        let nonce = [0xffu8; 12];
        let aad: [u8; 100] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let message: [u8; MAX] = core::array::from_fn(|i| (i * 11 + 5) as u8);

        let carries = 254 * BLOCK;
        let long = [
            255,
            256,
            257,
            carries - 1,
            carries,
            carries + 1,
            carries + BLOCK - 1,
            carries + BLOCK,
            carries + BLOCK + 1,
            MAX,
        ];
        for aad in (0..=34).chain([47, 48, 49, 100]).map(|n| &aad[..n]) {
            for len in (0..=145).chain(long) {
                let mut pieces = message;
                let mut e = gcm.encryptor(&nonce).unwrap();
                e.aad(aad).unwrap();
                e.update(&mut pieces[..len]).unwrap();
                let expected = e.finalize();

                let at = (aad.len(), len);
                let mut whole = message;
                let mut tag = [0u8; TAG];
                gcm.encrypt(&nonce, aad, &mut whole[..len], &mut tag)
                    .unwrap();
                assert_eq!(whole[..len], pieces[..len], "ciphertext, {at:?}");
                assert_eq!(whole[len..], message[len..], "past, {at:?}");
                assert_eq!(tag, expected, "tag, {at:?}");

                gcm.decrypt(&nonce, aad, &mut whole[..len], &tag).unwrap();
                assert_eq!(whole[..], message[..], "plaintext, {at:?}");

                // A tag that is wrong in its last bit alone is still
                // refused, and nothing of the message is left.
                let mut bad = tag;
                bad[TAG - 1] ^= 1;
                let mut refused = pieces;
                assert_eq!(
                    gcm.decrypt(&nonce, aad, &mut refused[..len], &bad),
                    Err(Error::AuthenticationFailed),
                    "{at:?}"
                );
                assert!(refused[..len].iter().all(|&b| b == 0), "{at:?}");
            }
        }
    }

    /// A group loop makes its counters a byte at a time, and the
    /// group in which the last byte overflows another way, without
    /// leaving the loop. That group must be right wherever in it the
    /// overflow falls, at either width and in the tail after them,
    /// and however far up the counter the carry then runs.
    ///
    /// A message under a 96-bit nonce starts its counter at two, so
    /// the counter is set by hand here, the same in both engines: it
    /// is the loops that are being compared, and no nonce of a length
    /// a test could try reaches the higher bytes.
    fn the_loops_carry(under: &features::Under) {
        // Three runs of the wider loop, a group of the narrower, a
        // tail and a part of a block.
        const N: usize = (3 * 32 + 8 + 5) * BLOCK + 7;
        let key = Key::from([0x4du8; 16]);
        let native = { Gcm::<Aes128>::new(under.ctx(), &key) };
        let generic = { Gcm::<Aes128>::new(Context::portable(), &key) };
        let nonce = [0x91u8; 12];
        let message: [u8; N] = core::array::from_fn(|i| (i * 13 + 1) as u8);

        // The bytes above the last: none that carry, then one, two
        // and all three, the last of which wraps the counter.
        for above in [0x1234u32, 0x12ff, 0xffff, 0x00ff_ffff] {
            // And the last, so that it overflows at every block of
            // the message.
            for last in 0x90..=0xffu32 {
                let field = (above << 8 | last).to_be_bytes();
                let at = u32::from_be_bytes(field);
                let seal = |gcm: &Gcm<Aes128>| {
                    let mut data = message;
                    let mut e = gcm.encryptor(&nonce).unwrap();
                    e.aad(b"header").unwrap();
                    e.core.counter[BLOCK - 4..].copy_from_slice(&field);
                    e.update(&mut data).unwrap();
                    (data, e.finalize())
                };
                let (want, wanted_tag) = seal(&generic);
                let (got, tag) = seal(&native);
                assert_eq!(got, want, "ciphertext from {at:08x}");
                assert_eq!(tag, wanted_tag, "tag from {at:08x}");

                let mut back = got;
                let mut d = native.decryptor(&nonce).unwrap();
                d.aad(b"header").unwrap();
                d.core.counter[BLOCK - 4..].copy_from_slice(&field);
                d.update(&mut back).unwrap();
                assert_eq!(back, message, "plaintext from {at:08x}");
                d.verify(&tag)
                    .unwrap_or_else(|e| panic!("from {at:08x}: {e:?}"));
            }
        }
    }

    /// Encrypts through the incremental form, which is what takes a
    /// nonce of any length.
    fn seal<C: BlockCipher<Block = [u8; BLOCK]>>(
        gcm: &Gcm<C>,
        nonce: &[u8],
        data: &mut [u8],
        tag: &mut [u8; TAG],
    ) {
        let mut state = gcm.encryptor(nonce).unwrap();
        state.aad(b"x").unwrap();
        state.update(data).unwrap();
        *tag = state.finalize();
    }

    /// A nonce that is not ninety-six bits is hashed down to a
    /// counter block, which the engine does with its own hash. Both
    /// engines must reach the same block.
    fn the_engines_agree_on_a_long_nonce(under: &features::Under) {
        let key = [0x11u8; 16];
        let native = { Gcm::<Aes128>::new(under.ctx(), &Key::from(key)) };
        let generic =
            { Gcm::<Aes128>::new(Context::portable(), &Key::from(key)) };
        for len in [1, 8, 15, 16, 17, 128, 129] {
            let nonce = std::vec![0xa5u8; len];
            let mut a = [7u8; 40];
            let mut b = a;
            let (mut ta, mut tb) = ([0u8; TAG], [0u8; TAG]);
            seal(&native, &nonce, &mut a, &mut ta);
            seal(&generic, &nonce, &mut b, &mut tb);
            assert_eq!(a, b, "{len}-byte nonce");
            assert_eq!(ta, tb, "{len}-byte nonce tag");
        }
    }

    /// The engine written for the pair is not merely present but
    /// chosen: on a processor that has one, our own AES must get it.
    #[test]
    fn the_native_engine_is_chosen_where_there_is_one() {
        #[cfg(target_arch = "x86_64")]
        {
            if features::select(Context::default(), KERNELS)
                == Some(Kernel::Portable)
            {
                // Nothing to check on a processor without them.
                return;
            }
            let key = Key::from([0u8; 16]);
            let gcm = Gcm::<Aes128>::new(Context::default(), &key);
            assert!(matches!(gcm.engine, Engine::Native(_)));
            // And the portable cipher, whose schedule those
            // instructions cannot read, does not.
            let other = Gcm::<portable::bitsliced::Aes<16>>::new(
                Context::default(),
                &key,
            );
            assert!(matches!(other.engine, Engine::Generic(_)));
        };
    }

    /// The engine with no loop of its own, under every pairing of
    /// the hash's kernels and counter mode's that the processor has
    /// and that leaves GCM without one: against the portable code,
    /// both ways, at every length through a few turns and at some
    /// further on, with additional data and without.
    ///
    /// The kernel lists do not reach these: a row of GCM's own is a
    /// loop written out, and the row without one has nothing for the
    /// hash or the counter to be fast with.
    #[test]
    fn the_generic_engine_agrees_under_every_pairing() {
        use crate::cipher::mode::ctr;
        const LONG: usize = 1000;
        let key = Key::from([0x4bu8; 16]);
        let reference = Gcm::<Aes128>::new(Context::portable(), &key);
        let nonce = [0x5cu8; 12];
        let message: [u8; LONG] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let mut ran = 0;
        for hash in ghash::PROFILES {
            for (_, counter) in ctr::KERNELS {
                let needs = hash.union(*counter);
                let Ok(ctx) = Context::try_new(needs) else {
                    continue;
                };
                let gcm = Gcm::<Aes128>::new(ctx, &key);
                if gcm.kernel() != Kernel::Portable {
                    continue;
                }
                ran += 1;
                for len in (0..=300).chain([511, 512, 513, LONG]) {
                    for aad in [&[][..], &[0x6du8; 21][..], &[0x7e; 40][..]] {
                        let at = (needs, len, aad.len());
                        let mut want = message;
                        let mut want_tag = [0u8; 16];
                        reference
                            .encrypt(
                                &nonce,
                                aad,
                                &mut want[..len],
                                &mut want_tag,
                            )
                            .unwrap();
                        let mut got = message;
                        let mut tag = [0u8; 16];
                        gcm.encrypt(&nonce, aad, &mut got[..len], &mut tag)
                            .unwrap();
                        assert_eq!(got[..len], want[..len], "{at:?}");
                        assert_eq!(tag, want_tag, "tag, {at:?}");
                        gcm.decrypt(&nonce, aad, &mut got[..len], &tag)
                            .unwrap_or_else(|e| panic!("{at:?}: {e:?}"));
                        assert_eq!(got[..len], message[..len], "{at:?}");
                    }
                }
            }
        }
        // The pairing that needs nothing is always there.
        assert!(ran >= 1);
    }

    #[test]
    fn additional_data_after_the_message_is_refused() {
        let gcm = gcm();
        let mut e = gcm.encryptor(&[0; 12]).unwrap();
        e.update(&mut [0; 4]).unwrap();
        assert_eq!(e.aad(b"too late").unwrap_err(), Error::OutOfOrder);
        let mut d = gcm.decryptor(&[0; 12]).unwrap();
        d.update(&mut [0; 4]).unwrap();
        assert_eq!(d.aad(b"too late").unwrap_err(), Error::OutOfOrder);
    }
}

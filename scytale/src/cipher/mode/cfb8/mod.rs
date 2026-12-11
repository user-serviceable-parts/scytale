//! Cipher feedback with 8-bit segments (NIST SP 800-38A).
//!
//! One byte of message per block cipher call: the cipher encrypts a
//! shift register, the top byte of the result is combined with one
//! plaintext byte, and the ciphertext byte is shifted into the
//! register. That costs a full block encryption for every byte, so
//! it is roughly sixteen times the work of [`Cfb128`](super::Cfb128)
//! for the same message. It exists for protocols that must encrypt a
//! byte at a time without buffering.
//!
//! # Using it safely
//!
//! - The IV must be unpredictable, so draw it with
//!   [`random`](crate::random). A key and IV pair must never
//!   be reused across messages.
//! - CFB provides no authentication. Prefer an authenticated mode.
//!
//! # Example
//!
//! ```
//! use scytale::Context;
//! use scytale::Key;
//! use scytale::cipher::aes::Aes128;
//! use scytale::cipher::mode::Cfb8;
//!
//! # fn main() -> Result<(), scytale::Error> {
//! let ctx = Context::default();
//! let cfb = Cfb8::<Aes128>::new(ctx, &Key::from([0u8; 16]));
//! let iv = [0u8; 16];
//!
//! // Any length, down to a single byte.
//! let mut data = [0u8; 5];
//! cfb.encrypt(&iv, &mut data);
//! cfb.decrypt(&iv, &mut data);
//! assert_eq!(data, [0u8; 5]);
//! # Ok(())
//! # }
//! ```

#[cfg(target_arch = "x86_64")]
mod x86_64;

// The loop written out for this processor. Only one architecture
// has one so far.
#[cfg(target_arch = "x86_64")]
use self::x86_64 as native;

use core::fmt;

use super::shift_in_byte;
use crate::cipher::{BlockCipher, OneBlock};
use crate::features::{self, Dispatcher, Features};
use crate::kernel::{self, Kernel};
use crate::{Context, KeyType};

/// How many registers decryption puts through the cipher at once:
/// enough for the widest kernel to fill its registers twice over, and
/// small enough that laying them out costs a short message little.
const BATCH: usize = 32;

/// Every kernel, best first, with what each needs.
///
/// A caller never names one: the mode takes the first row its
/// context meets. The tests and the vector suites do name
/// them, so that every kernel is validated and not only the one this
/// machine would pick.
pub(crate) const KERNELS: &[(Kernel, Features)] = crate::kernel::CFB8;

/// What the list publishes: the needs, without the names.
const PROFILES: [Features; KERNELS.len()] = features::profiles_of(KERNELS);

/// Whether the kernel written for the AES instructions can read
/// `C`'s key schedule. Nothing can on an architecture without one,
/// and the list then has the portable row alone anyway, so `C` goes
/// unread there.
#[cfg_attr(
    not(target_arch = "x86_64"),
    allow(clippy::extra_unused_type_parameters)
)]
fn readable<C: BlockCipher>() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        native::keys::<C>().is_some()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        true
    }
}

/// The kernels `C` can run with; see [`kernel::rows_for`].
pub(crate) fn kernels<C: BlockCipher>() -> &'static [(Kernel, Features)] {
    kernel::rows_for(KERNELS, readable::<C>())
}

/// Their profiles, cut the same way.
fn profiles<C: BlockCipher>() -> &'static [Features] {
    kernel::rows_for(&PROFILES, readable::<C>())
}

/// What does the work, settled when the mode is built.
enum Engine<C: BlockCipher> {
    #[cfg(target_arch = "x86_64")]
    Native(native::Engine<C>),
    /// What the other arm is written for. On an architecture with no
    /// such arm nothing here names `C`, and the parameter would
    /// otherwise go unused.
    Generic(core::marker::PhantomData<C>),
}

/// By hand rather than derived: an engine holds no cipher, only a
/// pointer to the loop written for one, so it clones whatever `C` is.
impl<C: BlockCipher> Clone for Engine<C> {
    fn clone(&self) -> Self {
        match self {
            #[cfg(target_arch = "x86_64")]
            Engine::Native(engine) => Engine::Native(engine.clone()),
            Engine::Generic(_) => Engine::Generic(core::marker::PhantomData),
        }
    }
}

impl<C: BlockCipher> Engine<C> {
    /// The engine of the first kernel `ctx` allows for this cipher.
    fn new(ctx: Context) -> Self {
        // The list ends in the portable row, which needs nothing, so
        // there is always one; the fallback is for the type checker.
        features::select(ctx, kernels::<C>())
            .and_then(Self::with)
            .unwrap_or(Engine::Generic(core::marker::PhantomData))
    }

    /// The engine `kernel` names, or `None` where it is not written
    /// for this cipher. That the processor has its instructions is
    /// the caller's to have settled from the kernel's row, by the set
    /// in force or by what was detected.
    fn with(kernel: Kernel) -> Option<Self> {
        match kernel {
            Kernel::Portable => {
                Some(Engine::Generic(core::marker::PhantomData))
            }
            #[cfg(target_arch = "x86_64")]
            hardware => native::Engine::of(hardware).map(Engine::Native),
            #[cfg(not(target_arch = "x86_64"))]
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// This engine where it can read `cipher`'s schedule, and the
    /// portable one where it cannot. The cipher chose its own kernel;
    /// one of the caller's own, or one chosen from another context,
    /// can be on code whose schedule the loop cannot load, and the
    /// engine must then not be the one that tries.
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
    fn over(self, cipher: &C) -> Self {
        match self {
            #[cfg(target_arch = "x86_64")]
            Engine::Native(_)
                if !native::keys::<C>()
                    .is_some_and(|keys| keys(cipher).is_some()) =>
            {
                Engine::Generic(core::marker::PhantomData)
            }
            engine => engine,
        }
    }

    /// Which kernel this engine runs.
    #[cfg(test)]
    fn kernel(&self) -> Kernel {
        match self {
            #[cfg(target_arch = "x86_64")]
            Engine::Native(engine) => engine.kernel(),
            Engine::Generic(_) => Kernel::Portable,
        }
    }
}

/// The key is the cipher's own, so generic code can draw one
/// without naming the cipher.
impl<C: BlockCipher> KeyType for Cfb8<C> {
    type Key = C::Key;

    fn zero_key() -> Self::Key {
        C::zero_key()
    }
}

impl<C: BlockCipher> features::sealed::Sealed for Cfb8<C> {}

impl<C: BlockCipher> Dispatcher for Cfb8<C> {
    fn profiles() -> &'static [Features] {
        Cfb8::<C>::profiles()
    }
}

/// CFB with 8-bit segments over a block cipher.
#[derive(Clone)]
pub struct Cfb8<C: BlockCipher> {
    cipher: C,
    /// What encrypts, settled when the mode is built.
    engine: Engine<C>,
}

impl<C: BlockCipher> Cfb8<C> {
    /// Takes the key the cipher runs under.
    pub fn new(ctx: Context, key: &C::Key) -> Self {
        // A cipher of the caller's own whose block is no bytes at
        // all would leave the loop below with nothing to advance by.
        const { assert!(size_of::<C::Block>() > 0) };
        let cipher = C::new(ctx, key);
        let engine = Engine::new(ctx).over(&cipher);
        Cfb8 { cipher, engine }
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

    /// Encrypts `data` in place under `iv`. Any length of message is
    /// allowed.
    pub fn encrypt(&self, iv: &C::Block, data: &mut [u8]) {
        self.encryptor(iv).update(data);
    }

    /// Decrypts `data` in place under `iv`, which must be one block.
    pub fn decrypt(&self, iv: &C::Block, data: &mut [u8]) {
        self.decryptor(iv).update(data);
    }

    /// Starts encrypting a message that arrives in pieces.
    pub fn encryptor(&self, iv: &C::Block) -> Encryptor<'_, C> {
        Encryptor {
            cipher: &self.cipher,
            engine: &self.engine,
            register: *iv,
        }
    }

    /// Starts decrypting a message that arrives in pieces.
    pub fn decryptor(&self, iv: &C::Block) -> Decryptor<'_, C> {
        Decryptor {
            cipher: &self.cipher,
            register: *iv,
        }
    }
}

/// Encrypts one message, a piece at a time. Pieces may be any
/// length; there is nothing to finish.
pub struct Encryptor<'a, C: BlockCipher> {
    cipher: &'a C,
    /// Read only where there is a loop written out to reach.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    engine: &'a Engine<C>,
    register: C::Block,
}

impl<C: BlockCipher> Encryptor<'_, C> {
    /// Encrypts the next piece of the message in place.
    pub fn update(&mut self, data: &mut [u8]) {
        // The loop written out gets a copy of the register, not a
        // pointer into `self`: that pointer would pin the whole
        // state to memory, on the portable path too.
        #[cfg(target_arch = "x86_64")]
        if let (Engine::Native(engine), Ok(mut register)) =
            (self.engine, <[u8; 16]>::try_from(self.register.as_ref()))
        {
            engine.encrypt(self.cipher, &mut register, data);
            self.register.as_mut().copy_from_slice(&register);
            return;
        }
        for byte in data.iter_mut() {
            let mut keystream = self.register;
            self.cipher.encrypt_one(&mut keystream);
            *byte ^= keystream.as_ref()[0];
            shift_in_byte(self.register.as_mut(), *byte);
        }
    }
}

/// Decrypts one message, a piece at a time. Pieces may be any
/// length; there is nothing to finish.
pub struct Decryptor<'a, C: BlockCipher> {
    cipher: &'a C,
    register: C::Block,
}

impl<C: BlockCipher> Decryptor<'_, C> {
    /// Decrypts the next piece of the message in place.
    pub fn update(&mut self, data: &mut [u8]) {
        // The register takes the ciphertext, which is all here
        // already, so nothing waits on the cipher: every register a
        // run of bytes will see is laid out first and the cipher
        // takes them together.
        let mut blocks = [self.register; BATCH];
        for run in data.chunks_mut(BATCH) {
            for (block, &ciphertext) in blocks.iter_mut().zip(run.iter()) {
                *block = self.register;
                shift_in_byte(self.register.as_mut(), ciphertext);
            }
            self.cipher.encrypt(&mut blocks[..run.len()]);
            for (byte, keystream) in run.iter_mut().zip(&blocks) {
                *byte ^= keystream.as_ref()[0];
            }
        }
    }
}

// Debug output omits the state: it is all derived from the key.
impl<C: BlockCipher> fmt::Debug for Cfb8<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cfb8").finish_non_exhaustive()
    }
}

impl<C: BlockCipher> fmt::Debug for Encryptor<'_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encryptor").finish_non_exhaustive()
    }
}

impl<C: BlockCipher> fmt::Debug for Decryptor<'_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decryptor").finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Key;
    use crate::cipher::aes::Aes;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
            out[i] =
                u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16)
                    .unwrap();
        }
        out
    }

    fn cfb<const K: usize>(key: &[u8; K]) -> Cfb8<Aes<K>> {
        Cfb8::new(Context::default(), &Key::from(*key))
    }

    /// Every kernel this processor has must agree with the portable
    /// one, at every key size.
    pub(crate) fn kernel(under: &features::Under) {
        agrees::<16>(under);
        agrees::<24>(under);
        agrees::<32>(under);
    }

    /// The kernel `under` names against the portable one, at one key
    /// size: every length, whole and in pieces, and back again.
    fn agrees<const K: usize>(under: &features::Under) {
        const MAX: usize = 3 * 16 + 5;
        let key = Key::from([0x31u8; K]);
        let iv = [0x9au8; 16];
        let message: [u8; MAX] = core::array::from_fn(|i| (i * 7 + 2) as u8);
        let cfb = Cfb8::<Aes<K>>::new(under.ctx(), &key);
        let reference = Cfb8::<Aes<K>>::new(Context::portable(), &key);

        for len in 0..=MAX {
            let mut want = message;
            reference.encrypt(&iv, &mut want[..len]);

            for piece in [MAX, 1, 3, 16, 17] {
                let mut got = message;
                let mut e = cfb.encryptor(&iv);
                for part in got[..len].chunks_mut(piece) {
                    e.update(part);
                }
                assert_eq!(got, want, "{K} {len} {piece}");

                let mut d = cfb.decryptor(&iv);
                for part in got[..len].chunks_mut(piece) {
                    d.update(part);
                }
                assert_eq!(got, message, "{K} {len} {piece} back");
            }
        }
    }

    /// A context that grants nothing gets the construction over the
    /// cipher's own calls.
    #[test]
    fn the_portable_context_takes_the_portable_kernel() {
        let key = Key::from([0u8; 16]);
        let cfb = Cfb8::<Aes<16>>::new(Context::portable(), &key);
        assert_eq!(cfb.kernel(), Kernel::Portable);
    }

    /// NIST SP 800-38A F.3.7 and F.3.8, AES-128.
    #[test]
    fn sp800_38a_aes128() {
        let key: [u8; 16] = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f");
        let plain: [u8; 18] = unhex("6bc1bee22e409f96e93d7e117393172aae2d");
        let cipher: [u8; 18] = unhex("3b79424c9c0dd436bace9e0ed4586a4f32b9");
        let cfb = cfb(&key);

        let mut data = plain;
        cfb.encrypt(&iv, &mut data);
        assert_eq!(data, cipher, "encrypt");
        cfb.decrypt(&iv, &mut data);
        assert_eq!(data, plain, "decrypt");
    }

    #[test]
    fn round_trips_at_many_lengths() {
        let cfb = cfb(&[0x5a; 24]);
        let iv = [0x77u8; 16];
        let mut plain = [0u8; 40];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = (i * 7 + 1) as u8;
        }
        // Any length is allowed, including none and less than a block.
        for n in [0, 1, 2, 15, 16, 17, 33, 40] {
            let mut data = [0u8; 40];
            data[..n].copy_from_slice(&plain[..n]);
            cfb.encrypt(&iv, &mut data[..n]);
            if n > 0 {
                assert_ne!(data[..n], plain[..n], "{n} bytes");
            }
            cfb.decrypt(&iv, &mut data[..n]);
            assert_eq!(data[..n], plain[..n], "{n} bytes");
        }
    }

    #[test]
    fn pieces_match_one_call() {
        let cfb = cfb(&[0x33; 16]);
        let iv = [1u8; 16];
        let mut plain = [0u8; 40];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = (i * 3) as u8;
        }
        // Splits that fall inside a block, unlike the block modes.
        for split in [1, 5, 16, 23] {
            let mut whole = plain;
            cfb.encrypt(&iv, &mut whole);

            let mut pieces = plain;
            let mut e = cfb.encryptor(&iv);
            let (a, b) = pieces.split_at_mut(split);
            e.update(a);
            e.update(b);
            assert_eq!(pieces, whole, "encrypt split at {split}");

            let mut d = cfb.decryptor(&iv);
            let (a, b) = pieces.split_at_mut(split);
            d.update(a);
            d.update(b);
            assert_eq!(pieces, plain, "decrypt split at {split}");
        }
    }

    /// The state derives from the key, so its debug output must not
    /// show it.
    #[test]
    fn debug_omits_the_state() {
        struct Buffer([u8; 256], usize);
        impl core::fmt::Write for Buffer {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let end = self.1 + s.len();
                self.0[self.1..end].copy_from_slice(s.as_bytes());
                self.1 = end;
                Ok(())
            }
        }
        let mode = cfb(&[0x5a; 16]);
        let iv = [0x5a; 16];
        let state = mode.encryptor(&iv);
        let mut buffer = Buffer([0; 256], 0);
        core::fmt::write(&mut buffer, format_args!("{mode:?} {state:?}"))
            .unwrap();
        let text = core::str::from_utf8(&buffer.0[..buffer.1]).unwrap();
        // 0x5a prints as 90 in decimal.
        assert!(!text.contains("90"), "{text}");
    }
}

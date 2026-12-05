//! Cipher feedback with 1-bit segments (NIST SP 800-38A).
//!
//! One *bit* of message per block cipher call: the cipher encrypts a
//! shift register, the top bit of the result is combined with one
//! plaintext bit, and the ciphertext bit is shifted into the
//! register. That is one full block encryption per bit, so it costs
//! about 128 times what [`Cfb128`](super::Cfb128) does for the same
//! message. It exists for protocols that must encrypt a bit at a
//! time; do not reach for it otherwise.
//!
//! Bits are numbered from the most significant bit of the first byte,
//! as the standard numbers them, so bit 0 is `0x80` of `data[0]`.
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
//! use scytale::cipher::mode::Cfb1;
//!
//! # fn main() -> Result<(), scytale::Error> {
//! let ctx = Context::default();
//! let cfb = Cfb1::<Aes128>::new(ctx, &Key::from([0u8; 16]));
//! let iv = [0u8; 16];
//!
//! // Five bits, held in the top of one byte.
//! let mut data = [0b1011_0000u8];
//! cfb.encrypt(&iv, &mut data, 5)?;
//! cfb.decrypt(&iv, &mut data, 5)?;
//! assert_eq!(data, [0b1011_0000]);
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

use super::{bit, set_bit, shift_in_bit};
use crate::Error;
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
pub(crate) const KERNELS: &[(Kernel, Features)] = crate::kernel::CFB1;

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
impl<C: BlockCipher> KeyType for Cfb1<C> {
    type Key = C::Key;

    fn zero_key() -> Self::Key {
        C::zero_key()
    }
}

impl<C: BlockCipher> features::sealed::Sealed for Cfb1<C> {}

impl<C: BlockCipher> Dispatcher for Cfb1<C> {
    fn profiles() -> &'static [Features] {
        Cfb1::<C>::profiles()
    }
}

/// CFB with 1-bit segments over a block cipher.
#[derive(Clone)]
pub struct Cfb1<C: BlockCipher> {
    cipher: C,
    /// What encrypts, settled when the mode is built.
    engine: Engine<C>,
}

impl<C: BlockCipher> Cfb1<C> {
    /// Takes the key the cipher runs under.
    pub fn new(ctx: Context, key: &C::Key) -> Self {
        // A cipher of the caller's own whose block is no bytes at
        // all would leave the loop below with nothing to advance by.
        const { assert!(size_of::<C::Block>() > 0) };
        let cipher = C::new(ctx, key);
        let engine = Engine::new(ctx).over(&cipher);
        Cfb1 { cipher, engine }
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

    /// Encrypts the first `bits` bits of `data` in place under `iv`.
    ///
    /// `data` must hold at least `bits` bits. Any bits beyond that are
    /// left alone.
    pub fn encrypt(
        &self,
        iv: &C::Block,
        data: &mut [u8],
        bits: usize,
    ) -> Result<(), Error> {
        self.encryptor(iv).update(data, bits)
    }

    /// Decrypts the first `bits` bits of `data` in place under `iv`.
    pub fn decrypt(
        &self,
        iv: &C::Block,
        data: &mut [u8],
        bits: usize,
    ) -> Result<(), Error> {
        self.decryptor(iv).update(data, bits)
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

/// Checks that `data` holds `bits` bits.
fn check(data: &[u8], bits: usize) -> Result<(), Error> {
    // In bytes, since `8 * data.len()` overflows a 32-bit `usize`
    // for a slice of 512 MiB.
    if bits.div_ceil(8) > data.len() {
        return Err(Error::InvalidLength(bits));
    }
    Ok(())
}

/// Encrypts one message, a piece at a time.
///
/// Each piece is counted in bits and starts at the first bit of the
/// slice given, so a piece need not be a whole number of bytes.
/// There is nothing to finish.
pub struct Encryptor<'a, C: BlockCipher> {
    cipher: &'a C,
    /// Read only where there is a loop written out to reach.
    #[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
    engine: &'a Engine<C>,
    register: C::Block,
}

impl<C: BlockCipher> Encryptor<'_, C> {
    /// Encrypts the first `bits` bits of `data` in place.
    pub fn update(
        &mut self,
        data: &mut [u8],
        bits: usize,
    ) -> Result<(), Error> {
        check(data, bits)?;
        // The loop written out gets a copy of the register, not a
        // pointer into `self`: that pointer would pin the whole
        // state to memory, on the portable path too.
        #[cfg(target_arch = "x86_64")]
        if let (Engine::Native(engine), Ok(mut register)) =
            (self.engine, <[u8; 16]>::try_from(self.register.as_ref()))
        {
            engine.encrypt(self.cipher, &mut register, data, bits);
            self.register.as_mut().copy_from_slice(&register);
            return Ok(());
        }
        for i in 0..bits {
            let mut keystream = self.register;
            self.cipher.encrypt_one(&mut keystream);
            let out = bit(data, i) ^ (keystream.as_ref()[0] >> 7);
            set_bit(data, i, out);
            shift_in_bit(self.register.as_mut(), out);
        }
        Ok(())
    }
}

/// Decrypts one message, a piece at a time. See [`Encryptor`].
pub struct Decryptor<'a, C: BlockCipher> {
    cipher: &'a C,
    register: C::Block,
}

impl<C: BlockCipher> Decryptor<'_, C> {
    /// Decrypts the first `bits` bits of `data` in place.
    pub fn update(
        &mut self,
        data: &mut [u8],
        bits: usize,
    ) -> Result<(), Error> {
        check(data, bits)?;
        // The register takes the ciphertext, which is all here
        // already, so nothing waits on the cipher: every register a
        // run of bits will see is laid out first and the cipher
        // takes them together.
        let mut blocks = [self.register; BATCH];
        let mut done = 0;
        while done < bits {
            let run = (bits - done).min(BATCH);
            for (j, block) in blocks[..run].iter_mut().enumerate() {
                *block = self.register;
                shift_in_bit(self.register.as_mut(), bit(data, done + j));
            }
            self.cipher.encrypt(&mut blocks[..run]);
            for (j, keystream) in blocks[..run].iter().enumerate() {
                let i = done + j;
                set_bit(data, i, bit(data, i) ^ (keystream.as_ref()[0] >> 7));
            }
            done += run;
        }
        Ok(())
    }
}

// Debug output omits the state: it is all derived from the key.
impl<C: BlockCipher> fmt::Debug for Cfb1<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cfb1").finish_non_exhaustive()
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

    fn cfb<const K: usize>(key: &[u8; K]) -> Cfb1<Aes<K>> {
        Cfb1::new(Context::default(), &Key::from(*key))
    }

    /// Every kernel this processor has must agree with the portable
    /// one, at every key size.
    pub(crate) fn kernel(under: &features::Under) {
        agrees::<16>(under);
        agrees::<24>(under);
        agrees::<32>(under);
    }

    /// The kernel `under` names against the portable one, at one key
    /// size: every count of bits, whole and in pieces, and back
    /// again. The bits past the count must come through untouched.
    fn agrees<const K: usize>(under: &features::Under) {
        const MAX: usize = 9;
        let key = Key::from([0x31u8; K]);
        let iv = [0x9au8; 16];
        let message: [u8; MAX] = core::array::from_fn(|i| (i * 37 + 2) as u8);
        let cfb = Cfb1::<Aes<K>>::new(under.ctx(), &key);
        let reference = Cfb1::<Aes<K>>::new(Context::portable(), &key);

        for bits in 0..=8 * MAX {
            let mut want = message;
            reference.encrypt(&iv, &mut want, bits).unwrap();
            let mut got = message;
            cfb.encrypt(&iv, &mut got, bits).unwrap();
            assert_eq!(got, want, "{K} {bits}");
            cfb.decrypt(&iv, &mut got, bits).unwrap();
            assert_eq!(got, message, "{K} {bits} back");

            // In pieces of whole bytes, which is where one piece can
            // end and the next begin.
            for piece in [1, 2, 5] {
                let mut got = message;
                let mut e = cfb.encryptor(&iv);
                let mut left = bits;
                for part in got.chunks_mut(piece) {
                    let take = left.min(8 * part.len());
                    e.update(part, take).unwrap();
                    left -= take;
                }
                assert_eq!(got, want, "{K} {bits} {piece}");
            }
        }
    }

    /// A context that grants nothing gets the construction over the
    /// cipher's own calls.
    #[test]
    fn the_portable_context_takes_the_portable_kernel() {
        let key = Key::from([0u8; 16]);
        let cfb = Cfb1::<Aes<16>>::new(Context::portable(), &key);
        assert_eq!(cfb.kernel(), Kernel::Portable);
    }

    /// NIST SP 800-38A F.3.1 and F.3.2, AES-128: the first sixteen
    /// bits of the standard plaintext.
    #[test]
    fn sp800_38a_aes128() {
        let key: [u8; 16] = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f");
        let plain: [u8; 2] = unhex("6bc1");
        let cipher: [u8; 2] = unhex("68b3");
        let cfb = cfb(&key);

        let mut data = plain;
        cfb.encrypt(&iv, &mut data, 16).unwrap();
        assert_eq!(data, cipher, "encrypt");
        cfb.decrypt(&iv, &mut data, 16).unwrap();
        assert_eq!(data, plain, "decrypt");
    }

    #[test]
    fn round_trips_at_many_bit_counts() {
        let cfb = cfb(&[0x5a; 32]);
        let iv = [0x77u8; 16];
        let mut plain = [0u8; 5];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = (i * 37 + 1) as u8;
        }
        for bits in [0, 1, 2, 7, 8, 9, 15, 16, 33, 40] {
            let mut data = plain;
            cfb.encrypt(&iv, &mut data, bits).unwrap();
            cfb.decrypt(&iv, &mut data, bits).unwrap();
            assert_eq!(data, plain, "{bits} bits");
        }
    }

    /// Bits past the count must be left alone.
    #[test]
    fn leaves_later_bits_alone() {
        let cfb = cfb(&[0; 16]);
        let mut data = [0xffu8; 2];
        cfb.encrypt(&[0; 16], &mut data, 4).unwrap();
        assert_eq!(data[0] & 0x0f, 0x0f, "low bits of the first byte");
        assert_eq!(data[1], 0xff, "the second byte");
    }

    #[test]
    fn pieces_match_one_call() {
        let cfb = cfb(&[0x33; 16]);
        let iv = [1u8; 16];
        let plain = [0b1011_0110u8, 0b0100_1101];

        let mut whole = plain;
        cfb.encrypt(&iv, &mut whole, 16).unwrap();

        // A piece may end inside a byte, since each starts at the
        // first bit of the slice it is given.
        let mut first = [plain[0]];
        let mut second = [plain[1]];
        let mut e = cfb.encryptor(&iv);
        e.update(&mut first, 8).unwrap();
        e.update(&mut second, 8).unwrap();
        assert_eq!([first[0], second[0]], whole);
    }

    #[test]
    fn rejects_bad_lengths() {
        let cfb = cfb(&[0; 16]);
        for bits in [9, 17, 100] {
            assert_eq!(
                cfb.encrypt(&[0; 16], &mut [0; 1], bits).unwrap_err(),
                Error::InvalidLength(bits)
            );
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

//! Cipher feedback with full-block segments (NIST SP 800-38A).
//!
//! The cipher encrypts a shift register to make a keystream block,
//! which is combined with the plaintext; the ciphertext then becomes
//! the register for the next block. Both directions run the cipher
//! forwards, so a decrypt-only cipher is never needed.
//!
//! # Using it safely
//!
//! - The IV must be unpredictable to an attacker who can influence
//!   the plaintext, so draw it with [`random`](crate::random) for
//!   each message.
//! - Never use the same key and IV for two messages. The keystream
//!   repeats, and an attacker who knows one plaintext learns another.
//! - CFB provides no authentication; it does not detect a modified
//!   message. Prefer an authenticated mode.
//! - The message must be a whole number of blocks. For byte or bit
//!   granularity use [`Cfb8`](super::Cfb8) or [`Cfb1`](super::Cfb1).
//!
//! # Example
//!
//! ```
//! use scytale::Context;
//! use scytale::Key;
//! use scytale::cipher::aes::Aes128;
//! use scytale::cipher::mode::Cfb128;
//!
//! # fn main() -> Result<(), scytale::Error> {
//! let ctx = Context::default();
//! let cfb = Cfb128::<Aes128>::new(ctx, &Key::from([0u8; 16]));
//! let iv = [0u8; 16];
//!
//! let mut data = [0u8; 32];
//! cfb.encrypt(&iv, &mut data)?;
//! cfb.decrypt(&iv, &mut data)?;
//! assert_eq!(data, [0u8; 32]);
//! # Ok(())
//! # }
//! ```

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

// The loops written out for this processor, on the architectures
// that have them.
#[cfg(target_arch = "aarch64")]
use self::aarch64 as native;
#[cfg(target_arch = "x86_64")]
use self::x86_64 as native;

use core::fmt;

use super::{LANES, xor};
use crate::KeyType;
use crate::cipher::{BlockCipher, OneBlock};
use crate::features::{self, Dispatcher, Features};
use crate::kernel::{self, Kernel};
use crate::{ByteArray, Context, Error};

/// Every kernel, best first, with what each needs.
///
/// A caller never names one: the mode takes the first row its
/// context meets. The tests and the vector suites do name
/// them, so that every kernel is validated and not only the one this
/// machine would pick.
pub(crate) const KERNELS: &[(Kernel, Features)] = crate::kernel::CFB128;

/// What the list publishes: the needs, without the names.
const PROFILES: [Features; KERNELS.len()] = features::profiles_of(KERNELS);

/// Whether the kernels written for the AES instructions can read
/// `C`'s key schedule. Nothing can on an architecture without them,
/// and the list then has the portable row alone anyway, so `C` goes
/// unread there.
#[cfg_attr(
    not(any(target_arch = "aarch64", target_arch = "x86_64")),
    allow(clippy::extra_unused_type_parameters)
)]
fn readable<C: BlockCipher>() -> bool {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    {
        native::keys::<C>().is_some()
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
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
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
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
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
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
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
            hardware => native::Engine::of(hardware).map(Engine::Native),
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    /// This engine where it can read `cipher`'s schedule, and the
    /// portable one where it cannot. The cipher chose its own kernel;
    /// one of the caller's own, or one chosen from another context,
    /// can be on code whose schedule these loops cannot load, and the
    /// engine must then not be the one that tries.
    #[cfg_attr(
        not(any(target_arch = "aarch64", target_arch = "x86_64")),
        allow(unused_variables)
    )]
    fn over(self, cipher: &C) -> Self {
        match self {
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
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
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
            Engine::Native(engine) => engine.kernel(),
            Engine::Generic(_) => Kernel::Portable,
        }
    }
}

/// The key is the cipher's own, so generic code can draw one
/// without naming the cipher.
impl<C: BlockCipher> KeyType for Cfb128<C> {
    type Key = C::Key;

    fn zero_key() -> Self::Key {
        C::zero_key()
    }
}

impl<C: BlockCipher> features::sealed::Sealed for Cfb128<C> {}

impl<C: BlockCipher> Dispatcher for Cfb128<C>
where
    C::Block: ByteArray,
{
    fn profiles() -> &'static [Features] {
        Cfb128::<C>::profiles()
    }
}

/// CFB with 128-bit segments over a block cipher.
#[derive(Clone)]
pub struct Cfb128<C: BlockCipher> {
    cipher: C,
    /// What does the work, settled when the mode is built.
    engine: Engine<C>,
}

impl<C: BlockCipher> Cfb128<C>
where
    C::Block: ByteArray,
{
    /// Takes the key the cipher runs under.
    pub fn new(ctx: Context, key: &C::Key) -> Self {
        let cipher = C::new(ctx, key);
        let engine = Engine::new(ctx).over(&cipher);
        Cfb128 { cipher, engine }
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

    /// Encrypts `data` in place under `iv`.
    ///
    /// `data` must be a whole number of blocks.
    pub fn encrypt(&self, iv: &C::Block, data: &mut [u8]) -> Result<(), Error> {
        self.encryptor(iv).update(data)
    }

    /// Decrypts `data` in place under `iv`.
    ///
    /// `data` must be a whole number of blocks.
    pub fn decrypt(&self, iv: &C::Block, data: &mut [u8]) -> Result<(), Error> {
        self.decryptor(iv).update(data)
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
            engine: &self.engine,
            register: *iv,
        }
    }
}

/// Encrypts one message, a piece at a time.
///
/// Every piece must be a whole number of blocks. There is nothing to
/// finish: drop the state when the message ends.
pub struct Encryptor<'a, C: BlockCipher> {
    cipher: &'a C,
    /// Read only where there is a loop written out to reach.
    #[cfg_attr(
        not(any(target_arch = "aarch64", target_arch = "x86_64")),
        allow(dead_code)
    )]
    engine: &'a Engine<C>,
    register: C::Block,
}

impl<C: BlockCipher> Encryptor<'_, C>
where
    C::Block: ByteArray,
{
    /// Encrypts the next piece of the message in place.
    ///
    /// The register takes the ciphertext just produced, so this runs
    /// one block at a time and cannot use the cipher's bulk path.
    pub fn update(&mut self, data: &mut [u8]) -> Result<(), Error> {
        let (blocks, rest) = <C::Block as ByteArray>::split_mut(data);
        if !rest.is_empty() {
            return Err(Error::NotBlockAligned(data.len()));
        }
        // The loop gets a copy of the register, not a pointer into
        // `self`: that pointer would pin the whole state to memory,
        // on the portable path too, and cost it its aligned register.
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        if let (Engine::Native(engine), Ok(mut register)) =
            (self.engine, <[u8; 16]>::try_from(self.register.as_ref()))
        {
            engine.encrypt(
                self.cipher,
                &mut register,
                <C::Block as ByteArray>::flatten_mut(blocks),
            );
            self.register.as_mut().copy_from_slice(&register);
            return Ok(());
        }
        for block in blocks {
            let mut keystream = self.register;
            self.cipher.encrypt_one(&mut keystream);
            xor(block.as_mut(), keystream.as_ref());
            self.register = *block;
        }
        Ok(())
    }
}

/// Decrypts one message, a piece at a time.
///
/// Every piece must be a whole number of blocks. There is nothing to
/// finish.
pub struct Decryptor<'a, C: BlockCipher> {
    cipher: &'a C,
    /// Read only where there is a loop written out to reach.
    #[cfg_attr(
        not(any(target_arch = "aarch64", target_arch = "x86_64")),
        allow(dead_code)
    )]
    engine: &'a Engine<C>,
    register: C::Block,
}

impl<C: BlockCipher> Decryptor<'_, C>
where
    C::Block: ByteArray,
{
    /// Decrypts the next piece of the message in place.
    ///
    /// Every register value is known in advance here: the IV, then
    /// each ciphertext block. So the keystream for a whole group is
    /// built first and encrypted in one bulk call, unlike encryption,
    /// which has to wait for its own output.
    pub fn update(&mut self, data: &mut [u8]) -> Result<(), Error> {
        let (blocks, rest) = <C::Block as ByteArray>::split_mut(data);
        if !rest.is_empty() {
            return Err(Error::NotBlockAligned(data.len()));
        }
        // The loop gets a copy of the register, not a pointer into
        // `self`: that pointer would pin the whole state to memory,
        // on the portable path too, and cost it its aligned register.
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        if let (Engine::Native(engine), Ok(mut register)) =
            (self.engine, <[u8; 16]>::try_from(self.register.as_ref()))
        {
            engine.decrypt(
                self.cipher,
                &mut register,
                <C::Block as ByteArray>::flatten_mut(blocks),
            );
            self.register.as_mut().copy_from_slice(&register);
            return Ok(());
        }
        let mut seen = [C::zero_block(); LANES];
        let mut keystream = [C::zero_block(); LANES];
        for group in blocks.chunks_mut(LANES) {
            let n = group.len();
            let seen = &mut seen[..n];
            seen.copy_from_slice(group);

            let keystream = &mut keystream[..n];
            keystream[0] = self.register;
            keystream[1..].copy_from_slice(&seen[..n - 1]);
            self.cipher.encrypt(keystream);

            for (block, key) in group.iter_mut().zip(&*keystream) {
                xor(block.as_mut(), key.as_ref());
            }
            self.register = seen[n - 1];
        }
        Ok(())
    }
}

// Debug output omits the state: it is all derived from the key.
impl<C: BlockCipher> fmt::Debug for Cfb128<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cfb128").finish_non_exhaustive()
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

    const MAX: usize = 24 * 16;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
            out[i] =
                u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16)
                    .unwrap();
        }
        out
    }

    fn cfb<const K: usize>(key: &[u8; K]) -> Cfb128<Aes<K>> {
        Cfb128::new(Context::default(), &Key::from(*key))
    }

    /// NIST SP 800-38A F.3.13 and F.3.14, AES-128.
    #[test]
    fn sp800_38a_aes128() {
        let key: [u8; 16] = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f");
        let plain: [u8; 64] = unhex(
            "6bc1bee22e409f96e93d7e117393172a\
             ae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411e5fbc1191a0a52ef\
             f69f2445df4f9b17ad2b417be66c3710",
        );
        let cipher: [u8; 64] = unhex(
            "3b3fd92eb72dad20333449f8e83cfb4a\
             c8a64537a0b3a93fcde3cdad9f1ce58b\
             26751f67a3cbb140b1808cf187a4f4df\
             c04b05357c5d1c0eeac4c66f9ff7f2e6",
        );
        let cfb = cfb(&key);

        let mut data = plain;
        cfb.encrypt(&iv, &mut data).unwrap();
        assert_eq!(data, cipher, "encrypt");
        cfb.decrypt(&iv, &mut data).unwrap();
        assert_eq!(data, plain, "decrypt");
    }

    /// Every kernel this processor has must agree, at every key
    /// size, at every length around the group boundaries of both
    /// widths, and with the pieces landing anywhere.
    pub(crate) fn kernel(under: &features::Under) {
        agrees::<16>(under);
        agrees::<24>(under);
        agrees::<32>(under);
    }

    /// The kernel `under` names against the portable one, at one key
    /// size.
    fn agrees<const K: usize>(under: &features::Under) {
        const MAX: usize = 5 * 16 * 16;
        let key = Key::from([0x31u8; K]);
        let iv = [0x9au8; 16];
        let mut message = [0u8; MAX];
        for (i, b) in message.iter_mut().enumerate() {
            *b = (i * 7 + 2) as u8;
        }
        let cfb = Cfb128::<Aes<K>>::new(under.ctx(), &key);
        let reference = Cfb128::<Aes<K>>::new(Context::portable(), &key);

        for len in (0..MAX).step_by(16) {
            let mut want = [0u8; MAX];
            want[..len].copy_from_slice(&message[..len]);
            reference.encrypt(&iv, &mut want[..len]).unwrap();

            // Whole, then in pieces, which starts a run part way
            // along.
            for piece in [MAX, 16, 128, 256, 272] {
                let mut got = [0u8; MAX];
                got[..len].copy_from_slice(&message[..len]);
                let mut e = cfb.encryptor(&iv);
                for part in got[..len].chunks_mut(piece) {
                    e.update(part).unwrap();
                }
                assert_eq!(got[..len], want[..len], "{K} {len} {piece}");
                let mut d = cfb.decryptor(&iv);
                for part in got[..len].chunks_mut(piece) {
                    d.update(part).unwrap();
                }
                assert_eq!(got[..len], message[..len], "{K} {len} {piece}");
            }
        }
    }

    /// A context that grants nothing gets the construction over the
    /// cipher's own calls.
    #[test]
    fn the_portable_context_takes_the_portable_kernel() {
        let key = Key::from([0u8; 16]);
        let cfb = Cfb128::<Aes<16>>::new(Context::portable(), &key);
        assert_eq!(cfb.kernel(), Kernel::Portable);
    }

    #[test]
    fn round_trips_at_many_lengths() {
        let cfb = cfb(&[0x5a; 32]);
        let iv = [0x77u8; 16];
        let mut plain = [0u8; MAX];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = (i * 7 + 1) as u8;
        }
        // Enough blocks to cross the group the decryption path uses.
        for blocks in [0, 1, 2, 7, 8, 9, 16, 17, 24] {
            let n = blocks * 16;
            let mut data = [0u8; MAX];
            data[..n].copy_from_slice(&plain[..n]);
            cfb.encrypt(&iv, &mut data[..n]).unwrap();
            if blocks > 0 {
                assert_ne!(data[..n], plain[..n], "{blocks} blocks");
            }
            cfb.decrypt(&iv, &mut data[..n]).unwrap();
            assert_eq!(data[..n], plain[..n], "{blocks} blocks");
        }
    }

    #[test]
    fn pieces_match_one_call() {
        let cfb = cfb(&[0x33; 24]);
        let iv = [1u8; 16];
        let mut plain = [0u8; MAX];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = (i * 3) as u8;
        }
        for split in [1, 7, 8, 15] {
            let mut whole = plain;
            cfb.encrypt(&iv, &mut whole).unwrap();

            let mut pieces = plain;
            let mut e = cfb.encryptor(&iv);
            let (a, b) = pieces.split_at_mut(split * 16);
            e.update(a).unwrap();
            e.update(b).unwrap();
            assert_eq!(pieces, whole, "encrypt split at {split}");

            let mut d = cfb.decryptor(&iv);
            let (a, b) = pieces.split_at_mut(split * 16);
            d.update(a).unwrap();
            d.update(b).unwrap();
            assert_eq!(pieces, plain, "decrypt split at {split}");
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        let cfb = cfb(&[0; 16]);
        for n in [1, 15, 17, 31] {
            let mut data = [0x44u8; 31];
            let data = &mut data[..n];
            assert_eq!(
                cfb.encrypt(&[0; 16], data).unwrap_err(),
                Error::NotBlockAligned(n)
            );
            assert!(data.iter().all(|&b| b == 0x44), "data untouched");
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

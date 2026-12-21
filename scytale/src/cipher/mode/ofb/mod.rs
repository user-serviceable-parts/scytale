//! Output feedback (NIST SP 800-38A).
//!
//! The cipher encrypts a register to make a keystream block, and that
//! block becomes the register for the next one. The keystream depends
//! only on the key and the IV, never on the message, which has two
//! consequences: encryption and decryption are the same operation,
//! and a message may be any length, since the final keystream block
//! can simply be cut short.
//!
//! # Using it safely
//!
//! - **Never use the same key and IV twice.** The keystream is then
//!   identical, and combining two ciphertexts cancels it out and
//!   leaves the two plaintexts combined with each other. This is the
//!   single easiest way to destroy the security of any stream mode.
//! - OFB provides no authentication, and because the ciphertext is
//!   the plaintext combined with a keystream, flipping a ciphertext
//!   bit flips exactly that plaintext bit. An attacker who knows the
//!   plaintext can therefore make it say anything. Prefer an
//!   authenticated mode.
//!
//! # Example
//!
//! ```
//! use scytale::Context;
//! use scytale::Key;
//! use scytale::cipher::aes::Aes128;
//! use scytale::cipher::mode::Ofb;
//!
//! # fn main() -> Result<(), scytale::Error> {
//! let ctx = Context::default();
//! let ofb = Ofb::<Aes128>::new(ctx, &Key::from([0u8; 16]));
//! let iv = [0u8; 16];
//!
//! // Any length, not just whole blocks.
//! let mut data = [0u8; 21];
//! ofb.encrypt(&iv, &mut data);
//! ofb.decrypt(&iv, &mut data);
//! assert_eq!(data, [0u8; 21]);
//! # Ok(())
//! # }
//! ```

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

// The loop written out for this processor, on the architectures
// that have one.
#[cfg(target_arch = "aarch64")]
use self::aarch64 as native;
#[cfg(target_arch = "x86_64")]
use self::x86_64 as native;

use core::fmt;

use super::xor;
use crate::cipher::{BlockCipher, OneBlock};
use crate::features::{self, Dispatcher, Features};
use crate::kernel::{self, Kernel};
use crate::{Context, KeyType};

/// Every kernel, best first, with what each needs.
///
/// A caller never names one: the mode takes the first row its
/// context meets. The tests and the vector suites do name
/// them, so that every kernel is validated and not only the one this
/// machine would pick.
pub(crate) const KERNELS: &[(Kernel, Features)] = crate::kernel::OFB;

/// What the list publishes: the needs, without the names.
const PROFILES: [Features; KERNELS.len()] = features::profiles_of(KERNELS);

/// Whether the kernel written for the AES instructions can read
/// `C`'s key schedule. Nothing can on an architecture without one,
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
    /// can be on code whose schedule the loop cannot load, and the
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
impl<C: BlockCipher> KeyType for Ofb<C> {
    type Key = C::Key;

    fn zero_key() -> Self::Key {
        C::zero_key()
    }
}

impl<C: BlockCipher> features::sealed::Sealed for Ofb<C> {}

impl<C: BlockCipher> Dispatcher for Ofb<C> {
    fn profiles() -> &'static [Features] {
        Ofb::<C>::profiles()
    }
}

/// OFB over a block cipher.
#[derive(Clone)]
pub struct Ofb<C: BlockCipher> {
    cipher: C,
    /// What does the work, settled when the mode is built.
    engine: Engine<C>,
}

impl<C: BlockCipher> Ofb<C> {
    /// Takes the key the cipher runs under.
    pub fn new(ctx: Context, key: &C::Key) -> Self {
        // A cipher of the caller's own whose block is no bytes at
        // all would leave the loop below with nothing to advance by.
        const { assert!(size_of::<C::Block>() > 0) };
        let cipher = C::new(ctx, key);
        let engine = Engine::new(ctx).over(&cipher);
        Ofb { cipher, engine }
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
        self.stream(iv).update(data);
    }

    /// Decrypts `data` in place under `iv`.
    ///
    /// This is the same operation as [`encrypt`](Self::encrypt): the
    /// keystream does not depend on the message. Both names exist so
    /// that calling code reads the way it means.
    pub fn decrypt(&self, iv: &C::Block, data: &mut [u8]) {
        self.stream(iv).update(data);
    }

    /// Starts a message that arrives in pieces.
    ///
    /// One state serves both directions, again because the keystream
    /// does not depend on the message.
    pub fn stream(&self, iv: &C::Block) -> Stream<'_, C> {
        Stream {
            cipher: &self.cipher,
            engine: &self.engine,
            register: *iv,
            used: size_of::<C::Block>(),
        }
    }
}

/// Applies the keystream to one message, a piece at a time.
///
/// Pieces may be any length, and a piece may end part way through a
/// keystream block: the rest of that block is kept for the next one.
/// There is nothing to finish.
pub struct Stream<'a, C: BlockCipher> {
    cipher: &'a C,
    /// Read only where there is a loop written out to reach.
    #[cfg_attr(
        not(any(target_arch = "aarch64", target_arch = "x86_64")),
        allow(dead_code)
    )]
    engine: &'a Engine<C>,
    /// Holds the current keystream block, which is also the input for
    /// the next one, since in OFB they are the same value.
    register: C::Block,
    /// Bytes of the current keystream block already used. Starts full
    /// so that the first byte generates a block.
    used: usize,
}

impl<C: BlockCipher> Stream<'_, C> {
    /// Applies the keystream to the next piece of the message.
    ///
    /// Each keystream block is the encryption of the one before it,
    /// so this cannot use the cipher's bulk path.
    pub fn update(&mut self, mut data: &mut [u8]) {
        let size = size_of::<C::Block>();
        // The loop written out takes the whole blocks, once the last
        // keystream block is spent. It gets a copy of the register,
        // not a pointer into `self`: that pointer would pin the whole
        // state to memory, on the portable path too.
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        if let (Engine::Native(engine), Ok(mut register), true) = (
            self.engine,
            <[u8; 16]>::try_from(self.register.as_ref()),
            self.used == size,
        ) {
            let whole = data.len() - data.len() % size;
            let (blocks, rest) = data.split_at_mut(whole);
            engine.apply(self.cipher, &mut register, blocks);
            self.register.as_mut().copy_from_slice(&register);
            data = rest;
        }
        // Whole blocks, once the last one is spent, xor at a fixed
        // length and offset; the general loop below works both out
        // a piece at a time.
        if self.used == size {
            let mut blocks = data.chunks_exact_mut(size);
            for block in &mut blocks {
                self.cipher.encrypt_one(&mut self.register);
                xor(block, self.register.as_ref());
            }
            data = blocks.into_remainder();
        }
        while !data.is_empty() {
            if self.used == size {
                self.cipher.encrypt_one(&mut self.register);
                self.used = 0;
            }
            let take = data.len().min(size - self.used);
            let (now, rest) = data.split_at_mut(take);
            xor(now, &self.register.as_ref()[self.used..self.used + take]);
            self.used += take;
            data = rest;
        }
    }
}

// Debug output omits the state: it is all derived from the key.
impl<C: BlockCipher> fmt::Debug for Ofb<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ofb").finish_non_exhaustive()
    }
}

impl<C: BlockCipher> fmt::Debug for Stream<'_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream").finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Key;
    use crate::cipher::aes::Aes;

    const MAX: usize = 40;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
            out[i] =
                u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16)
                    .unwrap();
        }
        out
    }

    fn ofb<const K: usize>(key: &[u8; K]) -> Ofb<Aes<K>> {
        Ofb::new(Context::default(), &Key::from(*key))
    }

    /// NIST SP 800-38A F.4.1 and F.4.2, AES-128.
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
             7789508d16918f03f53c52dac54ed825\
             9740051e9c5fecf64344f7a82260edcc\
             304c6528f659c77866a510d9c1d6ae5e",
        );
        let ofb = ofb(&key);

        let mut data = plain;
        ofb.encrypt(&iv, &mut data);
        assert_eq!(data, cipher, "encrypt");
        ofb.decrypt(&iv, &mut data);
        assert_eq!(data, plain, "decrypt");
    }

    /// Every kernel this processor has must agree, at every key
    /// size, at every length, and with the pieces landing anywhere.
    pub(crate) fn kernel(under: &features::Under) {
        agrees::<16>(under);
        agrees::<24>(under);
        agrees::<32>(under);
    }

    /// The kernel `under` names against the portable one, at one key
    /// size.
    fn agrees<const K: usize>(under: &features::Under) {
        const MAX: usize = 5 * 16 + 3;
        let key = Key::from([0x31u8; K]);
        let iv = [0x9au8; 16];
        let mut message = [0u8; MAX];
        for (i, b) in message.iter_mut().enumerate() {
            *b = (i * 7 + 2) as u8;
        }
        let ofb = Ofb::<Aes<K>>::new(under.ctx(), &key);
        let reference = Ofb::<Aes<K>>::new(Context::portable(), &key);

        for len in 0..=MAX {
            let mut want = [0u8; MAX];
            want[..len].copy_from_slice(&message[..len]);
            reference.encrypt(&iv, &mut want[..len]);

            // Whole, then in pieces, which leaves a keystream block
            // part used when the next piece arrives.
            for piece in [MAX, 1, 5, 16, 17, 32, 37] {
                let mut got = [0u8; MAX];
                got[..len].copy_from_slice(&message[..len]);
                let mut s = ofb.stream(&iv);
                for part in got[..len].chunks_mut(piece) {
                    s.update(part);
                }
                assert_eq!(got[..len], want[..len], "{K} {len} {piece}");
            }
        }
    }

    /// A context that grants nothing gets the construction over the
    /// cipher's own calls.
    #[test]
    fn the_portable_context_takes_the_portable_kernel() {
        let key = Key::from([0u8; 16]);
        let ofb = Ofb::<Aes<16>>::new(Context::portable(), &key);
        assert_eq!(ofb.kernel(), Kernel::Portable);
    }

    /// The two directions are one operation, so encrypting twice must
    /// give the message back.
    #[test]
    fn encrypting_twice_undoes_it() {
        let ofb = ofb(&[0x11; 16]);
        let iv = [0x22u8; 16];
        let mut data = [0x33u8; 21];
        ofb.encrypt(&iv, &mut data);
        assert_ne!(data, [0x33u8; 21]);
        ofb.encrypt(&iv, &mut data);
        assert_eq!(data, [0x33u8; 21]);
    }

    #[test]
    fn round_trips_at_many_lengths() {
        let ofb = ofb(&[0x5a; 32]);
        let iv = [0x77u8; 16];
        let mut plain = [0u8; MAX];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = (i * 7 + 1) as u8;
        }
        // Any length, including partial final blocks.
        for n in [0, 1, 2, 15, 16, 17, 31, 33, 40] {
            let mut data = [0u8; MAX];
            data[..n].copy_from_slice(&plain[..n]);
            ofb.encrypt(&iv, &mut data[..n]);
            if n > 0 {
                assert_ne!(data[..n], plain[..n], "{n} bytes");
            }
            ofb.decrypt(&iv, &mut data[..n]);
            assert_eq!(data[..n], plain[..n], "{n} bytes");
        }
    }

    /// Pieces that end part way through a keystream block must carry
    /// the rest of it over, which is the only subtle part of the
    /// incremental state.
    #[test]
    fn pieces_match_one_call() {
        let ofb = ofb(&[0x33; 24]);
        let iv = [1u8; 16];
        let mut plain = [0u8; MAX];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = (i * 3) as u8;
        }
        let mut whole = plain;
        ofb.encrypt(&iv, &mut whole);

        for split in [1, 5, 15, 16, 17, 31] {
            let mut pieces = plain;
            let mut s = ofb.stream(&iv);
            let (a, b) = pieces.split_at_mut(split);
            s.update(a);
            s.update(b);
            assert_eq!(pieces, whole, "split at {split}");
        }

        // Also one byte at a time, which crosses every boundary.
        let mut pieces = plain;
        let mut s = ofb.stream(&iv);
        for byte in pieces.iter_mut() {
            s.update(core::slice::from_mut(byte));
        }
        assert_eq!(pieces, whole, "one byte at a time");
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
        let mode = ofb(&[0x5a; 16]);
        let iv = [0x5a; 16];
        let state = mode.stream(&iv);
        let mut buffer = Buffer([0; 256], 0);
        core::fmt::write(&mut buffer, format_args!("{mode:?} {state:?}"))
            .unwrap();
        let text = core::str::from_utf8(&buffer.0[..buffer.1]).unwrap();
        // 0x5a prints as 90 in decimal.
        assert!(!text.contains("90"), "{text}");
    }
}

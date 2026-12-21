//! Key wrapping (NIST SP 800-38F), the unpadded form.
//!
//! Wrapping protects one key with another, for storing it or sending
//! it somewhere. It is authenticated, so unwrapping tells you whether
//! what came back is what went in, and it takes no nonce, which is
//! what makes it different from every other mode here.
//!
//! Taking no nonce means it is deterministic: the same key wrapped
//! twice gives the same result both times. For a key that is
//! deliberate and harmless, because a key is already unguessable. For
//! anything an attacker might guess it is not, and this is the wrong
//! tool: see the warnings below.
//!
//! The wrapped result is eight bytes longer than the input, which is
//! where the check value lives.
//!
//! # Which cipher direction
//!
//! The standard allows the wrapping to be built on either the
//! cipher's forward direction or its inverse. [`Kw::new`] takes the
//! forward one, which is what RFC 3394 describes and what everyone
//! means by AES key wrap; [`Kw::new_inverse`] takes the other, which
//! the standard permits and a few implementations use. They are not
//! interchangeable: what one wraps, only the same one unwraps.
//!
//! # Using it safely
//!
//! - **Wrap keys, not messages.** Because there is no nonce, equal
//!   inputs give equal outputs, so an attacker who can guess what was
//!   wrapped can confirm the guess by wrapping it themselves. A key
//!   cannot be guessed, which is why this is safe for keys and only
//!   for keys. For anything else use an authenticated mode with a
//!   nonce, such as [`Gcm`](crate::aead::Gcm).
//! - The input must be a whole number of eight-byte units, and at
//!   least sixteen bytes. [`Kwp`](super::Kwp) removes both of those
//!   restrictions, at the cost of padding.
//! - This is one shot only. There is no incremental form, because
//!   the check value depends on every byte and the whole thing is
//!   passed over six times.
//!
//! # Example
//!
//! ```
//! use scytale::Context;
//! use scytale::Key;
//! use scytale::cipher::BlockCipher;
//! use scytale::cipher::aes::Aes128;
//! use scytale::cipher::mode::Kw;
//!
//! # fn main() -> Result<(), scytale::Error> {
//! let ctx = Context::default();
//! let kw = Kw::<Aes128>::new(ctx, &Key::from([0u8; 16]));
//!
//! let key = [7u8; 32];
//! let mut wrapped = [0u8; 40];
//! kw.wrap(&key, &mut wrapped)?;
//!
//! let mut back = [0u8; 32];
//! let n = kw.unwrap(&wrapped, &mut back)?;
//! assert_eq!(&back[..n], &key);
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

use crate::cipher::{BlockCipher, OneBlock};
use crate::features::{self, Dispatcher, Features};
use crate::kernel::{self, Kernel};
use crate::{Context, Error, KeyType};

/// The cipher block this is defined for.
const BLOCK: usize = 16;

/// Half a block, the unit everything here is counted in.
pub(super) const SEMIBLOCK: usize = 8;

/// The check value for the unpadded form, from SP 800-38F.
const ICV1: [u8; SEMIBLOCK] = [0xa6; SEMIBLOCK];

/// Every kernel, best first, with what each needs.
///
/// A caller never names one: the mode takes the first row its
/// context meets. The tests and the vector suites do name
/// them, so that every kernel is validated and not only the one this
/// machine would pick.
pub(crate) const KERNELS: &[(Kernel, Features)] = crate::kernel::KW;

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
        native::keys_either_way::<C>().is_some()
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
pub(super) fn profiles<C: BlockCipher>() -> &'static [Features] {
    kernel::rows_for(&PROFILES, readable::<C>())
}

/// What does the work, settled when the mode is built.
pub(super) enum Engine<C: BlockCipher> {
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
    pub(super) fn new(ctx: Context) -> Self {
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
    pub(super) fn over(self, cipher: &C) -> Self {
        match self {
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
            Engine::Native(_)
                if !native::keys_either_way::<C>()
                    .is_some_and(|keys| keys(cipher, false).is_some()) =>
            {
                Engine::Generic(core::marker::PhantomData)
            }
            engine => engine,
        }
    }

    /// Which kernel this engine runs.
    #[cfg(test)]
    pub(super) fn kernel(&self) -> Kernel {
        match self {
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
            Engine::Native(engine) => engine.kernel(),
            Engine::Generic(_) => Kernel::Portable,
        }
    }
}

/// The key is the cipher's own, so generic code can draw one
/// without naming the cipher.
impl<C: BlockCipher<Block = [u8; BLOCK]>> KeyType for Kw<C> {
    type Key = C::Key;

    fn zero_key() -> Self::Key {
        C::zero_key()
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> features::sealed::Sealed for Kw<C> {}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Dispatcher for Kw<C> {
    fn profiles() -> &'static [Features] {
        Kw::<C>::profiles()
    }
}

/// Key wrapping over a block cipher.
#[derive(Clone)]
pub struct Kw<C: BlockCipher<Block = [u8; BLOCK]>> {
    cipher: C,
    /// What does the work, settled when the mode is built.
    engine: Engine<C>,
    /// Whether wrapping uses the cipher's forward direction.
    forward: bool,
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> fmt::Debug for Kw<C> {
    /// Deliberately omits the cipher, which holds the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kw")
            .field("forward", &self.forward)
            .finish_non_exhaustive()
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Kw<C> {
    /// Wraps with the cipher's forward direction, as RFC 3394
    /// describes.
    pub fn new(ctx: Context, key: &C::Key) -> Self {
        Kw::with_direction(ctx, key, true)
    }

    /// Wraps with the cipher's inverse direction, the other choice
    /// the standard allows.
    pub fn new_inverse(ctx: Context, key: &C::Key) -> Self {
        Kw::with_direction(ctx, key, false)
    }

    fn with_direction(ctx: Context, key: &C::Key, forward: bool) -> Self {
        let cipher = C::new(ctx, key);
        let engine = Engine::new(ctx).over(&cipher);
        Kw {
            cipher,
            engine,
            forward,
        }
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

    /// Wraps `plain` into `out`, and says how much of `out` was used.
    ///
    /// `plain` must be a whole number of eight-byte units and at
    /// least two of them, or [`Error::InvalidLength`] is returned.
    /// `out` must have room for eight bytes more than `plain`, or
    /// [`Error::OutputTooSmall`] says how much it needs.
    pub fn wrap(&self, plain: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if plain.len() < 2 * SEMIBLOCK || !plain.len().is_multiple_of(SEMIBLOCK)
        {
            return Err(Error::InvalidLength(plain.len()));
        }
        let total = plain.len() + SEMIBLOCK;
        let out = out.get_mut(..total).ok_or(Error::OutputTooSmall(total))?;
        out[SEMIBLOCK..].copy_from_slice(plain);
        let (check, body) = out.split_at_mut(SEMIBLOCK);
        let mut a = ICV1;
        wrap_body(&self.cipher, &self.engine, self.forward, &mut a, body)?;
        check.copy_from_slice(&a);
        Ok(total)
    }

    /// Unwraps `wrapped` into `out`, and says how much of `out` was
    /// used.
    ///
    /// `wrapped` must be at least three units and a whole number of
    /// them, or [`Error::InvalidLength`] is returned; `out` must have
    /// room for eight bytes fewer, or [`Error::OutputTooSmall`] says
    /// how much it needs.
    ///
    /// Returns [`Error::AuthenticationFailed`] if the check value is
    /// wrong, having first wiped `out`, so nothing that failed the
    /// check is left where it might be used.
    pub fn unwrap(
        &self,
        wrapped: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if wrapped.len() < 3 * SEMIBLOCK
            || !wrapped.len().is_multiple_of(SEMIBLOCK)
        {
            return Err(Error::InvalidLength(wrapped.len()));
        }
        let total = wrapped.len() - SEMIBLOCK;
        let out = out.get_mut(..total).ok_or(Error::OutputTooSmall(total))?;
        out.copy_from_slice(&wrapped[SEMIBLOCK..]);
        let mut a = [0u8; SEMIBLOCK];
        a.copy_from_slice(&wrapped[..SEMIBLOCK]);
        unwrap_body(&self.cipher, &self.engine, self.forward, &mut a, out)?;
        if !crate::constant_time::equal(&a, &ICV1) {
            out.fill(0);
            return Err(Error::AuthenticationFailed);
        }
        Ok(total)
    }
}

/// The wrapping function of SP 800-38F, over the semiblocks in
/// `body`, carrying the check value in `a`.
///
/// Six passes over the whole message, each step mixing the running
/// check value into one semiblock and taking a new one back out. The
/// counter that is mixed in differs at every one of the `6n` steps,
/// which is what stops the semiblocks being reordered.
pub(super) fn wrap_body<C: BlockCipher<Block = [u8; BLOCK]>>(
    cipher: &C,
    #[cfg_attr(
        not(any(target_arch = "aarch64", target_arch = "x86_64")),
        allow(unused_variables)
    )]
    engine: &Engine<C>,
    forward: bool,
    a: &mut [u8; SEMIBLOCK],
    body: &mut [u8],
) -> Result<(), Error> {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    if let Engine::Native(engine) = engine {
        engine.wrap(cipher, forward, a, body);
        return Ok(());
    }
    let n = body.len() / SEMIBLOCK;
    let mut block = [0u8; BLOCK];
    for round in 0..6u64 {
        for (i, semi) in body.chunks_exact_mut(SEMIBLOCK).enumerate() {
            block[..SEMIBLOCK].copy_from_slice(a);
            block[SEMIBLOCK..].copy_from_slice(semi);
            apply(cipher, forward, &mut block);
            let step = n as u64 * round + i as u64 + 1;
            a.copy_from_slice(&block[..SEMIBLOCK]);
            for (byte, count) in a.iter_mut().zip(step.to_be_bytes()) {
                *byte ^= count;
            }
            semi.copy_from_slice(&block[SEMIBLOCK..]);
        }
    }
    Ok(())
}

/// The inverse of [`wrap_body`]: the same passes, backwards.
pub(super) fn unwrap_body<C: BlockCipher<Block = [u8; BLOCK]>>(
    cipher: &C,
    #[cfg_attr(
        not(any(target_arch = "aarch64", target_arch = "x86_64")),
        allow(unused_variables)
    )]
    engine: &Engine<C>,
    forward: bool,
    a: &mut [u8; SEMIBLOCK],
    body: &mut [u8],
) -> Result<(), Error> {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    if let Engine::Native(engine) = engine {
        engine.unwrap(cipher, forward, a, body);
        return Ok(());
    }
    let n = body.len() / SEMIBLOCK;
    let mut block = [0u8; BLOCK];
    for round in (0..6u64).rev() {
        for (i, semi) in body.chunks_exact_mut(SEMIBLOCK).enumerate().rev() {
            let step = n as u64 * round + i as u64 + 1;
            block[..SEMIBLOCK].copy_from_slice(a);
            for (byte, count) in
                block[..SEMIBLOCK].iter_mut().zip(step.to_be_bytes())
            {
                *byte ^= count;
            }
            block[SEMIBLOCK..].copy_from_slice(semi);
            apply(cipher, !forward, &mut block);
            a.copy_from_slice(&block[..SEMIBLOCK]);
            semi.copy_from_slice(&block[SEMIBLOCK..]);
        }
    }
    Ok(())
}

/// One block through the cipher, in whichever direction this
/// wrapping was built on.
pub(super) fn apply<C: BlockCipher<Block = [u8; BLOCK]>>(
    cipher: &C,
    forward: bool,
    block: &mut [u8; BLOCK],
) {
    if forward {
        cipher.encrypt_one(block)
    } else {
        cipher.decrypt_one(block)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Key;
    use crate::cipher::aes::{Aes, Aes128};

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
            out[i] =
                u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16)
                    .unwrap();
        }
        out
    }

    /// Every kernel this processor has must agree with the portable
    /// one, here and in [`Kwp`](crate::cipher::mode::Kwp), which
    /// shares the wrapping function and has the lengths this form
    /// refuses.
    pub(crate) fn kernel(under: &features::Under) {
        agrees::<16>(under);
        agrees::<24>(under);
        agrees::<32>(under);
        crate::cipher::mode::kwp::tests::kernel(under);
    }

    /// The kernel `under` names against the portable one, at one key
    /// size: every length, both directions of the cipher, and
    /// unwrapping what the other wrapped.
    fn agrees<const K: usize>(under: &features::Under) {
        const MAX: usize = 9 * SEMIBLOCK;
        let key = Key::from([0x31u8; K]);
        let plain: [u8; MAX] = core::array::from_fn(|i| (i * 7 + 2) as u8);
        for forward in [true, false] {
            let make = |ctx| {
                if forward {
                    Kw::<Aes<K>>::new(ctx, &key)
                } else {
                    Kw::<Aes<K>>::new_inverse(ctx, &key)
                }
            };
            let kw = make(under.ctx());
            let reference = make(Context::portable());
            for len in (2 * SEMIBLOCK..=MAX).step_by(SEMIBLOCK) {
                let n = len + SEMIBLOCK;
                let mut want = [0u8; MAX + SEMIBLOCK];
                let mut got = [0u8; MAX + SEMIBLOCK];
                reference.wrap(&plain[..len], &mut want).unwrap();
                kw.wrap(&plain[..len], &mut got).unwrap();
                assert_eq!(got[..n], want[..n], "{K} {forward} {len}");

                let mut back = [0u8; MAX];
                kw.unwrap(&want[..n], &mut back).unwrap();
                assert_eq!(back[..len], plain[..len], "{K} {forward} {len}");
            }
        }
    }

    /// A context that grants nothing gets the construction over the
    /// cipher's own calls.
    #[test]
    fn the_portable_context_takes_the_portable_kernel() {
        let key = Key::from([0u8; 16]);
        let kw = Kw::<Aes128>::new(Context::portable(), &key);
        assert_eq!(kw.kernel(), Kernel::Portable);
    }

    /// RFC 3394 sections 4.1 to 4.6, the vectors everyone checks
    /// against, covering all three key sizes.
    #[test]
    fn rfc3394_vectors() {
        fn check<const K: usize, const P: usize, const C: usize>(
            key: &str,
            plain: &str,
            cipher: &str,
        ) {
            let kw = Kw::<Aes<K>>::new(
                Context::default(),
                &Key::from(unhex::<K>(key)),
            );
            let plain: [u8; P] = unhex(plain);
            let want: [u8; C] = unhex(cipher);

            let mut wrapped = [0u8; C];
            assert_eq!(kw.wrap(&plain, &mut wrapped).unwrap(), C);
            assert_eq!(wrapped, want, "wrap");

            let mut back = [0u8; P];
            assert_eq!(kw.unwrap(&want, &mut back).unwrap(), P);
            assert_eq!(back, plain, "unwrap");
        }

        check::<16, 16, 24>(
            "000102030405060708090A0B0C0D0E0F",
            "00112233445566778899AABBCCDDEEFF",
            "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5",
        );
        check::<24, 16, 24>(
            "000102030405060708090A0B0C0D0E0F1011121314151617",
            "00112233445566778899AABBCCDDEEFF",
            "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D",
        );
        check::<32, 24, 32>(
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
            "00112233445566778899AABBCCDDEEFF0001020304050607",
            "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1",
        );
    }

    /// Whatever goes in comes back, at every length the unpadded form
    /// accepts within a reasonable span.
    #[test]
    fn round_trips_at_many_lengths() {
        let kw = Kw::<Aes128>::new(Context::default(), &Key::from([3u8; 16]));
        let plain: [u8; 128] = core::array::from_fn(|i| (i * 5) as u8);
        let mut wrapped = [0u8; 136];
        let mut back = [0u8; 128];
        for len in (16..=128).step_by(8) {
            let n = kw.wrap(&plain[..len], &mut wrapped).unwrap();
            assert_eq!(n, len + 8);
            let got = kw.unwrap(&wrapped[..n], &mut back).unwrap();
            assert_eq!(got, len);
            assert_eq!(&back[..len], &plain[..len], "{len} bytes");
        }
    }

    /// Any alteration must be refused, and the buffer left empty
    /// rather than holding something that failed its check.
    #[test]
    fn rejects_and_wipes() {
        let kw = Kw::<Aes128>::new(Context::default(), &Key::from([3u8; 16]));
        let plain = [9u8; 32];
        let mut wrapped = [0u8; 40];
        kw.wrap(&plain, &mut wrapped).unwrap();

        for spoil in [0, 7, 8, 20, 39] {
            let mut altered = wrapped;
            altered[spoil] ^= 1;
            let mut back = [0xffu8; 32];
            assert_eq!(
                kw.unwrap(&altered, &mut back).unwrap_err(),
                Error::AuthenticationFailed,
                "byte {spoil}"
            );
            assert_eq!(back, [0u8; 32], "byte {spoil}: not wiped");
        }
    }

    /// The two cipher directions are different wrappings, and neither
    /// will accept the other's work.
    #[test]
    fn the_directions_are_not_interchangeable() {
        let key = [5u8; 16];
        let forward = Kw::<Aes128>::new(Context::default(), &Key::from(key));
        let inverse =
            Kw::<Aes128>::new_inverse(Context::default(), &Key::from(key));
        let plain = [1u8; 16];

        let mut one = [0u8; 24];
        let mut other = [0u8; 24];
        forward.wrap(&plain, &mut one).unwrap();
        inverse.wrap(&plain, &mut other).unwrap();
        assert_ne!(one, other);

        let mut back = [0u8; 16];
        assert_eq!(
            inverse.unwrap(&one, &mut back).unwrap_err(),
            Error::AuthenticationFailed
        );
        assert_eq!(inverse.unwrap(&other, &mut back).unwrap(), 16);
        assert_eq!(back, plain);
    }

    /// Lengths the unpadded form cannot take, and output that will
    /// not fit, are refused rather than truncated.
    #[test]
    fn rejects_bad_lengths() {
        let kw = Kw::<Aes128>::new(Context::default(), &Key::from([3u8; 16]));
        let mut out = [0u8; 64];
        // Not a whole number of units, and too short.
        for len in [0usize, 4, 8, 12, 20] {
            let plain = [0u8; 20];
            assert!(
                matches!(
                    kw.wrap(&plain[..len], &mut out),
                    Err(Error::InvalidLength(_))
                ),
                "wrapping {len}"
            );
        }
        // Output too small by one byte; the error says what it needs.
        let plain = [0u8; 16];
        assert_eq!(
            kw.wrap(&plain, &mut out[..23]).unwrap_err(),
            Error::OutputTooSmall(24)
        );
        assert_eq!(
            kw.unwrap(&[0u8; 24], &mut out[..15]).unwrap_err(),
            Error::OutputTooSmall(16)
        );
        // A wrapped form must hold at least three units.
        for len in [0usize, 8, 16, 20] {
            let wrapped = [0u8; 20];
            assert!(
                matches!(
                    kw.unwrap(&wrapped[..len], &mut out),
                    Err(Error::InvalidLength(_))
                ),
                "unwrapping {len}"
            );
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
                Kw::<Aes128>::new(Context::default(), &Key::from([3u8; 16]))
            ),
        )
        .unwrap();
        let text = core::str::from_utf8(&buffer.0[..buffer.1]).unwrap();
        assert!(!text.contains("3, 3"), "{text}");
        assert!(text.starts_with("Kw"));
    }
}

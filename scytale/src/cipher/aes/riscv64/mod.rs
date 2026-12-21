//! AES implementations for RISC-V (RV64).
//!
//! [`zkn`] uses the scalar cryptography extension (Zkne/Zknd) and
//! [`zvkned`] the vector cryptography extension (Zvkned). Both probe
//! for their instructions at run time.

// The implementations below need unsafe; they inherit this.
#![allow(unsafe_code)]

pub mod zkn;
pub mod zvkned;

use core::any::Any;

use super::{Aes, Aes128, Aes192, Aes256, MAX_WORDS};
use crate::cipher::{BlockCipher, is};

/// A cipher whose expanded key the vector AES instructions can read.
///
/// Implemented by [`zvkned`], whose key schedule is the standard one a
/// vector round can load, and by the dispatching types over it, which
/// answer `None` when the processor sent them somewhere else. A mode
/// with a loop of its own over the cipher and something more asks this
/// when it is built.
///
/// [`zkn`] does not implement it: it keeps its round keys as 64-bit
/// halves for the scalar instructions, which is not a layout a vector
/// load can take, so a mode over that cipher uses the portable
/// construction instead.
///
/// There is no backwards form, and none is wanted: the vector
/// inverse cipher takes the round keys as they are, in the other
/// order, so a mode that decrypts reads the same schedule.
pub(crate) trait Keyed {
    /// The keys the rounds run forwards under.
    fn schedule(&self) -> Option<Schedule<'_>>;
}

/// A borrowed view of an expanded key.
///
/// What a loop written straight against the vector AES instructions
/// needs, and nothing else: where the round keys are and how many
/// rounds there are. The lifetime is the cipher's, so such a loop
/// cannot outlive the key it runs under, and the key itself never
/// leaves the crate.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Schedule<'a> {
    keys: &'a [u32; MAX_WORDS],
    rounds: usize,
}

impl<'a> Schedule<'a> {
    pub(super) fn new(keys: &'a [u32; MAX_WORDS], rounds: usize) -> Self {
        Schedule { keys, rounds }
    }

    /// The first round key; the rest follow it, sixteen bytes apart.
    ///
    /// Some loops load fifteen of them whatever the key size, so
    /// this points at the whole array rather than at the valid part
    /// of it.
    pub(crate) fn keys(&self) -> *const u32 {
        self.keys.as_ptr()
    }

    /// Rounds, so `rounds + 1` round keys are the live ones.
    pub(crate) fn rounds(&self) -> usize {
        self.rounds
    }
}

/// How to reach the round keys of the cipher a mode was built over.
pub(crate) type Keys<C> = for<'a> fn(&'a C) -> Option<Schedule<'a>>;

/// As [`Keys`], with the direction asked for, for a mode whose
/// engine has the shape of the other architectures', where the
/// inverse cipher has a schedule of its own. Here the answer is the
/// same either way.
pub(crate) type KeysEitherWay<C> =
    for<'a> fn(&'a C, bool) -> Option<Schedule<'a>>;

/// Every cipher here whose expanded key these instructions can read.
///
/// The dispatching widths and the generic type over them come first,
/// because that is what a caller normally names; the implementations
/// beneath them are here too, for a caller that named one directly.
/// The portable ciphers are not, because their schedules are nothing
/// these instructions could load.
///
/// One list, because a mode that missed an entry would quietly take
/// its portable path for a cipher it could have run its own loop over,
/// and nothing would fail.
macro_rules! keyed {
    ($mac:ident) => {
        $mac!(Aes128, Aes192, Aes256, Aes<16>, Aes<24>, Aes<32>,);
    };
}

/// Answers [`keys`] for one group of types.
macro_rules! forwards {
    ($($ty:ty),* $(,)?) => {
        $(
            if is::<$ty, C>() {
                return Some(|cipher| {
                    let any = cipher as &dyn Any;
                    any.downcast_ref::<$ty>().and_then(Keyed::schedule)
                });
            }
        )*
    };
}

/// Answers [`keys_either_way`] for one group of types.
macro_rules! either_way {
    ($($ty:ty),* $(,)?) => {
        $(
            if is::<$ty, C>() {
                return Some(|cipher, _backwards| {
                    let any = cipher as &dyn Any;
                    any.downcast_ref::<$ty>().and_then(Keyed::schedule)
                });
            }
        )*
    };
}

/// How to reach `C`'s round keys, or `None` if `C` is not a cipher
/// whose keys these instructions could read.
///
/// Asked once, when a mode is built. `C` is a type parameter, so every
/// comparison is a constant and all but one folds away.
pub(crate) fn keys<C: BlockCipher>() -> Option<Keys<C>> {
    keyed!(forwards);
    None
}

/// As [`keys`], for a mode with a loop over decryption as well.
pub(crate) fn keys_either_way<C: BlockCipher>() -> Option<KeysEitherWay<C>> {
    keyed!(either_way);
    None
}

#[cfg(test)]
mod tests {
    use crate::arch::riscv64::{
        EXT_ZKND, EXT_ZKNE, EXT_ZVBB, EXT_ZVKB, IMA_V, detected_from, profile,
    };
    use crate::cipher::aes::{KERNELS, Kernel};
    use crate::features::{Features, needs, needs_of};

    /// What the AES list says each kernel needs.
    fn zkn() -> Features {
        needs_of(KERNELS, Kernel::Zkn)
    }
    fn zvkned() -> Features {
        needs_of(KERNELS, Kernel::Zvkned)
    }
    /// The vector byte reverse the counter loop adds.
    const VREV8: Features = needs!(riscv64: V, Zvkb);

    /// What each kind of real processor is offered. A bit set is all
    /// the probes look at, so these are the answers themselves rather
    /// than a sample of them.
    #[test]
    fn the_scalar_cipher_needs_both_halves_of_zkn() {
        let has = |ext| zkn().is_subset(detected_from(ext, 0));
        assert!(has(profile::ZKN));
        // A profile with the vector set and no scalar one, which is
        // every vector profile: Zvkn does not imply Zkn.
        assert!(!has(profile::ZVKNG));
        // Encryption without decryption is not enough, and the crate
        // uses the pair for one cipher object.
        assert!(!has(EXT_ZKNE));
        assert!(!has(EXT_ZKND));
    }

    #[test]
    fn the_vector_cipher_needs_registers_wide_enough() {
        let has = |ext, bytes| zvkned().is_subset(detected_from(ext, bytes));
        assert!(has(profile::ZVKN, 16));
        assert!(has(profile::ZVKN, 64));
        // A 64-bit vector register cannot hold a block.
        assert!(!has(profile::ZVKN, 8));
        // Zkn's vector unit is not a vector AES.
        assert!(!has(profile::RVA23, 16));
        assert!(!has(profile::ZKN, 0));
    }

    /// The counter loop's byte reverse is in Zvbb and in Zvkb, and a
    /// processor with the vector cryptography set has the second
    /// without necessarily having the first.
    #[test]
    fn the_byte_reverse_comes_from_either_extension() {
        let has = |ext| VREV8.is_subset(detected_from(ext, 16));
        assert!(has(profile::ZVKN));
        assert!(has(profile::RVA23));
        assert!(has(IMA_V | EXT_ZVBB));
        assert!(has(IMA_V | EXT_ZVKB));
        // Neither half on its own.
        assert!(!has(IMA_V));
        assert!(!has(EXT_ZVKB));
    }
}

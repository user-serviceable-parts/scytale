//! The names the mode kernels go by.
//!
//! A mode is written more than once: for the instructions a processor
//! offers, and for a processor that offers none. Which one ran is not
//! an internal detail -- it is the first thing a vector suite has
//! to say, and it decides whether a processor can run the code at
//! all. So the kernels are named for their instructions, and the
//! names are kept here rather than invented separately by each mode.
//!
//! Each mode lists its kernels as rows of `(Kernel, Features)`, best
//! first, and a new value takes the first row whose needs the set in
//! force meets, through [`features::select`](crate::features::select).
//! The list is the one place a kernel is named: the tests and the
//! vector suites walk it rather than keep lists of their own, and
//! what a caller outside the crate sees is the needs alone, through
//! [`Dispatcher`](crate::features::Dispatcher).
//!
//! Only the names a mode or an AEAD can be written against are here.
//! A primitive whose kernels turn on some other instruction -- GHASH
//! on RISC-V, which has three ways to multiply -- names those itself,
//! since they are its own and no other suite shares them.

/// Which kernel of a mode is meant.
///
/// The hardware names exist only on the architecture that has them,
/// so naming one that cannot be built is a compile error rather than
/// a run-time nothing. Every architecture has [`Portable`].
///
/// [`Portable`]: Kernel::Portable
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kernel {
    /// AES-NI, with PCLMULQDQ where a hash runs beside the cipher.
    #[cfg(target_arch = "x86_64")]
    Aesni,
    /// VAES, two blocks to a register, with VPCLMULQDQ likewise.
    #[cfg(target_arch = "x86_64")]
    Vaes,
    /// AES-NI in the encoding older than AVX, for a processor with
    /// the one and not the other. A chain kept in memory between the
    /// cipher's calls costs most of a block again, and a counter or
    /// a tweak made apart from the cipher's bulk call a second pass.
    #[cfg(target_arch = "x86_64")]
    Sse,
    /// The ARMv8 cryptographic extension.
    #[cfg(target_arch = "aarch64")]
    Armv8,
    /// RISC-V vector AES, Zvkned, with whatever vector hash the mode
    /// needs beside it.
    #[cfg(target_arch = "riscv64")]
    Zvkned,
    /// The construction over the cipher's own calls, which every
    /// processor can run whatever cipher it was given.
    Portable,
}

crate::features::kernels! {
    enum Kernel;

    /// CBC's kernels, best first. The AES-NI loops are VEX-encoded,
    /// so they need AVX beside the cipher's own AES and SSSE3; VAES
    /// adds AVX2 for its 256-bit registers. Without AVX the chains
    /// are written in the older encoding.
    pub(crate) const CBC for cbc
        tested by crate::cipher::mode::cbc::tests::kernel = [
        #[cfg(target_arch = "x86_64")]
        Vaes => (x86_64: Aes, Ssse3, Avx, Avx2, Vaes),
        #[cfg(target_arch = "x86_64")]
        Aesni => (x86_64: Aes, Ssse3, Avx),
        #[cfg(target_arch = "x86_64")]
        Sse => (x86_64: Aes, Ssse3),
        #[cfg(target_arch = "aarch64")]
        Armv8 => (aarch64: Aes),
        #[cfg(target_arch = "riscv64")]
        Zvkned => (riscv64: V, Zvkned),
        Portable => (),
    ];

    /// CFB128's kernels, best first. The x86-64 loops are
    /// VEX-encoded, as CBC's are, with the chain in the older
    /// encoding likewise.
    pub(crate) const CFB128 for cfb128
        tested by crate::cipher::mode::cfb128::tests::kernel = [
        #[cfg(target_arch = "x86_64")]
        Vaes => (x86_64: Aes, Ssse3, Avx, Avx2, Vaes),
        #[cfg(target_arch = "x86_64")]
        Aesni => (x86_64: Aes, Ssse3, Avx),
        #[cfg(target_arch = "x86_64")]
        Sse => (x86_64: Aes, Ssse3),
        #[cfg(target_arch = "aarch64")]
        Armv8 => (aarch64: Aes),
        Portable => (),
    ];

    /// CFB8's kernels, which are its encryption: decryption does not
    /// chain and goes through the cipher's own. The loop is
    /// VEX-encoded, as CBC's are, and written again in the older
    /// encoding; only x86-64 has it so far.
    pub(crate) const CFB8 for cfb8
        tested by crate::cipher::mode::cfb8::tests::kernel = [
        #[cfg(target_arch = "x86_64")]
        Aesni => (x86_64: Aes, Ssse3, Avx),
        #[cfg(target_arch = "x86_64")]
        Sse => (x86_64: Aes, Ssse3),
        Portable => (),
    ];

    /// CFB1's kernels, likewise.
    pub(crate) const CFB1 for cfb1
        tested by crate::cipher::mode::cfb1::tests::kernel = [
        #[cfg(target_arch = "x86_64")]
        Aesni => (x86_64: Aes, Ssse3, Avx),
        #[cfg(target_arch = "x86_64")]
        Sse => (x86_64: Aes, Ssse3),
        Portable => (),
    ];

    /// OFB's kernels. The x86-64 loop is VEX-encoded, as CBC's are,
    /// and written again in the older encoding. It chains, so there
    /// is no wider form.
    pub(crate) const OFB for ofb
        tested by crate::cipher::mode::ofb::tests::kernel = [
        #[cfg(target_arch = "x86_64")]
        Aesni => (x86_64: Aes, Ssse3, Avx),
        #[cfg(target_arch = "x86_64")]
        Sse => (x86_64: Aes, Ssse3),
        #[cfg(target_arch = "aarch64")]
        Armv8 => (aarch64: Aes),
        Portable => (),
    ];

    /// The kernels of the wrapping function KW and KWP share. The
    /// x86-64 loop is VEX-encoded, as CBC's are, and written again
    /// in the older encoding. It chains, so there is no wider form.
    pub(crate) const KW for kw
        tested by crate::cipher::mode::kw::tests::kernel = [
        #[cfg(target_arch = "x86_64")]
        Aesni => (x86_64: Aes, Ssse3, Avx),
        #[cfg(target_arch = "x86_64")]
        Sse => (x86_64: Aes, Ssse3),
        #[cfg(target_arch = "aarch64")]
        Armv8 => (aarch64: Aes),
        Portable => (),
    ];

    /// CTR's kernels, best first: CBC's, and on RISC-V the vector
    /// loop, which reverses the counters with `vrev8` from Zvkb.
    pub(crate) const CTR for ctr
        tested by crate::cipher::mode::ctr::tests::kernel = [
        #[cfg(target_arch = "x86_64")]
        Vaes => (x86_64: Aes, Ssse3, Avx, Avx2, Vaes),
        #[cfg(target_arch = "x86_64")]
        Aesni => (x86_64: Aes, Ssse3, Avx),
        #[cfg(target_arch = "x86_64")]
        Sse => (x86_64: Aes, Ssse3),
        #[cfg(target_arch = "aarch64")]
        Armv8 => (aarch64: Aes),
        #[cfg(target_arch = "riscv64")]
        Zvkned => (riscv64: V, Zvkned, Zvkb),
        Portable => (),
    ];

    /// GCM's kernels, best first: the counter loop and the hash
    /// together. AES-NI's VEX-encoded loop (AVX) with PCLMULQDQ; VAES
    /// with VPCLMULQDQ on 256-bit registers (AVX2) beside it. On RISC-V
    /// the vector cipher, Zvkb's byte reverse for the counters and
    /// Zvkg for the hash.
    pub(crate) const GCM for gcm
        tested by crate::aead::gcm::tests::kernel = [
        #[cfg(target_arch = "x86_64")]
        Vaes => (x86_64: Aes, Ssse3, Pclmulqdq, Avx, Avx2, Vaes, Vpclmulqdq),
        #[cfg(target_arch = "x86_64")]
        Aesni => (x86_64: Aes, Ssse3, Pclmulqdq, Avx),
        #[cfg(target_arch = "aarch64")]
        Armv8 => (aarch64: Aes, Pmull),
        #[cfg(target_arch = "riscv64")]
        Zvkned => (riscv64: V, Zvkned, Zvkb, Zvkg),
        Portable => (),
    ];

    /// XTS's kernels, best first, as CBC's, but that the wider loop
    /// makes its tweaks in the registers too, with a carry-less
    /// multiply at both widths.
    pub(crate) const XTS for xts
        tested by crate::cipher::mode::xts::tests::kernel = [
        #[cfg(target_arch = "x86_64")]
        Vaes => (
            x86_64: Aes, Ssse3, Pclmulqdq, Avx, Avx2, Vaes, Vpclmulqdq
        ),
        #[cfg(target_arch = "x86_64")]
        Aesni => (x86_64: Aes, Ssse3, Avx),
        #[cfg(target_arch = "x86_64")]
        Sse => (x86_64: Aes, Ssse3),
        #[cfg(target_arch = "aarch64")]
        Armv8 => (aarch64: Aes),
        #[cfg(target_arch = "riscv64")]
        Zvkned => (riscv64: V, Zvkned),
        Portable => (),
    ];
}

/// The rows of a mode's list that a cipher can run with: all of them
/// where the instructions can read its key schedule, and the last
/// alone, the portable construction over the cipher's own calls,
/// where they cannot.
///
/// Generic over the row so that a kernel list and its profiles are
/// cut the same way.
pub(crate) fn rows_for<T>(rows: &'static [T], readable: bool) -> &'static [T] {
    if readable {
        rows
    } else {
        &rows[rows.len() - 1..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Context;
    use crate::Key;
    use crate::aead::{Ccm, Gcm, GcmSiv, ccm, gcm, gcm_siv, ghash};
    use crate::cipher::aes::Aes128;
    use crate::cipher::mode::{
        Cbc, Cfb1, Cfb8, Cfb128, Ctr, Kw, Kwp, Ofb, Xts, cbc, cfb1, cfb8,
        cfb128, ctr, kw, ofb, xts,
    };
    use crate::features::{self, Features};

    /// Every mode dispatches as the primitives do: the list ends in
    /// the portable kernel, each row can be chosen, the profiles are
    /// the rows' needs, and a new value takes the first row the set
    /// in force meets. Over AES, whose schedule the instructions can
    /// read, so every row is in play.
    #[test]
    fn every_mode_picks_the_first_kernel_whose_needs_are_met() {
        {
            let key = Key::from([0u8; 16]);
            let tweak = Key::from([1u8; 16]);
            let cbc = Cbc::<Aes128>::new(Context::default(), &key);
            features::dispatches(
                cbc::KERNELS,
                Cbc::<Aes128>::profiles(),
                cbc.kernel(),
            );
            let cfb = Cfb128::<Aes128>::new(Context::default(), &key);
            features::dispatches(
                cfb128::KERNELS,
                Cfb128::<Aes128>::profiles(),
                cfb.kernel(),
            );
            let cfb = Cfb8::<Aes128>::new(Context::default(), &key);
            features::dispatches(
                cfb8::KERNELS,
                Cfb8::<Aes128>::profiles(),
                cfb.kernel(),
            );
            let cfb = Cfb1::<Aes128>::new(Context::default(), &key);
            features::dispatches(
                cfb1::KERNELS,
                Cfb1::<Aes128>::profiles(),
                cfb.kernel(),
            );
            let ofb = Ofb::<Aes128>::new(Context::default(), &key);
            features::dispatches(
                ofb::KERNELS,
                Ofb::<Aes128>::profiles(),
                ofb.kernel(),
            );
            let wrap = Kw::<Aes128>::new(Context::default(), &key);
            features::dispatches(
                kw::KERNELS,
                Kw::<Aes128>::profiles(),
                wrap.kernel(),
            );
            let padded = Kwp::<Aes128>::new(Context::default(), &key);
            features::dispatches(
                kw::KERNELS,
                Kwp::<Aes128>::profiles(),
                padded.kernel(),
            );
            let ctr = Ctr::<Aes128>::new(Context::default(), &key);
            features::dispatches(
                ctr::KERNELS,
                Ctr::<Aes128>::profiles(),
                ctr.kernel(),
            );
            let xts = Xts::<Aes128>::try_new(Context::default(), &key, &tweak)
                .expect("distinct");
            features::dispatches(
                xts::KERNELS,
                Xts::<Aes128>::profiles(),
                xts.kernel(),
            );
            // The GCM modes choose their multiply apart, so their
            // profiles are the cipher rows joined with GHASH's.
            let gcm = Gcm::<Aes128>::new(Context::default(), &key);
            features::dispatches_combined(
                gcm::KERNELS,
                &ghash::PROFILES,
                Gcm::<Aes128>::profiles(),
                gcm.kernel(),
            );
            let siv = GcmSiv::<Aes128>::new(Context::default(), &key);
            features::dispatches_combined(
                gcm_siv::KERNELS,
                &ghash::PROFILES,
                GcmSiv::<Aes128>::profiles(),
                siv.kernel(),
            );
            let ccm = Ccm::<Aes128>::new(Context::default(), &key);
            features::dispatches(
                ccm::KERNELS,
                Ccm::<Aes128>::profiles(),
                ccm.kernel(),
            );
        };
    }

    /// Each list names a kernel once: one that named it twice would
    /// measure and validate it twice over.
    #[test]
    fn every_list_names_each_kernel_once() {
        for list in [
            cbc::KERNELS,
            cfb128::KERNELS,
            cfb8::KERNELS,
            cfb1::KERNELS,
            ofb::KERNELS,
            kw::KERNELS,
            ctr::KERNELS,
            xts::KERNELS,
            gcm::KERNELS,
            gcm_siv::KERNELS,
            ccm::KERNELS,
        ] {
            assert_eq!(list.last(), Some(&(Kernel::Portable, Features::new())));
            for (i, (one, _)) in list.iter().enumerate() {
                assert!(
                    !list[i + 1..].iter().any(|(other, _)| other == one),
                    "{one:?} twice"
                );
            }
        }
    }

    #[test]
    fn a_cipher_the_instructions_cannot_read_gets_the_portable_row() {
        const PORTABLE: &[(Kernel, Features)] =
            &[(Kernel::Portable, Features::new())];
        assert_eq!(rows_for(PORTABLE, true), PORTABLE);
        assert_eq!(rows_for(PORTABLE, false), PORTABLE);
        let ctr = crate::cipher::mode::ctr::KERNELS;
        assert_eq!(rows_for(ctr, true), ctr);
        assert_eq!(rows_for(ctr, false), PORTABLE);
    }
}

//! CFB with 8-bit segments written out for processors with the AES
//! instructions.
//!
//! Everything the loop needs it owns: the round keys come in as a
//! pointer and nothing else is taken from elsewhere. The cipher only
//! ever runs forwards, so only the encryption keys are read.
//!
//! # What the loop saves
//!
//! Encryption chains a whole block of cipher through every byte, so
//! there is nothing to interleave and no wider form. What the loop
//! saves over the construction on the cipher's own calls is
//! everything between the blocks: the call, and the register's trips
//! through memory. Decryption does not chain and needs no loop of its
//! own: the mode lays its registers out and the cipher takes them
//! together.
//!
//! # Availability
//!
//! [`Engine::of`] hands back nothing where the processor lacks
//! the instructions or the cipher is not one of ours, and the mode
//! then uses the construction over the cipher's own calls.

#![allow(unsafe_code)]

use crate::cipher::BlockCipher;
use crate::cipher::aes::x86_64::Keys;
pub(super) use crate::cipher::aes::x86_64::keys;
use crate::kernel::Kernel;

/// The block the loop works in.
const BLOCK: usize = 16;

/// The encryption loop, and how to reach the key it runs under.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
    /// Whether the processor has AVX, and so which encoding runs.
    vex: bool,
}

/// By hand rather than derived: nothing here is a cipher, only a
/// pointer to the way to reach one's round keys, so this clones
/// whatever `C` is.
impl<C> Clone for Engine<C> {
    fn clone(&self) -> Self {
        Engine {
            keys: self.keys,
            vex: self.vex,
        }
    }
}

impl<C: BlockCipher> Engine<C> {
    /// Which kernel this engine runs.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        if self.vex { Kernel::Aesni } else { Kernel::Sse }
    }

    /// The engine `kernel` names, or `None` where it is not this
    /// file's or `C` is not a cipher it is written for. That the
    /// processor has the instructions is settled by whoever chose the
    /// kernel, from its row in the mode's list.
    pub(crate) fn of(kernel: Kernel) -> Option<Self> {
        let vex = match kernel {
            Kernel::Aesni => true,
            Kernel::Sse => false,
            _ => return None,
        };
        Some(Engine {
            keys: keys::<C>()?,
            vex,
        })
    }

    /// Encrypts `data` in place, feeding back through `register` and
    /// leaving it ready for the byte after.
    pub(crate) fn encrypt(
        &self,
        cipher: &C,
        register: &mut [u8; BLOCK],
        data: &mut [u8],
    ) {
        let Some(schedule) = (self.keys)(cipher) else {
            // The engine is built for one cipher type, and only
            // where the probe found these instructions, so that
            // cipher's own backend is this one and the lookup
            // cannot miss. Returning quietly would leave `data`
            // exactly as it came in: plaintext, with nothing said.
            unreachable!("the cipher changed under the mode");
        };
        if data.is_empty() {
            return;
        }
        // SAFETY: the instructions were confirmed when the mode was
        // built, the schedule holds `rounds + 1` round keys, and
        // `data` is at least one byte.
        let chain = if self.vex { chain } else { chain_sse };
        unsafe {
            chain(
                schedule.keys(),
                schedule.rounds(),
                register.as_mut_ptr(),
                data.as_mut_ptr(),
                data.len(),
            );
        }
    }
}

/// Encrypts the register once for each byte, combines the first byte
/// of the result with the data, and shifts that into the register.
///
/// The chain waits on every round of the block before it, so its
/// latency is the whole cost, and all that is on its path beside the
/// rounds is moving the new byte to the register's far end and
/// joining it to the rest. The rest is the old register moved along
/// one byte, with the first round key already on it, made while the
/// rounds run. The data byte is folded into the last round key, so
/// the round ends with the ciphertext byte in place.
///
/// # Safety
/// Requires AES-NI and AVX; `rk` must point at `rounds + 1` round
/// keys, `register` at a block, and `data` at `len` bytes, with
/// `len >= 1`.
unsafe fn chain(
    rk: *const u32,
    rounds: usize,
    register: *mut u8,
    data: *mut u8,
    len: usize,
) {
    unsafe {
        core::arch::asm!(
            "vmovdqu xmm2, [{rk}]",
            "vmovdqu xmm4, [{last}]",
            "vmovdqu xmm1, [{register}]",
            "vpxor xmm0, xmm1, xmm2",
            "3:",
            // The register less its oldest byte, under the first
            // round key: all of the next block but its last byte.
            "vpsrldq xmm1, xmm1, 1",
            "vpxor xmm5, xmm1, xmm2",
            "lea {k}, [{rk} + 16]",
            "2:",
            "vaesenc xmm0, xmm0, [{k}]",
            "add {k}, 16",
            "cmp {k}, {last}",
            "jne 2b",
            "movzx {t:e}, byte ptr [{data}]",
            "vmovd xmm6, {t:e}",
            "vpxor xmm6, xmm6, xmm4",
            "vaesenclast xmm0, xmm0, xmm6",
            "vpextrb byte ptr [{data}], xmm0, 0",
            "vpslldq xmm3, xmm0, 15",
            "vpxor xmm0, xmm3, xmm5",
            "vpor xmm1, xmm1, xmm3",
            "inc {data}",
            "dec {len}",
            "jnz 3b",
            "vmovdqu [{register}], xmm1",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            register = in(reg) register,
            data = inout(reg) data => _,
            len = inout(reg) len => _,
            k = out(reg) _,
            t = out(reg) _,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm3") _,
            out("xmm4") _,
            out("xmm5") _,
            out("xmm6") _,
            options(nostack),
        );
    }
}

/// [`chain`] in the encoding older than AVX. An instruction there
/// overwrites one of its operands and reads memory only where it is
/// aligned, which the round keys are not promised to be, so each
/// comes through a register first, off the chain's path. The
/// ciphertext byte leaves through a general register, the store of
/// one byte from a vector register being newer than this encoding
/// may assume.
///
/// # Safety
/// Requires AES-NI; `rk` must point at `rounds + 1` round keys,
/// `register` at a block, and `data` at `len` bytes, with
/// `len >= 1`.
unsafe fn chain_sse(
    rk: *const u32,
    rounds: usize,
    register: *mut u8,
    data: *mut u8,
    len: usize,
) {
    unsafe {
        core::arch::asm!(
            "movdqu xmm2, [{rk}]",
            "movdqu xmm4, [{last}]",
            "movdqu xmm1, [{register}]",
            "movdqa xmm0, xmm1",
            "pxor xmm0, xmm2",
            "3:",
            "psrldq xmm1, 1",
            "movdqa xmm5, xmm1",
            "pxor xmm5, xmm2",
            "lea {k}, [{rk} + 16]",
            "2:",
            "movdqu xmm8, [{k}]",
            "aesenc xmm0, xmm8",
            "add {k}, 16",
            "cmp {k}, {last}",
            "jne 2b",
            "movzx {t:e}, byte ptr [{data}]",
            "movd xmm6, {t:e}",
            "pxor xmm6, xmm4",
            "aesenclast xmm0, xmm6",
            "movd {t:e}, xmm0",
            "mov byte ptr [{data}], {t:l}",
            "pslldq xmm0, 15",
            "por xmm1, xmm0",
            "pxor xmm0, xmm5",
            "inc {data}",
            "dec {len}",
            "jnz 3b",
            "movdqu [{register}], xmm1",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            register = in(reg) register,
            data = inout(reg) data => _,
            len = inout(reg) len => _,
            k = out(reg) _,
            t = out(reg) _,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm4") _,
            out("xmm5") _,
            out("xmm6") _,
            out("xmm8") _,
            options(nostack),
        );
    }
}

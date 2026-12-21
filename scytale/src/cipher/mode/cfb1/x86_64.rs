//! CFB with 1-bit segments written out for processors with the AES
//! instructions.
//!
//! Everything the loop needs it owns: the round keys come in as a
//! pointer and nothing else is taken from elsewhere. The cipher only
//! ever runs forwards, so only the encryption keys are read.
//!
//! # What the loop saves
//!
//! Encryption chains a whole block of cipher through every bit, so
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

    /// Encrypts the first `bits` bits of `data` in place, feeding
    /// back through `register` and leaving it ready for the bit
    /// after. The caller has checked that `data` holds that many.
    pub(crate) fn encrypt(
        &self,
        cipher: &C,
        register: &mut [u8; BLOCK],
        data: &mut [u8],
        bits: usize,
    ) {
        debug_assert!(bits.div_ceil(8) <= data.len());
        let Some(schedule) = (self.keys)(cipher) else {
            // The engine is built for one cipher type, and only
            // where the probe found these instructions, so that
            // cipher's own backend is this one and the lookup
            // cannot miss. Returning quietly would leave `data`
            // exactly as it came in: plaintext, with nothing said.
            unreachable!("the cipher changed under the mode");
        };
        if bits == 0 {
            return;
        }
        // SAFETY: the instructions were confirmed when the mode was
        // built, the schedule holds `rounds + 1` round keys, and
        // `data` holds `bits` bits, at least one.
        let chain = if self.vex { chain } else { chain_sse };
        unsafe {
            chain(
                schedule.keys(),
                schedule.rounds(),
                register.as_mut_ptr(),
                data.as_mut_ptr(),
                bits,
            );
        }
    }
}

/// Encrypts the register once for each bit, combines the first bit
/// of the result with the data, and shifts that into the register.
///
/// The chain waits on every round of the block before it, so its
/// latency is the whole cost, and all that is on its path beside the
/// rounds is moving the new bit from the register's first bit to its
/// last, which takes three shifts, and joining it to the rest. The
/// rest is the old register moved along one bit, with the first round
/// key already on it, made while the rounds run. The data bit is
/// folded into the last round key, so the round ends with the
/// ciphertext bit in place.
///
/// Bits are numbered from the most significant end of each byte, and
/// the register is one number, most significant byte first, which is
/// the order it lies in memory. So moving it along one bit doubles
/// every byte and brings in the top bit of the byte after.
///
/// # Safety
/// Requires AES-NI and AVX; `rk` must point at `rounds + 1` round
/// keys, `register` at a block, and `data` at `bits` bits, with
/// `bits >= 1`.
unsafe fn chain(
    rk: *const u32,
    rounds: usize,
    register: *mut u8,
    data: *mut u8,
    bits: usize,
) {
    unsafe {
        core::arch::asm!(
            "vmovdqu xmm2, [{rk}]",
            "vmovdqu xmm4, [{last}]",
            "vmovdqu xmm1, [{register}]",
            "vpxor xmm0, xmm1, xmm2",
            // One in every byte, to pick out the bits that cross
            // from each byte to the one before.
            "vpcmpeqb xmm7, xmm7, xmm7",
            "vpabsb xmm7, xmm7",
            "xor {i:e}, {i:e}",
            "3:",
            // The register moved along one bit, then under the
            // first round key: all of the next block but its last
            // bit.
            "vpsrlw xmm5, xmm1, 7",
            "vpand xmm5, xmm5, xmm7",
            "vpsrldq xmm5, xmm5, 1",
            "vpaddb xmm1, xmm1, xmm1",
            "vpor xmm1, xmm1, xmm5",
            "vpxor xmm5, xmm1, xmm2",
            "lea {k}, [{rk} + 16]",
            "2:",
            "vaesenc xmm0, xmm0, [{k}]",
            "add {k}, 16",
            "cmp {k}, {last}",
            "jne 2b",
            // The data bit, moved to the top of its byte, which is
            // where the cipher's first bit is.
            "mov {at}, {i}",
            "shr {at}, 3",
            "mov ecx, {i:e}",
            "and ecx, 7",
            "movzx {t:e}, byte ptr [{data} + {at}]",
            "shl {t:e}, cl",
            "and {t:e}, 0x80",
            "vmovd xmm6, {t:e}",
            "vpxor xmm6, xmm6, xmm4",
            "vaesenclast xmm0, xmm0, xmm6",
            // The ciphertext bit goes back where the data bit was,
            // and nothing else in the byte changes.
            "vmovd {c:e}, xmm0",
            "and {c:e}, 0x80",
            "xor {c:e}, {t:e}",
            "shr {c:e}, cl",
            "xor byte ptr [{data} + {at}], {c:l}",
            "vpslldq xmm3, xmm0, 15",
            "vpsrlq xmm3, xmm3, 63",
            "vpslldq xmm3, xmm3, 7",
            "vpxor xmm0, xmm3, xmm5",
            "vpor xmm1, xmm1, xmm3",
            "inc {i}",
            "cmp {i}, {bits}",
            "jne 3b",
            "vmovdqu [{register}], xmm1",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            register = in(reg) register,
            data = in(reg) data,
            bits = in(reg) bits,
            i = out(reg) _,
            at = out(reg) _,
            k = out(reg) _,
            t = out(reg) _,
            c = out(reg) _,
            out("rcx") _,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm3") _,
            out("xmm4") _,
            out("xmm5") _,
            out("xmm6") _,
            out("xmm7") _,
            options(nostack),
        );
    }
}

/// [`chain`] in the encoding older than AVX. An instruction there
/// overwrites one of its operands and reads memory only where it is
/// aligned, which the round keys are not promised to be, so each
/// comes through a register first, off the chain's path.
///
/// # Safety
/// Requires AES-NI and SSSE3; `rk` must point at `rounds + 1` round
/// keys, `register` at a block, and `data` at `bits` bits, with
/// `bits >= 1`.
unsafe fn chain_sse(
    rk: *const u32,
    rounds: usize,
    register: *mut u8,
    data: *mut u8,
    bits: usize,
) {
    unsafe {
        core::arch::asm!(
            "movdqu xmm2, [{rk}]",
            "movdqu xmm4, [{last}]",
            "movdqu xmm1, [{register}]",
            "movdqa xmm0, xmm1",
            "pxor xmm0, xmm2",
            "pcmpeqb xmm7, xmm7",
            "pabsb xmm7, xmm7",
            "xor {i:e}, {i:e}",
            "3:",
            "movdqa xmm5, xmm1",
            "psrlw xmm5, 7",
            "pand xmm5, xmm7",
            "psrldq xmm5, 1",
            "paddb xmm1, xmm1",
            "por xmm1, xmm5",
            "movdqa xmm5, xmm1",
            "pxor xmm5, xmm2",
            "lea {k}, [{rk} + 16]",
            "2:",
            "movdqu xmm8, [{k}]",
            "aesenc xmm0, xmm8",
            "add {k}, 16",
            "cmp {k}, {last}",
            "jne 2b",
            "mov {at}, {i}",
            "shr {at}, 3",
            "mov ecx, {i:e}",
            "and ecx, 7",
            "movzx {t:e}, byte ptr [{data} + {at}]",
            "shl {t:e}, cl",
            "and {t:e}, 0x80",
            "movd xmm6, {t:e}",
            "pxor xmm6, xmm4",
            "aesenclast xmm0, xmm6",
            "movd {c:e}, xmm0",
            "and {c:e}, 0x80",
            "xor {c:e}, {t:e}",
            "shr {c:e}, cl",
            "xor byte ptr [{data} + {at}], {c:l}",
            "pslldq xmm0, 15",
            "psrlq xmm0, 63",
            "pslldq xmm0, 7",
            "por xmm1, xmm0",
            "pxor xmm0, xmm5",
            "inc {i}",
            "cmp {i}, {bits}",
            "jne 3b",
            "movdqu [{register}], xmm1",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            register = in(reg) register,
            data = in(reg) data,
            bits = in(reg) bits,
            i = out(reg) _,
            at = out(reg) _,
            k = out(reg) _,
            t = out(reg) _,
            c = out(reg) _,
            out("rcx") _,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm4") _,
            out("xmm5") _,
            out("xmm6") _,
            out("xmm7") _,
            out("xmm8") _,
            options(nostack),
        );
    }
}

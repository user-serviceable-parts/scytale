//! Output feedback written out for processors with the AES
//! instructions.
//!
//! Everything the loop needs it owns: the round keys come in as a
//! pointer and nothing else is taken from elsewhere. The cipher only
//! ever runs forwards, so only the encryption keys are read.
//!
//! # What the loop saves
//!
//! The register chains through the cipher, a block at a time, so
//! there is nothing to interleave and no wider form. What the loop
//! saves over the construction on the cipher's own calls is
//! everything between the blocks: the call, the register's trip
//! through memory, and the exclusive or with the first round key,
//! which is folded into the last.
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

/// The feedback loop, and how to reach the key it runs under.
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

    /// Applies the keystream to `data`, a whole number of blocks,
    /// feeding back from `register` and leaving the last keystream
    /// block there.
    pub(crate) fn apply(
        &self,
        cipher: &C,
        register: &mut [u8; BLOCK],
        data: &mut [u8],
    ) {
        debug_assert_eq!(data.len() % BLOCK, 0);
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
        // `data` is a whole number of blocks, at least one.
        let chain = if self.vex { chain } else { chain_sse };
        unsafe {
            chain(
                schedule.keys(),
                schedule.rounds(),
                register.as_mut_ptr(),
                data.as_mut_ptr(),
                data.len() / BLOCK,
            );
        }
    }
}

/// Runs the register through the cipher once for each block and
/// combines each result with its block.
///
/// The chain waits on every round of the block before it, so its
/// latency is the whole cost. AESENCLAST ends by XORing in its round
/// key, and what happens to the chain next is one more XOR, the
/// first round key, which starts the next block. The two are folded
/// into one key, so the register holds the next block already in its
/// first round and nothing but the rounds is on the chain's path. The
/// keystream is that less the first round key, which is taken off
/// together with the data, aside from the chain.
///
/// # Safety
/// Requires AES-NI and AVX; `rk` must point at `rounds + 1` round
/// keys, `register` at a block, and `data` at `blocks` blocks, with
/// `blocks >= 1`.
unsafe fn chain(
    rk: *const u32,
    rounds: usize,
    register: *mut u8,
    data: *mut u8,
    blocks: usize,
) {
    unsafe {
        core::arch::asm!(
            "vmovdqu xmm2, [{rk}]",
            "vpxor xmm4, xmm2, [{last}]",
            "vpxor xmm0, xmm2, [{register}]",
            "3:",
            "lea {k}, [{rk} + 16]",
            "mov {n}, {nr}",
            "2:",
            "vaesenc xmm0, xmm0, [{k}]",
            "add {k}, 16",
            "dec {n}",
            "jnz 2b",
            "vpxor xmm3, xmm2, [{data}]",
            "vaesenclast xmm0, xmm0, xmm4",
            "vpxor xmm3, xmm3, xmm0",
            "vmovdqu [{data}], xmm3",
            "add {data}, 16",
            "dec {blocks}",
            "jnz 3b",
            "vpxor xmm0, xmm0, xmm2",
            "vmovdqu [{register}], xmm0",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            nr = in(reg) rounds - 1,
            register = in(reg) register,
            data = inout(reg) data => _,
            blocks = inout(reg) blocks => _,
            k = out(reg) _,
            n = out(reg) _,
            out("xmm0") _,
            out("xmm2") _,
            out("xmm3") _,
            out("xmm4") _,
            options(nostack),
        );
    }
}

/// [`chain`] in the encoding older than AVX. An instruction there
/// overwrites one of its operands and reads memory only where it is
/// aligned, which the round keys and the data are not promised to
/// be, so each comes through a register first. None of that is on
/// the chain's path.
///
/// # Safety
/// Requires AES-NI; `rk` must point at `rounds + 1` round keys,
/// `register` at a block, and `data` at `blocks` blocks, with
/// `blocks >= 1`.
unsafe fn chain_sse(
    rk: *const u32,
    rounds: usize,
    register: *mut u8,
    data: *mut u8,
    blocks: usize,
) {
    unsafe {
        core::arch::asm!(
            "movdqu xmm2, [{rk}]",
            "movdqu xmm4, [{last}]",
            "pxor xmm4, xmm2",
            "movdqu xmm0, [{register}]",
            "pxor xmm0, xmm2",
            "3:",
            "lea {k}, [{rk} + 16]",
            "mov {n}, {nr}",
            "2:",
            "movdqu xmm1, [{k}]",
            "aesenc xmm0, xmm1",
            "add {k}, 16",
            "dec {n}",
            "jnz 2b",
            "movdqu xmm3, [{data}]",
            "pxor xmm3, xmm2",
            "aesenclast xmm0, xmm4",
            "pxor xmm3, xmm0",
            "movdqu [{data}], xmm3",
            "add {data}, 16",
            "dec {blocks}",
            "jnz 3b",
            "pxor xmm0, xmm2",
            "movdqu [{register}], xmm0",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            nr = in(reg) rounds - 1,
            register = in(reg) register,
            data = inout(reg) data => _,
            blocks = inout(reg) blocks => _,
            k = out(reg) _,
            n = out(reg) _,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm3") _,
            out("xmm4") _,
            options(nostack),
        );
    }
}

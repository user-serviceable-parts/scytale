//! Output feedback written out for the ARMv8 cryptography extension.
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
//! through memory, and the exclusive or with the last round key,
//! which is folded into the first.
//!
//! # Availability
//!
//! [`Engine::of`] hands back nothing where the processor lacks
//! the instructions or the cipher is not one of ours, and the mode
//! then uses the construction over the cipher's own calls.

#![allow(unsafe_code)]

use crate::cipher::BlockCipher;
use crate::cipher::aes::aarch64::Keys;
pub(super) use crate::cipher::aes::aarch64::keys;
use crate::kernel::Kernel;

/// The block the loop works in.
const BLOCK: usize = 16;

/// The feedback loop, and how to reach the key it runs under.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
}

/// By hand rather than derived: nothing here is a cipher, only a
/// pointer to the way to reach one's round keys, so this clones
/// whatever `C` is.
impl<C> Clone for Engine<C> {
    fn clone(&self) -> Self {
        Engine { keys: self.keys }
    }
}

impl<C: BlockCipher> Engine<C> {
    /// Which kernel this engine runs: the one there is.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        Kernel::Armv8
    }

    /// The engine `kernel` names, or `None` where it is not this
    /// file's or `C` is not a cipher it is written for. That the
    /// processor has the instructions is settled by whoever chose the
    /// kernel, from its row in the mode's list.
    pub(crate) fn of(kernel: Kernel) -> Option<Self> {
        match kernel {
            Kernel::Armv8 => Some(Engine { keys: keys::<C>()? }),
            _ => None,
        }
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
/// latency is the whole cost. The last round ends by XORing in its
/// round key, and `aese` begins the next block by XORing in the
/// first. The two are folded into one key, which `aese` takes, so
/// the register is held without the last round key and nothing but
/// the rounds is on the chain's path. The keystream is the register
/// with that key on, put there together with the data, aside from
/// the chain.
///
/// # Safety
/// Requires the AES instructions; `rk` must point at `rounds + 1`
/// round keys with `rounds >= 3`, `register` at a block, and `data`
/// at `blocks` blocks, with `blocks >= 1`.
#[target_feature(enable = "aes")]
unsafe fn chain(
    rk: *const u32,
    rounds: usize,
    register: *mut u8,
    data: *mut u8,
    blocks: usize,
) {
    unsafe {
        core::arch::asm!(
            "ld1 {{v2.16b}}, [{rk}]",
            "ld1 {{v4.16b}}, [{last}]",
            "eor v5.16b, v2.16b, v4.16b",
            "ld1 {{v0.16b}}, [{register}]",
            "eor v0.16b, v0.16b, v4.16b",
            "3:",
            "aese v0.16b, v5.16b",
            "aesmc v0.16b, v0.16b",
            "add {k}, {rk}, #16",
            "mov {n}, {nr}",
            "2:",
            "ld1 {{v1.16b}}, [{k}], #16",
            "aese v0.16b, v1.16b",
            "aesmc v0.16b, v0.16b",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "ld1 {{v1.16b}}, [{k}]",
            "aese v0.16b, v1.16b",
            "ld1 {{v1.16b}}, [{data}]",
            "eor v3.16b, v0.16b, v4.16b",
            "eor v1.16b, v1.16b, v3.16b",
            "st1 {{v1.16b}}, [{data}], #16",
            "subs {blocks}, {blocks}, #1",
            "b.ne 3b",
            "eor v0.16b, v0.16b, v4.16b",
            "st1 {{v0.16b}}, [{register}]",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            nr = in(reg) rounds - 2,
            register = in(reg) register,
            data = inout(reg) data => _,
            blocks = inout(reg) blocks => _,
            k = out(reg) _,
            n = out(reg) _,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _,
            options(nostack),
        );
    }
}

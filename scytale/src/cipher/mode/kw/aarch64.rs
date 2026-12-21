//! Key wrapping written out for the ARMv8 cryptography extension.
//!
//! Everything the loop needs it owns: the round keys come in as a
//! pointer and nothing else is taken from elsewhere. Wrapping runs
//! the cipher one way and unwrapping the other, and the standard
//! lets a wrapping be built on either, so both schedules are read.
//!
//! # What the loop saves
//!
//! Every step waits on the one before, through the check value, so
//! there is nothing to interleave and no wider form. What the loop
//! saves over the construction on the cipher's own calls is
//! everything between the blocks: the call, and the trip through
//! memory, where the check value and a semiblock were stored as two
//! halves and loaded back as one block.
//!
//! # Availability
//!
//! [`Engine::of`] hands back nothing where the processor lacks
//! the instructions or the cipher is not one of ours, and the mode
//! then uses the construction over the cipher's own calls.

#![allow(unsafe_code)]

use crate::cipher::BlockCipher;
use crate::cipher::aes::aarch64::KeysEitherWay as Keys;
pub(super) use crate::cipher::aes::aarch64::keys_either_way;
use crate::kernel::Kernel;

/// Half a block, the unit the passes step in.
const SEMIBLOCK: usize = 8;

/// How many times the wrapping function passes over the message.
const PASSES: usize = 6;

/// The wrapping loop, and how to reach the keys it runs under.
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

/// Where one run of steps starts and how it moves on.
struct Walk {
    /// The semiblock the first step takes.
    first: *mut u8,
    /// How far each step moves, as a wrapping offset.
    stride: usize,
    /// Where a pass has run off the end of the message.
    limit: *mut u8,
    /// Where the next pass starts.
    restart: *mut u8,
    /// The counter folded into the first step's result.
    count: u64,
    /// What the counter moves by, as a wrapping offset.
    delta: u64,
    /// How many steps there are.
    steps: usize,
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
            Kernel::Armv8 => Some(Engine {
                keys: keys_either_way::<C>()?,
            }),
            _ => None,
        }
    }

    /// The wrapping function over the semiblocks in `body`, carrying
    /// the check value in `a`. `forward` says which direction of the
    /// cipher the wrapping is built on.
    pub(crate) fn wrap(
        &self,
        cipher: &C,
        forward: bool,
        a: &mut [u8; SEMIBLOCK],
        body: &mut [u8],
    ) {
        debug_assert_eq!(body.len() % SEMIBLOCK, 0);
        if body.is_empty() {
            return;
        }
        let first = body.as_mut_ptr();
        let walk = Walk {
            first,
            stride: SEMIBLOCK,
            limit: first.wrapping_add(body.len()),
            restart: first,
            count: 1,
            delta: 1,
            steps: PASSES * (body.len() / SEMIBLOCK),
        };
        self.run(cipher, !forward, a, &walk);
    }

    /// The inverse of [`wrap`](Self::wrap): the same steps, backwards,
    /// under the cipher's other direction.
    pub(crate) fn unwrap(
        &self,
        cipher: &C,
        forward: bool,
        a: &mut [u8; SEMIBLOCK],
        body: &mut [u8],
    ) {
        debug_assert_eq!(body.len() % SEMIBLOCK, 0);
        if body.is_empty() {
            return;
        }
        let steps = PASSES * (body.len() / SEMIBLOCK);
        // Unwrapping takes each counter off before the cipher, not
        // after it. The loop folds a counter into each step's result,
        // which is the next step's input, so the first is taken off
        // here and the loop runs one behind, ending on zero.
        for (byte, count) in a.iter_mut().zip((steps as u64).to_be_bytes()) {
            *byte ^= count;
        }
        let last = body.as_mut_ptr().wrapping_add(body.len() - SEMIBLOCK);
        let walk = Walk {
            first: last,
            stride: SEMIBLOCK.wrapping_neg(),
            limit: body.as_mut_ptr().wrapping_sub(SEMIBLOCK),
            restart: last,
            count: steps as u64 - 1,
            delta: 1u64.wrapping_neg(),
            steps,
        };
        self.run(cipher, forward, a, &walk);
    }

    /// Runs `walk` under the cipher's inverse where `backwards`, and
    /// its forward direction otherwise.
    fn run(
        &self,
        cipher: &C,
        backwards: bool,
        a: &mut [u8; SEMIBLOCK],
        walk: &Walk,
    ) {
        let Some(schedule) = (self.keys)(cipher, backwards) else {
            // The engine is built for one cipher type, and only
            // where the probe found these instructions, so that
            // cipher's own backend is this one and the lookup
            // cannot miss. Returning quietly would leave the message
            // exactly as it came in: unwrapped, with nothing said.
            unreachable!("the cipher changed under the mode");
        };
        // SAFETY: the instructions were confirmed when the mode was
        // built, the schedule holds `rounds + 1` round keys, and the
        // walk stays on the semiblocks of one slice: it starts on
        // one, and restarts on one whenever a stride takes it to the
        // limit, which is one stride past the end it is heading for.
        unsafe {
            if backwards {
                inverse(schedule.keys(), schedule.rounds(), a, walk);
            } else {
                forwards(schedule.keys(), schedule.rounds(), a, walk);
            }
        }
    }
}

/// The steps of a wrapping, under one direction of the cipher.
///
/// A step puts the check value and a semiblock through the cipher as
/// one block. The low half of the result, with the step's counter
/// folded in, is the next check value; the high half is the
/// semiblock's new value. The check value is the chain: each step
/// waits on every round of the one before, so its latency is the
/// whole cost.
///
/// The block lives in a register throughout. The last round ends by
/// XORing in its round key, and what the chain needs next is two
/// more XORs, the counter and the first round key. The instruction
/// that begins a block takes its round key as an operand, so all
/// three are folded into the key it is given, made afresh for each
/// step aside from the chain. The register is held without any of
/// them, and only the next semiblock, loaded into its high half, is
/// on the chain's path beside the rounds.
///
/// The counter goes into the low half big-endian, and its high half
/// is zero, so the high half of each step's key is the first round
/// key's own, and the semiblock that is stored needs only the last
/// round key put on.
macro_rules! steps {
    ($name:ident, $round:literal, $mix:literal) => {
        /// One direction of the cipher; see [`steps`].
        ///
        /// # Safety
        /// Requires the AES instructions; `rk` must point at
        /// `rounds + 1` round keys for this direction with
        /// `rounds >= 3`, and `walk` must stay on semiblocks that
        /// may be read and written, with at least one step.
        #[target_feature(enable = "aes")]
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            a: &mut [u8; SEMIBLOCK],
            walk: &Walk,
        ) {
            unsafe {
                core::arch::asm!(
                    "ld1 {{v2.16b}}, [{rk}]",
                    "ld1 {{v4.16b}}, [{last}]",
                    // What every step's key is made from: the first
                    // and last round keys together in the low half,
                    // where the counter goes, and the first alone
                    // in the high.
                    "eor v5.16b, v2.16b, v4.16b",
                    "mov v5.d[1], v2.d[1]",
                    "mov v7.16b, v2.16b",
                    "ldr d0, [{a}]",
                    "ld1 {{v0.d}}[1], [{p}]",
                    "3:",
                    concat!($round, " v0.16b, v7.16b"),
                    concat!($mix, " v0.16b, v0.16b"),
                    "add {k}, {rk}, #16",
                    "mov {n}, {nr}",
                    "2:",
                    "ld1 {{v1.16b}}, [{k}], #16",
                    concat!($round, " v0.16b, v1.16b"),
                    concat!($mix, " v0.16b, v0.16b"),
                    "subs {n}, {n}, #1",
                    "b.ne 2b",
                    "ld1 {{v1.16b}}, [{k}]",
                    concat!($round, " v0.16b, v1.16b"),
                    "rev {t}, {count}",
                    "fmov d6, {t}",
                    "eor v7.16b, v5.16b, v6.16b",
                    "eor v3.16b, v0.16b, v4.16b",
                    "st1 {{v3.d}}[1], [{p}]",
                    "add {p}, {p}, {stride}",
                    "cmp {p}, {limit}",
                    "csel {p}, {restart}, {p}, eq",
                    "ld1 {{v0.d}}[1], [{p}]",
                    "add {count}, {count}, {delta}",
                    "subs {steps}, {steps}, #1",
                    "b.ne 3b",
                    // The check value, with what the next step's key
                    // would have put on it less the first round key.
                    "eor v0.16b, v0.16b, v7.16b",
                    "eor v0.16b, v0.16b, v2.16b",
                    "str d0, [{a}]",
                    rk = in(reg) rk,
                    last = in(reg) rk.add(4 * rounds),
                    nr = in(reg) rounds - 2,
                    a = in(reg) a.as_mut_ptr(),
                    p = inout(reg) walk.first => _,
                    stride = in(reg) walk.stride,
                    limit = in(reg) walk.limit,
                    restart = in(reg) walk.restart,
                    count = inout(reg) walk.count => _,
                    delta = in(reg) walk.delta,
                    steps = inout(reg) walk.steps => _,
                    k = out(reg) _,
                    n = out(reg) _,
                    t = out(reg) _,
                    out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                    out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                    options(nostack),
                );
            }
        }
    };
}

steps!(forwards, "aese", "aesmc");
steps!(inverse, "aesd", "aesimc");

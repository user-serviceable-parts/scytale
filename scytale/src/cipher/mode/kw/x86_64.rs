//! Key wrapping written out for processors with the AES
//! instructions.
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
//! everything between the blocks: the call, and above all the trip
//! through memory, where the check value and a semiblock were stored
//! as two halves and loaded back as one block, which a processor
//! cannot forward and has to wait out.
//!
//! # Availability
//!
//! [`Engine::of`] hands back nothing where the processor lacks
//! the instructions or the cipher is not one of ours, and the mode
//! then uses the construction over the cipher's own calls.

#![allow(unsafe_code)]

use crate::cipher::BlockCipher;
use crate::cipher::aes::x86_64::KeysEitherWay as Keys;
pub(super) use crate::cipher::aes::x86_64::keys_either_way;
use crate::kernel::Kernel;

/// Half a block, the unit the passes step in.
const SEMIBLOCK: usize = 8;

/// How many times the wrapping function passes over the message.
const PASSES: usize = 6;

/// The wrapping loop, and how to reach the keys it runs under.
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
            keys: keys_either_way::<C>()?,
            vex,
        })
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
        let steps = match (self.vex, backwards) {
            (true, true) => inverse,
            (true, false) => forwards,
            (false, true) => inverse_sse,
            (false, false) => forwards_sse,
        };
        unsafe { steps(schedule.keys(), schedule.rounds(), a, walk) }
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
/// The block lives in a register throughout, already in its first
/// round: the last round ends by XORing in its round key, and what
/// the chain needs next is two more XORs, the counter and the first
/// round key, so all three are folded into one key. That is made
/// aside from the chain, as is the next semiblock, which arrives with
/// the first round key already on it. Only joining it to the check
/// value is on the chain's path beside the rounds, and it cannot be
/// folded away as the XORs are, since it replaces half the register.
/// On an Arrow Lake P-core that one instruction costs 3.4 cycles a
/// step, whichever instruction it is, because the value leaves the
/// AES units and comes back.
///
/// The counter goes into the low half big-endian, and its high half
/// is zero, so the semiblock that is stored needs only the first
/// round key taken back off.
macro_rules! steps {
    ($name:ident, $round:literal, $last:literal) => {
        /// One direction of the cipher; see [`steps`].
        ///
        /// # Safety
        /// Requires AES-NI and AVX; `rk` must point at `rounds + 1`
        /// round keys for this direction, and `walk` must stay on
        /// semiblocks that may be read and written, with at least
        /// one step.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            a: &mut [u8; SEMIBLOCK],
            walk: &Walk,
        ) {
            unsafe {
                core::arch::asm!(
                    "vmovdqu xmm2, [{rk}]",
                    "vpxor xmm4, xmm2, [{last}]",
                    "vpsrldq xmm5, xmm2, 8",
                    "vmovq xmm0, qword ptr [{a}]",
                    "vpinsrq xmm0, xmm0, qword ptr [{p}], 1",
                    "vpxor xmm0, xmm0, xmm2",
                    "3:",
                    "lea {k}, [{rk} + 16]",
                    "2:",
                    concat!($round, " xmm0, xmm0, [{k}]"),
                    "add {k}, 16",
                    "cmp {k}, {last}",
                    "jne 2b",
                    "mov {t}, {count}",
                    "bswap {t}",
                    "vmovq xmm6, {t}",
                    "vpxor xmm6, xmm6, xmm4",
                    concat!($last, " xmm0, xmm0, xmm6"),
                    "vpxor xmm3, xmm0, xmm2",
                    "vmovhps qword ptr [{p}], xmm3",
                    "add {p}, {stride}",
                    "cmp {p}, {limit}",
                    "cmove {p}, {restart}",
                    "vmovq xmm3, qword ptr [{p}]",
                    "vpxor xmm3, xmm3, xmm5",
                    "vpunpcklqdq xmm0, xmm0, xmm3",
                    "add {count}, {delta}",
                    "dec {steps}",
                    "jnz 3b",
                    "vpxor xmm0, xmm0, xmm2",
                    "vmovq qword ptr [{a}], xmm0",
                    rk = in(reg) rk,
                    last = in(reg) rk.add(4 * rounds),
                    a = in(reg) a.as_mut_ptr(),
                    p = inout(reg) walk.first => _,
                    stride = in(reg) walk.stride,
                    limit = in(reg) walk.limit,
                    restart = in(reg) walk.restart,
                    count = inout(reg) walk.count => _,
                    delta = in(reg) walk.delta,
                    steps = inout(reg) walk.steps => _,
                    k = out(reg) _,
                    t = out(reg) _,
                    out("xmm0") _,
                    out("xmm2") _,
                    out("xmm3") _,
                    out("xmm4") _,
                    out("xmm5") _,
                    out("xmm6") _,
                    options(nostack),
                );
            }
        }
    };
}

steps!(forwards, "vaesenc", "vaesenclast");
steps!(inverse, "vaesdec", "vaesdeclast");

/// [`steps`] in the encoding older than AVX. An instruction there
/// overwrites one of its operands and reads memory only where it is
/// aligned, which the round keys are not promised to be, so each
/// comes through a register first, off the chain's path. The
/// semiblock is joined to the check value by the same instruction.
macro_rules! steps_sse {
    ($name:ident, $round:literal, $last:literal) => {
        /// One direction of the cipher; see [`steps_sse`].
        ///
        /// # Safety
        /// Requires AES-NI; `rk` must point at `rounds + 1` round
        /// keys for this direction, and `walk` must stay on
        /// semiblocks that may be read and written, with at least
        /// one step.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            a: &mut [u8; SEMIBLOCK],
            walk: &Walk,
        ) {
            unsafe {
                core::arch::asm!(
                    "movdqu xmm2, [{rk}]",
                    "movdqu xmm4, [{last}]",
                    "pxor xmm4, xmm2",
                    "movdqa xmm5, xmm2",
                    "psrldq xmm5, 8",
                    "movq xmm0, qword ptr [{a}]",
                    "movq xmm3, qword ptr [{p}]",
                    "punpcklqdq xmm0, xmm3",
                    "pxor xmm0, xmm2",
                    "3:",
                    "lea {k}, [{rk} + 16]",
                    "mov {n}, {nr}",
                    "2:",
                    "movdqu xmm1, [{k}]",
                    concat!($round, " xmm0, xmm1"),
                    "add {k}, 16",
                    "dec {n}",
                    "jnz 2b",
                    "mov {t}, {count}",
                    "bswap {t}",
                    "movq xmm6, {t}",
                    "pxor xmm6, xmm4",
                    concat!($last, " xmm0, xmm6"),
                    "movdqa xmm3, xmm0",
                    "pxor xmm3, xmm2",
                    "movhps qword ptr [{p}], xmm3",
                    "add {p}, {stride}",
                    "cmp {p}, {limit}",
                    "cmove {p}, {restart}",
                    "movq xmm3, qword ptr [{p}]",
                    "pxor xmm3, xmm5",
                    "punpcklqdq xmm0, xmm3",
                    "add {count}, {delta}",
                    "dec {steps}",
                    "jnz 3b",
                    "pxor xmm0, xmm2",
                    "movq qword ptr [{a}], xmm0",
                    rk = in(reg) rk,
                    last = in(reg) rk.add(4 * rounds),
                    nr = in(reg) rounds - 1,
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
    };
}

steps_sse!(forwards_sse, "aesenc", "aesenclast");
steps_sse!(inverse_sse, "aesdec", "aesdeclast");

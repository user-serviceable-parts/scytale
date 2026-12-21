//! XTS written out for processors with the AES instructions.
//!
//! Everything the loops need they own: the round keys come in as a
//! pointer and the first tweak by value, and nothing else is taken
//! from elsewhere.
//!
//! # What the one loop saves
//!
//! Every block is combined with its tweak, put through the cipher,
//! and combined with the same tweak again. Built over the cipher's
//! bulk call that is three passes over the data: one to apply the
//! tweaks, one for the cipher, one to apply them again, each reading
//! and writing every block. Here it is one pass, so a block is read
//! once and written once, which is what plain ECB costs, and the two
//! combinings are a memory operand each.
//!
//! # Where the tweaks come from
//!
//! Each is the one before it multiplied by the field element the
//! standard calls alpha, which is a shift and a conditional exclusive
//! or: six instructions on the integer ports, which the cipher is not
//! using. The narrower bodies work them out there and copy each to a
//! register of its own as it is made; see `body!`.
//!
//! The wider loop makes its own, in the registers, because sixteen
//! made one from the last take longer than the cipher takes over the
//! sixteen blocks they are for; see `wide!`. It leaves the next
//! sixteen made, in a buffer, and the blocks of a call left after it
//! take theirs from there: see `kept!`.
//!
//! # Availability
//!
//! [`Engine::of`] hands back nothing where the processor lacks
//! the instructions or the cipher is not one of ours, and the mode
//! then uses the construction over the cipher's own bulk calls.

#![allow(unsafe_code)]

use crate::cipher::BlockCipher;
use crate::cipher::aes::x86_64::KeysEitherWay as Keys;
pub(super) use crate::cipher::aes::x86_64::keys_either_way;
use crate::kernel::Kernel;
use core::mem::MaybeUninit;

/// The block these loops work in.
const BLOCK: usize = 16;

/// Registers a group keeps in flight.
const REGISTERS: usize = 8;

/// Blocks in a group at the narrower width.
const GROUP: usize = REGISTERS;

/// The same at the wider width, where a register holds two blocks.
const WIDE_GROUP: usize = 2 * REGISTERS;

/// The tweaks for one group, as the loops want to read them: one to a
/// block, in the order the blocks come.
///
/// Never cleared before use. A call fills only the tweaks its blocks
/// need, and clearing two groups' worth first cost a one-block call
/// more than its cipher work did.
///
/// Aligned to the wider register, so that no read or write of a
/// tweak lies across two pages or two cache lines. Left where the
/// stack happened to put it, a buffer that straddled a page cost a
/// call of one wider group twice what the call costs otherwise.
#[repr(align(32))]
struct Tweaks(MaybeUninit<[[u8; BLOCK]; WIDE_GROUP]>);

impl Tweaks {
    fn new() -> Self {
        Tweaks(MaybeUninit::uninit())
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr().cast()
    }
}

/// XTS written out, and how to reach the key it runs under.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
    /// Whether the wider loop can run here as well.
    wide: bool,
    /// Whether the processor has AVX, which every body here but the
    /// ones in the older encoding is written in.
    vex: bool,
}

/// By hand rather than derived: nothing here is a cipher, only a
/// pointer to the way to reach one's round keys, so this clones
/// whatever `C` is.
impl<C> Clone for Engine<C> {
    fn clone(&self) -> Self {
        Engine {
            keys: self.keys,
            wide: self.wide,
            vex: self.vex,
        }
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Engine<C> {
    /// Which kernel this engine runs.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        match (self.vex, self.wide) {
            (false, _) => Kernel::Sse,
            (true, true) => Kernel::Vaes,
            (true, false) => Kernel::Aesni,
        }
    }

    /// The engine `kernel` names, or `None` where it is not one of
    /// this file's or `C` is not a cipher it is written for. That the
    /// processor has the instructions is settled by whoever chose the
    /// kernel, from its row in the mode's list.
    pub(crate) fn of(kernel: Kernel) -> Option<Self> {
        let (vex, wide) = match kernel {
            Kernel::Vaes => (true, true),
            Kernel::Aesni => (true, false),
            Kernel::Sse => (false, false),
            _ => return None,
        };
        Some(Engine {
            keys: keys_either_way::<C>()?,
            wide,
            vex,
        })
    }

    /// Runs `data`, a whole number of blocks, from tweak `t`, and
    /// hands back the tweak after the last block.
    pub(crate) fn bulk(
        &self,
        cipher: &C,
        t: u128,
        data: &mut [u8],
        encrypt: bool,
    ) -> u128 {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let Some(schedule) = (self.keys)(cipher, !encrypt) else {
            // The engine is built for one cipher type, and only
            // where the probe found these instructions, so that
            // cipher's own backend is this one and the lookup
            // cannot miss. Returning quietly would leave `data`
            // exactly as it came in: plaintext, with nothing said.
            unreachable!("the cipher changed under the mode");
        };
        let (rk, rounds) = (schedule.keys(), schedule.rounds());
        let bodies = if encrypt { &ENCRYPT } else { &DECRYPT };
        let narrow = match (self.vex, encrypt) {
            (true, _) => &bodies.narrow,
            (false, true) => &SSE_ENCRYPT,
            (false, false) => &SSE_DECRYPT,
        };

        let mut value = t;
        let blocks = data.len() / BLOCK;
        let base = data.as_mut_ptr();
        // With a group of the wider width in it, the whole call is
        // the wider loop's and what it leaves behind. Otherwise
        // groups of the narrower width, then a body of exactly the
        // blocks left.
        let mut done = 0;
        if self.wide && blocks >= WIDE_GROUP {
            // SAFETY: as for the bodies below: the instructions were
            // confirmed when the mode was built, the wider ones with
            // them, and `data` holds `blocks` blocks.
            value = unsafe { long(bodies, rk, rounds, value, base, blocks) };
            done = blocks;
        }
        while done < blocks {
            let take = (blocks - done).min(GROUP);
            // SAFETY: the instructions were confirmed when the mode
            // was built, the schedule holds `rounds + 1` round keys,
            // and the blocks from `done` are exactly the ones this
            // body handles and lie within `data`.
            value = unsafe {
                narrow[take - 1](rk, rounds, value, base.add(done * BLOCK))
            };
            done += take;
        }
        value
    }
}

/// A call with at least one group of the wider width in it, all of
/// it: `blocks` blocks at `data` from tweak `value`, which comes back
/// as the tweak after the last.
///
/// Apart from [`Engine::bulk`] and not inlined into it, so that a
/// call too short to come here is compiled as it was before there
/// was anywhere else to go.
///
/// # Safety
/// As the bodies of both widths, with `data` at `blocks` blocks and
/// `blocks` at least [`WIDE_GROUP`].
#[inline(never)]
unsafe fn long(
    bodies: &Bodies,
    rk: *const u32,
    rounds: usize,
    value: u128,
    data: *mut u8,
    blocks: usize,
) -> u128 {
    let mut buffer = Tweaks::new();
    let tweaks = buffer.as_mut_ptr();
    let groups = blocks / WIDE_GROUP;
    // SAFETY: the caller's, and the buffer has room for the group of
    // tweaks the loop keeps there.
    unsafe { (bodies.wide)(rk, rounds, value, data, groups, tweaks) };
    // The loop leaves the tweaks of the sixteen blocks after the ones
    // it ran, already made and already where a body reads them. Fewer
    // than sixteen are left, so they are all the rest of the call
    // needs, and the one after the last of those is the one the call
    // leaves behind.
    let mut done = groups * WIDE_GROUP;
    while done < blocks {
        let take = (blocks - done).min(GROUP);
        let at = done % WIDE_GROUP;
        // SAFETY: the caller's; `at + take` is at most the blocks
        // left, under sixteen, so the tweaks read are among the
        // sixteen the loop wrote.
        unsafe {
            bodies.kept[take - 1](
                rk,
                rounds,
                tweaks.add(at * BLOCK),
                data.add(done * BLOCK),
            );
        }
        done += take;
    }
    // SAFETY: the blocks left are under sixteen, so this is one of
    // the sixteen tweaks written.
    let next = unsafe {
        tweaks
            .add(blocks % WIDE_GROUP * BLOCK)
            .cast::<[u8; BLOCK]>()
            .read()
    };
    u128::from_le_bytes(next)
}

/// A body: the round keys, the round count, the first block's tweak,
/// the data. Hands back the tweak after its last block.
type Body = unsafe fn(*const u32, usize, u128, *mut u8) -> u128;

/// A body that is given its tweaks: the round keys, the round count,
/// the tweaks, the data.
type Kept = unsafe fn(*const u32, usize, *const u8, *mut u8);

/// The wider loop: the round keys, the round count, the tweak, the
/// data, how many groups, and room for a group of tweaks, where it
/// leaves the tweaks of the sixteen blocks after the last.
type Run = unsafe fn(*const u32, usize, u128, *mut u8, usize, *mut u8);

/// The bodies for one direction: the wider loop, one for each count
/// of blocks it can leave over, and one for each count up to a group
/// of the narrower width in a call it has no part in.
struct Bodies {
    wide: Run,
    kept: [Kept; GROUP],
    narrow: [Body; GROUP],
}

/// Defines one body: the listed registers, loaded from the listed
/// offsets, each combined with its tweak, put through the rounds, and
/// combined with its tweak again on the way to a single store.
///
/// Written once and used in both directions.
///
/// # Where these tweaks are kept
///
/// In registers, and never in memory. A tweak is worked out as two
/// words on the integer ports, which the cipher is not using, and
/// each is copied to a vector register of its own as it is made.
/// Left in a buffer for the body to read, as they once were, each
/// was a store and a load more, and a body waited for the stores to
/// land before its first load could be served: a call of one block
/// cost six cycles of fifty-six more, and one of four ten of
/// seventy-seven.
///
/// There are seven registers to spare and up to eight blocks. The
/// last block's tweak is the one the chain ends on, so it is still in
/// the two words when the rounds are done, and is built from them
/// each time it is wanted, in the register the round keys go through.
macro_rules! body {
    // One block, whose tweak has a register to stay in and no chain
    // to be the end of.
    ($name:ident, $mid:literal, $last:literal) => {
        /// # Safety
        /// Requires AES-NI and AVX. `rk` must point at `rounds + 1`
        /// round keys of the right direction and `data` at a block,
        /// whose tweak `t` is.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            t: u128,
            data: *mut u8,
        ) -> u128 {
            unsafe {
                core::arch::asm!(
                    "vmovdqu xmm0, [{data}]",
                    "vmovq xmm9, {low}",
                    "vpinsrq xmm9, xmm9, {high}, 1",
                    "vpxor xmm0, xmm0, xmm9",
                    "vpxor xmm0, xmm0, [{rk}]",
                    crate::cipher::aes::x86_64::straight_rounds!(
                        vex, "vmovdqu", "xmm8", $mid, $last, ["xmm0"]),
                    "vpxor xmm0, xmm0, xmm9",
                    "vmovdqu [{data}], xmm0",
                    rk = in(reg) rk,
                    nr = in(reg) rounds,
                    last = in(reg) rk.add(4 * rounds),
                    low = in(reg) t as u64,
                    high = in(reg) (t >> 64) as u64,
                    data = in(reg) data,
                    out("xmm0") _, out("xmm8") _, out("xmm9") _,
                    options(nostack),
                );
            }
            super::alpha(t)
        }
    };
    ($name:ident, $mid:literal, $last:literal,
     [$(($r:literal, $off:literal, $t:literal)),+],
     ($end:literal, $at:literal)) => {
        /// # Safety
        /// Requires AES-NI and AVX. `rk` must point at `rounds + 1`
        /// round keys of the right direction and `data` at exactly
        /// the blocks this body handles. `t` is the first one's
        /// tweak.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            t: u128,
            data: *mut u8,
        ) -> u128 {
            let (mut low, mut high) = (t as u64, (t >> 64) as u64);
            unsafe {
                core::arch::asm!(
                    $(concat!("vmovdqu ", $r, ", [{data} + ", $off, "]"),)*
                    concat!("vmovdqu ", $end, ", [{data} + ", $at, "]"),
                    $(concat!(
                        "vmovq ", $t, ", {low}\n",
                        "vpinsrq ", $t, ", ", $t, ", {high}, 1\n",
                        "mov {carry}, {high}\n",
                        "sar {carry}, 63\n",
                        "and {carry}, 0x87\n",
                        "add {low}, {low}\n",
                        "adc {high}, {high}\n",
                        "xor {low}, {carry}\n",
                        "vpxor ", $r, ", ", $r, ", ", $t),)*
                    "vmovq xmm8, {low}",
                    "vpinsrq xmm8, xmm8, {high}, 1",
                    concat!("vpxor ", $end, ", ", $end, ", xmm8"),
                    "vmovdqu xmm8, [{rk}]",
                    $(concat!("vpxor ", $r, ", ", $r, ", xmm8"),)*
                    concat!("vpxor ", $end, ", ", $end, ", xmm8"),
                    crate::cipher::aes::x86_64::straight_rounds!(
                        vex, "vmovdqu", "xmm8", $mid, $last,
                        [$($r,)* $end]),
                    "vmovq xmm8, {low}",
                    "vpinsrq xmm8, xmm8, {high}, 1",
                    $(concat!("vpxor ", $r, ", ", $r, ", ", $t),)*
                    concat!("vpxor ", $end, ", ", $end, ", xmm8"),
                    $(concat!("vmovdqu [{data} + ", $off, "], ", $r),)*
                    concat!("vmovdqu [{data} + ", $at, "], ", $end),
                    rk = in(reg) rk,
                    nr = in(reg) rounds,
                    last = in(reg) rk.add(4 * rounds),
                    low = inout(reg) low,
                    high = inout(reg) high,
                    carry = out(reg) _,
                    data = in(reg) data,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _,
                    out("xmm3") _, out("xmm4") _, out("xmm5") _,
                    out("xmm6") _, out("xmm7") _, out("xmm8") _,
                    out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    out("xmm12") _, out("xmm13") _, out("xmm14") _,
                    out("xmm15") _,
                    options(nostack),
                );
            }
            // The words were left on the last block's tweak.
            super::alpha(u128::from(high) << 64 | u128::from(low))
        }
    };
}

/// Defines one body that is given its tweaks: the listed registers,
/// loaded from the listed offsets, each combined with its tweak, put
/// through the rounds, and combined with its tweak again on the way
/// to a single store.
///
/// Written once and used in both directions. Everything is in the
/// VEX encoding, so no instruction destroys an input that is still
/// wanted and the tweaks can be memory operands.
///
/// These are for the blocks left after the wider loop, which has
/// their tweaks made already, and long enough ago to be read at once.
/// Making them over again in a body of the other kind cost a call of
/// twenty-four blocks eighteen cycles of a hundred and sixteen.
macro_rules! kept {
    ($name:ident, $mid:literal, $last:literal,
     [$(($r:literal, $off:literal)),+]) => {
        /// # Safety
        /// Requires AES-NI and AVX. `rk` must point at `rounds + 1`
        /// round keys of the right direction, `tw` at one tweak for
        /// each block this body handles, and `data` at exactly those
        /// blocks.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            tw: *const u8,
            data: *mut u8,
        ) {
            unsafe {
                core::arch::asm!(
                    "vmovdqu xmm8, [{rk}]",
                    $(concat!("vmovdqu ", $r, ", [{data} + ", $off, "]"),)+
                    $(concat!(
                        "vpxor ", $r, ", ", $r, ", [{tw} + ", $off, "]"),)+
                    $(concat!("vpxor ", $r, ", ", $r, ", xmm8"),)+
                    crate::cipher::aes::x86_64::straight_rounds!(
                        vex, "vmovdqu", "xmm8", $mid, $last,
                        [$($r),+]),
                    $(concat!(
                        "vpxor ", $r, ", ", $r, ", [{tw} + ", $off, "]"),)+
                    $(concat!("vmovdqu [{data} + ", $off, "], ", $r),)+
                    rk = in(reg) rk,
                    nr = in(reg) rounds,
                    last = in(reg) rk.add(4 * rounds),
                    tw = in(reg) tw,
                    data = in(reg) data,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _,
                    out("xmm3") _, out("xmm4") _, out("xmm5") _,
                    out("xmm6") _, out("xmm7") _, out("xmm8") _,
                    options(nostack),
                );
            }
        }
    };
}

/// The field polynomial's low terms, which is what a bit shifted
/// out of the top of a tweak comes back as.
static FEEDBACK: u64 = 0x87;

/// A register of tweaks multiplied by alpha `$n` times over, for
/// `$n` under sixty-four: `$dst` from `$src`, which may be the same,
/// with register 10 holding [`FEEDBACK`] and 8 and 9 spent.
///
/// Each half of a tweak is shifted where it lies. What leaves the
/// low half belongs at the bottom of the high one, and what leaves
/// the high half comes back at the bottom multiplied by the
/// polynomial, which is the one carry-less multiply.
macro_rules! tweaks_times {
    ($p:literal, $dst:literal, $src:literal, $n:literal, $rest:literal) => {
        concat!(
            "vpsrlq ",
            $p,
            "8, ",
            $src,
            ", ",
            $rest,
            "\n",
            "vpclmulqdq ",
            $p,
            "9, ",
            $p,
            "8, ",
            $p,
            "10, 0x01\n",
            "vpslldq ",
            $p,
            "8, ",
            $p,
            "8, 8\n",
            "vpsllq ",
            $dst,
            ", ",
            $src,
            ", ",
            $n,
            "\n",
            "vpxor ",
            $dst,
            ", ",
            $dst,
            ", ",
            $p,
            "8\n",
            "vpxor ",
            $dst,
            ", ",
            $dst,
            ", ",
            $p,
            "9\n",
        )
    };
}

/// Defines the wider loop for one direction: every whole group of
/// sixteen blocks in the call, with the tweaks made here.
///
/// # Where these tweaks come from
///
/// From the registers the cipher is using, between its groups. Made
/// on the integer ports one from the last, sixteen take longer than
/// the cipher takes over the group they are for, and the loop ran at
/// their pace; and they reached the loop as words, which it read back
/// as registers of two tweaks, a read no store could be forwarded to.
///
/// So a group's tweaks are kept as the loop reads them, two to a
/// register, in a buffer the loop owns. The first group's are made
/// from the call's tweak in four steps, each multiplying everything
/// so far by alpha to a power of two: one tweak, a pair, two pairs,
/// four, eight. Every group's after that are the last group's times
/// alpha to the sixteenth, which is each tweak moved up two bytes
/// with the two that fall off multiplied back in: shuffles and a
/// carry-less multiply, on the port the rounds leave idle.
macro_rules! wide {
    ($name:ident, $mid:literal, $last:literal,
     [$(($r:literal, $off:literal)),+]) => {
        /// # Safety
        /// Requires AES-NI, AVX2, VAES, PCLMULQDQ and VPCLMULQDQ: the
        /// first tweak is doubled at the narrower width. `rk` must
        /// point at `rounds + 1` round keys of the right direction,
        /// `data` at `groups` groups of sixteen blocks with `groups`
        /// at least one, and `tw` at room for sixteen tweaks, which
        /// are left as those of the sixteen blocks after the last.
        /// `t` is the tweak of the first block.
        ///
        /// The tweak comes in registers. Taken through a pointer,
        /// the caller's copy of it has to live in memory, and every
        /// call paid for that, the ones too short to come here
        /// included.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            t: u128,
            data: *mut u8,
            groups: usize,
            tw: *mut u8,
        ) {
            unsafe {
                core::arch::asm!(
                    "vpbroadcastq ymm10, [rip + {feedback}]",
                    "vmovq xmm0, {low}",
                    "vpinsrq xmm0, xmm0, {high}, 1",
                    tweaks_times!("xmm", "xmm1", "xmm0", "1", "63"),
                    "vinserti128 ymm0, ymm0, xmm1, 1",
                    tweaks_times!("ymm", "ymm1", "ymm0", "2", "62"),
                    tweaks_times!("ymm", "ymm2", "ymm0", "4", "60"),
                    tweaks_times!("ymm", "ymm3", "ymm1", "4", "60"),
                    tweaks_times!("ymm", "ymm4", "ymm0", "8", "56"),
                    tweaks_times!("ymm", "ymm5", "ymm1", "8", "56"),
                    tweaks_times!("ymm", "ymm6", "ymm2", "8", "56"),
                    tweaks_times!("ymm", "ymm7", "ymm3", "8", "56"),
                    $(concat!("vmovdqu [{tw} + ", $off, "], ", $r),)+
                    "2:",
                    "vbroadcasti128 ymm8, [{rk}]",
                    $(concat!("vmovdqu ", $r, ", [{data} + ", $off, "]"),)+
                    $(concat!(
                        "vpxor ", $r, ", ", $r, ", [{tw} + ", $off, "]"),)+
                    $(concat!("vpxor ", $r, ", ", $r, ", ymm8"),)+
                    crate::cipher::aes::x86_64::straight_rounds!(
                        vex, "vbroadcasti128", "ymm8", $mid, $last,
                        [$($r),+]),
                    $(concat!(
                        "vpxor ", $r, ", ", $r, ", [{tw} + ", $off, "]"),)+
                    $(concat!("vmovdqu [{data} + ", $off, "], ", $r),)+
                    $(concat!(
                        "vmovdqu ", $r, ", [{tw} + ", $off, "]\n",
                        "vpsrldq ymm8, ", $r, ", 14\n",
                        "vpclmulqdq ymm8, ymm8, ymm10, 0x00\n",
                        "vpslldq ", $r, ", ", $r, ", 2\n",
                        "vpxor ", $r, ", ", $r, ", ymm8\n",
                        "vmovdqu [{tw} + ", $off, "], ", $r),)+
                    "add {data}, 256",
                    "dec {n}",
                    "jnz 2b",
                    // Leaving the upper halves dirty would slow down
                    // whatever plain SSE code runs next.
                    "vzeroupper",
                    rk = in(reg) rk,
                    nr = in(reg) rounds,
                    last = in(reg) rk.add(4 * rounds),
                    low = in(reg) t as u64,
                    high = in(reg) (t >> 64) as u64,
                    tw = in(reg) tw,
                    data = inout(reg) data => _,
                    n = inout(reg) groups => _,
                    feedback = sym FEEDBACK,
                    out("ymm0") _, out("ymm1") _, out("ymm2") _,
                    out("ymm3") _, out("ymm4") _, out("ymm5") _,
                    out("ymm6") _, out("ymm7") _, out("ymm8") _,
                    out("ymm9") _, out("ymm10") _,
                    options(nostack),
                );
            }
        }
    };
}

/// Defines the bodies of both kinds and the wider loop, for one
/// direction.
macro_rules! direction {
    ($table:ident, $mid:literal, $last:literal,
     $w1:ident, $w2:ident, $w3:ident, $w4:ident,
     $w5:ident, $w6:ident, $w7:ident, $w8:ident,
     $k1:ident, $k2:ident, $k3:ident, $k4:ident,
     $k5:ident, $k6:ident, $k7:ident, $k8:ident, $wide:ident) => {
        body!($w1, $mid, $last);
        body!($w2, $mid, $last, [("xmm0", "0", "xmm9")], ("xmm1", "16"));
        body!(
            $w3,
            $mid,
            $last,
            [("xmm0", "0", "xmm9"), ("xmm1", "16", "xmm10")],
            ("xmm2", "32")
        );
        body!(
            $w4,
            $mid,
            $last,
            [
                ("xmm0", "0", "xmm9"),
                ("xmm1", "16", "xmm10"),
                ("xmm2", "32", "xmm11")
            ],
            ("xmm3", "48")
        );
        body!(
            $w5,
            $mid,
            $last,
            [
                ("xmm0", "0", "xmm9"),
                ("xmm1", "16", "xmm10"),
                ("xmm2", "32", "xmm11"),
                ("xmm3", "48", "xmm12")
            ],
            ("xmm4", "64")
        );
        body!(
            $w6,
            $mid,
            $last,
            [
                ("xmm0", "0", "xmm9"),
                ("xmm1", "16", "xmm10"),
                ("xmm2", "32", "xmm11"),
                ("xmm3", "48", "xmm12"),
                ("xmm4", "64", "xmm13")
            ],
            ("xmm5", "80")
        );
        body!(
            $w7,
            $mid,
            $last,
            [
                ("xmm0", "0", "xmm9"),
                ("xmm1", "16", "xmm10"),
                ("xmm2", "32", "xmm11"),
                ("xmm3", "48", "xmm12"),
                ("xmm4", "64", "xmm13"),
                ("xmm5", "80", "xmm14")
            ],
            ("xmm6", "96")
        );
        body!(
            $w8,
            $mid,
            $last,
            [
                ("xmm0", "0", "xmm9"),
                ("xmm1", "16", "xmm10"),
                ("xmm2", "32", "xmm11"),
                ("xmm3", "48", "xmm12"),
                ("xmm4", "64", "xmm13"),
                ("xmm5", "80", "xmm14"),
                ("xmm6", "96", "xmm15")
            ],
            ("xmm7", "112")
        );
        kept!($k1, $mid, $last, [("xmm0", "0")]);
        kept!($k2, $mid, $last, [("xmm0", "0"), ("xmm1", "16")]);
        kept!(
            $k3,
            $mid,
            $last,
            [("xmm0", "0"), ("xmm1", "16"), ("xmm2", "32")]
        );
        kept!(
            $k4,
            $mid,
            $last,
            [
                ("xmm0", "0"),
                ("xmm1", "16"),
                ("xmm2", "32"),
                ("xmm3", "48")
            ]
        );
        kept!(
            $k5,
            $mid,
            $last,
            [
                ("xmm0", "0"),
                ("xmm1", "16"),
                ("xmm2", "32"),
                ("xmm3", "48"),
                ("xmm4", "64")
            ]
        );
        kept!(
            $k6,
            $mid,
            $last,
            [
                ("xmm0", "0"),
                ("xmm1", "16"),
                ("xmm2", "32"),
                ("xmm3", "48"),
                ("xmm4", "64"),
                ("xmm5", "80")
            ]
        );
        kept!(
            $k7,
            $mid,
            $last,
            [
                ("xmm0", "0"),
                ("xmm1", "16"),
                ("xmm2", "32"),
                ("xmm3", "48"),
                ("xmm4", "64"),
                ("xmm5", "80"),
                ("xmm6", "96")
            ]
        );
        kept!(
            $k8,
            $mid,
            $last,
            [
                ("xmm0", "0"),
                ("xmm1", "16"),
                ("xmm2", "32"),
                ("xmm3", "48"),
                ("xmm4", "64"),
                ("xmm5", "80"),
                ("xmm6", "96"),
                ("xmm7", "112")
            ]
        );
        wide!(
            $wide,
            $mid,
            $last,
            [
                ("ymm0", "0"),
                ("ymm1", "32"),
                ("ymm2", "64"),
                ("ymm3", "96"),
                ("ymm4", "128"),
                ("ymm5", "160"),
                ("ymm6", "192"),
                ("ymm7", "224")
            ]
        );

        static $table: Bodies = Bodies {
            wide: $wide,
            kept: [$k1, $k2, $k3, $k4, $k5, $k6, $k7, $k8],
            narrow: [$w1, $w2, $w3, $w4, $w5, $w6, $w7, $w8],
        };
    };
}

direction!(
    ENCRYPT,
    "vaesenc",
    "vaesenclast",
    encrypt1,
    encrypt2,
    encrypt3,
    encrypt4,
    encrypt5,
    encrypt6,
    encrypt7,
    encrypt8,
    kept_encrypt1,
    kept_encrypt2,
    kept_encrypt3,
    kept_encrypt4,
    kept_encrypt5,
    kept_encrypt6,
    kept_encrypt7,
    kept_encrypt8,
    wide_encrypt
);

direction!(
    DECRYPT,
    "vaesdec",
    "vaesdeclast",
    decrypt1,
    decrypt2,
    decrypt3,
    decrypt4,
    decrypt5,
    decrypt6,
    decrypt7,
    decrypt8,
    kept_decrypt1,
    kept_decrypt2,
    kept_decrypt3,
    kept_decrypt4,
    kept_decrypt5,
    kept_decrypt6,
    kept_decrypt7,
    kept_decrypt8,
    wide_decrypt
);

/// Defines one body in the encoding older than AVX; see `body!` for
/// what it does and where its tweaks are kept.
///
/// An instruction there overwrites one of its operands and reads
/// memory only where it is aligned, which the round keys and the
/// data are not promised to be, so each comes through a register
/// first. A tweak is put together from its two words by the unpack,
/// the insert being newer than this encoding may assume. The last
/// block's tweak has no register to be put together in, so it is
/// combined a word at a time.
macro_rules! sse_body {
    // One block, whose tweak has a register to stay in and no chain
    // to be the end of.
    ($name:ident, $mid:literal, $last:literal) => {
        /// # Safety
        /// Requires AES-NI. `rk` must point at `rounds + 1` round
        /// keys of the right direction and `data` at a block, whose
        /// tweak `t` is.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            t: u128,
            data: *mut u8,
        ) -> u128 {
            unsafe {
                core::arch::asm!(
                    "movdqu xmm0, [{data}]",
                    "movq xmm9, {low}",
                    "movq xmm8, {high}",
                    "punpcklqdq xmm9, xmm8",
                    "movdqu xmm8, [{rk}]",
                    "pxor xmm0, xmm9",
                    "pxor xmm0, xmm8",
                    crate::cipher::aes::x86_64::straight_rounds!(
                        legacy, "movdqu", "xmm8", $mid, $last, ["xmm0"]),
                    "pxor xmm0, xmm9",
                    "movdqu [{data}], xmm0",
                    rk = in(reg) rk,
                    nr = in(reg) rounds,
                    last = in(reg) rk.add(4 * rounds),
                    low = in(reg) t as u64,
                    high = in(reg) (t >> 64) as u64,
                    data = in(reg) data,
                    out("xmm0") _, out("xmm8") _, out("xmm9") _,
                    options(nostack),
                );
            }
            super::alpha(t)
        }
    };
    ($name:ident, $mid:literal, $last:literal,
     [$(($r:literal, $off:literal, $t:literal)),+],
     ($end:literal, $at:literal)) => {
        /// # Safety
        /// Requires AES-NI. `rk` must point at `rounds + 1` round
        /// keys of the right direction and `data` at exactly the
        /// blocks this body handles. `t` is the first one's tweak.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            t: u128,
            data: *mut u8,
        ) -> u128 {
            let (mut low, mut high) = (t as u64, (t >> 64) as u64);
            unsafe {
                core::arch::asm!(
                    $(concat!("movdqu ", $r, ", [{data} + ", $off, "]"),)*
                    concat!("movdqu ", $end, ", [{data} + ", $at, "]"),
                    $(concat!(
                        "movq ", $t, ", {low}\n",
                        "movq xmm8, {high}\n",
                        "punpcklqdq ", $t, ", xmm8\n",
                        "mov {carry}, {high}\n",
                        "sar {carry}, 63\n",
                        "and {carry}, 0x87\n",
                        "add {low}, {low}\n",
                        "adc {high}, {high}\n",
                        "xor {low}, {carry}\n",
                        "pxor ", $r, ", ", $t),)*
                    "movq xmm8, {low}",
                    concat!("pxor ", $end, ", xmm8"),
                    "movq xmm8, {high}",
                    "pslldq xmm8, 8",
                    concat!("pxor ", $end, ", xmm8"),
                    "movdqu xmm8, [{rk}]",
                    $(concat!("pxor ", $r, ", xmm8"),)*
                    concat!("pxor ", $end, ", xmm8"),
                    crate::cipher::aes::x86_64::straight_rounds!(
                        legacy, "movdqu", "xmm8", $mid, $last,
                        [$($r,)* $end]),
                    $(concat!("pxor ", $r, ", ", $t),)*
                    "movq xmm8, {low}",
                    concat!("pxor ", $end, ", xmm8"),
                    "movq xmm8, {high}",
                    "pslldq xmm8, 8",
                    concat!("pxor ", $end, ", xmm8"),
                    $(concat!("movdqu [{data} + ", $off, "], ", $r),)*
                    concat!("movdqu [{data} + ", $at, "], ", $end),
                    rk = in(reg) rk,
                    nr = in(reg) rounds,
                    last = in(reg) rk.add(4 * rounds),
                    low = inout(reg) low,
                    high = inout(reg) high,
                    carry = out(reg) _,
                    data = in(reg) data,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _,
                    out("xmm3") _, out("xmm4") _, out("xmm5") _,
                    out("xmm6") _, out("xmm7") _, out("xmm8") _,
                    out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    out("xmm12") _, out("xmm13") _, out("xmm14") _,
                    out("xmm15") _,
                    options(nostack),
                );
            }
            // The words were left on the last block's tweak.
            super::alpha(u128::from(high) << 64 | u128::from(low))
        }
    };
}

/// Defines the eight bodies in the older encoding, for one
/// direction.
macro_rules! sse_direction {
    ($table:ident, $mid:literal, $last:literal,
     $w1:ident, $w2:ident, $w3:ident, $w4:ident,
     $w5:ident, $w6:ident, $w7:ident, $w8:ident) => {
        sse_body!($w1, $mid, $last);
        sse_body!($w2, $mid, $last, [("xmm0", "0", "xmm9")], ("xmm1", "16"));
        sse_body!(
            $w3,
            $mid,
            $last,
            [("xmm0", "0", "xmm9"), ("xmm1", "16", "xmm10")],
            ("xmm2", "32")
        );
        sse_body!(
            $w4,
            $mid,
            $last,
            [
                ("xmm0", "0", "xmm9"),
                ("xmm1", "16", "xmm10"),
                ("xmm2", "32", "xmm11")
            ],
            ("xmm3", "48")
        );
        sse_body!(
            $w5,
            $mid,
            $last,
            [
                ("xmm0", "0", "xmm9"),
                ("xmm1", "16", "xmm10"),
                ("xmm2", "32", "xmm11"),
                ("xmm3", "48", "xmm12")
            ],
            ("xmm4", "64")
        );
        sse_body!(
            $w6,
            $mid,
            $last,
            [
                ("xmm0", "0", "xmm9"),
                ("xmm1", "16", "xmm10"),
                ("xmm2", "32", "xmm11"),
                ("xmm3", "48", "xmm12"),
                ("xmm4", "64", "xmm13")
            ],
            ("xmm5", "80")
        );
        sse_body!(
            $w7,
            $mid,
            $last,
            [
                ("xmm0", "0", "xmm9"),
                ("xmm1", "16", "xmm10"),
                ("xmm2", "32", "xmm11"),
                ("xmm3", "48", "xmm12"),
                ("xmm4", "64", "xmm13"),
                ("xmm5", "80", "xmm14")
            ],
            ("xmm6", "96")
        );
        sse_body!(
            $w8,
            $mid,
            $last,
            [
                ("xmm0", "0", "xmm9"),
                ("xmm1", "16", "xmm10"),
                ("xmm2", "32", "xmm11"),
                ("xmm3", "48", "xmm12"),
                ("xmm4", "64", "xmm13"),
                ("xmm5", "80", "xmm14"),
                ("xmm6", "96", "xmm15")
            ],
            ("xmm7", "112")
        );

        static $table: [Body; GROUP] = [$w1, $w2, $w3, $w4, $w5, $w6, $w7, $w8];
    };
}

sse_direction!(
    SSE_ENCRYPT,
    "aesenc",
    "aesenclast",
    sse_encrypt1,
    sse_encrypt2,
    sse_encrypt3,
    sse_encrypt4,
    sse_encrypt5,
    sse_encrypt6,
    sse_encrypt7,
    sse_encrypt8
);

sse_direction!(
    SSE_DECRYPT,
    "aesdec",
    "aesdeclast",
    sse_decrypt1,
    sse_decrypt2,
    sse_decrypt3,
    sse_decrypt4,
    sse_decrypt5,
    sse_decrypt6,
    sse_decrypt7,
    sse_decrypt8
);

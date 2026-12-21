//! Counter mode as one loop, for processors with the AES
//! instructions.
//!
//! Everything the loop needs it owns: the byte reversal that puts the
//! counter field where an addition can reach it, the offsets that
//! make eight or sixteen counter blocks from one base, and the bodies
//! for a tail of fewer than a group. It takes nothing from anywhere
//! else but a pointer to the expanded round keys.
//!
//! The counters are made in registers and encrypted where they lie,
//! then XORed over the data on the way to a single store, so a block
//! is read once and written once, which is what plain ECB costs.
//!
//! # Two widths
//!
//! Eight registers hold a group either way. On a processor with VAES
//! each holds two blocks, so a group is sixteen; on one with only
//! AES-NI it holds one and a group is eight. The sequences below are
//! written once and used at both widths, and a message goes through
//! the widest loop this processor has for as far as whole groups of
//! that width reach, then the narrower one, then a tail body of
//! exactly the blocks left.
//!
//! # Availability
//!
//! [`Engine::new`] hands back nothing where the processor lacks the
//! instructions or the cipher is not one of ours, and counter mode
//! then uses the generic construction over the cipher's own
//! `encrypt`.

#![allow(unsafe_code)]

use super::super::{ByteOrder, add_counter};
use crate::align::At16;
use crate::cipher::BlockCipher;
use crate::cipher::aes::x86_64::Keys;
pub(super) use crate::cipher::aes::x86_64::keys;
use crate::kernel::Kernel;

/// The block these loops work in.
const BLOCK: usize = 16;

/// Registers a group keeps in flight. Enough independent blocks to
/// cover the latency of the round instruction, and few enough to
/// leave registers for the counters and the constants.
const REGISTERS: usize = 8;

/// Blocks in a group at the narrower width, and bytes in one.
const GROUP: usize = REGISTERS;
const SPAN: usize = GROUP * BLOCK;

/// The same at the wider width, where a register holds two blocks.
const WIDE_GROUP: usize = 2 * REGISTERS;
const WIDE_SPAN: usize = WIDE_GROUP * BLOCK;

/// What each register adds to the base counter to make its blocks,
/// and after those, in the last place, what the base itself moves on
/// by once a group is made: one group's worth.
///
/// # Why these are added a byte at a time
///
/// The counter is the last four bytes of the block, most significant
/// first, so the byte these change is the last byte of all, and a
/// byte-wise add reaches it where it lies. That is one instruction
/// per register and no more: the block is already in the order the
/// cipher wants it, so nothing has to be turned round on the way in
/// or on the way out.
///
/// The catch is that a byte-wise add does not carry into the byte
/// above, so it is right only while that last byte does not overflow.
/// A group loop keeps count of that byte and makes the one group in
/// sixteen or thirty-two that would overflow it the long way; see
/// `counters!`. A tail has no such path, and
/// [`Engine::xor_counter_blocks`] cuts it where it would carry.
static OFFSETS: At16<[u8; BLOCK * (REGISTERS + 1)]> = {
    let mut b = [0u8; BLOCK * (REGISTERS + 1)];
    let mut i = 0;
    while i < REGISTERS {
        b[BLOCK * i + BLOCK - 1] = i as u8;
        i += 1;
    }
    b[BLOCK * REGISTERS + BLOCK - 1] = GROUP as u8;
    At16(b)
};

/// The same at the wider width, where each register makes two
/// consecutive blocks and the base moves on by sixteen.
static WIDE_OFFSETS: At16<[u8; 2 * BLOCK * (REGISTERS + 1)]> = {
    let mut b = [0u8; 2 * BLOCK * (REGISTERS + 1)];
    let mut i = 0;
    while i < REGISTERS {
        b[2 * BLOCK * i + BLOCK - 1] = 2 * i as u8;
        b[2 * BLOCK * i + 2 * BLOCK - 1] = 2 * i as u8 + 1;
        i += 1;
    }
    b[2 * BLOCK * REGISTERS + BLOCK - 1] = WIDE_GROUP as u8;
    b[2 * BLOCK * REGISTERS + 2 * BLOCK - 1] = WIDE_GROUP as u8;
    At16(b)
};

/// The order of a block's bytes turned round, which puts the counter
/// at the bottom, least significant byte first, where a 32-bit add
/// can reach it; and applied again, puts everything back.
static REVERSE: At16<[u8; BLOCK]> =
    At16([15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]);

/// Counter mode's loop, and how to reach the key it runs under.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
    /// Whether the wider loop can run here as well.
    wide: bool,
    /// Whether the processor has AVX, which every loop here but the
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

impl<C: BlockCipher> Engine<C> {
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
            keys: keys::<C>()?,
            wide,
            vex,
        })
    }

    /// Encrypts the counter blocks made from `counter` and XORs them
    /// over `data`, leaving `counter` on the block after the last.
    ///
    /// `data` is a whole number of blocks. Only the last four bytes
    /// of the counter are added to, so a run that would carry out of
    /// them is the caller's to split.
    pub(crate) fn xor_counter_blocks(
        &self,
        cipher: &C,
        counter: &mut [u8; BLOCK],
        data: &mut [u8],
    ) {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let Some(schedule) = (self.keys)(cipher) else {
            // The engine is built for one cipher type, and only
            // where the probe found these instructions, so that
            // cipher's own backend is this one and the lookup
            // cannot miss. Returning quietly would skip the XOR and
            // leave `data` exactly as it came in: plaintext, with
            // nothing said.
            unreachable!("the cipher changed under the mode");
        };
        let (rk, rounds) = (schedule.keys(), schedule.rounds());

        // The widest loop this processor has, then the narrower one
        // for what a group of that width could not cover, then the
        // odd blocks.
        let mut rest = data;
        if self.wide {
            let groups = rest.len() / WIDE_SPAN;
            if groups > 0 {
                let (whole, tail) = rest.split_at_mut(groups * WIDE_SPAN);
                // SAFETY: the instructions were confirmed when the
                // mode was built, the schedule holds `rounds + 1`
                // round keys, and `whole` is `groups` whole groups
                // with at least one.
                unsafe {
                    wide_groups(
                        rk,
                        rounds,
                        counter.as_ptr(),
                        whole.as_mut_ptr(),
                        groups,
                    );
                }
                add_counter(
                    counter,
                    ByteOrder::Big,
                    (groups * WIDE_GROUP) as u32,
                );
                rest = tail;
            }
        }

        let (narrow, tails) = if self.vex {
            (narrow_groups as Groups, &TAILS)
        } else {
            (sse_groups as Groups, &SSE_TAILS)
        };
        let groups = rest.len() / SPAN;
        if groups > 0 {
            let (whole, tail) = rest.split_at_mut(groups * SPAN);
            // SAFETY: as above, at the narrower width.
            unsafe {
                narrow(
                    rk,
                    rounds,
                    counter.as_ptr(),
                    whole.as_mut_ptr(),
                    groups,
                );
            }
            add_counter(counter, ByteOrder::Big, (groups * GROUP) as u32);
            rest = tail;
        }

        // At most seven blocks are left, each count with a body of
        // its own, so a short message costs one pass and not a group.
        // Those bodies add to the last byte of the block and do not
        // carry out of it, so the blocks stop where that byte would
        // overflow and the carrying is done here, in full: twice
        // round at most, and once unless the tail lies across it.
        while !rest.is_empty() {
            let room = 256 - counter[BLOCK - 1] as usize;
            let blocks = (rest.len() / BLOCK).min(room);
            let (now, after) = rest.split_at_mut(blocks * BLOCK);
            // SAFETY: as above, and `blocks` is 1 to 7, which indexes
            // the table, with `now` exactly that many blocks, none
            // of whose counters carries.
            unsafe {
                tails[blocks - 1](
                    rk,
                    rounds,
                    counter.as_ptr(),
                    now.as_mut_ptr(),
                );
            }
            add_counter(counter, ByteOrder::Big, blocks as u32);
            rest = after;
        }
    }
}

// Every sequence below is written once and used at both widths. The
// register prefix `$p` is "xmm" or "ymm" and `$w` is how many bytes
// one of them holds, so the same text names one block or two; `$bc`
// is how a 128-bit constant is brought in, which at the wider width
// means broadcasting it into both halves.
//
// Blocks live in registers 0 to 7 and round keys stream through 8; 9
// holds the base counter, and 10 the byte reversal for the one group
// in many that wants it. Everything is in the VEX encoding, which
// takes three operands, so no instruction has to destroy an input
// that is still wanted and no copies are needed.

/// The eight counter registers from the base, and the round key they
/// start with. Leaves the base on the block after the last.
///
/// The counters are made a byte at a time while that is right: the
/// register that brought the counter's address keeps count of its
/// last byte, and a group that byte would overflow in is made the
/// long way. There the base and each offset are turned round, which
/// puts the counter at the bottom, added as 32-bit numbers, and
/// turned back. It comes once in thirty-two groups, or sixteen at the
/// wider width, and the loop is not left for it: cut there instead, a
/// run paid some seventy cycles to stop and start again, a tenth of
/// its rate.
macro_rules! counters {
    ($p:literal, $w:literal, $bc:literal) => {
        concat!(
            // A register holds a block for every sixteen bytes.
            "add {counter:l}, ",
            $w,
            "/16*8\n",
            "jc 8f\n",
            "vpaddb ",
            $p,
            "0, ",
            $p,
            "9, [rip + {offs} + 0*",
            $w,
            "]\n",
            "vpaddb ",
            $p,
            "1, ",
            $p,
            "9, [rip + {offs} + 1*",
            $w,
            "]\n",
            "vpaddb ",
            $p,
            "2, ",
            $p,
            "9, [rip + {offs} + 2*",
            $w,
            "]\n",
            "vpaddb ",
            $p,
            "3, ",
            $p,
            "9, [rip + {offs} + 3*",
            $w,
            "]\n",
            "vpaddb ",
            $p,
            "4, ",
            $p,
            "9, [rip + {offs} + 4*",
            $w,
            "]\n",
            "vpaddb ",
            $p,
            "5, ",
            $p,
            "9, [rip + {offs} + 5*",
            $w,
            "]\n",
            "vpaddb ",
            $p,
            "6, ",
            $p,
            "9, [rip + {offs} + 6*",
            $w,
            "]\n",
            "vpaddb ",
            $p,
            "7, ",
            $p,
            "9, [rip + {offs} + 7*",
            $w,
            "]\n",
            "vpaddb ",
            $p,
            "9, ",
            $p,
            "9, [rip + {offs} + 8*",
            $w,
            "]\n",
            "jmp 9f\n",
            "8:\n",
            $bc,
            " ",
            $p,
            "10, [rip + {reverse}]\n",
            "vpshufb ",
            $p,
            "9, ",
            $p,
            "9, ",
            $p,
            "10\n",
            "vmovdqu ",
            $p,
            "0, [rip + {offs} + 0*",
            $w,
            "]\n",
            "vpshufb ",
            $p,
            "0, ",
            $p,
            "0, ",
            $p,
            "10\n",
            "vpaddd ",
            $p,
            "0, ",
            $p,
            "0, ",
            $p,
            "9\n",
            "vpshufb ",
            $p,
            "0, ",
            $p,
            "0, ",
            $p,
            "10\n",
            "vmovdqu ",
            $p,
            "1, [rip + {offs} + 1*",
            $w,
            "]\n",
            "vpshufb ",
            $p,
            "1, ",
            $p,
            "1, ",
            $p,
            "10\n",
            "vpaddd ",
            $p,
            "1, ",
            $p,
            "1, ",
            $p,
            "9\n",
            "vpshufb ",
            $p,
            "1, ",
            $p,
            "1, ",
            $p,
            "10\n",
            "vmovdqu ",
            $p,
            "2, [rip + {offs} + 2*",
            $w,
            "]\n",
            "vpshufb ",
            $p,
            "2, ",
            $p,
            "2, ",
            $p,
            "10\n",
            "vpaddd ",
            $p,
            "2, ",
            $p,
            "2, ",
            $p,
            "9\n",
            "vpshufb ",
            $p,
            "2, ",
            $p,
            "2, ",
            $p,
            "10\n",
            "vmovdqu ",
            $p,
            "3, [rip + {offs} + 3*",
            $w,
            "]\n",
            "vpshufb ",
            $p,
            "3, ",
            $p,
            "3, ",
            $p,
            "10\n",
            "vpaddd ",
            $p,
            "3, ",
            $p,
            "3, ",
            $p,
            "9\n",
            "vpshufb ",
            $p,
            "3, ",
            $p,
            "3, ",
            $p,
            "10\n",
            "vmovdqu ",
            $p,
            "4, [rip + {offs} + 4*",
            $w,
            "]\n",
            "vpshufb ",
            $p,
            "4, ",
            $p,
            "4, ",
            $p,
            "10\n",
            "vpaddd ",
            $p,
            "4, ",
            $p,
            "4, ",
            $p,
            "9\n",
            "vpshufb ",
            $p,
            "4, ",
            $p,
            "4, ",
            $p,
            "10\n",
            "vmovdqu ",
            $p,
            "5, [rip + {offs} + 5*",
            $w,
            "]\n",
            "vpshufb ",
            $p,
            "5, ",
            $p,
            "5, ",
            $p,
            "10\n",
            "vpaddd ",
            $p,
            "5, ",
            $p,
            "5, ",
            $p,
            "9\n",
            "vpshufb ",
            $p,
            "5, ",
            $p,
            "5, ",
            $p,
            "10\n",
            "vmovdqu ",
            $p,
            "6, [rip + {offs} + 6*",
            $w,
            "]\n",
            "vpshufb ",
            $p,
            "6, ",
            $p,
            "6, ",
            $p,
            "10\n",
            "vpaddd ",
            $p,
            "6, ",
            $p,
            "6, ",
            $p,
            "9\n",
            "vpshufb ",
            $p,
            "6, ",
            $p,
            "6, ",
            $p,
            "10\n",
            "vmovdqu ",
            $p,
            "7, [rip + {offs} + 7*",
            $w,
            "]\n",
            "vpshufb ",
            $p,
            "7, ",
            $p,
            "7, ",
            $p,
            "10\n",
            "vpaddd ",
            $p,
            "7, ",
            $p,
            "7, ",
            $p,
            "9\n",
            "vpshufb ",
            $p,
            "7, ",
            $p,
            "7, ",
            $p,
            "10\n",
            "vmovdqu ",
            $p,
            "8, [rip + {offs} + 8*",
            $w,
            "]\n",
            "vpshufb ",
            $p,
            "8, ",
            $p,
            "8, ",
            $p,
            "10\n",
            "vpaddd ",
            $p,
            "9, ",
            $p,
            "9, ",
            $p,
            "8\n",
            "vpshufb ",
            $p,
            "9, ",
            $p,
            "9, ",
            $p,
            "10\n",
            "9:\n",
            $bc,
            " ",
            $p,
            "8, [{rk}]\n",
            "vpxor ",
            $p,
            "0, ",
            $p,
            "0, ",
            $p,
            "8\n",
            "vpxor ",
            $p,
            "1, ",
            $p,
            "1, ",
            $p,
            "8\n",
            "vpxor ",
            $p,
            "2, ",
            $p,
            "2, ",
            $p,
            "8\n",
            "vpxor ",
            $p,
            "3, ",
            $p,
            "3, ",
            $p,
            "8\n",
            "vpxor ",
            $p,
            "4, ",
            $p,
            "4, ",
            $p,
            "8\n",
            "vpxor ",
            $p,
            "5, ",
            $p,
            "5, ",
            $p,
            "8\n",
            "vpxor ",
            $p,
            "6, ",
            $p,
            "6, ",
            $p,
            "8\n",
            "vpxor ",
            $p,
            "7, ",
            $p,
            "7, ",
            $p,
            "8\n",
            "lea {k}, [{rk} + 16]\n",
        )
    };
}

/// The middle rounds, all of them, at local label `$at`.
macro_rules! rounds {
    ($at:literal, $p:literal, $bc:literal) => {
        concat!(
            "mov {n}, {nr}\n",
            $at,
            ":\n",
            $bc,
            " ",
            $p,
            "8, [{k}]\n",
            "vaesenc ",
            $p,
            "0, ",
            $p,
            "0, ",
            $p,
            "8\n",
            "vaesenc ",
            $p,
            "1, ",
            $p,
            "1, ",
            $p,
            "8\n",
            "vaesenc ",
            $p,
            "2, ",
            $p,
            "2, ",
            $p,
            "8\n",
            "vaesenc ",
            $p,
            "3, ",
            $p,
            "3, ",
            $p,
            "8\n",
            "vaesenc ",
            $p,
            "4, ",
            $p,
            "4, ",
            $p,
            "8\n",
            "vaesenc ",
            $p,
            "5, ",
            $p,
            "5, ",
            $p,
            "8\n",
            "vaesenc ",
            $p,
            "6, ",
            $p,
            "6, ",
            $p,
            "8\n",
            "vaesenc ",
            $p,
            "7, ",
            $p,
            "7, ",
            $p,
            "8\n",
            "add {k}, 16\n",
            "dec {n}\n",
            "jnz ",
            $at,
            "b\n",
        )
    };
}

/// The last round, and the keystream XORed over the data on the way
/// to a single store, so it never reaches memory.
macro_rules! finish_group {
    ($p:literal, $w:literal, $span:literal, $bc:literal) => {
        concat!(
            $bc,
            " ",
            $p,
            "8, [{k}]\n",
            "vaesenclast ",
            $p,
            "0, ",
            $p,
            "0, ",
            $p,
            "8\n",
            "vaesenclast ",
            $p,
            "1, ",
            $p,
            "1, ",
            $p,
            "8\n",
            "vaesenclast ",
            $p,
            "2, ",
            $p,
            "2, ",
            $p,
            "8\n",
            "vaesenclast ",
            $p,
            "3, ",
            $p,
            "3, ",
            $p,
            "8\n",
            "vaesenclast ",
            $p,
            "4, ",
            $p,
            "4, ",
            $p,
            "8\n",
            "vaesenclast ",
            $p,
            "5, ",
            $p,
            "5, ",
            $p,
            "8\n",
            "vaesenclast ",
            $p,
            "6, ",
            $p,
            "6, ",
            $p,
            "8\n",
            "vaesenclast ",
            $p,
            "7, ",
            $p,
            "7, ",
            $p,
            "8\n",
            "vpxor ",
            $p,
            "0, ",
            $p,
            "0, [{data} + 0*",
            $w,
            "]\n",
            "vpxor ",
            $p,
            "1, ",
            $p,
            "1, [{data} + 1*",
            $w,
            "]\n",
            "vpxor ",
            $p,
            "2, ",
            $p,
            "2, [{data} + 2*",
            $w,
            "]\n",
            "vpxor ",
            $p,
            "3, ",
            $p,
            "3, [{data} + 3*",
            $w,
            "]\n",
            "vpxor ",
            $p,
            "4, ",
            $p,
            "4, [{data} + 4*",
            $w,
            "]\n",
            "vpxor ",
            $p,
            "5, ",
            $p,
            "5, [{data} + 5*",
            $w,
            "]\n",
            "vpxor ",
            $p,
            "6, ",
            $p,
            "6, [{data} + 6*",
            $w,
            "]\n",
            "vpxor ",
            $p,
            "7, ",
            $p,
            "7, [{data} + 7*",
            $w,
            "]\n",
            "vmovdqu [{data} + 0*",
            $w,
            "], ",
            $p,
            "0\n",
            "vmovdqu [{data} + 1*",
            $w,
            "], ",
            $p,
            "1\n",
            "vmovdqu [{data} + 2*",
            $w,
            "], ",
            $p,
            "2\n",
            "vmovdqu [{data} + 3*",
            $w,
            "], ",
            $p,
            "3\n",
            "vmovdqu [{data} + 4*",
            $w,
            "], ",
            $p,
            "4\n",
            "vmovdqu [{data} + 5*",
            $w,
            "], ",
            $p,
            "5\n",
            "vmovdqu [{data} + 6*",
            $w,
            "], ",
            $p,
            "6\n",
            "vmovdqu [{data} + 7*",
            $w,
            "], ",
            $p,
            "7\n",
            "add {data}, ",
            $span,
            "\n",
        )
    };
}

/// Defines the group loop at one width.
macro_rules! groups {
    ($name:ident, $offs:ident, $p:literal, $w:literal, $span:literal,
     $bc:literal, $zero:literal) => {
        /// Encrypts `groups` groups of counter blocks over `data`.
        ///
        /// # Safety
        /// Requires the instructions [`Engine::new`] asked for. `rk`
        /// must point at `rounds + 1` round keys and `counter` at a
        /// block; `data` must be `groups` groups of writable bytes
        /// with `groups >= 1`.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            counter: *const u8,
            data: *mut u8,
            groups: usize,
        ) {
            unsafe {
                core::arch::asm!(
                    // The base counter as it lies. At the wider width
                    // every lane holds the same one and the offsets
                    // make the pair.
                    concat!($bc, " ", $p, "9, [{counter}]"),
                    // The address is not wanted again, and its
                    // register keeps count of the counter's last
                    // byte.
                    "movzx {counter:e}, byte ptr [{counter} + 15]",
                    "3:",
                    counters!($p, $w, $bc),
                    rounds!("2", $p, $bc),
                    finish_group!($p, $w, $span, $bc),
                    "dec {groups}",
                    "jnz 3b",
                    $zero,
                    rk = in(reg) rk,
                    nr = in(reg) rounds - 1,
                    counter = inout(reg) counter => _,
                    data = inout(reg) data => _,
                    groups = inout(reg) groups => _,
                    k = out(reg) _,
                    n = out(reg) _,
                    offs = sym $offs,
                    reverse = sym REVERSE,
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

groups!(narrow_groups, OFFSETS, "xmm", "16", "128", "vmovdqu", "");
groups!(
    wide_groups,
    WIDE_OFFSETS,
    "ymm",
    "32",
    "256",
    "vbroadcasti128",
    // Leaving the upper halves dirty would slow down whatever plain
    // SSE code runs next, so they are cleared on the way out.
    "vzeroupper"
);

/// Defines the body for a tail of exactly the listed registers, one
/// block in each.
///
/// Advancing the counter is left to the caller, which knows the
/// width.
macro_rules! tail {
    ($name:ident, [$(($r:literal, $off:literal)),+]) => {
        /// # Safety
        /// Requires AES-NI, SSSE3 and AVX; `rk` must point at
        /// `rounds + 1` round keys, `counter` at a block, and `data`
        /// at the blocks this body handles.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            counter: *const u8,
            data: *mut u8,
        ) {
            unsafe {
                core::arch::asm!(
                    "vmovdqu xmm9, [{counter}]",
                    $(concat!(
                        "vpaddb ", $r, ", xmm9, [rip + {offs} + ",
                        $off, "]"),)+
                    "vmovdqu xmm8, [{rk}]",
                    $(concat!("vpxor ", $r, ", ", $r, ", xmm8"),)+
                    crate::cipher::aes::x86_64::straight_rounds!(
                        vex, "vmovdqu", "xmm8", "vaesenc", "vaesenclast",
                        [$($r),+]),
                    $(concat!(
                        "vpxor ", $r, ", ", $r, ", [{data} + ", $off, "]\n",
                        "vmovdqu [{data} + ", $off, "], ", $r),)+
                    rk = in(reg) rk,
                    nr = in(reg) rounds,
                    last = in(reg) rk.add(4 * rounds),
                    counter = in(reg) counter,
                    data = in(reg) data,
                    offs = sym OFFSETS,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _,
                    out("xmm3") _, out("xmm4") _, out("xmm5") _,
                    out("xmm6") _, out("xmm8") _, out("xmm9") _,
                    options(nostack),
                );
            }
        }
    };
}

tail!(tail1, [("xmm0", "0")]);
tail!(tail2, [("xmm0", "0"), ("xmm1", "16")]);
tail!(tail3, [("xmm0", "0"), ("xmm1", "16"), ("xmm2", "32")]);
tail!(
    tail4,
    [
        ("xmm0", "0"),
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48")
    ]
);
tail!(
    tail5,
    [
        ("xmm0", "0"),
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48"),
        ("xmm4", "64")
    ]
);
tail!(
    tail6,
    [
        ("xmm0", "0"),
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48"),
        ("xmm4", "64"),
        ("xmm5", "80")
    ]
);
tail!(
    tail7,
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

/// A loop over whole groups: the round keys, the round count, the
/// counter block, the data and how many groups.
type Groups = unsafe fn(*const u32, usize, *const u8, *mut u8, usize);

/// A body for a fixed number of blocks: the round keys, the round
/// count, the counter block and the data.
type Tail = unsafe fn(*const u32, usize, *const u8, *mut u8);

/// The bodies by block count, so a tail of `n` blocks is one pass.
static TAILS: [Tail; 7] = [tail1, tail2, tail3, tail4, tail5, tail6, tail7];

// The same without AVX, in the older encoding: for a processor that
// has the AES instructions and not that. An instruction there
// overwrites one of its operands, so each block's counter is a copy
// of the base before anything is added to it, and it reads memory
// only where that is aligned, which the tables here are and the
// round keys and the data are not promised to be.
//
// These turn the counter round, add to it as a word and turn it
// back, every time. That is two more instructions a block than
// adding to its last byte where it lies, and no path to keep for the
// group that would carry.

/// What each register adds to the base counter once it is turned
/// round, and after those what the base moves on by for a group.
static SSE_OFFSETS: At16<[u32; 4 * (REGISTERS + 1)]> = {
    let mut w = [0u32; 4 * (REGISTERS + 1)];
    let mut i = 0;
    while i < REGISTERS {
        w[4 * i] = i as u32;
        i += 1;
    }
    w[4 * REGISTERS] = GROUP as u32;
    At16(w)
};

/// Defines a body in the older encoding for a fixed number of
/// blocks: the listed registers, each with the offset of its counter
/// in [`SSE_OFFSETS`] and of its block in the data.
macro_rules! sse_tail {
    ($name:ident, [$(($r:literal, $off:literal)),+]) => {
        /// # Safety
        /// Requires AES-NI and SSSE3; `rk` must point at
        /// `rounds + 1` round keys, `counter` at a block, and `data`
        /// at the blocks this body handles.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            counter: *const u8,
            data: *mut u8,
        ) {
            unsafe {
                core::arch::asm!(
                    "movdqa xmm10, [{reverse}]",
                    "movdqu xmm9, [{counter}]",
                    "pshufb xmm9, xmm10",
                    $(concat!(
                        "movdqa ", $r, ", xmm9\n",
                        "paddd ", $r, ", [{offs} + ", $off, "]\n",
                        "pshufb ", $r, ", xmm10"),)+
                    "movdqu xmm8, [{rk}]",
                    $(concat!("pxor ", $r, ", xmm8"),)+
                    crate::cipher::aes::x86_64::straight_rounds!(
                        legacy, "movdqu", "xmm8", "aesenc", "aesenclast",
                        [$($r),+]),
                    $(concat!(
                        "movdqu xmm8, [{data} + ", $off, "]\n",
                        "pxor ", $r, ", xmm8\n",
                        "movdqu [{data} + ", $off, "], ", $r),)+
                    rk = in(reg) rk,
                    nr = in(reg) rounds,
                    last = in(reg) rk.add(4 * rounds),
                    counter = in(reg) counter,
                    data = in(reg) data,
                    offs = in(reg) SSE_OFFSETS.0.as_ptr(),
                    reverse = in(reg) REVERSE.0.as_ptr(),
                    out("xmm0") _, out("xmm1") _, out("xmm2") _,
                    out("xmm3") _, out("xmm4") _, out("xmm5") _,
                    out("xmm6") _, out("xmm8") _, out("xmm9") _,
                    out("xmm10") _,
                    options(nostack),
                );
            }
        }
    };
}

sse_tail!(sse_tail1, [("xmm0", "0")]);
sse_tail!(sse_tail2, [("xmm0", "0"), ("xmm1", "16")]);
sse_tail!(sse_tail3, [("xmm0", "0"), ("xmm1", "16"), ("xmm2", "32")]);
sse_tail!(
    sse_tail4,
    [
        ("xmm0", "0"),
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48")
    ]
);
sse_tail!(
    sse_tail5,
    [
        ("xmm0", "0"),
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48"),
        ("xmm4", "64")
    ]
);
sse_tail!(
    sse_tail6,
    [
        ("xmm0", "0"),
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48"),
        ("xmm4", "64"),
        ("xmm5", "80")
    ]
);
sse_tail!(
    sse_tail7,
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

/// The bodies in the older encoding by block count.
static SSE_TAILS: [Tail; 7] = [
    sse_tail1, sse_tail2, sse_tail3, sse_tail4, sse_tail5, sse_tail6, sse_tail7,
];

/// Whole groups of eight blocks in the older encoding.
///
/// # Safety
/// Requires AES-NI and SSSE3; `rk` must point at `rounds + 1` round
/// keys, `counter` at a block, and `data` at `groups * 128` writable
/// bytes, with `groups >= 1` and the counter's last four bytes not
/// carrying within them.
unsafe fn sse_groups(
    rk: *const u32,
    rounds: usize,
    counter: *const u8,
    data: *mut u8,
    groups: usize,
) {
    unsafe {
        core::arch::asm!(
            "movdqa xmm10, [{reverse}]",
            "movdqu xmm9, [{counter}]",
            "pshufb xmm9, xmm10",
            "3:",
            "movdqa xmm0, xmm9",
            "movdqa xmm1, xmm9",
            "movdqa xmm2, xmm9",
            "movdqa xmm3, xmm9",
            "movdqa xmm4, xmm9",
            "movdqa xmm5, xmm9",
            "movdqa xmm6, xmm9",
            "movdqa xmm7, xmm9",
            "paddd xmm1, [{offs} + 16]",
            "paddd xmm2, [{offs} + 32]",
            "paddd xmm3, [{offs} + 48]",
            "paddd xmm4, [{offs} + 64]",
            "paddd xmm5, [{offs} + 80]",
            "paddd xmm6, [{offs} + 96]",
            "paddd xmm7, [{offs} + 112]",
            "paddd xmm9, [{offs} + 128]",
            "movdqu xmm8, [{rk}]",
            "pshufb xmm0, xmm10",
            "pshufb xmm1, xmm10",
            "pshufb xmm2, xmm10",
            "pshufb xmm3, xmm10",
            "pshufb xmm4, xmm10",
            "pshufb xmm5, xmm10",
            "pshufb xmm6, xmm10",
            "pshufb xmm7, xmm10",
            "pxor xmm0, xmm8",
            "pxor xmm1, xmm8",
            "pxor xmm2, xmm8",
            "pxor xmm3, xmm8",
            "pxor xmm4, xmm8",
            "pxor xmm5, xmm8",
            "pxor xmm6, xmm8",
            "pxor xmm7, xmm8",
            "lea {k}, [{rk} + 16]",
            "mov {n}, {nr}",
            "2:",
            "movdqu xmm8, [{k}]",
            "aesenc xmm0, xmm8",
            "aesenc xmm1, xmm8",
            "aesenc xmm2, xmm8",
            "aesenc xmm3, xmm8",
            "aesenc xmm4, xmm8",
            "aesenc xmm5, xmm8",
            "aesenc xmm6, xmm8",
            "aesenc xmm7, xmm8",
            "add {k}, 16",
            "dec {n}",
            "jnz 2b",
            "movdqu xmm8, [{k}]",
            "aesenclast xmm0, xmm8",
            "aesenclast xmm1, xmm8",
            "aesenclast xmm2, xmm8",
            "aesenclast xmm3, xmm8",
            "aesenclast xmm4, xmm8",
            "aesenclast xmm5, xmm8",
            "aesenclast xmm6, xmm8",
            "aesenclast xmm7, xmm8",
            "movdqu xmm8, [{data}]",
            "pxor xmm0, xmm8",
            "movdqu [{data}], xmm0",
            "movdqu xmm8, [{data} + 16]",
            "pxor xmm1, xmm8",
            "movdqu [{data} + 16], xmm1",
            "movdqu xmm8, [{data} + 32]",
            "pxor xmm2, xmm8",
            "movdqu [{data} + 32], xmm2",
            "movdqu xmm8, [{data} + 48]",
            "pxor xmm3, xmm8",
            "movdqu [{data} + 48], xmm3",
            "movdqu xmm8, [{data} + 64]",
            "pxor xmm4, xmm8",
            "movdqu [{data} + 64], xmm4",
            "movdqu xmm8, [{data} + 80]",
            "pxor xmm5, xmm8",
            "movdqu [{data} + 80], xmm5",
            "movdqu xmm8, [{data} + 96]",
            "pxor xmm6, xmm8",
            "movdqu [{data} + 96], xmm6",
            "movdqu xmm8, [{data} + 112]",
            "pxor xmm7, xmm8",
            "movdqu [{data} + 112], xmm7",
            "add {data}, 128",
            "dec {groups}",
            "jnz 3b",
            rk = in(reg) rk,
            nr = in(reg) rounds - 1,
            counter = in(reg) counter,
            data = inout(reg) data => _,
            groups = inout(reg) groups => _,
            offs = in(reg) SSE_OFFSETS.0.as_ptr(),
            reverse = in(reg) REVERSE.0.as_ptr(),
            k = out(reg) _,
            n = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _,
            options(nostack),
        );
    }
}

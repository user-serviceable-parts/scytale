//! XTS written out for processors with the AES instructions.
//!
//! Everything the loops need they own: the round keys come in as a
//! pointer and the tweaks in a buffer the caller filled, and nothing
//! else is taken from elsewhere.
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
//! using. For the narrower bodies the caller works them out there and
//! leaves them in a buffer, so those bodies read them and spend no
//! vector work making them.
//!
//! The wider loop makes its own, in the registers, because sixteen
//! made one from the last take longer than the cipher takes over the
//! sixteen blocks they are for; see `wide!`.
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

    fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr().cast()
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr().cast()
    }
}

/// The most tweaks a call starts with for which it is worth writing
/// each as one store; see [`put`]. Making the register costs every
/// tweak a little, and what it saves is one wait that all of them
/// share: measured, a call of up to six blocks gains by it (twenty
/// cycles of fifty-five for one block, four of sixty-three for six)
/// and one of seven or eight loses a few.
const AT_ONCE: usize = 6;

/// Writes the next `take` tweaks, leaving `value` on the one after.
///
/// Each is the one before it multiplied by alpha, so this is a chain
/// of dependent shifts. Four shorter chains run together were tried
/// and came out slower: the bounds checks that picking among them
/// needs cost more than the waiting they save.
///
/// The value goes in and comes out by value. Through a `&mut u128`,
/// rustc 1.100 keeps it in a stack slot between groups and rebuilds it
/// there a byte at a time after every fill, on the chain's critical
/// path: some twenty cycles a group, a fifth of the wide loop's rate
/// and a third of the narrow one's.
fn fill<const NOW: bool>(
    tweaks: &mut Tweaks,
    take: usize,
    mut value: u128,
) -> u128 {
    debug_assert!(take <= WIDE_GROUP);
    let first = tweaks.0.as_mut_ptr().cast::<[u8; BLOCK]>();
    for i in 0..take.min(WIDE_GROUP) {
        // SAFETY: `i` is below `WIDE_GROUP`, the number of tweaks the
        // buffer holds, and a byte array may be written anywhere.
        unsafe { put::<NOW>(first.add(i), value) };
        value = super::alpha(value);
    }
    value
}

/// Writes one tweak. `NOW` says the loops are about to read it.
///
/// A tweak is two words here and a block there. Written as two
/// words and read back at once as a block, it cannot be forwarded,
/// and the read waits a dozen cycles for both to reach the cache: so
/// the tweaks a call starts with go out as one store, from a register
/// built for it. The ones worked out a group ahead have long landed
/// by the time they are read, and are written the cheaper way.
///
/// # Safety
/// `slot` must be writable, and where `NOW` is set the processor must
/// have AVX, which every body here needs anyway.
#[inline(always)]
unsafe fn put<const NOW: bool>(slot: *mut [u8; BLOCK], value: u128) {
    unsafe {
        if NOW {
            core::arch::asm!(
                // The register by name: a target without SSE in its
                // baseline will not pick one of the class.
                "vmovq xmm0, {low}",
                "vpinsrq xmm0, xmm0, {high}, 1",
                "vmovdqu [{slot}], xmm0",
                low = in(reg) value as u64,
                high = in(reg) (value >> 64) as u64,
                slot = in(reg) slot,
                out("xmm0") _,
                options(nostack, preserves_flags),
            );
        } else {
            slot.write(value.to_le_bytes());
        }
    }
}

/// XTS written out, and how to reach the key it runs under.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
    /// Whether the wider loop can run here as well.
    wide: bool,
}

/// By hand rather than derived: nothing here is a cipher, only a
/// pointer to the way to reach one's round keys, so this clones
/// whatever `C` is.
impl<C> Clone for Engine<C> {
    fn clone(&self) -> Self {
        Engine {
            keys: self.keys,
            wide: self.wide,
        }
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Engine<C> {
    /// Which kernel this engine runs.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        if self.wide {
            Kernel::Vaes
        } else {
            Kernel::Aesni
        }
    }

    /// The engine `kernel` names, or `None` where it is not one of
    /// this file's or `C` is not a cipher it is written for. That the
    /// processor has the instructions is settled by whoever chose the
    /// kernel, from its row in the mode's list.
    pub(crate) fn of(kernel: Kernel) -> Option<Self> {
        let wide = match kernel {
            Kernel::Vaes => true,
            Kernel::Aesni => false,
            _ => return None,
        };
        Some(Engine {
            keys: keys_either_way::<C>()?,
            wide,
        })
    }

    /// Runs `data`, a whole number of blocks, from tweak `t`, leaving
    /// `t` on the tweak after the last block.
    pub(crate) fn bulk(
        &self,
        cipher: &C,
        t: &mut [u8; BLOCK],
        data: &mut [u8],
        encrypt: bool,
    ) {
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

        // Each tweak is the one before it multiplied by alpha, so a
        // group's worth is a chain of dependent shifts that the
        // cipher would otherwise wait out. Two buffers, and the next
        // group's tweaks worked out before the current group is run:
        // the chain is on the integer ports and the cipher on the
        // vector ones, so one covers the other.
        let mut buf = [Tweaks::new(), Tweaks::new()];
        let mut slot = 0usize;
        let mut value = u128::from_le_bytes(*t);

        let blocks = data.len() / BLOCK;
        let base = data.as_mut_ptr();
        // The widest body this processor has for as far as whole
        // groups of that width reach, then the narrower one, then a
        // body of exactly the blocks left.
        let mut done = 0;
        if self.wide && blocks >= WIDE_GROUP {
            // SAFETY: as for the bodies below: the instructions were
            // confirmed when the mode was built, the wider ones with
            // them, and `data` holds `blocks` blocks.
            value = unsafe { long(bodies, rk, rounds, value, base, blocks) };
            done = blocks;
        }
        let mut take = (blocks - done).min(GROUP);
        value = if take <= AT_ONCE {
            fill::<true>(&mut buf[slot], take, value)
        } else {
            fill::<false>(&mut buf[slot], take, value)
        };
        while done < blocks {
            let next = (blocks - done - take).min(GROUP);
            if next > 0 {
                value = fill::<false>(&mut buf[1 - slot], next, value);
            }
            // SAFETY: the instructions were confirmed when the mode
            // was built, the schedule holds `rounds + 1` round keys,
            // the blocks from `done` are exactly the ones this body
            // handles and lie within `data`, and the buffer holds one
            // tweak for each of them.
            unsafe {
                bodies.narrow[take - 1](
                    rk,
                    rounds,
                    buf[slot].as_ptr(),
                    base.add(done * BLOCK),
                );
            }
            done += take;
            slot = 1 - slot;
            take = next;
        }
        *t = value.to_le_bytes();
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
            bodies.narrow[take - 1](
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

/// A body: the round keys, the round count, the tweaks, the data.
type Body = unsafe fn(*const u32, usize, *const u8, *mut u8);

/// The wider loop: the round keys, the round count, the tweak, the
/// data, how many groups, and room for a group of tweaks, where it
/// leaves the tweaks of the sixteen blocks after the last.
type Run = unsafe fn(*const u32, usize, u128, *mut u8, usize, *mut u8);

/// The bodies for one direction: the wider loop, and one for each
/// count of blocks up to a group of the narrower width.
struct Bodies {
    wide: Run,
    narrow: [Body; GROUP],
}

/// Defines one body: the listed registers, loaded from the listed
/// offsets, each combined with its tweak, put through the rounds, and
/// combined with its tweak again on the way to a single store.
///
/// Written once and used in both directions. Everything is in the
/// VEX encoding, so no instruction destroys an input that is still
/// wanted and the tweaks can be memory operands.
macro_rules! body {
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

/// Defines the eight narrower bodies and the wider loop, for one
/// direction.
macro_rules! direction {
    ($table:ident, $mid:literal, $last:literal,
     $w1:ident, $w2:ident, $w3:ident, $w4:ident,
     $w5:ident, $w6:ident, $w7:ident, $w8:ident, $wide:ident) => {
        body!($w1, $mid, $last, [("xmm0", "0")]);
        body!($w2, $mid, $last, [("xmm0", "0"), ("xmm1", "16")]);
        body!(
            $w3,
            $mid,
            $last,
            [("xmm0", "0"), ("xmm1", "16"), ("xmm2", "32")]
        );
        body!(
            $w4,
            $mid,
            $last,
            [
                ("xmm0", "0"),
                ("xmm1", "16"),
                ("xmm2", "32"),
                ("xmm3", "48")
            ]
        );
        body!(
            $w5,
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
        body!(
            $w6,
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
        body!(
            $w7,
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
        body!(
            $w8,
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
    wide_decrypt
);

#[cfg(test)]
mod tests {
    use super::*;

    /// The tweaks in `tweaks`, of which the first `take` were written.
    fn read(tweaks: &Tweaks, take: usize) -> [u128; WIDE_GROUP] {
        core::array::from_fn(|i| {
            if i >= take {
                return 0;
            }
            // SAFETY: the first `take` tweaks were written.
            let block =
                unsafe { tweaks.as_ptr().cast::<[u8; BLOCK]>().add(i).read() };
            u128::from_le_bytes(block)
        })
    }

    /// Values whose top bits, the ones that come back through the
    /// polynomial, are nothing, everything and something between.
    const STARTS: [u128; 5] = [
        1,
        u128::MAX,
        0x80 << 120,
        0xa5 << 120 | 0x0123_4567_89ab_cdef,
        0x00ff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
    ];

    /// However a group's tweaks are stored, they are the chain: each
    /// the one before multiplied by alpha, and the value handed back
    /// the one after the last.
    #[test]
    fn every_fill_is_the_chain() {
        for start in STARTS {
            let mut chain = [0u128; WIDE_GROUP + 1];
            chain[0] = start;
            for i in 1..chain.len() {
                chain[i] = super::super::alpha(chain[i - 1]);
            }

            // The single store needs AVX, as the bodies do.
            let avx = std::is_x86_feature_detected!("avx");
            for take in 0..=WIDE_GROUP {
                let mut expected = [0u128; WIDE_GROUP];
                expected[..take].copy_from_slice(&chain[..take]);
                let mut tweaks = Tweaks::new();
                let next = fill::<false>(&mut tweaks, take, start);
                assert_eq!(next, chain[take], "{take}");
                assert_eq!(read(&tweaks, take), expected, "{take}");
                if avx {
                    let mut tweaks = Tweaks::new();
                    let next = fill::<true>(&mut tweaks, take, start);
                    assert_eq!(next, chain[take], "{take} at once");
                    assert_eq!(read(&tweaks, take), expected, "{take}");
                }
            }
        }
    }
}

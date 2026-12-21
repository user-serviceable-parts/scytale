//! CCM as one loop, for processors with the AES instructions.
//!
//! The two halves of CCM run the cipher at different rates: the
//! counter mode keystream could take every block at once, while the
//! CBC-MAC chains, each block waiting on the one before it. Called in
//! turn, the MAC sets the pace of the whole and the keystream is then
//! a second pass on top. Written as one loop, each iteration issues
//! one keystream block beside one MAC block, and neither depends on
//! the other's result within the iteration beyond the plaintext
//! itself, so the processor runs them together and the keystream
//! costs little more than the ports it occupies.
//!
//! # The keystream is a block ahead
//!
//! When decrypting, the plaintext the MAC takes is the ciphertext
//! with its keystream on it, so the MAC block would wait for that
//! keystream block as well as for its own chain. So the keystream is
//! made a block early: each iteration uses the block in hand, and
//! makes the next one in the same rounds as the MAC block, a pair of
//! instructions to a round key. The first comes from
//! [`Engine::start`], which makes it beside the message's two other
//! first blocks, and the one left over at the end is the keystream
//! for a message's last part of a block. With the keystream made
//! inside the iteration that used it, a sixteen-byte message waited
//! one whole encryption before its MAC could start, and decrypting
//! one cost two thirds as much again as encrypting it.
//!
//! # The chain between blocks
//!
//! Each iteration finishes the previous MAC block's last round and
//! starts the next. AESENCLAST ends by XORing in its round key, and
//! what happens to the chain next is the plaintext block and the first
//! round key; the three are folded into one key made off the chain's
//! path, so the chain waits for the rounds and nothing else. That
//! folded key carries the last round key a second time, cancelling
//! the one the round put in. The chain a call starts from has had its
//! last round already, so it is brought in with that key XORed back
//! on and then through AESDECLAST under a zero key, which undoes the
//! byte substitution and the row shift and nothing more: the loop's
//! first AESENCLAST then gives exactly the chain it was given.
//!
//! # Availability
//!
//! [`Engine::of`] asks for AES-NI. The loop is written in the VEX
//! encoding, for its three-operand forms, and again in the older
//! one for a processor without AVX.

#![allow(unsafe_code)]

use crate::cipher::BlockCipher;
use crate::cipher::aes::x86_64::{Keys, keys};
use crate::features::Chosen;
use crate::kernel::Kernel;

/// The block the loop works in.
const BLOCK: usize = 16;

/// The interleaved loop, and how to reach the key it runs under.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
    /// Whether the processor has AVX, and so which encoding runs.
    vex: bool,
}

/// By hand rather than derived: nothing here is a cipher, only the
/// way to reach one's round keys, so this clones whatever `C` is.
impl<C> Clone for Engine<C> {
    fn clone(&self) -> Self {
        Engine {
            keys: self.keys,
            vex: self.vex,
        }
    }
}

impl<C: BlockCipher> Engine<C> {
    /// The engine `kernel` names, or `None` where it is not one of
    /// this file's or `C` is not a cipher it is written for. Both of
    /// the AES kernels with AVX run the one loop: a chain has nothing
    /// for wider registers to do. That the processor has the instructions is
    /// settled by whoever chose the kernel, from its row in counter
    /// mode's list.
    pub(crate) fn of(chosen: Chosen<Kernel>) -> Option<Self> {
        let vex = match chosen.kernel() {
            Kernel::Vaes | Kernel::Aesni => true,
            Kernel::Sse => false,
            _ => return None,
        };
        Some(Engine {
            keys: keys::<C>()?,
            vex,
        })
    }

    /// Starts a message. `a0` is counter zero and `b0` the MAC's
    /// first block, as little-endian numbers. Into `blocks`, in
    /// order: counter zero encrypted; the MAC's first block
    /// encrypted; counter one; and counter one encrypted, the first
    /// block of keystream.
    ///
    /// Returns whether it ran, which it does wherever the engine was
    /// built for this cipher.
    pub(crate) fn start(
        &self,
        cipher: &C,
        a0: u128,
        b0: u128,
        blocks: &mut [[u8; BLOCK]; 4],
    ) -> bool {
        let Some(schedule) = (self.keys)(cipher) else {
            return false;
        };
        // SAFETY: the instructions were confirmed when the engine was
        // built, the schedule holds `rounds + 1` round keys, and
        // there is room for the four blocks written.
        let first = if self.vex { first } else { first_sse };
        unsafe {
            first(
                schedule.keys(),
                schedule.rounds(),
                [a0 as u64, (a0 >> 64) as u64],
                [b0 as u64, (b0 >> 64) as u64],
                blocks.as_mut_ptr().cast(),
            );
        }
        true
    }

    /// Runs CCM over `data`, a whole number of blocks: the keystream
    /// from `counter`, and the MAC from `chain` over the plaintext.
    /// `encrypt` says which side of the keystream the plaintext is on.
    /// `ahead` is the keystream block at `counter`. Leaves `counter`
    /// at the block after the last, `ahead` at its keystream, and
    /// `chain` at the MAC so far.
    ///
    /// Returns whether it ran, which it does wherever the engine was
    /// built for this cipher and the counter's low 32 bits do not wrap
    /// inside the run or just after it, which would take 64
    /// gigabytes.
    pub(crate) fn run(
        &self,
        cipher: &C,
        chain: &mut [u8; BLOCK],
        counter: &mut [u8; BLOCK],
        ahead: &mut [u8; BLOCK],
        data: &mut [u8],
        encrypt: bool,
    ) -> bool {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let blocks = data.len() / BLOCK;
        let Some(schedule) = (self.keys)(cipher) else {
            return false;
        };
        let low = u32::from_be_bytes([
            counter[12],
            counter[13],
            counter[14],
            counter[15],
        ]);
        // Counted in `u64`: the room is a counter-space quantity
        // bounded by 2^32 by the standard, not a length of memory,
        // and 2^32 does not fit a 32-bit `usize`. These files are
        // built only for 64-bit architectures, so the cast was safe
        // where it stood, but the shape is the one that bites.
        //
        // The loop makes the keystream of the block after the last
        // as well, so that one must not wrap either.
        let room = u64::from(u32::MAX - low) + 1;
        if blocks == 0 || room <= blocks as u64 {
            return false;
        }
        let run = match (self.vex, encrypt) {
            (true, true) => seal,
            (true, false) => open,
            (false, true) => seal_sse,
            (false, false) => open_sse,
        };
        // SAFETY: the instructions were confirmed when the engine was
        // built, the schedule holds `rounds + 1` round keys, `data` is
        // `blocks` whole blocks with at least one, and the counter's
        // low word does not wrap within them or the one after.
        unsafe {
            run(
                schedule.keys(),
                schedule.rounds(),
                chain.as_mut_ptr(),
                counter.as_ptr(),
                ahead.as_mut_ptr(),
                data.as_mut_ptr(),
                blocks,
                low,
            );
        }
        *counter = u128::from_be_bytes(*counter)
            .wrapping_add(blocks as u128)
            .to_be_bytes();
        true
    }
}

/// A message's three first blocks through the cipher side by side;
/// see [`Engine::start`] for what they are and the order they are
/// written in.
///
/// The blocks arrive as words in registers and each result leaves in
/// one store, so that the loop reading a block next finds it whole.
///
/// # Safety
/// Requires AES-NI and AVX; `rk` must point at `rounds + 1` round
/// keys, and `out` at room for four blocks.
unsafe fn first(
    rk: *const u32,
    rounds: usize,
    a0: [u64; 2],
    b0: [u64; 2],
    out: *mut u8,
) {
    unsafe {
        core::arch::asm!(
            "vmovq xmm0, {al}",
            "vpinsrq xmm0, xmm0, {ah}, 1",
            "vmovq xmm1, {bl}",
            "vpinsrq xmm1, xmm1, {bh}, 1",
            // Counter one: the counter field is big-endian, so its
            // low byte is the block's last, the top of the high word.
            "bts {ah}, 56",
            "vpinsrq xmm2, xmm0, {ah}, 1",
            "vmovdqu [{out} + 32], xmm2",
            "vmovdqu xmm8, [{rk}]",
            "vpxor xmm0, xmm0, xmm8",
            "vpxor xmm1, xmm1, xmm8",
            "vpxor xmm2, xmm2, xmm8",
            crate::cipher::aes::x86_64::straight_rounds!(
                vex, "vmovdqu", "xmm8", "vaesenc", "vaesenclast",
                ["xmm0", "xmm1", "xmm2"]),
            "vmovdqu [{out}], xmm0",
            "vmovdqu [{out} + 16], xmm1",
            "vmovdqu [{out} + 48], xmm2",
            rk = in(reg) rk,
            nr = in(reg) rounds,
            last = in(reg) rk.add(4 * rounds),
            al = in(reg) a0[0],
            ah = inout(reg) a0[1] => _,
            bl = in(reg) b0[0],
            bh = in(reg) b0[1],
            out = in(reg) out,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm8") _,
            options(nostack),
        );
    }
}

/// The loop, written once for both directions. `$plain` names the
/// register the plaintext block is in once the keystream has been
/// applied: the input when sealing, the output when opening.
macro_rules! ccm_loop {
    ($name:ident, $plain:literal, $doc:literal) => {
        #[doc = $doc]
        ///
        /// # Safety
        /// Requires AES-NI and AVX; `rk` must point at `rounds + 1`
        /// round keys, `chain`, `counter` and `ahead` at a block
        /// each, and `data` at `blocks` blocks, with `blocks >= 1`.
        /// `low` is the counter's last four bytes read big-endian,
        /// which must not wrap within the blocks or the one after
        /// them, and `ahead` holds that counter's keystream block,
        /// and is left holding the one for the block after the last.
        #[allow(clippy::too_many_arguments)]
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            chain: *mut u8,
            counter: *const u8,
            ahead: *mut u8,
            data: *mut u8,
            blocks: usize,
            low: u32,
        ) {
            unsafe {
                core::arch::asm!(
                    "vmovdqu xmm2, [{rk}]",
                    "vpxor xmm8, xmm2, [{last}]",
                    "vmovdqu xmm7, [{counter}]",
                    "vpxor xmm6, xmm6, xmm6",
                    "vmovdqu xmm0, [{chain}]",
                    "vpxor xmm0, xmm0, [{last}]",
                    "vaesdeclast xmm0, xmm0, xmm6",
                    "vmovdqu xmm1, [{ahead}]",
                    "3:",
                    // This block, under the keystream in hand.
                    "vmovdqu xmm3, [{data}]",
                    "vpxor xmm4, xmm3, xmm1",
                    "vmovdqu [{data}], xmm4",
                    // The previous MAC block's last round, with this
                    // plaintext block and the first round key folded
                    // into its key.
                    concat!("vpxor xmm5, xmm8, ", $plain),
                    "vaesenclast xmm0, xmm0, xmm5",
                    // The next keystream block, and this MAC block's
                    // rounds beside its own.
                    "inc {low:e}",
                    "mov {t:e}, {low:e}",
                    "bswap {t:e}",
                    "vpinsrd xmm1, xmm7, {t:e}, 3",
                    "vpxor xmm1, xmm1, xmm2",
                    "lea {k}, [{rk} + 16]",
                    "mov {n}, {nr}",
                    "2:",
                    "vmovdqu xmm5, [{k}]",
                    "vaesenc xmm0, xmm0, xmm5",
                    "vaesenc xmm1, xmm1, xmm5",
                    "add {k}, 16",
                    "dec {n}",
                    "jnz 2b",
                    "vaesenclast xmm1, xmm1, [{k}]",
                    "add {data}, 16",
                    "dec {blocks}",
                    "jnz 3b",
                    "vaesenclast xmm0, xmm0, [{k}]",
                    "vmovdqu [{chain}], xmm0",
                    "vmovdqu [{ahead}], xmm1",
                    rk = in(reg) rk,
                    last = in(reg) rk.add(4 * rounds),
                    nr = in(reg) rounds - 1,
                    chain = in(reg) chain,
                    counter = in(reg) counter,
                    ahead = in(reg) ahead,
                    data = inout(reg) data => _,
                    blocks = inout(reg) blocks => _,
                    low = inout(reg) low => _,
                    t = out(reg) _,
                    k = out(reg) _,
                    n = out(reg) _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _,
                    out("xmm3") _, out("xmm4") _, out("xmm5") _,
                    out("xmm6") _, out("xmm7") _, out("xmm8") _,
                    options(nostack),
                );
            }
        }
    };
}

ccm_loop!(
    seal,
    "xmm3",
    "Encrypts a run of blocks and takes the MAC over what they were."
);
ccm_loop!(
    open,
    "xmm4",
    "Decrypts a run of blocks and takes the MAC over what they are."
);

/// [`first`] in the encoding older than AVX.
///
/// # Safety
/// Requires AES-NI; `rk` must point at `rounds + 1` round keys, and
/// `out` at room for four blocks.
unsafe fn first_sse(
    rk: *const u32,
    rounds: usize,
    a0: [u64; 2],
    b0: [u64; 2],
    out: *mut u8,
) {
    unsafe {
        core::arch::asm!(
            "movq xmm0, {al}",
            "movq xmm3, {ah}",
            "punpcklqdq xmm0, xmm3",
            "movq xmm1, {bl}",
            "movq xmm3, {bh}",
            "punpcklqdq xmm1, xmm3",
            // Counter one: the counter field is big-endian, so its
            // low byte is the block's last, the top of the high word.
            "bts {ah}, 56",
            "movq xmm2, {al}",
            "movq xmm3, {ah}",
            "punpcklqdq xmm2, xmm3",
            "movdqu [{out} + 32], xmm2",
            "movdqu xmm8, [{rk}]",
            "pxor xmm0, xmm8",
            "pxor xmm1, xmm8",
            "pxor xmm2, xmm8",
            crate::cipher::aes::x86_64::straight_rounds!(
                legacy, "movdqu", "xmm8", "aesenc", "aesenclast",
                ["xmm0", "xmm1", "xmm2"]),
            "movdqu [{out}], xmm0",
            "movdqu [{out} + 16], xmm1",
            "movdqu [{out} + 48], xmm2",
            rk = in(reg) rk,
            nr = in(reg) rounds,
            last = in(reg) rk.add(4 * rounds),
            al = in(reg) a0[0],
            ah = inout(reg) a0[1] => _,
            bl = in(reg) b0[0],
            bh = in(reg) b0[1],
            out = in(reg) out,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm8") _,
            options(nostack),
        );
    }
}

/// [`ccm_loop`] in the encoding older than AVX. An instruction there
/// overwrites one of its operands and reads memory only where it is
/// aligned, which the round keys and the data are not promised to
/// be, so each comes through a register first, off the chain's path.
/// The counter goes into its block by a shift and an OR, the insert
/// being newer than this encoding may assume: the block is kept with
/// its last four bytes clear for that.
macro_rules! ccm_loop_sse {
    ($name:ident, $plain:literal, $doc:literal) => {
        #[doc = $doc]
        ///
        /// # Safety
        /// As the loop in the newer encoding, less AVX.
        #[allow(clippy::too_many_arguments)]
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            chain: *mut u8,
            counter: *const u8,
            ahead: *mut u8,
            data: *mut u8,
            blocks: usize,
            low: u32,
        ) {
            unsafe {
                core::arch::asm!(
                    "movdqu xmm2, [{rk}]",
                    "movdqu xmm9, [{last}]",
                    "movdqa xmm8, xmm9",
                    "pxor xmm8, xmm2",
                    "movdqu xmm7, [{counter}]",
                    "pslldq xmm7, 4",
                    "psrldq xmm7, 4",
                    "pxor xmm6, xmm6",
                    "movdqu xmm0, [{chain}]",
                    "pxor xmm0, xmm9",
                    "aesdeclast xmm0, xmm6",
                    "movdqu xmm1, [{ahead}]",
                    "3:",
                    // This block, under the keystream in hand.
                    "movdqu xmm3, [{data}]",
                    "movdqa xmm4, xmm3",
                    "pxor xmm4, xmm1",
                    "movdqu [{data}], xmm4",
                    // The previous MAC block's last round, with this
                    // plaintext block and the first round key folded
                    // into its key.
                    "movdqa xmm5, xmm8",
                    concat!("pxor xmm5, ", $plain),
                    "aesenclast xmm0, xmm5",
                    // The next keystream block, and this MAC block's
                    // rounds beside its own.
                    "inc {low:e}",
                    "mov {t:e}, {low:e}",
                    "bswap {t:e}",
                    "movd xmm1, {t:e}",
                    "pslldq xmm1, 12",
                    "por xmm1, xmm7",
                    "pxor xmm1, xmm2",
                    "lea {k}, [{rk} + 16]",
                    "mov {n}, {nr}",
                    "2:",
                    "movdqu xmm5, [{k}]",
                    "aesenc xmm0, xmm5",
                    "aesenc xmm1, xmm5",
                    "add {k}, 16",
                    "dec {n}",
                    "jnz 2b",
                    "aesenclast xmm1, xmm9",
                    "add {data}, 16",
                    "dec {blocks}",
                    "jnz 3b",
                    "aesenclast xmm0, xmm9",
                    "movdqu [{chain}], xmm0",
                    "movdqu [{ahead}], xmm1",
                    rk = in(reg) rk,
                    last = in(reg) rk.add(4 * rounds),
                    nr = in(reg) rounds - 1,
                    chain = in(reg) chain,
                    counter = in(reg) counter,
                    ahead = in(reg) ahead,
                    data = inout(reg) data => _,
                    blocks = inout(reg) blocks => _,
                    low = inout(reg) low => _,
                    t = out(reg) _,
                    k = out(reg) _,
                    n = out(reg) _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _,
                    out("xmm3") _, out("xmm4") _, out("xmm5") _,
                    out("xmm6") _, out("xmm7") _, out("xmm8") _,
                    out("xmm9") _,
                    options(nostack),
                );
            }
        }
    };
}

ccm_loop_sse!(
    seal_sse,
    "xmm3",
    "Encrypts a run of blocks and takes the MAC over what they were."
);
ccm_loop_sse!(
    open_sse,
    "xmm4",
    "Decrypts a run of blocks and takes the MAC over what they are."
);

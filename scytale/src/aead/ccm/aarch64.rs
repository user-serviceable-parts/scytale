//! CCM as one loop, for the ARMv8 cryptography extension.
//!
//! The two halves of CCM run the cipher at different rates: the
//! counter mode keystream takes eight blocks at a time, while the
//! CBC-MAC chains, each block waiting on the one before it. Called in
//! turn, the MAC sets the pace and the keystream is a second pass on
//! top, with its own loads and stores. Written as one loop, a group
//! of eight keystream blocks is issued among the rounds of the eight
//! MAC blocks it belongs to, where the MAC chain's latency has room
//! for it, and the second pass over the data is gone.
//!
//! The group is eight because that is what
//! [`ctr::aarch64`](crate::cipher::mode::ctr::aarch64) uses, and the
//! point here is to keep its width rather than trade it away: a group
//! of eight keystream blocks is the same eighty round instructions as
//! the eight MAC blocks beside it, so neither side is starved.
//!
//! # The plaintext in the round key
//!
//! `aese` adds its round key before it substitutes, so the block a
//! CBC-MAC chains into the cipher need never be exclusive-ored onto
//! the chain at all: the plaintext goes into the first round key
//! instead, off the chain's path, and the chain then waits for the
//! rounds and nothing else.
//!
//! # The keystream is a block ahead
//!
//! When opening, the plaintext the MAC takes is the ciphertext with
//! its keystream on it, and no block of it exists until its keystream
//! block has run every round. So the keystream is made a block early:
//! [`Engine::start`] makes the first beside the message's two other
//! first blocks, and each pass of the loop uses the block in hand and
//! makes the next in the same rounds as the MAC block. The one left
//! over at the end is the keystream for a message's last part of a
//! block. Opening took two passes before, the keystream eight wide
//! and then the MAC's chain; the chain sets the pace of both, and one
//! pass at that pace is the second pass saved.
//!
//! Both states are held without their last round key between passes.
//! Sealing, that key, the first round key and the plaintext are one
//! key made off the chain's path. Opening, the plaintext is the
//! keystream on the ciphertext, and the two last round keys cancel:
//! the chain's first key is the ciphertext, the first round key and
//! the keystream's state, one exclusive-or after it.
//!
//! # Groups when sealing
//!
//! Sealing eight blocks or more, the blocks short of a whole number
//! of groups go first, a block ahead, and the groups after them. The
//! groups do not keep a block in hand, so a part of a block after
//! them takes counter mode's own call.
//!
//! # Availability
//!
//! [`Engine::of`] asks for the extension and nothing more; the loop
//! is the baseline instructions.

#![allow(unsafe_code)]

use crate::cipher::BlockCipher;
use crate::cipher::aes::aarch64::{Keys, keys};
use crate::cipher::mode::ctr::aarch64::{BSWAP, GROUP, OFFSETS};
use crate::features::Chosen;
use crate::kernel::Kernel;

/// The block the loop works in.
const BLOCK: usize = 16;

/// The interleaved loop, and how to reach the key it runs under.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
}

/// By hand rather than derived: nothing here is a cipher, only the
/// way to reach one's round keys, so this clones whatever `C` is.
impl<C> Clone for Engine<C> {
    fn clone(&self) -> Self {
        Engine { keys: self.keys }
    }
}

impl<C: BlockCipher> Engine<C> {
    /// The engine for this cipher, or `None` where `C` is not a cipher
    /// this is written for. That the processor has the instructions
    /// is settled by whoever chose the kernel, from its row in
    /// counter mode's list.
    ///
    /// The extension has one kernel here, so anything but
    /// [`Kernel::Armv8`] is answered with nothing.
    pub(crate) fn of(chosen: Chosen<Kernel>) -> Option<Self> {
        if chosen.kernel() != Kernel::Armv8 {
            return None;
        }
        Some(Engine { keys: keys::<C>()? })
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
    /// at the block after the last and `chain` at the MAC so far.
    ///
    /// Returns `None` where it did not run, and otherwise whether
    /// `ahead` was left at the keystream of the block after the last,
    /// which it is unless the groups ran. It runs wherever the engine
    /// was built for this cipher and the counter's low 32 bits do not
    /// wrap inside the run or just after it, which would take 64
    /// gigabytes.
    pub(crate) fn run(
        &self,
        cipher: &C,
        chain: &mut [u8; BLOCK],
        counter: &mut [u8; BLOCK],
        ahead: &mut [u8; BLOCK],
        data: &mut [u8],
        encrypt: bool,
    ) -> Option<bool> {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let blocks = data.len() / BLOCK;
        let schedule = (self.keys)(cipher)?;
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
            return None;
        }
        let groups = if encrypt { blocks / GROUP } else { 0 };
        let single = blocks - groups * GROUP;
        let (singles, grouped) = data.split_at_mut(single * BLOCK);
        if single > 0 {
            let run = if encrypt { seal } else { open };
            // SAFETY: the instructions were confirmed when the engine
            // was built, the schedule holds `rounds + 1` round keys,
            // `singles` is `single` whole blocks with at least one,
            // and the counter's low word does not wrap within them
            // or the one after.
            unsafe {
                run(
                    schedule.keys(),
                    schedule.rounds(),
                    chain.as_mut_ptr(),
                    counter.as_ptr(),
                    ahead.as_mut_ptr(),
                    singles.as_mut_ptr(),
                    single,
                    low,
                );
            }
        }
        if groups > 0 {
            // The counter the groups start from and move along; the
            // caller's own is advanced once at the end.
            let mut block = u128::from_be_bytes(*counter)
                .wrapping_add(single as u128)
                .to_be_bytes();
            // SAFETY: as above, and `grouped` holds `groups` whole
            // groups.
            unsafe {
                seal_groups(
                    schedule.keys(),
                    schedule.rounds(),
                    chain.as_mut_ptr(),
                    block.as_mut_ptr(),
                    grouped.as_mut_ptr(),
                    groups,
                );
            }
        }
        *counter = u128::from_be_bytes(*counter)
            .wrapping_add(blocks as u128)
            .to_be_bytes();
        Some(groups == 0)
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
/// Requires the AES instructions; `rk` must point at `rounds + 1`
/// round keys, and `out` at room for four blocks.
#[target_feature(enable = "aes")]
#[rustfmt::skip]
unsafe fn first(
    rk: *const u32,
    rounds: usize,
    a0: [u64; 2],
    b0: [u64; 2],
    out: *mut u8,
) {
    unsafe {
        core::arch::asm!(
            "fmov d0, {al}",
            "mov v0.d[1], {ah}",
            "fmov d1, {bl}",
            "mov v1.d[1], {bh}",
            // Counter one: the counter field is big-endian, so its
            // low byte is the block's last, the top of the high word.
            "orr {ah}, {ah}, #0x0100000000000000",
            "fmov d2, {al}",
            "mov v2.d[1], {ah}",
            "str q2, [{out}, #32]",
            "ld1 {{v3.16b}}, [{rk}], #16",
            "2:",
            "aese v0.16b, v3.16b",
            "aesmc v0.16b, v0.16b",
            "aese v1.16b, v3.16b",
            "aesmc v1.16b, v1.16b",
            "aese v2.16b, v3.16b",
            "aesmc v2.16b, v2.16b",
            "ld1 {{v3.16b}}, [{rk}], #16",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "ld1 {{v4.16b}}, [{rk}]",
            "aese v0.16b, v3.16b",
            "aese v1.16b, v3.16b",
            "aese v2.16b, v3.16b",
            "eor v0.16b, v0.16b, v4.16b",
            "eor v1.16b, v1.16b, v4.16b",
            "eor v2.16b, v2.16b, v4.16b",
            "str q0, [{out}]",
            "str q1, [{out}, #16]",
            "str q2, [{out}, #48]",
            rk = inout(reg) rk => _,
            n = inout(reg) rounds - 1 => _,
            al = in(reg) a0[0],
            ah = inout(reg) a0[1] => _,
            bl = in(reg) b0[0],
            bh = in(reg) b0[1],
            out = in(reg) out,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _,
            options(nostack),
        );
    }
}

/// The loop a block ahead, written once for both directions. `$key`
/// makes the MAC block's first key in `v7`: `v4` is the block as it
/// was read, `v5` that block with the keystream's state on it, `v16`
/// the first round key and `v19` the first and last together.
macro_rules! ahead_loop {
    ($name:ident, $key:literal, $doc:literal) => {
#[doc = $doc]
        ///
        /// # Safety
        /// Requires the AES instructions; `rk` must point at
        /// `rounds + 1` round keys, `chain`, `counter` and `ahead`
        /// at a block each, and `data` at `blocks` blocks, with
        /// `blocks >= 1`. `low` is the counter's last four bytes
        /// read big-endian, which must not wrap within the blocks
        /// or the one after them, and `ahead` holds that counter's
        /// keystream block, and is left holding the one for the
        /// block after the last.
        #[target_feature(enable = "aes")]
        #[allow(clippy::too_many_arguments)]
        #[rustfmt::skip]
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
                    "ld1 {{v16.16b}}, [{rk}]",
                    "ld1 {{v18.16b}}, [{last}]",
                    "eor v19.16b, v16.16b, v18.16b",
                    "ld1 {{v17.16b}}, [{counter}]",
                    "ld1 {{v0.16b}}, [{chain}]",
                    "ld1 {{v1.16b}}, [{ahead}]",
                    // Both as they stood before the last round key.
                    "eor v0.16b, v0.16b, v18.16b",
                    "eor v1.16b, v1.16b, v18.16b",
                    "3:",
                    // This block, under the keystream in hand.
                    "ld1 {{v4.16b}}, [{data}]",
                    "eor v5.16b, v4.16b, v1.16b",
                    $key,
                    "eor v5.16b, v5.16b, v18.16b",
                    "st1 {{v5.16b}}, [{data}], #16",
                    // The next keystream block, and this MAC block's
                    // rounds beside its own.
                    "add {low:w}, {low:w}, #1",
                    "rev {t:w}, {low:w}",
                    "mov v1.16b, v17.16b",
                    "mov v1.s[3], {t:w}",
                    "aese v0.16b, v7.16b",
                    "aesmc v0.16b, v0.16b",
                    "aese v1.16b, v16.16b",
                    "aesmc v1.16b, v1.16b",
                    "add {k}, {rk}, #16",
                    "mov {n}, {nr}",
                    "2:",
                    "ld1 {{v2.16b}}, [{k}], #16",
                    "aese v0.16b, v2.16b",
                    "aesmc v0.16b, v0.16b",
                    "aese v1.16b, v2.16b",
                    "aesmc v1.16b, v1.16b",
                    "subs {n}, {n}, #1",
                    "b.ne 2b",
                    "ld1 {{v2.16b}}, [{k}]",
                    "aese v0.16b, v2.16b",
                    "aese v1.16b, v2.16b",
                    "subs {blocks}, {blocks}, #1",
                    "b.ne 3b",
                    "eor v0.16b, v0.16b, v18.16b",
                    "eor v1.16b, v1.16b, v18.16b",
                    "st1 {{v0.16b}}, [{chain}]",
                    "st1 {{v1.16b}}, [{ahead}]",
                    rk = in(reg) rk,
                    last = in(reg) rk.add(4 * rounds),
                    nr = in(reg) rounds - 2,
                    chain = in(reg) chain,
                    counter = in(reg) counter,
                    ahead = in(reg) ahead,
                    data = inout(reg) data => _,
                    blocks = inout(reg) blocks => _,
                    low = inout(reg) low => _,
                    t = out(reg) _,
                    k = out(reg) _,
                    n = out(reg) _,
                    out("v0") _, out("v1") _, out("v2") _, out("v4") _,
                    out("v5") _, out("v7") _, out("v16") _,
                    out("v17") _, out("v18") _, out("v19") _,
                    options(nostack),
                );
            }
        }
    };
}

// The plaintext is what was read: the two round keys and it.
ahead_loop!(
    seal,
    "eor v7.16b, v4.16b, v19.16b",
    "Encrypts a run of blocks and takes the MAC over what they were."
);
// The plaintext is what is written, whose last round key cancels the
// chain's: the first round key and the keystream's state on the
// ciphertext.
ahead_loop!(
    open,
    "eor v7.16b, v5.16b, v16.16b",
    "Decrypts a run of blocks and takes the MAC over what they are."
);

/// One block of a group: the MAC block it belongs to, with the
/// plaintext already in `$pt`, and the keystream block `$ks` beside
/// it, sharing every round key after the first.
///
/// The two are the same ten rounds, so the keystream block finishes
/// where the MAC block does and neither waits for the other; eight of
/// these are a group.
#[rustfmt::skip]
macro_rules! group_block {
    ($ks:literal, $pt:literal) => {
        concat!(
            "eor v14.16b, v15.16b, ", $pt, ".16b\n",
            // Each round instruction stays next to the one that
            // mixes its columns: the processor fuses that pair, and
            // anything between them is a round of latency added to
            // the chain that sets the pace.
            "aese v13.16b, v14.16b\n",
            "aesmc v13.16b, v13.16b\n",
            "aese ", $ks, ".16b, v15.16b\n",
            "aesmc ", $ks, ".16b, ", $ks, ".16b\n",
            "add {k}, {rk}, #16\n",
            "mov {n}, {nr}\n",
            "2:\n",
            "ld1 {{v8.16b}}, [{k}], #16\n",
            "aese v13.16b, v8.16b\n",
            "aesmc v13.16b, v13.16b\n",
            "aese ", $ks, ".16b, v8.16b\n",
            "aesmc ", $ks, ".16b, ", $ks, ".16b\n",
            "subs {n}, {n}, #1\n",
            "b.ne 2b\n",
            "ld1 {{v8.16b, v9.16b}}, [{k}]\n",
            "aese v13.16b, v8.16b\n",
            "aese ", $ks, ".16b, v8.16b\n",
            "eor v13.16b, v13.16b, v9.16b\n",
            "eor ", $ks, ".16b, ", $ks, ".16b, v9.16b\n",
        )
    };
}

/// Whole groups of eight blocks: the keystream of a group issued
/// among the rounds of the MAC blocks it belongs to.
///
/// # Safety
/// Requires the AES instructions; `rk` must point at `rounds + 1`
/// round keys, `chain` and `counter` at a block each, and `data` at
/// `groups * 128` writable bytes, with `groups >= 1` and the
/// counter's low word not wrapping within them.
#[target_feature(enable = "aes")]
#[rustfmt::skip]
unsafe fn seal_groups(
    rk: *const u32,
    rounds: usize,
    chain: *mut u8,
    counter: *mut u8,
    data: *mut u8,
    groups: usize,
) {
    unsafe {
        core::arch::asm!(
            // The lane offsets and the group advance stay in
            // registers, as counter mode's loop keeps them.
            "ld1 {{v16.16b, v17.16b, v18.16b, v19.16b}}, [{offs}], #64",
            "ld1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{offs}], #64",
            "ld1 {{v12.16b}}, [{offs}]",
            "ld1 {{v10.16b}}, [{shuffle}]",
            // The base counter, byte-reversed so the field adds.
            "ld1 {{v11.16b}}, [{counter}]",
            "tbl v11.16b, {{v11.16b}}, v10.16b",
            "ld1 {{v15.16b}}, [{rk}]",
            "ld1 {{v13.16b}}, [{chain}]",
            "3:",
            "add v0.4s, v11.4s, v16.4s",
            "add v1.4s, v11.4s, v17.4s",
            "add v2.4s, v11.4s, v18.4s",
            "add v3.4s, v11.4s, v19.4s",
            "add v4.4s, v11.4s, v20.4s",
            "add v5.4s, v11.4s, v21.4s",
            "add v6.4s, v11.4s, v22.4s",
            "add v7.4s, v11.4s, v23.4s",
            "add v11.4s, v11.4s, v12.4s",
            "tbl v0.16b, {{v0.16b}}, v10.16b",
            "tbl v1.16b, {{v1.16b}}, v10.16b",
            "tbl v2.16b, {{v2.16b}}, v10.16b",
            "tbl v3.16b, {{v3.16b}}, v10.16b",
            "tbl v4.16b, {{v4.16b}}, v10.16b",
            "tbl v5.16b, {{v5.16b}}, v10.16b",
            "tbl v6.16b, {{v6.16b}}, v10.16b",
            "tbl v7.16b, {{v7.16b}}, v10.16b",
            // The plaintext, read before anything is stored over it.
            "add {p}, {data}, #64",
            "ld1 {{v24.16b, v25.16b, v26.16b, v27.16b}}, [{data}]",
            "ld1 {{v28.16b, v29.16b, v30.16b, v31.16b}}, [{p}]",
            group_block!("v0", "v24"),
            group_block!("v1", "v25"),
            group_block!("v2", "v26"),
            group_block!("v3", "v27"),
            group_block!("v4", "v28"),
            group_block!("v5", "v29"),
            group_block!("v6", "v30"),
            group_block!("v7", "v31"),
            // The keystream never reaches memory: it is XORed over
            // the data on the way to the two stores.
            "eor v0.16b, v0.16b, v24.16b",
            "eor v1.16b, v1.16b, v25.16b",
            "eor v2.16b, v2.16b, v26.16b",
            "eor v3.16b, v3.16b, v27.16b",
            "eor v4.16b, v4.16b, v28.16b",
            "eor v5.16b, v5.16b, v29.16b",
            "eor v6.16b, v6.16b, v30.16b",
            "eor v7.16b, v7.16b, v31.16b",
            "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{data}], #64",
            "st1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{data}], #64",
            "subs {groups}, {groups}, #1",
            "b.ne 3b",
            // Both back in block order.
            "tbl v11.16b, {{v11.16b}}, v10.16b",
            "st1 {{v11.16b}}, [{counter}]",
            "st1 {{v13.16b}}, [{chain}]",
            rk = in(reg) rk,
            nr = in(reg) rounds - 2,
            chain = in(reg) chain,
            counter = in(reg) counter,
            data = inout(reg) data => _,
            groups = inout(reg) groups => _,
            offs = inout(reg) OFFSETS.0.as_ptr() => _,
            shuffle = in(reg) BSWAP.0.as_ptr(),
            p = out(reg) _,
            k = out(reg) _,
            n = out(reg) _,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nostack),
        );
    }
}

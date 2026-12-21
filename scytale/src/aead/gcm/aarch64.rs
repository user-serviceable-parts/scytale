//! AES-GCM as one loop, for the ARMv8 cryptography extension.
//!
//! Counter mode and GHASH are independent of each other, and the
//! extension runs them on different pipes: `aese` and `aesmc` on the
//! one that does the cipher, `pmull` on the one that does polynomial
//! multiplication. Called one after the other, each waits while the
//! other's pipe stands idle, and the data is read and written twice.
//! Written as one loop, the hash costs little beyond the cipher it
//! rides along with.
//!
//! So this is a single loop over a group of eight blocks: the eight
//! counter blocks go through the rounds while the multiplications for
//! eight message blocks are issued between them, one to a round.
//!
//! There are thirty-two vector registers, so the blocks, the counter
//! constants, the hash's three running sums and its working pair all
//! stay in registers for the whole loop.
//!
//! # The one-group lag when encrypting
//!
//! GHASH covers the ciphertext, so when encrypting there is nothing
//! to hash until the cipher has produced it. The loop therefore
//! hashes the group before the one it is encrypting, and carries that
//! itself: it encrypts the first group with nothing beside it, runs
//! the interleaved loop over the rest, and hashes the last group on
//! the way out.
//!
//! Decrypting has no such problem, since the ciphertext is what
//! arrived, so there each group is hashed as it is decrypted.
//!
//! # Less than a group
//!
//! What is left after the groups, and a message that never fills
//! one, goes through the cipher as one pass of exactly its width,
//! the bodies counter mode keeps for one to seven blocks, and is
//! hashed as one run under one reduction.
//!
//! A message given whole goes further, since its end is in hand when
//! the hash reaches it: the last block of the additional data, the
//! message's blocks, the part of a block after them and the lengths
//! are all one run, and the tag leaves the register the reduction
//! left it in. A message of a block or two otherwise pays for four
//! reductions, each waiting on the one before.
//!
//! # Availability
//!
//! [`ARMV8`] asks for the AES instructions and the 64-bit
//! polynomial multiply, which arrive together as the cryptography
//! extension. Without them GCM uses the generic wrapper.

#![allow(unsafe_code)]

use super::super::ghash;
use super::{BLOCK, Direction};
use crate::cipher::mode::ctr::aarch64::{CounterBody, TAILS};
use crate::cipher::mode::{ByteOrder, add_counter};
// Re-exported so that GCM-SIV, which runs the same counter
// under a different byte order, can name one path whatever the
// architecture is.
use crate::align::At16;
use crate::cipher::BlockCipher;
pub(crate) use crate::cipher::aes::aarch64::Schedule;
pub(crate) use crate::cipher::aes::aarch64::armv8::Forward;
pub(crate) use crate::cipher::aes::aarch64::{Keys, keys};
use crate::features::Chosen;
use crate::kernel::Kernel;
use zeroize::Zeroize;

/// Blocks the loop takes at once, which is also how many powers of
/// the subkey the hash keeps.
const GROUP: usize = ghash::MAX_GROUP;

/// Bytes in one group.
const SPAN: usize = GROUP * BLOCK;

/// The field polynomial's low half in GHASH's reversed bit order.
const POLYNOMIAL: u64 = 0xc200_0000_0000_0000;

static OFFSETS: At16<[u32; 4 * GROUP + 4]> = {
    let mut w = [0u32; 4 * GROUP + 4];
    let mut i = 0;
    while i < GROUP {
        w[4 * i] = i as u32;
        i += 1;
    }
    w[4 * GROUP] = GROUP as u32;
    At16(w)
};

static BSWAP: At16<[u8; BLOCK]> =
    At16([15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]);

/// A block of ones and a block of zeros. Sixteen bytes read from
/// `16 - n` bytes in keep the first `n` bytes of a block and clear
/// the rest, and read from the start keep all of it.
static KEEP: [u8; 2 * BLOCK] = {
    let mut keep = [0u8; 2 * BLOCK];
    let mut i = 0;
    while i < BLOCK {
        keep[i] = 0xff;
        i += 1;
    }
    keep
};

/// Everything the hash works out from the subkey and never changes.
#[derive(Clone)]
pub(crate) struct Subkey {
    /// The subkey prepared for the multiply, for a block at a time.
    h: [u64; 2],
    /// Its powers, `H` first, for a whole group at once.
    powers: [[u64; 2]; GROUP],
}

// All of it is the hash's key, and enough to forge a tag, so it goes
// when the engine holding it does. Not `Copy`, so that there is one
// of these to wipe and not a copy left wherever one was handed on;
// the loops reach it by pointer.
impl Drop for Subkey {
    fn drop(&mut self) {
        self.h.zeroize();
        for power in self.powers.iter_mut() {
            power.zeroize();
        }
    }
}

impl Subkey {
    /// The powers of hash subkey `h`, or `None` where this processor
    /// has not the instructions to use them.
    fn new(h: &[u8; BLOCK], chosen: Chosen<Kernel>) -> Option<Self> {
        let fast = ghash::aarch64::Multiply::for_gcm(chosen)?;
        let h = fast.prepare(&[ghash::halve(&h[..8]), ghash::halve(&h[8..])]);
        let powers = ghash::powers_of(fast, &h);
        Some(Subkey { h, powers })
    }
}

/// GCM's bulk work and its hash, for one key.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
    subkey: Subkey,
}

/// By hand rather than derived: nothing here is a cipher, only a
/// pointer to the way to reach one's round keys, so this clones
/// whatever `C` is.
impl<C> Clone for Engine<C> {
    fn clone(&self) -> Self {
        Engine {
            keys: self.keys,
            subkey: self.subkey.clone(),
        }
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Engine<C> {
    /// The engine under hash subkey `h`, or `None` where this
    /// processor lacks the instructions or `C` is not a cipher this is
    /// written for.
    ///
    /// There is one kernel here, so anything but [`Kernel::Armv8`] is
    /// answered with nothing.
    pub(crate) fn of(h: &[u8; BLOCK], chosen: Chosen<Kernel>) -> Option<Self> {
        Some(Engine {
            keys: keys::<C>()?,
            subkey: Subkey::new(h, chosen)?,
        })
    }

    /// Which kernel this engine runs: the one there is.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        Kernel::Armv8
    }

    /// Starts a message under a 96-bit nonce: the tag mask, which is
    /// the first counter block encrypted, and the counter the message
    /// itself begins at. `false`, with nothing written, where `cipher`
    /// is not one whose round keys these instructions can read.
    ///
    /// The block is built and encrypted in a register and each result
    /// goes out in one store, so that the whole-block load that comes
    /// next has one store to be forwarded from and not several.
    pub(crate) fn start(
        &self,
        cipher: &C,
        nonce: &[u8; 12],
        mask: &mut [u8; BLOCK],
        counter: &mut [u8; BLOCK],
    ) -> bool {
        let Some(schedule) = (self.keys)(cipher) else {
            return false;
        };
        let (low, high) = halves(nonce);
        // SAFETY: an engine exists only where the list chose this
        // file's row, whose features include the AES instructions,
        // and the schedule holds `rounds + 1` round keys.
        unsafe {
            start_blocks(
                schedule.keys(),
                schedule.rounds(),
                low,
                high,
                mask.as_mut_ptr(),
                counter.as_mut_ptr(),
            )
        };
        true
    }

    /// A whole message under a 96-bit nonce, in one call: the
    /// counter over `data`, and the tag of it and `aad`, which the
    /// caller hands out or compares. `None`, with nothing written,
    /// where `cipher` is not one whose round keys these instructions
    /// can read. The caller has checked the lengths against the
    /// mode's limits.
    ///
    /// This is the message that arrives in pieces with everything
    /// known at once, and that is what it saves: the end of the
    /// message is in hand when the hash reaches it, so the last
    /// blocks and the lengths are hashed as one run with one
    /// reduction, where the pieces pay for a reduction each.
    pub(crate) fn whole(
        &self,
        cipher: &C,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        direction: Direction,
    ) -> Option<[u8; BLOCK]> {
        let schedule = (self.keys)(cipher)?;
        let (low, high) = halves(nonce);
        let (mut mask, mut counter) = ([0u8; BLOCK], [0u8; BLOCK]);
        // SAFETY: as in `start`.
        unsafe {
            start_blocks(
                schedule.keys(),
                schedule.rounds(),
                low,
                high,
                mask.as_mut_ptr(),
                counter.as_mut_ptr(),
            )
        };
        // The caller's check is what keeps these from overflowing.
        let aad_bits = (aad.len() as u64).wrapping_mul(8);
        let message_bits = (data.len() as u64).wrapping_mul(8);

        let mut hasher = Hasher::new(self);
        // A group or more goes through the loop that runs the cipher
        // and the hash together, which leaves only a part of a block
        // for the end. Less than a group is all the end's, and the
        // last block of the additional data can then wait and join
        // the same run, which is what a record's few bytes of header
        // would otherwise pay a reduction of their own for.
        let (aad, rest) = if data.len() >= SPAN {
            hasher.hash(aad);
            hasher.pad();
            let whole = data.len() - data.len() % BLOCK;
            let (bulk, rest) = data.split_at_mut(whole);
            hasher.bulk(cipher, &mut counter, direction, bulk);
            (&[][..], rest)
        } else {
            let (head, tail) =
                aad.split_at(aad.len().saturating_sub(1) / BLOCK * BLOCK);
            hasher.hash(head);
            (tail, data)
        };
        let tag = hasher.close(
            schedule,
            &counter,
            direction,
            aad,
            rest,
            [aad_bits, message_bits],
            &mask,
        );
        mask.zeroize();
        Some(tag)
    }
}

/// A 96-bit nonce as [`start_blocks`] takes it: its first eight bytes
/// and its last four, as little-endian words.
fn halves(nonce: &[u8; 12]) -> (u64, u32) {
    let [a, b, c, d, e, f, g, h, i, j, k, l] = *nonce;
    (
        u64::from_le_bytes([a, b, c, d, e, f, g, h]),
        u32::from_le_bytes([i, j, k, l]),
    )
}

// The running hash is a function of the subkey and the message, and
// the buffered block is the caller's data.
impl<C> Drop for Hasher<'_, C> {
    fn drop(&mut self) {
        self.y.zeroize();
        self.block.zeroize();
        self.used.zeroize();
    }
}

/// One message going by: what the hash has taken in so far.
///
/// Everything else it needs it borrows from the engine, which belongs
/// to the key, so starting a message costs a pointer and nothing more.
pub(crate) struct Hasher<'a, C> {
    engine: &'a Engine<C>,
    /// The running hash, most significant word first, as
    /// [`finish`](Hasher::finish) writes it out.
    y: [u64; 2],
    /// A hash block not yet complete.
    block: [u8; BLOCK],
    used: usize,
}

impl<'a, C: BlockCipher<Block = [u8; BLOCK]>> Hasher<'a, C> {
    pub(crate) fn new(engine: &'a Engine<C>) -> Self {
        Hasher {
            engine,
            y: [0, 0],
            block: [0; BLOCK],
            used: 0,
        }
    }

    /// Adds more of the current field to the hash.
    pub(crate) fn hash(&mut self, mut data: &[u8]) {
        // Finish a block a previous call left part way through.
        if self.used > 0 {
            let take = data.len().min(BLOCK - self.used);
            self.block[self.used..self.used + take]
                .copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used < BLOCK {
                return;
            }
            let block = self.block;
            self.absorb(&block);
            self.used = 0;
        }
        let mut groups = data.chunks_exact(SPAN);
        for group in &mut groups {
            // SAFETY: confirmed at construction; a whole group.
            unsafe {
                ghash::aarch64::multiply_group(
                    &mut self.y,
                    &self.engine.subkey.powers,
                    group,
                )
            };
        }
        // What is left of whole blocks is short of a group, and is
        // one run under one reduction all the same.
        let (blocks, rest) = groups.remainder().as_chunks::<BLOCK>();
        if !blocks.is_empty() {
            // SAFETY: confirmed at construction; one to seven blocks.
            unsafe {
                ghash::aarch64::multiply_run(
                    &mut self.y,
                    &self.engine.subkey.powers,
                    blocks.as_flattened(),
                )
            };
        }
        self.block[..rest.len()].copy_from_slice(rest);
        self.used = rest.len();
    }

    /// Ends the current field, padding it with zeros to a block.
    pub(crate) fn pad(&mut self) {
        if self.used > 0 {
            let mut block = self.block;
            block[self.used..].fill(0);
            self.absorb(&block);
            self.used = 0;
        }
    }

    /// The hash so far. Every field must have been padded first.
    pub(crate) fn finish(&self) -> [u8; BLOCK] {
        debug_assert_eq!(self.used, 0);
        let mut out = [0u8; BLOCK];
        out[..8].copy_from_slice(&self.y[0].to_be_bytes());
        out[8..].copy_from_slice(&self.y[1].to_be_bytes());
        out
    }

    /// Adds one whole block.
    fn absorb(&mut self, block: &[u8]) {
        self.y[0] ^= ghash::halve(&block[..8]);
        self.y[1] ^= ghash::halve(&block[8..BLOCK]);
        // SAFETY: the instruction was confirmed at construction.
        unsafe { ghash::aarch64::multiply(&mut self.y, &self.engine.subkey.h) };
    }

    /// The counter over `data`, which is a whole number of blocks, and
    /// the hash of it, in one pass.
    pub(crate) fn bulk(
        &mut self,
        cipher: &C,
        counter: &mut [u8; BLOCK],
        direction: Direction,
        data: &mut [u8],
    ) {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let Some(schedule) = (self.engine.keys)(cipher) else {
            // The engine is built for one cipher type, and only
            // where the probe found these instructions, so that
            // cipher's own backend is this one and the lookup
            // cannot miss. Returning quietly would leave `data` as
            // plaintext and the tag taken over nothing.
            unreachable!("the cipher changed under the mode");
        };
        let groups = data.len() / SPAN;
        let (whole, rest) = data.split_at_mut(groups * SPAN);
        if groups > 0 {
            let run = match direction {
                Direction::Encrypt => encrypt_groups,
                Direction::Decrypt => decrypt_groups,
            };
            // SAFETY: the instructions were confirmed at
            // construction, the schedule holds `rounds + 1` round
            // keys, `whole` is `groups` whole groups with at least
            // one, and the powers are the ones this engine built.
            unsafe {
                run(
                    schedule.keys(),
                    schedule.rounds(),
                    counter.as_mut_ptr(),
                    whole.as_mut_ptr(),
                    groups,
                    self.y.as_mut_ptr(),
                    self.engine.subkey.powers.as_ptr().cast::<u8>(),
                );
            }
        }

        // Fewer than a group is left, if anything. There is not enough
        // of it to be worth running the two together, so they go in
        // turn: the cipher as one pass of exactly its width, and the
        // hash as one run.
        if !rest.is_empty() {
            if direction == Direction::Decrypt {
                self.hash(rest);
            }
            let blocks = rest.len() / BLOCK;
            // SAFETY: the instructions were confirmed at
            // construction, the schedule holds `rounds + 1` round
            // keys, and `blocks` is 1 to 7, which indexes the table,
            // with `rest` exactly that many blocks.
            unsafe {
                TAILS[blocks - 1](
                    schedule.keys(),
                    schedule.rounds(),
                    counter.as_ptr(),
                    rest.as_mut_ptr(),
                );
            }
            add_counter(counter, ByteOrder::Big, blocks as u32);
            if direction == Direction::Encrypt {
                self.hash(rest);
            }
        }
    }

    /// The end of a message, all of it at once: the counter over
    /// `rest`, which is less than a group and need not be whole
    /// blocks, then the hash of the ciphertext and of `bits`, the
    /// lengths of the additional data and of the message, and the tag
    /// that makes under `mask`.
    ///
    /// `aad` is the end of the additional data where that has not
    /// been hashed yet, a block or less, and comes before the rest.
    ///
    /// The hash is one run under one reduction, and the tag leaves
    /// the register it was made in. A part of a block is worked on in
    /// a block of its own, since the bodies read and write whole ones.
    #[allow(clippy::too_many_arguments)]
    fn close(
        &mut self,
        schedule: Schedule<'_>,
        counter: &[u8; BLOCK],
        direction: Direction,
        aad: &[u8],
        rest: &mut [u8],
        bits: [u64; 2],
        mask: &[u8; BLOCK],
    ) -> [u8; BLOCK] {
        debug_assert!(aad.len() <= BLOCK && rest.len() < SPAN);
        debug_assert_eq!(self.used, 0);
        let (whole, part) = rest.as_chunks_mut::<BLOCK>();
        let blocks = whole.len();
        let whole = whole.as_flattened_mut();
        let mut last = [0u8; BLOCK];
        last[..part.len()].copy_from_slice(part);
        let partial = !part.is_empty();

        // The lengths are a block of the run too, and the table has a
        // group of powers. Where the run would be longer than that,
        // the additional data is hashed apart, and where it still
        // would be, which is seven blocks and a part of one, so are
        // the whole blocks.
        let ends = usize::from(partial) + 1;
        let mut first = [0u8; BLOCK];
        first[..aad.len()].copy_from_slice(aad);
        let mut lead = !aad.is_empty();
        if lead && 1 + blocks + ends > GROUP {
            self.absorb(&first);
            lead = false;
        }
        let apart = blocks + ends > GROUP;
        let hashed = if apart { 0 } else { blocks };
        let steps = usize::from(lead) + hashed + ends;
        let cipher = |whole: &mut [u8], last: &mut [u8; BLOCK]| {
            // SAFETY: the instructions were confirmed at
            // construction and the schedule holds `rounds + 1` round
            // keys. `blocks` is under a group, so it indexes the
            // bodies, with `whole` exactly that many blocks, and it
            // is an entry of the offsets, four words each.
            unsafe {
                if blocks > 0 {
                    TAILS[blocks - 1](
                        schedule.keys(),
                        schedule.rounds(),
                        counter.as_ptr(),
                        whole.as_mut_ptr(),
                    );
                }
                if partial {
                    counter_at(
                        schedule.keys(),
                        schedule.rounds(),
                        counter.as_ptr(),
                        OFFSETS.0.as_ptr().add(4 * blocks).cast::<u8>(),
                        last.as_mut_ptr(),
                    );
                }
            }
        };

        if direction == Direction::Encrypt {
            cipher(whole, &mut last);
        }
        let powers = &self.engine.subkey.powers;
        if apart {
            // SAFETY: confirmed at construction; seven blocks.
            unsafe { ghash::aarch64::multiply_run(&mut self.y, powers, whole) };
        }
        let mut tag = [0u8; BLOCK];
        // SAFETY: the instructions were confirmed at construction.
        // `steps` is one to a group, and the power is the one the
        // first of them meets; `first` is a block; `whole` holds at
        // least `hashed` blocks; `last` is a block, read only where
        // there is a part of one; the sixteen bytes read from the
        // keep lie inside it, and keep `part.len()` bytes of the
        // block, which drops the keystream encrypting left past the
        // end of the message.
        unsafe {
            close_hash(
                self.y.as_ptr(),
                powers.as_ptr().add(steps - 1).cast::<u8>(),
                if lead {
                    first.as_ptr()
                } else {
                    core::ptr::null()
                },
                whole.as_ptr(),
                hashed,
                if partial {
                    last.as_ptr()
                } else {
                    core::ptr::null()
                },
                KEEP.as_ptr().add((BLOCK - part.len()) % BLOCK),
                bits,
                mask.as_ptr(),
                tag.as_mut_ptr(),
            );
        }
        if direction == Direction::Decrypt {
            cipher(whole, &mut last);
        }
        part.copy_from_slice(&last[..part.len()]);
        // Message, and past its end the keystream that was not used.
        if partial {
            last.zeroize();
        }
        tag
    }
}

/// The work of [`Engine::start`]: `low` and `high` are the nonce's
/// first eight bytes and its last four, as little-endian words.
///
/// # Safety
/// Requires the AES instructions; `rk` must point at `rounds + 1`
/// round keys, and `mask` and `counter` each at a block.
#[target_feature(enable = "aes")]
unsafe fn start_blocks(
    rk: *const u32,
    rounds: usize,
    low: u64,
    high: u32,
    mask: *mut u8,
    counter: *mut u8,
) {
    unsafe {
        core::arch::asm!(
            "fmov d0, {low}",
            "mov v0.s[2], {high:w}",
            "mov v1.16b, v0.16b",
            // The counter field is big-endian, so its low byte is the
            // block's last, the top byte of the last word.
            "mov {t:w}, #0x02000000",
            "mov v1.s[3], {t:w}",
            "str q1, [{counter}]",
            "mov {t:w}, #0x01000000",
            "mov v0.s[3], {t:w}",
            "mov {k}, {rk}",
            "mov {n}, {nr}",
            "2:",
            "ld1 {{v1.16b}}, [{k}], #16",
            "aese v0.16b, v1.16b",
            "aesmc v0.16b, v0.16b",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "ld1 {{v1.16b, v2.16b}}, [{k}]",
            "aese v0.16b, v1.16b",
            "eor v0.16b, v0.16b, v2.16b",
            "str q0, [{mask}]",
            rk = in(reg) rk,
            nr = in(reg) rounds - 1,
            low = in(reg) low,
            high = in(reg) high,
            mask = in(reg) mask,
            counter = in(reg) counter,
            t = out(reg) _,
            k = out(reg) _,
            n = out(reg) _,
            out("v0") _, out("v1") _, out("v2") _,
            options(nostack),
        );
    }
}

/// One counter block, the one `offset` holds the four words of the
/// distance to from `counter`, encrypted and XORed over `block`.
///
/// # Safety
/// Requires the AES instructions; `rk` must point at `rounds + 1`
/// round keys, `counter` and `block` each at a block, and `offset` at
/// sixteen bytes.
#[target_feature(enable = "aes")]
unsafe fn counter_at(
    rk: *const u32,
    rounds: usize,
    counter: *const u8,
    offset: *const u8,
    block: *mut u8,
) {
    unsafe {
        core::arch::asm!(
            "ld1 {{v10.16b}}, [{bswap}]",
            "ld1 {{v0.16b}}, [{counter}]",
            "ld1 {{v2.16b}}, [{offset}]",
            // Turned round so that the field adds as a word, and back.
            "tbl v0.16b, {{v0.16b}}, v10.16b",
            "add v0.4s, v0.4s, v2.4s",
            "tbl v0.16b, {{v0.16b}}, v10.16b",
            "mov {k}, {rk}",
            "mov {n}, {nr}",
            "2:",
            "ld1 {{v1.16b}}, [{k}], #16",
            "aese v0.16b, v1.16b",
            "aesmc v0.16b, v0.16b",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "ld1 {{v1.16b, v2.16b}}, [{k}]",
            "aese v0.16b, v1.16b",
            "eor v0.16b, v0.16b, v2.16b",
            "ld1 {{v1.16b}}, [{block}]",
            "eor v0.16b, v0.16b, v1.16b",
            "st1 {{v0.16b}}, [{block}]",
            rk = in(reg) rk,
            nr = in(reg) rounds - 1,
            counter = in(reg) counter,
            offset = in(reg) offset,
            block = in(reg) block,
            bswap = in(reg) BSWAP.0.as_ptr(),
            k = out(reg) _,
            n = out(reg) _,
            out("v0") _, out("v1") _, out("v2") _, out("v10") _,
            options(nostack),
        );
    }
}

/// One step of [`close_hash`]: the block in v4, in the order the
/// arithmetic wants, multiplied by the next power down and added to
/// the three sums. The running hash joins the first step and is
/// cleared once used, as in the group multiply.
macro_rules! close_step {
    () => {
        concat!(
            "eor v4.16b, v4.16b, v3.16b\n",
            "movi v3.16b, #0\n",
            "ld1 {{v5.2d}}, [{pw}]\n",
            "sub {pw}, {pw}, #16\n",
            "ext v6.16b, v4.16b, v4.16b, #8\n",
            "eor v6.16b, v6.16b, v4.16b\n",
            "ext v7.16b, v5.16b, v5.16b, #8\n",
            "eor v7.16b, v7.16b, v5.16b\n",
            "pmull v17.1q, v4.1d, v5.1d\n",
            "eor v0.16b, v0.16b, v17.16b\n",
            "pmull2 v17.1q, v4.2d, v5.2d\n",
            "eor v2.16b, v2.16b, v17.16b\n",
            "pmull v17.1q, v6.1d, v7.1d\n",
            "eor v1.16b, v1.16b, v17.16b\n",
        )
    };
}

/// A block as it lies in memory turned into the order the arithmetic
/// wants: GHASH numbers its bits backwards.
macro_rules! close_turn {
    () => {
        concat!("rev64 v4.16b, v4.16b\n", "ext v4.16b, v4.16b, v4.16b, #8\n",)
    };
}

/// The hash of a message's end and the tag: from the running hash at
/// `y`, the block at `first` unless that is null, `hashed` blocks at
/// `whole`, the block at `last` unless that is null with the bytes
/// `keep` keeps, and the lengths in `bits`, additional data first;
/// all as one run under one reduction, XORed with the block at `mask`
/// and written to `tag`.
///
/// # Safety
/// Requires the polynomial multiply. `power` must point at the
/// prepared power of the subkey the first step meets, with every
/// lower power before it. `y` is two words; `first` and `last`, where
/// not null, `keep`, `mask` and `tag` are sixteen bytes each, and
/// `whole` is `hashed` blocks.
#[target_feature(enable = "aes")]
#[allow(clippy::too_many_arguments)]
unsafe fn close_hash(
    y: *const u64,
    power: *const u8,
    first: *const u8,
    whole: *const u8,
    hashed: usize,
    last: *const u8,
    keep: *const u8,
    bits: [u64; 2],
    mask: *const u8,
    tag: *mut u8,
) {
    unsafe {
        core::arch::asm!(
            "movi v0.16b, #0",
            "movi v1.16b, #0",
            "movi v2.16b, #0",
            "ld1 {{v3.2d}}, [{y}]",
            "ext v3.16b, v3.16b, v3.16b, #8",

            "cbz {first}, 2f",
            "ld1 {{v4.16b}}, [{first}]",
            close_turn!(),
            close_step!(),
            "2:",
            "cbz {hashed}, 4f",
            "3:",
            "ld1 {{v4.16b}}, [{whole}], #16",
            close_turn!(),
            close_step!(),
            "subs {hashed}, {hashed}, #1",
            "b.ne 3b",
            "4:",
            "cbz {last}, 5f",
            "ld1 {{v4.16b}}, [{last}]",
            "ld1 {{v5.16b}}, [{keep}]",
            "and v4.16b, v4.16b, v5.16b",
            close_turn!(),
            close_step!(),
            "5:",
            // The lengths, made in the register and already in the
            // arithmetic's order: assembled in memory they would be
            // two stores under one load.
            "fmov d4, {message}",
            "mov v4.d[1], {aad}",
            close_step!(),

            // The middle sum wants the other two products added in,
            // and belongs half in each of the other two.
            "eor v1.16b, v1.16b, v0.16b",
            "eor v1.16b, v1.16b, v2.16b",
            "movi v7.16b, #0",
            "ext v6.16b, v7.16b, v1.16b, #8",
            "ext v4.16b, v1.16b, v7.16b, #8",
            "eor v0.16b, v0.16b, v6.16b",
            "eor v2.16b, v2.16b, v4.16b",
            // Fold the excess down in two halves.
            "fmov d16, {polynomial}",
            "pmull v4.1q, v16.1d, v0.1d",
            "ext v5.16b, v0.16b, v0.16b, #8",
            "eor v5.16b, v5.16b, v4.16b",
            "pmull v4.1q, v16.1d, v5.1d",
            "ext v0.16b, v5.16b, v5.16b, #8",
            "eor v0.16b, v0.16b, v4.16b",
            "eor v2.16b, v2.16b, v0.16b",

            // Back into the order of a block, and under the mask.
            "rev64 v2.16b, v2.16b",
            "ext v2.16b, v2.16b, v2.16b, #8",
            "ld1 {{v5.16b}}, [{mask}]",
            "eor v2.16b, v2.16b, v5.16b",
            "st1 {{v2.16b}}, [{tag}]",
            y = in(reg) y,
            pw = inout(reg) power => _,
            first = in(reg) first,
            whole = inout(reg) whole => _,
            hashed = inout(reg) hashed => _,
            last = in(reg) last,
            keep = in(reg) keep,
            aad = in(reg) bits[0],
            message = in(reg) bits[1],
            mask = in(reg) mask,
            tag = in(reg) tag,
            polynomial = in(reg) POLYNOMIAL,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v16") _, out("v17") _,
            options(nostack),
        );
    }
}

/// Expands `key`, 16, 24 or 32 bytes, into `keys`, for a mode that
/// derives one for every message. Says whether it did: not for a
/// kernel that is not this file's. That the processor has the
/// kernel's instructions is settled by whoever chose it, from its
/// row in the mode's list.
pub(crate) fn expand(kernel: Kernel, key: &[u8], keys: &mut Forward) -> bool {
    let ours = kernel == Kernel::Armv8;
    if ours {
        // SAFETY: the row has the AES instructions.
        unsafe { keys.expand(key) };
    }
    ours
}

/// Counter mode over `data` with GCM-SIV's counter, which is the first
/// four bytes of the block, least significant first, and nothing
/// hashed beside it.
///
/// Encrypting, GCM-SIV cannot run the two together: the tag covers the
/// plaintext and the counter comes from the tag, so the hash has to
/// finish before the cipher starts. This is the cipher on its own for
/// that case, and for the tail of the other. What is left after the
/// whole groups, one to seven blocks, goes through abreast.
///
/// It is simpler than GCM's own counter: that one counts in the last
/// four bytes, most significant first, and has to reverse the register
/// to put the field where a word add reaches it. GCM-SIV's field is
/// already the low word, so there is nothing to turn round either way.
///
/// `data` is a whole number of blocks.
pub(crate) fn siv_counter(
    kernel: Kernel,
    schedule: Schedule<'_>,
    counter: &mut [u8; BLOCK],
    data: &mut [u8],
) {
    debug_assert_eq!(kernel, Kernel::Armv8);
    debug_assert_eq!(data.len() % BLOCK, 0);
    let (rk, rounds) = (schedule.keys(), schedule.rounds());
    let mut data = data;
    let groups = data.len() / SPAN;
    if groups > 0 {
        let (whole, rest) = data.split_at_mut(groups * SPAN);
        // SAFETY: the instructions were confirmed at construction, the
        // schedule holds `rounds + 1` round keys, and `whole` is
        // `groups` whole groups with at least one. The loop leaves
        // `counter` on the block after the last.
        unsafe {
            siv_counter_groups(
                rk,
                rounds,
                counter.as_mut_ptr(),
                whole.as_mut_ptr(),
                groups,
            );
        }
        data = rest;
    }
    if !data.is_empty() {
        let blocks = data.len() / BLOCK;
        // SAFETY: as above, and `blocks` is 1 to 7, which indexes
        // the table, with `data` exactly that many blocks.
        unsafe {
            SIV_TAILS[blocks - 1](
                rk,
                rounds,
                counter.as_ptr(),
                data.as_mut_ptr(),
            );
        }
        add_counter(counter, ByteOrder::Little, blocks as u32);
    }
}

/// Runs whole groups of GCM-SIV's counter blocks through the cipher
/// and XORs them over `data`, leaving `counter` on the block after the
/// last.
///
/// # Safety
/// Requires the AES instructions; `rk` must point at `rounds + 1`
/// round keys, `counter` at a block, and `data` at `groups * 128`
/// writable bytes, with `groups >= 1`.
#[target_feature(enable = "aes")]
unsafe fn siv_counter_groups(
    rk: *const u32,
    rounds: usize,
    counter: *mut u8,
    data: *mut u8,
    groups: usize,
) {
    unsafe {
        core::arch::asm!(
            "ld1 {{v16.16b, v17.16b, v18.16b, v19.16b}}, [{offs}], #64",
            "ld1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{offs}], #64",
            "ld1 {{v12.16b}}, [{offs}]",
            // The base counter, as it stands: the field is already the
            // low word.
            "ld1 {{v11.16b}}, [{counter}]",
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
            "mov {k}, {rk}",
            "mov {n}, {nr}",
            "2:",
            "ld1 {{v8.16b}}, [{k}], #16",
            "aese v0.16b, v8.16b",
            "aesmc v0.16b, v0.16b",
            "aese v1.16b, v8.16b",
            "aesmc v1.16b, v1.16b",
            "aese v2.16b, v8.16b",
            "aesmc v2.16b, v2.16b",
            "aese v3.16b, v8.16b",
            "aesmc v3.16b, v3.16b",
            "aese v4.16b, v8.16b",
            "aesmc v4.16b, v4.16b",
            "aese v5.16b, v8.16b",
            "aesmc v5.16b, v5.16b",
            "aese v6.16b, v8.16b",
            "aesmc v6.16b, v6.16b",
            "aese v7.16b, v8.16b",
            "aesmc v7.16b, v7.16b",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "ld1 {{v8.16b, v9.16b}}, [{k}]",
            "aese v0.16b, v8.16b",
            "eor v0.16b, v0.16b, v9.16b",
            "aese v1.16b, v8.16b",
            "eor v1.16b, v1.16b, v9.16b",
            "aese v2.16b, v8.16b",
            "eor v2.16b, v2.16b, v9.16b",
            "aese v3.16b, v8.16b",
            "eor v3.16b, v3.16b, v9.16b",
            "aese v4.16b, v8.16b",
            "eor v4.16b, v4.16b, v9.16b",
            "aese v5.16b, v8.16b",
            "eor v5.16b, v5.16b, v9.16b",
            "aese v6.16b, v8.16b",
            "eor v6.16b, v6.16b, v9.16b",
            "aese v7.16b, v8.16b",
            "eor v7.16b, v7.16b, v9.16b",
            // The keystream never reaches memory: it is XORed over the
            // data on the way to the one store.
            "add {p}, {data}, #64",
            "ld1 {{v24.16b, v25.16b, v26.16b, v27.16b}}, [{data}]",
            "ld1 {{v28.16b, v29.16b, v30.16b, v31.16b}}, [{p}]",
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
            "st1 {{v11.16b}}, [{counter}]",
            rk = in(reg) rk,
            nr = in(reg) rounds - 1,
            counter = in(reg) counter,
            data = inout(reg) data => _,
            groups = inout(reg) groups => _,
            offs = inout(reg) OFFSETS.0.as_ptr() => _,
            p = out(reg) _,
            k = out(reg) _,
            n = out(reg) _,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v11") _, out("v12") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nostack),
        );
    }
}

/// Defines a body of GCM-SIV's counter for a fixed number of blocks,
/// abreast: it makes its counters from `counter`, encrypts them and
/// XORs them over `data`. Advancing `counter` is left to the caller.
macro_rules! siv_body {
    ($name:ident, [$($r:literal),+]) => {
        /// # Safety
        /// Requires the AES instructions; `rk` must point at
        /// `rounds + 1` round keys, `counter` at a block, and `data`
        /// at the blocks this body handles.
        #[target_feature(enable = "aes")]
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            counter: *const u8,
            data: *mut u8,
        ) {
            unsafe {
                core::arch::asm!(
                    "ld1 {{v11.16b}}, [{counter}]",
                    "mov {p}, {offs}",
                    $(concat!(
                        "ld1 {{v12.16b}}, [{p}], #16\n",
                        "add ", $r, ".4s, v11.4s, v12.4s"),)+
                    "mov {k}, {rk}",
                    "mov {n}, {nr}",
                    "2:",
                    "ld1 {{v8.16b}}, [{k}], #16",
                    $(concat!(
                        "aese ", $r, ".16b, v8.16b\n",
                        "aesmc ", $r, ".16b, ", $r, ".16b"),)+
                    "subs {n}, {n}, #1",
                    "b.ne 2b",
                    "ld1 {{v8.16b, v9.16b}}, [{k}]",
                    $(concat!(
                        "aese ", $r, ".16b, v8.16b\n",
                        "eor ", $r, ".16b, ", $r, ".16b, v9.16b"),)+
                    "mov {p}, {data}",
                    $(concat!(
                        "ld1 {{v13.16b}}, [{p}]\n",
                        "eor ", $r, ".16b, ", $r, ".16b, v13.16b\n",
                        "st1 {{", $r, ".16b}}, [{p}], #16"),)+
                    rk = in(reg) rk,
                    nr = in(reg) rounds - 1,
                    counter = in(reg) counter,
                    data = in(reg) data,
                    offs = in(reg) OFFSETS.0.as_ptr(),
                    p = out(reg) _,
                    k = out(reg) _,
                    n = out(reg) _,
                    out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                    out("v4") _, out("v5") _, out("v6") _, out("v8") _,
                    out("v9") _, out("v11") _, out("v12") _,
                    out("v13") _,
                    options(nostack),
                );
            }
        }
    };
}

siv_body!(siv1, ["v0"]);
siv_body!(siv2, ["v0", "v1"]);
siv_body!(siv3, ["v0", "v1", "v2"]);
siv_body!(siv4, ["v0", "v1", "v2", "v3"]);
siv_body!(siv5, ["v0", "v1", "v2", "v3", "v4"]);
siv_body!(siv6, ["v0", "v1", "v2", "v3", "v4", "v5"]);
siv_body!(siv7, ["v0", "v1", "v2", "v3", "v4", "v5", "v6"]);

/// The bodies by block count, so that what is left after the groups
/// is one call.
static SIV_TAILS: [CounterBody; 7] = [siv1, siv2, siv3, siv4, siv5, siv6, siv7];

/// One block through the cipher under `schedule`: GCM-SIV's tag, and
/// the keystream for the last part of a message.
///
/// Taken and handed back in registers: both blocks are put together
/// by the caller, and neither needs to go by way of memory.
pub(crate) fn encrypt_one(
    kernel: Kernel,
    schedule: Schedule<'_>,
    block: [u8; BLOCK],
) -> [u8; BLOCK] {
    debug_assert_eq!(kernel, Kernel::Armv8);
    let whole = u128::from_le_bytes(block);
    let (mut low, mut high) = (whole as u64, (whole >> 64) as u64);
    // SAFETY: the instructions were confirmed at construction, and
    // the schedule holds `rounds + 1` round keys.
    unsafe {
        one_block(schedule.keys(), schedule.rounds(), &mut low, &mut high)
    };
    (u128::from(low) | (u128::from(high) << 64)).to_le_bytes()
}

/// The rounds of [`encrypt_one`], over a block in two words.
///
/// # Safety
/// Requires the AES instructions; `rk` must point at `rounds + 1`
/// round keys.
#[target_feature(enable = "aes")]
unsafe fn one_block(
    rk: *const u32,
    rounds: usize,
    low: &mut u64,
    high: &mut u64,
) {
    unsafe {
        core::arch::asm!(
            "fmov d0, {low}",
            "mov v0.d[1], {high}",
            "2:",
            "ld1 {{v1.16b}}, [{k}], #16",
            "aese v0.16b, v1.16b",
            "aesmc v0.16b, v0.16b",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "ld1 {{v1.16b, v2.16b}}, [{k}]",
            "aese v0.16b, v1.16b",
            "eor v0.16b, v0.16b, v2.16b",
            "fmov {low}, d0",
            "mov {high}, v0.d[1]",
            k = inout(reg) rk => _,
            n = inout(reg) rounds - 1 => _,
            low = inout(reg) *low,
            high = inout(reg) *high,
            out("v0") _, out("v1") _, out("v2") _,
            options(nostack, readonly),
        );
    }
}

// The sequences below are written once and used by both directions.
// Blocks live in v0 to v7 and round keys stream through v8 and v9;
// v10 holds the byte reversal, v11 the base counter and v12 the group
// advance, with the lane offsets in v16 to v23. The hash keeps its
// three running sums in v24, v25 and v26, the running value in v27,
// and works in v28 to v31 and v15.

/// The eight counter blocks from the base, turned back into block
/// order. `aese` takes the first round key itself, so there is no
/// exclusive or before the rounds.
macro_rules! counters {
    () => {
        concat!(
            "add v0.4s, v11.4s, v16.4s\n",
            "add v1.4s, v11.4s, v17.4s\n",
            "add v2.4s, v11.4s, v18.4s\n",
            "add v3.4s, v11.4s, v19.4s\n",
            "add v4.4s, v11.4s, v20.4s\n",
            "add v5.4s, v11.4s, v21.4s\n",
            "add v6.4s, v11.4s, v22.4s\n",
            "add v7.4s, v11.4s, v23.4s\n",
            "add v11.4s, v11.4s, v12.4s\n",
            "tbl v0.16b, {{v0.16b}}, v10.16b\n",
            "tbl v1.16b, {{v1.16b}}, v10.16b\n",
            "tbl v2.16b, {{v2.16b}}, v10.16b\n",
            "tbl v3.16b, {{v3.16b}}, v10.16b\n",
            "tbl v4.16b, {{v4.16b}}, v10.16b\n",
            "tbl v5.16b, {{v5.16b}}, v10.16b\n",
            "tbl v6.16b, {{v6.16b}}, v10.16b\n",
            "tbl v7.16b, {{v7.16b}}, v10.16b\n",
            "mov {k}, {rk}\n",
        )
    };
}

/// One round on all eight blocks.
macro_rules! round {
    () => {
        concat!(
            "ld1 {{v8.16b}}, [{k}], #16\n",
            "aese v0.16b, v8.16b\n",
            "aesmc v0.16b, v0.16b\n",
            "aese v1.16b, v8.16b\n",
            "aesmc v1.16b, v1.16b\n",
            "aese v2.16b, v8.16b\n",
            "aesmc v2.16b, v2.16b\n",
            "aese v3.16b, v8.16b\n",
            "aesmc v3.16b, v3.16b\n",
            "aese v4.16b, v8.16b\n",
            "aesmc v4.16b, v4.16b\n",
            "aese v5.16b, v8.16b\n",
            "aesmc v5.16b, v5.16b\n",
            "aese v6.16b, v8.16b\n",
            "aesmc v6.16b, v6.16b\n",
            "aese v7.16b, v8.16b\n",
            "aesmc v7.16b, v7.16b\n",
        )
    };
}

/// `$n` middle rounds and nothing else, at local label `$at`.
macro_rules! rounds {
    ($at:literal, $n:literal) => {
        concat!(
            "mov {n}, ",
            $n,
            "\n",
            $at,
            ":\n",
            round!(),
            "subs {n}, {n}, #1\n",
            "b.ne ",
            $at,
            "b\n",
        )
    };
}

/// One block of the hash.
///
/// The running value joins the first block of a group and is cleared
/// straight after, so every later block finds it zero. The powers are
/// walked backwards, so the first block meets the highest.
///
/// Three multiplications rather than four: the two middle products are
/// only wanted added together, and Karatsuba's identity gets that sum
/// from one multiplication of the operands' folded halves. The two
/// corrections are products already being accumulated, so they are
/// applied once at the reduction.
macro_rules! hash_block {
    () => {
        concat!(
            "ld1 {{v28.16b}}, [{hash}], #16\n",
            // GHASH numbers its bits backwards, so a block reversed is
            // the order the arithmetic wants.
            "rev64 v28.16b, v28.16b\n",
            "ext v28.16b, v28.16b, v28.16b, #8\n",
            "eor v28.16b, v28.16b, v27.16b\n",
            "movi v27.16b, #0\n",
            "ldr q29, [{pw}]\n",
            "sub {pw}, {pw}, #16\n",
            "ext v30.16b, v28.16b, v28.16b, #8\n",
            "eor v30.16b, v30.16b, v28.16b\n",
            "ext v31.16b, v29.16b, v29.16b, #8\n",
            "eor v31.16b, v31.16b, v29.16b\n",
            "pmull v15.1q, v28.1d, v29.1d\n",
            "eor v24.16b, v24.16b, v15.16b\n",
            "pmull2 v15.1q, v28.2d, v29.2d\n",
            "eor v26.16b, v26.16b, v15.16b\n",
            "pmull v15.1q, v30.1d, v31.1d\n",
            "eor v25.16b, v25.16b, v15.16b\n",
        )
    };
}

/// The sums cleared, ready for a group.
macro_rules! clear_sums {
    () => {
        concat!(
            "movi v24.16b, #0\n",
            "movi v25.16b, #0\n",
            "movi v26.16b, #0\n",
        )
    };
}

/// Seven rounds with seven blocks of the hash beside them, at local
/// label `$at`.
///
/// Seven because the eighth block of the group is hashed before the
/// rounds begin, and because the shortest key width has that many
/// middle rounds to spare.
macro_rules! rounds_and_hash {
    ($at:literal) => {
        concat!(
            "mov {n}, 7\n",
            $at,
            ":\n",
            round!(),
            hash_block!(),
            "subs {n}, {n}, #1\n",
            "b.ne ",
            $at,
            "b\n",
        )
    };
}

/// The rest of a group's hash and nothing else, at local label `$at`:
/// seven blocks, for the last group of an encryption.
macro_rules! hash_rest {
    ($at:literal) => {
        concat!(
            "mov {n}, 7\n",
            $at,
            ":\n",
            hash_block!(),
            "subs {n}, {n}, #1\n",
            "b.ne ",
            $at,
            "b\n",
        )
    };
}

/// The last round, and the keystream XORed over the data on the way to
/// a single store, so it never reaches memory.
macro_rules! finish_group {
    () => {
        concat!(
            "ld1 {{v8.16b, v9.16b}}, [{k}]\n",
            "aese v0.16b, v8.16b\n",
            "eor v0.16b, v0.16b, v9.16b\n",
            "aese v1.16b, v8.16b\n",
            "eor v1.16b, v1.16b, v9.16b\n",
            "aese v2.16b, v8.16b\n",
            "eor v2.16b, v2.16b, v9.16b\n",
            "aese v3.16b, v8.16b\n",
            "eor v3.16b, v3.16b, v9.16b\n",
            "aese v4.16b, v8.16b\n",
            "eor v4.16b, v4.16b, v9.16b\n",
            "aese v5.16b, v8.16b\n",
            "eor v5.16b, v5.16b, v9.16b\n",
            "aese v6.16b, v8.16b\n",
            "eor v6.16b, v6.16b, v9.16b\n",
            "aese v7.16b, v8.16b\n",
            "eor v7.16b, v7.16b, v9.16b\n",
            "ldr q13, [{data}]\n",
            "ldr q14, [{data}, #16]\n",
            "eor v0.16b, v0.16b, v13.16b\n",
            "eor v1.16b, v1.16b, v14.16b\n",
            "ldr q13, [{data}, #32]\n",
            "ldr q14, [{data}, #48]\n",
            "eor v2.16b, v2.16b, v13.16b\n",
            "eor v3.16b, v3.16b, v14.16b\n",
            "ldr q13, [{data}, #64]\n",
            "ldr q14, [{data}, #80]\n",
            "eor v4.16b, v4.16b, v13.16b\n",
            "eor v5.16b, v5.16b, v14.16b\n",
            "ldr q13, [{data}, #96]\n",
            "ldr q14, [{data}, #112]\n",
            "eor v6.16b, v6.16b, v13.16b\n",
            "eor v7.16b, v7.16b, v14.16b\n",
            "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{data}], #64\n",
            "st1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{data}], #64\n",
        )
    };
}

/// One reduction for the whole group, and the table of powers wound
/// back to where the next group's first block will find it.
macro_rules! reduce {
    () => {
        concat!(
            // The middle sum wants the other two products added in.
            "eor v25.16b, v25.16b, v24.16b\n",
            "eor v25.16b, v25.16b, v26.16b\n",
            // It belongs half in each of the other two.
            "movi v15.16b, #0\n",
            "ext v30.16b, v15.16b, v25.16b, #8\n",
            "ext v31.16b, v25.16b, v15.16b, #8\n",
            "eor v24.16b, v24.16b, v30.16b\n",
            "eor v26.16b, v26.16b, v31.16b\n",
            // Fold the excess down in two halves.
            "fmov d28, {poly}\n",
            "pmull v30.1q, v28.1d, v24.1d\n",
            "ext v31.16b, v24.16b, v24.16b, #8\n",
            "eor v31.16b, v31.16b, v30.16b\n",
            "pmull v30.1q, v28.1d, v31.1d\n",
            "ext v24.16b, v31.16b, v31.16b, #8\n",
            "eor v24.16b, v24.16b, v30.16b\n",
            "eor v26.16b, v26.16b, v24.16b\n",
            // The running value, ready for the next group.
            "mov v27.16b, v26.16b\n",
            "add {pw}, {pw}, #128\n",
        )
    };
}

/// Loads the constants, the base counter and the running value, and
/// points the table of powers at the one a group's first block meets.
macro_rules! prologue {
    () => {
        concat!(
            "ld1 {{v16.16b, v17.16b, v18.16b, v19.16b}}, [{offs}], #64\n",
            "ld1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{offs}], #64\n",
            "ld1 {{v12.16b}}, [{offs}]\n",
            "ld1 {{v10.16b}}, [{bswap}]\n",
            // The base counter, byte-reversed so the field adds.
            "ld1 {{v11.16b}}, [{counter}]\n",
            "tbl v11.16b, {{v11.16b}}, v10.16b\n",
            "ld1 {{v27.2d}}, [{y}]\n",
            "ext v27.16b, v27.16b, v27.16b, #8\n",
            "add {pw}, {pw}, #112\n",
        )
    };
}

/// Hands the counter and the running value back the way they arrived.
macro_rules! epilogue {
    () => {
        concat!(
            "ext v27.16b, v27.16b, v27.16b, #8\n",
            "st1 {{v27.2d}}, [{y}]\n",
            "tbl v11.16b, {{v11.16b}}, v10.16b\n",
            "st1 {{v11.16b}}, [{counter}]\n",
        )
    };
}

/// Decrypts `groups` groups in place and hashes them as it goes.
///
/// # Safety
/// Requires the AES instructions and the polynomial multiply. `rk`
/// must point at `rounds + 1` round keys and `counter` at a block.
/// `data` must be `groups * 128` writable bytes with `groups >= 1`.
/// `y` is the running hash and `powers` the eight prepared powers of
/// the subkey, `H` first.
#[target_feature(enable = "aes")]
unsafe fn decrypt_groups(
    rk: *const u32,
    rounds: usize,
    counter: *mut u8,
    data: *mut u8,
    groups: usize,
    y: *mut u64,
    powers: *const u8,
) {
    unsafe {
        core::arch::asm!(
            prologue!(),
            "3:",
            clear_sums!(),
            // The ciphertext is what arrived, so the group is hashed
            // where it lies, before the store below overwrites it.
            hash_block!(),
            counters!(),
            rounds_and_hash!("2"),
            rounds!("4", "{nr}"),
            finish_group!(),
            reduce!(),
            "subs {groups}, {groups}, #1",
            "b.ne 3b",
            epilogue!(),
            rk = in(reg) rk,
            nr = in(reg) rounds - 8,
            counter = in(reg) counter,
            data = inout(reg) data => _,
            hash = inout(reg) data => _,
            groups = inout(reg) groups => _,
            y = in(reg) y,
            pw = inout(reg) powers => _,
            k = out(reg) _,
            n = out(reg) _,
            offs = inout(reg) OFFSETS.0.as_ptr() => _,
            bswap = in(reg) BSWAP.0.as_ptr(),
            poly = in(reg) POLYNOMIAL,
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

/// Encrypts `groups` groups in place and hashes them as it goes, a
/// group behind.
///
/// # Safety
/// As [`decrypt_groups`].
#[target_feature(enable = "aes")]
unsafe fn encrypt_groups(
    rk: *const u32,
    rounds: usize,
    counter: *mut u8,
    data: *mut u8,
    groups: usize,
    y: *mut u64,
    powers: *const u8,
) {
    unsafe {
        core::arch::asm!(
            prologue!(),
            // The first group has nothing to hash alongside it, so it
            // goes through the rounds on its own.
            counters!(),
            "mov {n}, {nr}",
            "add {n}, {n}, #7",
            "5:",
            round!(),
            "subs {n}, {n}, #1",
            "b.ne 5b",
            finish_group!(),
            "subs {groups}, {groups}, #1",
            "b.eq 6f",

            // Every group after it is encrypted while the one before
            // it is hashed.
            "3:",
            clear_sums!(),
            hash_block!(),
            counters!(),
            rounds_and_hash!("2"),
            rounds!("4", "{nr}"),
            finish_group!(),
            reduce!(),
            "subs {groups}, {groups}, #1",
            "b.ne 3b",

            // Which leaves the last group unhashed.
            "6:",
            clear_sums!(),
            hash_block!(),
            hash_rest!("7"),
            reduce!(),
            epilogue!(),
            rk = in(reg) rk,
            nr = in(reg) rounds - 8,
            counter = in(reg) counter,
            data = inout(reg) data => _,
            hash = inout(reg) data => _,
            groups = inout(reg) groups => _,
            y = in(reg) y,
            pw = inout(reg) powers => _,
            k = out(reg) _,
            n = out(reg) _,
            offs = inout(reg) OFFSETS.0.as_ptr() => _,
            bswap = in(reg) BSWAP.0.as_ptr(),
            poly = in(reg) POLYNOMIAL,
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

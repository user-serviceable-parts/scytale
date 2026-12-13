//! AES-GCM as one implementation, for processors that have both the
//! AES instructions and the carry-less multiply.
//!
//! Counter mode and GHASH are independent of each other, and on this
//! processor they are not even served by the same execution ports:
//! `aesenc` issues on the vector ports that do shuffles and integer
//! multiplies, `pclmulqdq` on the one that does carry-less
//! multiplication. Called one after the other, each waits while the
//! other's port stands idle. Written as one loop, the hash costs very
//! little beyond the cipher it rides along with.
//!
//! So this is not the two called in turn. It is a single loop over a
//! group of eight blocks: eight counter blocks go through the rounds
//! while the multiplications for eight message blocks are issued
//! between them, one to a round.
//!
//! Everything the loop needs it owns: the running hash, the powers of
//! the subkey, and the block a short piece left part way through.
//! Nothing here reaches into the portable hash, and nothing there
//! reaches in here.
//!
//! # The one-group lag when encrypting
//!
//! GHASH covers the ciphertext, so when encrypting there is nothing
//! to hash until the cipher has produced it. The loop therefore hashes
//! the group before the one it is encrypting, and the assembly carries
//! that itself: it encrypts the first group with nothing beside it,
//! runs the interleaved loop over the rest, and hashes the last group
//! on the way out.
//!
//! Decrypting has no such problem, since the ciphertext is what
//! arrived, so there each group is hashed as it is decrypted.
//!
//! # Availability
//!
//! [`NARROW`] asks for AES-NI, SSSE3 and `pclmulqdq`. Without them
//! there is no engine here and GCM uses the generic wrapper, which
//! reaches the same answer with the counter loop and the group hash
//! this processor does have.

#![allow(unsafe_code)]

use super::{BLOCK, Direction};
// Re-exported so that GCM-SIV, which runs the same counter
// under a different byte order, can name one path whatever the
// architecture is.
use crate::align::{At16, At32};
use crate::cipher::BlockCipher;
pub(crate) use crate::cipher::aes::x86_64::{Forward, Schedule};
pub(crate) use crate::cipher::aes::x86_64::{Keys, keys};
use crate::cipher::mode::{ByteOrder, add_counter};
use crate::features::Chosen;
use crate::kernel::Kernel;
use zeroize::Zeroize;

/// Blocks the loop takes at once, which is also how many powers of
/// the subkey it keeps.
const GROUP: usize = 8;

/// Bytes in one group.
const SPAN: usize = GROUP * BLOCK;

/// Blocks the wider loop takes at once: the same eight registers,
/// two blocks in each.
const WIDE_GROUP: usize = 2 * GROUP;

/// Bytes in one group at the wider width.
const WIDE_SPAN: usize = WIDE_GROUP * BLOCK;

/// Blocks the wider loop hashes between reductions: two groups.
///
/// The reduction is a chain of dependent multiplications and shifts
/// that the next group's hash waits on, and nothing in it can be
/// spread across the ports the way the rest of the work can. Halving
/// how often it falls due halves what that wait costs a byte, at the
/// price of twice as many powers of the subkey, which are worked out
/// once for the key.
const WIDE_AGGREGATE: usize = 2 * WIDE_GROUP;

/// Bytes hashed between reductions at the wider width.
const WIDE_AGGREGATE_SPAN: usize = WIDE_AGGREGATE * BLOCK;

/// The shortest message, in blocks, that a subkey of its own gets
/// the wider table of powers for. The table is thirty-two
/// multiplications, one after another, and below about this length
/// the wider loops do not save what those cost.
///
/// Measured on an Arrow Lake P-core, a message at a time under
/// GCM-SIV: encrypting, the wider table breaks even near 128 blocks
/// and is ahead by 7% at 160; decrypting it is behind until about
/// 160 and ahead by 9% at 192. One figure serves both: below it
/// encrypting gives up a hundredth or two, and nothing more.
const WIDE_WORTH_IT: usize = 160;

/// The field polynomial's low half in GHASH's reversed bit order,
/// where the reduction can reach it without a register to hold it.
static POLYNOMIAL: u64 = 0xc200_0000_0000_0000;

/// Reverses the bytes of a register.
///
/// One mask for two jobs. GCM's counter is the last four bytes of a
/// block, most significant first; reversed, it is the low doubleword,
/// where a doubleword add can reach it. And GHASH numbers its bits
/// backwards, so a block reversed is a block in the order the
/// multiplication below wants.
static BSWAP: At16<[u8; BLOCK]> =
    At16([15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]);

/// What each register adds to the base counter to make its block,
/// and after those, in the ninth place, what the base itself moves on
/// by once a group is made: one group's worth.
///
/// # Why these are added a byte at a time
///
/// The counter is the last four bytes of the block, most significant
/// first, so the byte these change is the last byte of all, and a
/// byte-wise add reaches it where it lies. That is one instruction
/// per register and no more: the block is already in the order the
/// cipher wants it, so nothing has to be turned round on the way in
/// or on the way out, which leaves the shuffle port for the hash.
///
/// The catch is that a byte-wise add does not carry into the byte
/// above, so it is right only while that last byte does not overflow.
/// A group loop keeps count of that byte and makes the one group in
/// sixteen or thirty-two that would overflow it the long way; see
/// `counters!`. A tail has no such path, and [`Hasher::tail`] cuts
/// it where it would carry.
static OFFSETS: At16<[u8; BLOCK * (GROUP + 1)]> = {
    let mut b = [0u8; BLOCK * (GROUP + 1)];
    let mut i = 0;
    while i < GROUP {
        b[BLOCK * i + BLOCK - 1] = i as u8;
        i += 1;
    }
    b[BLOCK * GROUP + BLOCK - 1] = GROUP as u8;
    At16(b)
};

/// The wider width takes two blocks to a register, so the counters
/// come in pairs and the base moves on by sixteen blocks at a time.
static WIDE_OFFSETS: At16<[u8; 2 * BLOCK * (GROUP + 1)]> = {
    let mut b = [0u8; 2 * BLOCK * (GROUP + 1)];
    let mut i = 0;
    while i < GROUP {
        b[2 * BLOCK * i + BLOCK - 1] = 2 * i as u8;
        b[2 * BLOCK * i + 2 * BLOCK - 1] = 2 * i as u8 + 1;
        i += 1;
    }
    b[2 * BLOCK * GROUP + BLOCK - 1] = WIDE_GROUP as u8;
    b[2 * BLOCK * GROUP + 2 * BLOCK - 1] = WIDE_GROUP as u8;
    At16(b)
};

/// The same for GCM-SIV, which counts in the first four bytes of the
/// block read the little-endian way round. That is a 32-bit number
/// where a 32-bit add can reach it, so these are added as one and a
/// carry goes where it should.
static SIV_OFFSETS: At16<[u8; BLOCK * (GROUP + 1)]> = {
    let mut b = [0u8; BLOCK * (GROUP + 1)];
    let mut i = 0;
    while i < GROUP {
        b[BLOCK * i] = i as u8;
        i += 1;
    }
    b[BLOCK * GROUP] = GROUP as u8;
    At16(b)
};

/// The same again at the wider width.
static SIV_WIDE_OFFSETS: At16<[u8; 2 * BLOCK * (GROUP + 1)]> = {
    let mut b = [0u8; 2 * BLOCK * (GROUP + 1)];
    let mut i = 0;
    while i < GROUP {
        b[2 * BLOCK * i] = 2 * i as u8;
        b[2 * BLOCK * i + BLOCK] = 2 * i as u8 + 1;
        i += 1;
    }
    b[2 * BLOCK * GROUP] = WIDE_GROUP as u8;
    b[2 * BLOCK * GROUP + BLOCK] = WIDE_GROUP as u8;
    At16(b)
};

/// Sixteen bytes of ones and then sixteen of zeros. Read from
/// `BLOCK - n` bytes in, it is the mask that keeps the first `n`
/// bytes of a block, and read from the start it keeps them all.
static KEEP: [u8; 2 * BLOCK] = {
    let mut b = [0u8; 2 * BLOCK];
    let mut i = 0;
    while i < BLOCK {
        b[i] = 0xff;
        i += 1;
    }
    b
};

/// The powers of the subkey the narrower loop wants, aligned so the
/// older vector instructions can read them from memory.
type Powers = At16<[[u64; 2]; 2 * GROUP]>;

/// The powers the wider loop wants, which is twice as many and in the
/// order its lanes meet them.
///
/// A register there holds two blocks, the earlier of the two in the
/// low half, and the earlier block meets the higher power. So each
/// entry is a pair, the higher power below the lower, and the table is
/// walked backwards exactly as the narrower one is.
type WidePowers = At32<[[u64; 2]; 2 * WIDE_AGGREGATE]>;

/// Reads eight bytes as a big-endian word, which is how GHASH's bit
/// order maps onto integers.
fn halve(bytes: &[u8]) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(bytes);
    u64::from_be_bytes(word)
}

/// Divides the subkey by `x` and puts its halves in the order a
/// register wants them, least significant first.
///
/// GHASH's bit order makes a block held as two big-endian words the
/// reversal of the natural integer, and reversing turns a product
/// into the reversal of the product shifted up one place, because a
/// product of two degree-127 polynomials has degree 254 rather than
/// 255. That leftover place would cost a 256-bit shift on every
/// block; dividing the subkey by `x` once, here, brings every product
/// out already in place.
///
/// Division by `x` is the reverse of multiplication by it: the top
/// bit says whether the polynomial was folded in on the way, so it
/// both selects the term to undo and supplies the bit that comes back
/// at the bottom. A mask rather than a branch, because the subkey is
/// secret.
fn prepare(h: &[u64; 2]) -> [u64; 2] {
    let bit = h[0] >> 63;
    let mask = 0u64.wrapping_sub(bit);
    let high = h[0] ^ (mask & (0xe1 << 56));
    let low = h[1];
    [(low << 1) | bit, (high << 1) | (low >> 63)]
}

/// Writes `pair` to `slot` as a single store.
///
/// What is written here is read back a register at a time by the
/// multiplications, often straight away. Written as two words, as
/// the compiler would, the wider load cannot be forwarded from the
/// narrower stores and waits for both to reach the cache, a dozen
/// cycles on the path every power and every short message's hash
/// waits on.
fn store(slot: &mut [u64; 2], pair: [u64; 2]) {
    use core::arch::x86_64::{_mm_set_epi64x, _mm_storeu_si128};
    // SAFETY: SSE2 is part of the architecture, and `slot` is the
    // sixteen bytes written.
    unsafe {
        _mm_storeu_si128(
            slot.as_mut_ptr().cast(),
            _mm_set_epi64x(pair[1] as i64, pair[0] as i64),
        );
    }
}

/// Writes `block` again where it lies, as a single store.
///
/// For GCM-SIV's counter, which the counter loops load whole as soon
/// as it is made; see [`store`] for what two narrower stores cost.
/// Written out, because the compiler turns anything it can see into
/// back into the two stores, and in place, because a block handed
/// back by value may be copied to where it is wanted, which is a
/// load and a store more on the path the cipher waits on.
pub(crate) fn whole(block: &mut [u8; BLOCK]) {
    let value = u128::from_le_bytes(*block);
    // SAFETY: SSE2 is part of the architecture, and the store is the
    // sixteen bytes of the block.
    unsafe {
        core::arch::asm!(
            "movq xmm0, {low}",
            "movq xmm1, {high}",
            "punpcklqdq xmm0, xmm1",
            "movdqu [{block}], xmm0",
            low = in(reg) value as u64,
            high = in(reg) (value >> 64) as u64,
            block = in(reg) block.as_mut_ptr(),
            out("xmm0") _,
            out("xmm1") _,
            options(nostack, preserves_flags),
        );
    }
}

/// The first `N` powers of the subkey, each prepared, lowest first,
/// given the subkey already prepared.
///
/// By doubling: with the first `n` in hand, the next `n` are each of
/// those times the `n`th, and none of those products waits on
/// another. Made one from the last, every power waits on the whole
/// multiplication before it, and for a subkey that hashes a single
/// message, as GCM-SIV's does, that wait is most of what the table
/// costs.
///
/// Each power is made from two that are already prepared, and comes
/// out prepared: preparing is a division by `x`, which a product
/// carries through from either operand, and [`multiply`] takes the
/// other as it lies in a register, which is how a prepared one lies.
/// So nothing is converted between one power and the next, and no
/// power is ever held any other way.
///
/// # Safety
/// Requires `pclmulqdq` and AVX with the operating system saving
/// its state: the body is VEX-encoded throughout, which is what
/// [`NARROW`] asks for.
unsafe fn ascending<const N: usize>(h: &[u64; 2]) -> [[u64; 2]; N] {
    let mut powers = [[0u64; 2]; N];
    store(&mut powers[0], *h);
    let mut have = 1;
    while have < N {
        // Each product is read where an earlier one left it and
        // written where it is kept, with no copy between: a copy is
        // two words, which the next load could not be forwarded.
        let (made, next) = powers.split_at_mut(have);
        let top = &made[have - 1];
        for (power, lower) in next.iter_mut().zip(made.iter()) {
            // SAFETY: the caller has confirmed the instructions.
            unsafe { multiply(power, lower, top) };
        }
        have *= 2;
    }
    powers
}

/// The table the narrower loop wants, from the first [`GROUP`]
/// powers.
///
/// For GCM, worked out once for the key rather than once for the
/// message: the mode keeps an engine and clones it, so this is paid
/// for at [`Gcm::new`](super::Gcm::new).
fn powers_of(ascending: &[[u64; 2]]) -> Powers {
    let mut powers = At16([[0u64; 2]; 2 * GROUP]);
    for (slot, power) in powers.0.chunks_exact_mut(2).zip(ascending) {
        slot[0] = *power;
        store(&mut slot[1], folded(power));
    }
    powers
}

/// A power's halves added together, which is the operand Karatsuba's
/// middle product takes.
///
/// Only the low half of what this returns is read; the other is the
/// same value, so that either half of a register may name it.
fn folded(power: &[u64; 2]) -> [u64; 2] {
    let both = power[0] ^ power[1];
    [both, both]
}

/// The table the wider loop wants, from the first
/// [`WIDE_AGGREGATE`] powers, in the order the pairs of lanes meet
/// them.
fn wide_powers_of(ascending: &[[u64; 2]; WIDE_AGGREGATE]) -> WidePowers {
    // Each entry is a register of two powers followed by a register
    // of the same two folded, so one pointer walks both.
    let mut wide = At32([[0u64; 2]; 2 * WIDE_AGGREGATE]);
    for (j, entry) in wide.0.chunks_exact_mut(4).enumerate() {
        entry[0] = ascending[2 * j + 1];
        entry[1] = ascending[2 * j];
        entry[2] = folded(&entry[0]);
        entry[3] = folded(&entry[1]);
    }
    wide
}

/// What AES-GCM's bulk work needs and what it does not change: the
/// way to the round keys, and the powers of the hash subkey.
///
/// This belongs to the key, so the mode holds one and every message
/// borrows it. The powers are worked out once here rather than once
/// per message, and a message short enough never to reach a group
/// copies none of them.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
    subkey: Subkey,
}

/// Everything the hash works out from the subkey and never changes.
///
/// Held apart from the cipher because the same arithmetic serves
/// POLYVAL, which has no cipher of its own and differs only in the
/// order it reads a block's bytes.
#[derive(Clone)]
pub(crate) struct Subkey {
    /// The powers of the subkey, `H` first. A run of one block meets
    /// the first of them, so there is no separate single multiply.
    powers: Powers,
    /// Twice as many, in the order the wider loop's lanes meet them,
    /// where this processor has the wider instructions and the caller
    /// wants them.
    wide: Option<WidePowers>,
}

// `H` is the first power: all of this is the hash's key, and enough
// to forge a tag, so it goes when whatever holds it does. Not
// `Copy`, so that there is one of these to wipe and not a copy left
// wherever one was handed on; the loops reach it by pointer.
impl Drop for Subkey {
    fn drop(&mut self) {
        for power in self.powers.0.iter_mut() {
            power.zeroize();
        }
        if let Some(wide) = self.wide.as_mut() {
            for power in wide.0.iter_mut() {
                power.zeroize();
            }
        }
    }
}

impl Drop for Digest {
    fn drop(&mut self) {
        self.y.zeroize();
        self.block.zeroize();
        self.used.zeroize();
    }
}

impl Subkey {
    /// The powers of hash subkey `h` for `kernel`, or `None` where it
    /// is not one of this file's. That the processor has the
    /// instructions is settled by whoever chose the kernel, from its
    /// row in the mode's list.
    ///
    /// VAES also wants a table four times the work to build: worth it
    /// for a key that many messages go under, not for one derived per
    /// message as GCM-SIV derives its own.
    pub(crate) fn of(h: &[u8; BLOCK], chosen: Chosen<Kernel>) -> Option<Self> {
        let wide = match chosen.kernel() {
            Kernel::Vaes => true,
            Kernel::Aesni => false,
            _ => return None,
        };
        Some(Self::built(h, wide))
    }

    /// The tables for a key that hashes one message of about `blocks`
    /// blocks and is then thrown away, where either of this file's
    /// rows was chosen.
    ///
    /// The wider table is four times the multiplications, which the
    /// message has to earn back, so it goes only to one long enough
    /// to. `blocks` is a hint: too low and the message is hashed at
    /// the narrower width, which costs speed and nothing else.
    fn for_message(
        h: &[u8; BLOCK],
        chosen: Chosen<Kernel>,
        blocks: usize,
    ) -> Option<Self> {
        let wide = match chosen.kernel() {
            Kernel::Vaes => blocks >= WIDE_WORTH_IT,
            Kernel::Aesni => false,
            _ => return None,
        };
        Some(Self::built(h, wide))
    }

    /// The tables, once a row of this file's has been chosen.
    fn built(h: &[u8; BLOCK], wide: bool) -> Self {
        let h = prepare(&[halve(&h[..8]), halve(&h[8..])]);
        // SAFETY: only `of` and `for_message` call this, for a row
        // the list chose, whose features were in force: these
        // instructions, and the wider ones for the wider table.
        if wide {
            let mut all = unsafe { ascending::<WIDE_AGGREGATE>(&h) };
            let subkey = Subkey {
                powers: powers_of(&all),
                wide: Some(wide_powers_of(&all)),
            };
            all.zeroize();
            subkey
        } else {
            let mut all = unsafe { ascending::<GROUP>(&h) };
            let powers = powers_of(&all);
            all.zeroize();
            Subkey { powers, wide: None }
        }
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Engine<C> {
    /// The engine `kernel` names, under hash subkey `h`, or `None`
    /// where it is not one of this file's or `C` is not a cipher it is
    /// written for. That the processor has the instructions is
    /// settled by whoever chose the kernel, from its row in the
    /// mode's list.
    pub(crate) fn of(h: &[u8; BLOCK], chosen: Chosen<Kernel>) -> Option<Self> {
        Some(Engine {
            keys: keys::<C>()?,
            subkey: Subkey::of(h, chosen)?,
        })
    }

    /// Which kernel this engine runs: the wider one built the wider
    /// table.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        if self.subkey.wide.is_some() {
            Kernel::Vaes
        } else {
            Kernel::Aesni
        }
    }

    /// Starts a message under a 96-bit nonce: the tag mask, which is
    /// the first counter block encrypted, and the counter the message
    /// itself begins at. `false`, with nothing written, where `cipher`
    /// is not one whose round keys these instructions can read.
    ///
    /// The block is built and encrypted in a register and each result
    /// goes out in one store. Assembled in memory, a byte or a word at
    /// a time as the compiler likes, it is read back as one block
    /// before those stores can be forwarded, and the processor waits
    /// for them: about a third of a short message's whole cost.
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
        // SAFETY: an engine exists only where the list chose one of
        // this file's rows, whose features include AES-NI.
        unsafe { start_blocks(schedule, low, high, mask, counter) };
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
    /// known at once, and that is what it saves. Nothing is kept
    /// between calls, so nothing is stored to be read straight back;
    /// and the end of the message is in hand when the hash reaches
    /// it, so the last blocks and the lengths are hashed as one run
    /// with one reduction, where the pieces pay for a reduction each.
    /// For a message of a block or two that is a third of the cost.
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
        unsafe { start_blocks(schedule, low, high, &mut mask, &mut counter) };
        // The caller's check is what keeps these from overflowing.
        let aad_bits = (aad.len() as u64).wrapping_mul(8);
        let message_bits = (data.len() as u64).wrapping_mul(8);

        let mut hasher = Hasher::new(self);
        // A group or more goes through the loops that run the cipher
        // and the hash together, which leave only a part of a block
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
        Some(hasher.close(
            schedule,
            &counter,
            direction,
            aad,
            rest,
            [aad_bits, message_bits],
            &mut mask,
        ))
    }
}

/// A 96-bit nonce as [`start_blocks`] takes it: its first eight bytes
/// and its last four, as little-endian words.
fn halves(nonce: &[u8; 12]) -> (u64, u64) {
    let [a, b, c, d, e, f, g, h, i, j, k, l] = *nonce;
    (
        u64::from_le_bytes([a, b, c, d, e, f, g, h]),
        u64::from_le_bytes([i, j, k, l, 0, 0, 0, 0]),
    )
}

/// The work of [`Engine::start`]: `low` and `high` are the nonce's
/// first eight bytes and its last four, as little-endian words.
///
/// Legacy SSE encodings, as the AES-NI cipher's own: they need
/// nothing past AES-NI, and asm rather than intrinsics, because a
/// target without SSE in its baseline, such as `x86_64-unknown-none`,
/// refuses a function that enables it.
///
/// # Safety
///
/// The processor must have AES-NI.
unsafe fn start_blocks(
    schedule: Schedule<'_>,
    low: u64,
    high: u64,
    mask: &mut [u8; BLOCK],
    counter: &mut [u8; BLOCK],
) {
    // The counter field is big-endian, so its low byte is the block's
    // last, the top byte of the high word.
    let one = high | 1 << 56;
    let two = high | 2 << 56;
    // SAFETY: the caller vouches for AES-NI; the schedule holds
    // `rounds + 1` round keys, sixteen bytes each, with `rounds` at
    // least ten, and both outputs are a block.
    unsafe {
        core::arch::asm!(
            "movq xmm0, {low}",
            "movq xmm1, {two}",
            "punpcklqdq xmm0, xmm1",
            "movdqu [{counter}], xmm0",
            "movq xmm0, {low}",
            "movq xmm1, {one}",
            "punpcklqdq xmm0, xmm1",
            // Round keys through a register: a legacy encoding wants
            // its memory operand aligned, and they need not be.
            "movdqu xmm1, [{rk}]",
            "pxor xmm0, xmm1",
            crate::cipher::aes::x86_64::straight_rounds!(
                legacy, "movdqu", "xmm1", "aesenc", "aesenclast", ["xmm0"]),
            "movdqu [{mask}], xmm0",
            low = in(reg) low,
            one = in(reg) one,
            two = in(reg) two,
            counter = in(reg) counter.as_mut_ptr(),
            mask = in(reg) mask.as_mut_ptr(),
            rk = in(reg) schedule.keys(),
            nr = in(reg) schedule.rounds(),
            last = in(reg) schedule.keys().add(4 * schedule.rounds()),
            out("xmm0") _, out("xmm1") _,
            options(nostack),
        );
    }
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

/// One message going by: what the hash has taken in so far.
///
/// Everything else it needs it borrows from the engine, which belongs
/// to the key, so starting a message costs a pointer and nothing more.
pub(crate) struct Hasher<'a, C> {
    engine: &'a Engine<C>,
    digest: Digest,
}

/// The hash's running state, with the subkey handed in rather than
/// held: GCM borrows one that belongs to the key, POLYVAL owns its
/// own, and neither should pay to copy the powers.
#[derive(Clone)]
struct Digest {
    /// The running hash, most significant word first, as
    /// [`finish`](Digest::finish) writes it out.
    y: [u64; 2],
    /// A hash block not yet complete.
    block: [u8; BLOCK],
    used: usize,
    /// Whether a block's bytes are reversed on the way in. GHASH
    /// reads them that way round; POLYVAL, which is the same
    /// arithmetic over the same field, does not.
    reverse: bool,
}

impl Digest {
    fn new(reverse: bool) -> Self {
        Digest {
            y: [0, 0],
            block: [0; BLOCK],
            used: 0,
            reverse,
        }
    }

    /// Adds more of the current field to the hash.
    fn hash(&mut self, subkey: &Subkey, mut data: &[u8]) {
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
            self.absorb(subkey, &block, 1);
            self.used = 0;
        }
        let mut data = data;
        if subkey.wide.is_some() {
            let mut runs = data.chunks_exact(WIDE_AGGREGATE_SPAN);
            for run in &mut runs {
                self.absorb_wide(subkey, run);
            }
            data = runs.remainder();
        }
        let mut runs = data.chunks_exact(SPAN);
        for run in &mut runs {
            self.absorb(subkey, run, GROUP);
        }
        let data = runs.remainder();
        let blocks = data.len() / BLOCK;
        if blocks > 0 {
            self.absorb(subkey, &data[..blocks * BLOCK], blocks);
        }
        let rest = &data[blocks * BLOCK..];
        self.block[..rest.len()].copy_from_slice(rest);
        self.used = rest.len();
    }

    /// Ends the current field, padding it with zeros to a block.
    fn pad(&mut self, subkey: &Subkey) {
        if self.used > 0 {
            let mut block = self.block;
            block[self.used..].fill(0);
            self.absorb(subkey, &block, 1);
            self.used = 0;
        }
    }

    /// The hash so far. Every field must have been padded first.
    fn finish(&self) -> [u8; BLOCK] {
        debug_assert_eq!(self.used, 0);
        let mut out = [0u8; BLOCK];
        out[..8].copy_from_slice(&self.y[0].to_be_bytes());
        out[8..].copy_from_slice(&self.y[1].to_be_bytes());
        out
    }

    /// Adds a whole run at the wider width: thirty-two blocks through
    /// eight registers twice, with one reduction.
    fn absorb_wide(&mut self, subkey: &Subkey, data: &[u8]) {
        debug_assert_eq!(data.len(), WIDE_AGGREGATE_SPAN);
        let Some(wide) = subkey.wide.as_ref() else {
            // Only a subkey holding the wider powers reaches this
            // loop, and `absorb` picks the loop from that. Returning
            // quietly would drop a whole run of blocks out of the
            // hash and leave the tag wrong but well formed.
            unreachable!("no wider powers");
        };
        // The first register of the run meets the highest pair of
        // powers, and the table is walked backwards from there.
        let pw = wide.0.as_ptr().cast::<u8>();
        let run = if self.reverse {
            wide_hash_blocks
        } else {
            wide_kept_blocks
        };
        // SAFETY: the instructions were confirmed at construction,
        // `data` is a whole run, and the table has sixteen entries.
        unsafe {
            run(
                self.y.as_mut_ptr(),
                pw.add(15 * 64),
                data.as_ptr(),
                2 * GROUP,
            )
        };
    }

    /// Adds a run of `blocks` whole blocks, one to a group's worth,
    /// with a single reduction at the end.
    fn absorb(&mut self, subkey: &Subkey, data: &[u8], blocks: usize) {
        debug_assert_eq!(data.len(), blocks * BLOCK);
        debug_assert!((1..=GROUP).contains(&blocks));
        // The first block of a run meets the highest power it needs,
        // and the last meets `H`.
        let pw = &subkey.powers.0[2 * (blocks - 1)];
        let run = if self.reverse {
            hash_blocks
        } else {
            kept_blocks
        };
        // SAFETY: the instructions were confirmed at construction,
        // `data` is `blocks` blocks and `blocks` is within the table.
        unsafe {
            run(
                self.y.as_mut_ptr(),
                (pw as *const [u64; 2]).cast::<u8>(),
                data.as_ptr(),
                blocks,
            )
        };
    }
}

/// POLYVAL: the same arithmetic with a block's bytes left as they
/// lie, and no cipher behind it.
///
/// RFC 8452 defines POLYVAL as GHASH over reversed blocks under a
/// converted key. Reversing every block on the way in, only for the
/// loop to reverse it back, is what the portable construction spends
/// most of its time on; here the reversal is simply left out.
///
/// GCM-SIV derives a hash key for every message, so what is worked
/// out from it is fitted to the message: see [`Subkey::for_message`].
#[derive(Clone)]
pub(crate) struct Polyval {
    subkey: Subkey,
    digest: Digest,
}

impl Polyval {
    /// The hash under converted key `key`, for a message of about
    /// `blocks` blocks, where GCM's list chose one of this file's
    /// rows. `None` otherwise.
    pub(crate) fn new(
        key: &[u8; BLOCK],
        chosen: Chosen<Kernel>,
        blocks: usize,
    ) -> Option<Self> {
        Some(Polyval {
            subkey: Subkey::for_message(key, chosen, blocks)?,
            digest: Digest::new(false),
        })
    }

    pub(crate) fn hash(&mut self, data: &[u8]) {
        self.digest.hash(&self.subkey, data)
    }

    pub(crate) fn finish(&self) -> [u8; BLOCK] {
        self.digest.finish()
    }

    /// GCM-SIV's counter over `data` and the hash of the plaintext it
    /// produces, in one pass.
    ///
    /// `data` is a whole number of blocks. GCM-SIV counts in the
    /// first four bytes of the block, the little-endian way round,
    /// which the loops add to as one number.
    pub(crate) fn bulk(
        &mut self,
        schedule: Schedule<'_>,
        counter: &mut [u8; BLOCK],
        data: &mut [u8],
    ) {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let mut rest = data;
        if let Some(wide) = self.subkey.wide.as_ref() {
            let groups = rest.len() / WIDE_AGGREGATE_SPAN;
            if groups > 0 {
                let (whole, tail) =
                    rest.split_at_mut(groups * WIDE_AGGREGATE_SPAN);
                // SAFETY: as below, at the wider width, whose
                // instructions the wider table is built only
                // where the list chose.
                unsafe {
                    siv_wide_decrypt_groups(
                        schedule.keys(),
                        schedule.rounds(),
                        counter.as_ptr(),
                        whole.as_mut_ptr(),
                        groups,
                        self.digest.y.as_mut_ptr(),
                        wide.0.as_ptr().cast::<u8>(),
                    );
                }
                add_counter(
                    counter,
                    ByteOrder::Little,
                    (groups * WIDE_AGGREGATE) as u32,
                );
                rest = tail;
            }
        }

        let groups = rest.len() / SPAN;
        if groups > 0 {
            let (whole, tail) = rest.split_at_mut(groups * SPAN);
            // SAFETY: the instructions were confirmed at
            // construction, the schedule holds `rounds + 1` round
            // keys, `whole` is `groups` whole groups with at least
            // one, and the powers are the ones this hash built.
            unsafe {
                siv_decrypt_groups(
                    schedule.keys(),
                    schedule.rounds(),
                    counter.as_ptr(),
                    whole.as_mut_ptr(),
                    groups,
                    self.digest.y.as_mut_ptr(),
                    self.subkey.powers.0.as_ptr().cast::<u8>(),
                );
            }
            add_counter(counter, ByteOrder::Little, (groups * GROUP) as u32);
            rest = tail;
        }

        // Fewer than a group is left, if anything: not enough to
        // be worth running the two together, so they go in turn.
        if !rest.is_empty() {
            siv_counter(Kernel::Aesni, schedule, counter, rest);
            self.hash(rest);
        }
    }
}

/// POLYVAL of `data`, a few whole blocks, under converted key `key`,
/// in one call, where GCM's list chose one of this file's rows;
/// `None` otherwise.
///
/// For a message short enough that nothing is worth building: a
/// multiplication a block under the subkey alone, with no table of
/// powers and no state to make, hand about and wipe, which for a
/// key that hashes two or three blocks is most of what the hash
/// would cost.
pub(crate) fn polyval_once(
    key: &[u8; BLOCK],
    chosen: Chosen<Kernel>,
    data: &[u8],
) -> Option<[u8; BLOCK]> {
    debug_assert_eq!(data.len() % BLOCK, 0);
    if !matches!(chosen.kernel(), Kernel::Aesni | Kernel::Vaes) {
        return None;
    }
    let h = prepare(&[halve(&key[..8]), halve(&key[8..])]);
    // The one entry of the table a run of a single block meets.
    let mut power = At16([[0u64; 2]; 2]);
    store(&mut power.0[0], h);
    store(&mut power.0[1], folded(&h));
    let mut y = [0u64; 2];
    for block in data.chunks_exact(BLOCK) {
        // SAFETY: the list chose a row whose features were in
        // force, `block` is one block, and the entry is the first
        // power, which is the one a run of one block meets.
        unsafe {
            kept_blocks(
                y.as_mut_ptr(),
                power.0.as_ptr().cast::<u8>(),
                block.as_ptr(),
                1,
            )
        };
    }
    let mut out = [0u8; BLOCK];
    out[..8].copy_from_slice(&y[0].to_be_bytes());
    out[8..].copy_from_slice(&y[1].to_be_bytes());
    power.0.zeroize();
    y.zeroize();
    Some(out)
}

/// Expands `key`, 16, 24 or 32 bytes, into `keys`, for a mode that
/// derives one for every message. Says whether it did: not for a
/// kernel that is not this file's. That the processor has the
/// kernel's instructions is settled by whoever chose it, from its
/// row in the mode's list.
pub(crate) fn expand(kernel: Kernel, key: &[u8], keys: &mut Forward) -> bool {
    let ours = matches!(kernel, Kernel::Aesni | Kernel::Vaes);
    if ours {
        // SAFETY: both rows have the AES instructions and SSSE3.
        unsafe { keys.expand(key) };
    }
    ours
}

/// One block through the cipher under `schedule`, for a kernel of
/// this file's: GCM-SIV's tag, and the keystream for the last part
/// of a message.
///
/// Taken and handed back in registers. Both blocks are put together
/// a word or a byte at a time by the caller, and a loop that loaded
/// one whole from memory would wait for every piece to reach the
/// cache first; on a short message that wait is paid twice, on the
/// path everything after the tag waits on.
pub(crate) fn encrypt_one(
    kernel: Kernel,
    schedule: Schedule<'_>,
    block: [u8; BLOCK],
) -> [u8; BLOCK] {
    debug_assert!(matches!(kernel, Kernel::Aesni | Kernel::Vaes));
    let (rk, rounds) = (schedule.keys(), schedule.rounds());
    let whole = u128::from_le_bytes(block);
    let (mut low, mut high) = (whole as u64, (whole >> 64) as u64);
    // SAFETY: both rows have the AES instructions and AVX, and the
    // schedule holds `rounds + 1` round keys.
    unsafe {
        core::arch::asm!(
            "vmovq xmm0, {low}",
            "vpinsrq xmm0, xmm0, {high}, 1",
            "vpxor xmm0, xmm0, [{rk}]",
            "lea {k}, [{rk} + 16]",
            "2:",
            "vaesenc xmm0, xmm0, [{k}]",
            "add {k}, 16",
            "cmp {k}, {last}",
            "jne 2b",
            "vaesenclast xmm0, xmm0, [{last}]",
            "vmovq {low}, xmm0",
            "vpextrq {high}, xmm0, 1",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            low = inout(reg) low,
            high = inout(reg) high,
            k = out(reg) _,
            out("xmm0") _,
            options(nostack, readonly),
        );
    }
    (u128::from(low) | (u128::from(high) << 64)).to_le_bytes()
}

/// GCM-SIV's counter over `data`, with nothing hashed beside it: the
/// direction where the tag must be known before the cipher may start.
///
/// `data` is a whole number of blocks, and `counter` is left on the
/// block after the last.
pub(crate) fn siv_counter(
    kernel: Kernel,
    schedule: Schedule<'_>,
    counter: &mut [u8; BLOCK],
    data: &mut [u8],
) {
    debug_assert_eq!(data.len() % BLOCK, 0);
    let (rk, rounds) = (schedule.keys(), schedule.rounds());
    let wide = kernel == Kernel::Vaes;
    let mut rest = data;
    if wide {
        let groups = rest.len() / WIDE_SPAN;
        if groups > 0 {
            let (whole, tail) = rest.split_at_mut(groups * WIDE_SPAN);
            // SAFETY: as in `bulk`, at the wider width.
            unsafe {
                siv_wide_counter_groups(
                    rk,
                    rounds,
                    counter.as_ptr(),
                    whole.as_mut_ptr(),
                    groups,
                );
            }
            add_counter(
                counter,
                ByteOrder::Little,
                (groups * WIDE_GROUP) as u32,
            );
            rest = tail;
        }
    }

    let groups = rest.len() / SPAN;
    if groups > 0 {
        let (whole, tail) = rest.split_at_mut(groups * SPAN);
        // SAFETY: as above, at the narrower width.
        unsafe {
            siv_counter_groups(
                rk,
                rounds,
                counter.as_ptr(),
                whole.as_mut_ptr(),
                groups,
            );
        }
        add_counter(counter, ByteOrder::Little, (groups * GROUP) as u32);
        rest = tail;
    }

    if !rest.is_empty() {
        let blocks = rest.len() / BLOCK;
        // SAFETY: as above, and `blocks` is 1 to 7, which indexes
        // the table, with `rest` exactly that many blocks.
        unsafe {
            SIV_TAILS[blocks - 1](
                rk,
                rounds,
                counter.as_ptr(),
                rest.as_mut_ptr(),
            );
        }
        add_counter(counter, ByteOrder::Little, blocks as u32);
    }
}

impl<'a, C: BlockCipher<Block = [u8; BLOCK]>> Hasher<'a, C> {
    /// A hash at the start of a message, over the cipher this engine
    /// was built for.
    pub(crate) fn new(engine: &'a Engine<C>) -> Self {
        Hasher {
            engine,
            digest: Digest::new(true),
        }
    }

    /// Adds more of the current field to the hash.
    pub(crate) fn hash(&mut self, data: &[u8]) {
        self.digest.hash(&self.engine.subkey, data)
    }

    /// Ends the current field, padding it with zeros to a block.
    pub(crate) fn pad(&mut self) {
        self.digest.pad(&self.engine.subkey)
    }

    /// The hash so far. Every field must have been padded first.
    pub(crate) fn finish(&self) -> [u8; BLOCK] {
        self.digest.finish()
    }

    /// The counter over `data` and the hash of it, in one pass.
    ///
    /// `data` is a whole number of blocks. Whole groups go through
    /// the loop below; what is left over, always fewer than eight
    /// blocks, goes through the counter loop and the hash in turn,
    /// which for a tail that size is no slower.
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
        // The widest loop this processor has, then the narrower one
        // for what a group of that width could not cover, then the
        // odd blocks. Each leaves the running hash finished with
        // what it took.
        let wide = self
            .engine
            .subkey
            .wide
            .as_ref()
            .map(|w| w.0.as_ptr().cast::<u8>());
        let mut rest = data;
        if let Some(powers) = wide {
            let groups = rest.len() / WIDE_AGGREGATE_SPAN;
            if groups > 0 {
                let (whole, tail) =
                    rest.split_at_mut(groups * WIDE_AGGREGATE_SPAN);
                let run = match direction {
                    Direction::Encrypt => wide_encrypt_groups,
                    Direction::Decrypt => wide_decrypt_groups,
                };
                // SAFETY: the instructions were confirmed at
                // construction, the schedule holds `rounds + 1`
                // round keys, `whole` is `groups` whole groups
                // with at least one, and the powers are the ones
                // this engine built for that width.
                unsafe {
                    run(
                        schedule.keys(),
                        schedule.rounds(),
                        counter.as_ptr(),
                        whole.as_mut_ptr(),
                        groups,
                        self.digest.y.as_mut_ptr(),
                        powers,
                    );
                }
                add_counter(
                    counter,
                    ByteOrder::Big,
                    (groups * WIDE_AGGREGATE) as u32,
                );
                rest = tail;
            }
        }

        let groups = rest.len() / SPAN;
        if groups > 0 {
            let (whole, tail) = rest.split_at_mut(groups * SPAN);
            let run = match direction {
                Direction::Encrypt => encrypt_groups,
                Direction::Decrypt => decrypt_groups,
            };
            // SAFETY: as above, at the narrower width.
            unsafe {
                run(
                    schedule.keys(),
                    schedule.rounds(),
                    counter.as_ptr(),
                    whole.as_mut_ptr(),
                    groups,
                    self.digest.y.as_mut_ptr(),
                    self.engine.subkey.powers.0.as_ptr().cast::<u8>(),
                );
            }
            add_counter(counter, ByteOrder::Big, (groups * GROUP) as u32);
            rest = tail;
        }

        self.tail(schedule, counter, direction, rest);
    }

    /// Fewer than a group of blocks: not enough to be worth running
    /// the cipher and the hash together, so they go in turn.
    fn tail(
        &mut self,
        schedule: Schedule<'_>,
        counter: &mut [u8; BLOCK],
        direction: Direction,
        rest: &mut [u8],
    ) {
        // Fewer than a group is left, if anything. There is not
        // enough of it to be worth interleaving, so it goes through
        // one pass of exactly its width and is hashed either side.
        if rest.is_empty() {
            return;
        }
        if direction == Direction::Decrypt {
            self.hash(rest);
        }
        // The bodies add to the last byte of the block and do not
        // carry out of it, so the blocks stop where that byte would
        // overflow and the carrying is done here, in full: twice
        // round at most, and once unless the tail lies across it.
        let mut left = &mut *rest;
        while !left.is_empty() {
            let room = 256 - counter[BLOCK - 1] as usize;
            let blocks = (left.len() / BLOCK).min(room);
            let (now, after) = left.split_at_mut(blocks * BLOCK);
            // SAFETY: as above, and `blocks` is 1 to 7, which indexes
            // the table, with `now` exactly that many blocks, none
            // of whose counters carries.
            unsafe {
                TAILS[blocks - 1](
                    schedule.keys(),
                    schedule.rounds(),
                    counter.as_ptr(),
                    now.as_mut_ptr(),
                );
            }
            add_counter(counter, ByteOrder::Big, blocks as u32);
            left = after;
        }
        if direction == Direction::Encrypt {
            self.hash(rest);
        }
    }

    /// The end of a message, all of it at once: the counter over
    /// `rest`, which is less than a group and need not be whole
    /// blocks, then the hash of the ciphertext and of `bits`, the
    /// lengths of the additional data and of the message, and the tag
    /// that makes under `mask`. The mask is wiped on the way out.
    ///
    /// `aad` is the end of the additional data where that has not
    /// been hashed yet, a block or less, and comes before the rest.
    ///
    /// The hash is one run under one reduction, and the tag leaves
    /// the register it was made in. A part of a block is worked on in
    /// a block of its own, since the loops read and write whole ones.
    #[allow(clippy::too_many_arguments)]
    fn close(
        &mut self,
        schedule: Schedule<'_>,
        counter: &[u8; BLOCK],
        direction: Direction,
        aad: &[u8],
        rest: &mut [u8],
        bits: [u64; 2],
        mask: &mut [u8; BLOCK],
    ) -> [u8; BLOCK] {
        debug_assert!(aad.len() <= BLOCK && rest.len() < SPAN);
        let (whole, part) = rest.as_chunks_mut::<BLOCK>();
        let blocks = whole.len();
        let whole = whole.as_flattened_mut();
        let mut last = [0u8; BLOCK];
        last[..part.len()].copy_from_slice(part);
        let partial = !part.is_empty();

        let subkey = &self.engine.subkey;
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
            self.digest.absorb(subkey, &first, 1);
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
            // is an entry of the offsets. No counter here carries
            // out of its byte: `bulk` leaves the counter where the
            // next block may take it as it is, and a message short
            // of a group starts at two.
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
                    tail_at(
                        schedule.keys(),
                        schedule.rounds(),
                        counter.as_ptr(),
                        OFFSETS.0.as_ptr().add(BLOCK * blocks),
                        last.as_mut_ptr(),
                    );
                }
            }
        };

        if direction == Direction::Encrypt {
            cipher(whole, &mut last);
        }
        if apart {
            self.digest.absorb(subkey, whole, blocks);
        }
        let mut tag = [0u8; BLOCK];
        // SAFETY: the instructions were confirmed at construction.
        // `steps` is one to a group, and the power is the one the
        // first of them meets; `first` is a block; `whole` holds at
        // least `hashed` blocks; `last` is a block, read only where
        // there is a part of one; the mask keeps `part.len()` bytes
        // of it, or all of it where that is none, and is sixteen
        // bytes either way.
        unsafe {
            close_hash(
                self.digest.y.as_ptr(),
                subkey.powers.0.as_ptr().add(2 * (steps - 1)).cast::<u8>(),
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
                mask.as_mut_ptr(),
                tag.as_mut_ptr(),
            );
        }
        if direction == Direction::Decrypt {
            cipher(whole, &mut last);
        }
        part.copy_from_slice(&last[..part.len()]);
        // Message, and past its end the keystream that was not used.
        // Sixteen stores, which a message of whole blocks, having
        // put nothing there, need not pay for.
        if partial {
            last.zeroize();
        }
        tag
    }
}

// The assembly below is built out of the pieces that follow, so that
// each is written once and the three sequences that use them - encrypt
// only, encrypt and hash together, hash only - read as what they are.
// Blocks live in xmm0..xmm7 and round keys stream through xmm8; xmm9
// holds the base counter and xmm10 the byte reversal; xmm11, xmm12 and
// xmm13 hold the low, middle and high thirds of the group's unreduced
// sum; xmm14 and xmm15 are the hash's working pair, and between groups
// xmm15 carries the running hash.

// Every sequence below is written once and used at both widths. The
// register prefix `$p` is "xmm" or "ymm" and `$w` is how many bytes
// one of them holds, so the same text names one block or two; `$bc`
// is how a 128-bit constant is brought in, which at the wider width
// means broadcasting it into both halves. Eight registers hold the
// group either way, so the shape of the loop, the number of hash
// steps and the rounds they sit beside are the same at both.
//
// Blocks live in registers 0 to 7 and round keys stream through 8;
// 9 holds the base counter and 10 the byte reversal; 11, 12 and 13
// hold the low, middle and high thirds of the group's unreduced sum;
// 14 and 15 are the hash's working pair, and between groups 15
// carries the running hash.

/// The eight counter registers from the base, which is left on the
/// block after the last.
///
/// `kept` is GCM-SIV's counter, a 32-bit number at the bottom of the
/// block, and is added to as one.
///
/// `reversed` is GCM's, at the top and the other way round, and is
/// added to a byte at a time while that is right: the register that
/// brought the counter's address keeps count of its last byte, and
/// a group that byte would overflow in is made the long way. There
/// the base and each offset are turned round, which puts the counter
/// at the bottom, added as 32-bit numbers, and turned back. It comes
/// once in thirty-two groups, or sixteen at the wider width, and the
/// loop is not left for it: cut there instead, a run paid some
/// seventy cycles to stop and start again, a tenth of its rate.
macro_rules! made {
    (kept, $p:literal, $w:literal) => {
        concat!(
            "vpaddd ",
            $p,
            "0, ",
            $p,
            "9, [rip + {offs} + 0*",
            $w,
            "]\n",
            "vpaddd ",
            $p,
            "1, ",
            $p,
            "9, [rip + {offs} + 1*",
            $w,
            "]\n",
            "vpaddd ",
            $p,
            "2, ",
            $p,
            "9, [rip + {offs} + 2*",
            $w,
            "]\n",
            "vpaddd ",
            $p,
            "3, ",
            $p,
            "9, [rip + {offs} + 3*",
            $w,
            "]\n",
            "vpaddd ",
            $p,
            "4, ",
            $p,
            "9, [rip + {offs} + 4*",
            $w,
            "]\n",
            "vpaddd ",
            $p,
            "5, ",
            $p,
            "9, [rip + {offs} + 5*",
            $w,
            "]\n",
            "vpaddd ",
            $p,
            "6, ",
            $p,
            "9, [rip + {offs} + 6*",
            $w,
            "]\n",
            "vpaddd ",
            $p,
            "7, ",
            $p,
            "9, [rip + {offs} + 7*",
            $w,
            "]\n",
            "vpaddd ",
            $p,
            "9, ",
            $p,
            "9, [rip + {offs} + 8*",
            $w,
            "]\n",
        )
    };
    (reversed, $p:literal, $w:literal) => {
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
        )
    };
}

/// The base counter's last byte, for `made!` to keep count of, in
/// the register its address came in: the address is not wanted
/// again.
macro_rules! last_byte {
    (kept) => {
        ""
    };
    (reversed) => {
        "movzx {counter:e}, byte ptr [{counter} + 15]\n"
    };
}

/// The eight counter registers from the base, and the round key they
/// start with. Leaves the base on the block after the last.
macro_rules! counters {
    ($rev:ident, $p:literal, $w:literal, $bc:literal) => {
        concat!(
            made!($rev, $p, $w),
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

/// One round on every block in the group.
macro_rules! round {
    ($p:literal, $bc:literal) => {
        concat!(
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
        )
    };
}

/// `$n` middle rounds and nothing else, at local label `$at`.
macro_rules! rounds {
    ($at:literal, $n:literal, $p:literal, $bc:literal) => {
        concat!(
            "mov {n}, ",
            $n,
            "\n",
            $at,
            ":\n",
            round!($p, $bc),
            "dec {n}\n",
            "jnz ",
            $at,
            "b\n",
        )
    };
}

/// The group's first hash step: the one the running hash joins, and
/// the one that starts the sums rather than adding to them.
///
/// The powers are walked backwards, so this meets the highest of them
/// and the last step of the group meets `H` itself. At the wider
/// width each step covers two blocks in two lanes, and the running
/// hash, which sits alone in the low one, joins only the first.
///
/// # Three multiplications rather than four
///
/// The product of two 128-bit values needs the four products of
/// their halves, but the two middle ones are only ever wanted added
/// together, and Karatsuba's identity gets that sum from one more
/// multiplication instead of two:
///
/// ```text
/// X.hi H.lo + X.lo H.hi = (X.lo + X.hi)(H.lo + H.hi) + X.lo H.lo
///                         + X.hi H.hi
/// ```
///
/// The two corrections are the products already being accumulated, so
/// they are applied once at the reduction rather than once a step.
/// Each power is stored with its own halves already added, in the
/// register after it, so only the block's have to be added here.
///
/// It trades a carry-less multiply for a shuffle and an exclusive or,
/// which matters because the multiplier is the one port the cipher
/// alongside is not competing for.
macro_rules! ghash_first {
    ($p:literal, $w:literal, $s:literal) => {
        ghash_first!($p, $w, $s, reversed)
    };
    ($p:literal, $w:literal, $s:literal, reversed) => {
        ghash_first!(@body $p, $w, $s,
            concat!("vpshufb ", $p, "14, ", $p, "14, ", $p, "10
"))
    };
    ($p:literal, $w:literal, $s:literal, kept) => {
        ghash_first!(@body $p, $w, $s, "")
    };
    (@body $p:literal, $w:literal, $s:literal, $rev:expr) => {
        concat!(
            "vmovdqu ",
            $p,
            "14, [{hash}]\n",
            $rev,
            "vpxor ",
            $p,
            "14, ",
            $p,
            "14, ",
            $p,
            "15\n",
            "vpshufd ",
            $p,
            "15, ",
            $p,
            "14, 0x4e\n",
            "vpxor ",
            $p,
            "15, ",
            $p,
            "15, ",
            $p,
            "14\n",
            "vpclmulqdq ",
            $p,
            "12, ",
            $p,
            "15, [{pw} + ",
            $w,
            "], 0x00\n",
            "vpclmulqdq ",
            $p,
            "11, ",
            $p,
            "14, [{pw}], 0x00\n",
            "vpclmulqdq ",
            $p,
            "13, ",
            $p,
            "14, [{pw}], 0x11\n",
            "add {hash}, ",
            $w,
            "\n",
            "sub {pw}, ",
            $s,
            "\n",
        )
    };
}

/// Any later step of the group, which adds to the sums.
macro_rules! ghash_next {
    ($p:literal, $w:literal, $s:literal) => {
        ghash_next!($p, $w, $s, reversed)
    };
    ($p:literal, $w:literal, $s:literal, reversed) => {
        ghash_next!(@body $p, $w, $s,
            concat!("vpshufb ", $p, "14, ", $p, "14, ", $p, "10
"))
    };
    ($p:literal, $w:literal, $s:literal, kept) => {
        ghash_next!(@body $p, $w, $s, "")
    };
    (@body $p:literal, $w:literal, $s:literal, $rev:expr) => {
        concat!(
            "vmovdqu ",
            $p,
            "14, [{hash}]\n",
            $rev,
            "vpshufd ",
            $p,
            "15, ",
            $p,
            "14, 0x4e\n",
            "vpxor ",
            $p,
            "15, ",
            $p,
            "15, ",
            $p,
            "14\n",
            "vpclmulqdq ",
            $p,
            "15, ",
            $p,
            "15, [{pw} + ",
            $w,
            "], 0x00\n",
            "vpxor ",
            $p,
            "12, ",
            $p,
            "12, ",
            $p,
            "15\n",
            "vpclmulqdq ",
            $p,
            "15, ",
            $p,
            "14, [{pw}], 0x00\n",
            "vpxor ",
            $p,
            "11, ",
            $p,
            "11, ",
            $p,
            "15\n",
            "vpclmulqdq ",
            $p,
            "14, ",
            $p,
            "14, [{pw}], 0x11\n",
            "vpxor ",
            $p,
            "13, ",
            $p,
            "13, ",
            $p,
            "14\n",
            "add {hash}, ",
            $w,
            "\n",
            "sub {pw}, ",
            $s,
            "\n",
        )
    };
}

/// The rest of a group's hash and nothing else, at local label `$at`:
/// seven steps, for the last group of an encryption, which the loop
/// was always a group behind.
macro_rules! hash_rest {
    ($at:literal, $n:literal, $p:literal, $w:literal, $s:literal,
     $rev:ident) => {
        concat!(
            "mov {n}, ",
            $n,
            "\n",
            $at,
            ":\n",
            ghash_next!($p, $w, $s, $rev),
            "dec {n}\n",
            "jnz ",
            $at,
            "b\n",
        )
    };
}

/// Seven rounds with seven steps of the hash beside them, at local
/// label `$at`.
///
/// Seven because the eighth step of the group is taken before the
/// rounds begin, and because the shortest key width has seven middle
/// rounds to spare after the ones the group needs on its own.
macro_rules! rounds_and_hash {
    ($at:literal, $p:literal, $w:literal, $s:literal, $bc:literal,
     $rev:ident) => {
        concat!(
            "mov {n}, 7\n",
            $at,
            ":\n",
            round!($p, $bc),
            ghash_next!($p, $w, $s, $rev),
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

/// One reduction for the whole group.
///
/// At the wider width the two lanes hold two independent sums, so
/// `$fold` brings them together first; at the narrower one there is
/// nothing to fold and it is empty. After that the work is the same:
/// the middle third of the 256-bit sum belongs half in each of the
/// other two, and then the excess is folded down in two halves, each
/// a multiplication by the polynomial's low half. What comes out is
/// the running hash the next group's first step will join, in the low
/// half of a register whose high half these instructions have
/// cleared, which is what leaves it joining that step alone.
macro_rules! reduce {
    (narrow) => {
        reduce!(@rest "")
    };
    (wide) => {
        reduce!(@rest fold_lanes!())
    };
    (@rest $fold:expr) => {
        concat!(
            $fold,
            // The middle sum wants the other two products added in;
            // both are accumulated, so this is done once here rather
            // than once a step.
            "vpxor xmm12, xmm12, xmm11\n",
            "vpxor xmm12, xmm12, xmm13\n",
            "vpslldq xmm14, xmm12, 8\n",
            "vpsrldq xmm12, xmm12, 8\n",
            "vpxor xmm11, xmm11, xmm14\n",
            "vpxor xmm13, xmm13, xmm12\n",
            "vmovq xmm15, [rip + {poly}]\n",
            "vpclmulqdq xmm14, xmm15, xmm11, 0x00\n",
            "vpshufd xmm12, xmm11, 0x4e\n",
            "vpxor xmm12, xmm12, xmm14\n",
            "vpclmulqdq xmm14, xmm15, xmm12, 0x00\n",
            "vpshufd xmm11, xmm12, 0x4e\n",
            "vpxor xmm11, xmm11, xmm14\n",
            "vpxor xmm15, xmm13, xmm11\n",
        )
    };
}

/// The two lanes of each sum brought together, for the wider width.
macro_rules! fold_lanes {
    () => {
        concat!(
            "vextracti128 xmm14, ymm11, 1\n",
            "vpxor xmm11, xmm11, xmm14\n",
            "vextracti128 xmm14, ymm12, 1\n",
            "vpxor xmm12, xmm12, xmm14\n",
            "vextracti128 xmm14, ymm13, 1\n",
            "vpxor xmm13, xmm13, xmm14\n",
        )
    };
}

/// Loads the base counter and the running hash, and points the table
/// of powers at the one the first step of a group meets.
macro_rules! prologue {
    ($p:literal, $top:literal, $bc:literal, $rev:ident) => {
        concat!(
            $bc,
            " ",
            $p,
            "10, [rip + {bswap}]\n",
            $bc,
            " ",
            $p,
            "9, [{counter}]\n",
            last_byte!($rev),
            "vmovdqu xmm15, [{y}]\n",
            "vpshufd xmm15, xmm15, 0x4e\n",
            "add {pw}, ",
            $top,
            "\n",
        )
    };
}

/// Hands the running hash back the way it arrived. The counter is
/// the caller's to move on, which knows how many blocks went.
macro_rules! epilogue {
    () => {
        concat!("vpshufd xmm15, xmm15, 0x4e\n", "vmovdqu [{y}], xmm15\n",)
    };
}

/// Multiplies `value` by the prepared subkey `h`, into `product`.
///
/// `value` and `product` are as a register holds them, least
/// significant half first, which is not how the running hash is kept
/// in memory but is how a prepared power is: this is for making the
/// powers, each from two others, and never runs in a message.
///
/// # Safety
/// Requires `pclmulqdq` and AVX with the operating system saving
/// its state: the body is VEX-encoded throughout. [`NARROW`] is
/// the probe that says so.
unsafe fn multiply(product: &mut [u64; 2], value: &[u64; 2], h: &[u64; 2]) {
    unsafe {
        core::arch::asm!(
            "vmovdqu xmm15, [{x}]",
            "vmovdqu xmm14, [{pw}]",
            // Karatsuba as in the loops, since the reduction below
            // expects the middle sum to want its corrections. Neither
            // operand has its halves added in advance here, so both
            // are folded on the spot.
            "vpshufd xmm13, xmm15, 0x4e",
            "vpxor xmm13, xmm13, xmm15",
            "vpshufd xmm12, xmm14, 0x4e",
            "vpxor xmm12, xmm12, xmm14",
            "vpclmulqdq xmm12, xmm13, xmm12, 0x00",
            "vpclmulqdq xmm11, xmm15, xmm14, 0x00",
            "vpclmulqdq xmm13, xmm15, xmm14, 0x11",
            reduce!(narrow),
            "vmovdqu [{y}], xmm15",
            x = in(reg) value.as_ptr(),
            y = in(reg) product.as_mut_ptr(),
            pw = in(reg) h.as_ptr(),
            poly = sym POLYNOMIAL,
            out("xmm11") _, out("xmm12") _,
            out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        );
    }
}

/// Defines the hash of a run of blocks with nothing else beside it,
/// at one width: for the additional data, and for whatever a message
/// has left over after the loops that run the cipher alongside.
///
/// `steps` is how many registers of blocks there are, one to eight,
/// with a single reduction at the end. Nothing in the loop depends on
/// the iteration before it, so the multiplier stays busy; only the
/// reduction is serial.
macro_rules! hash_run {
    ($name:ident, $p:literal, $w:literal, $s:literal, $bc:literal,
     $fold:ident, $rev:ident, $zero:literal) => {
        /// # Safety
        /// Requires the instructions [`NARROW`] asks for, and for
        /// the wider width those [`WIDE`] asks for. `data`
        /// must be `steps` registers of blocks, `1 <= steps <= 8`,
        /// and `pw` must point at the entry the first of them meets.
        unsafe fn $name(
            y: *mut u64,
            pw: *const u8,
            data: *const u8,
            steps: usize,
        ) {
            unsafe {
                core::arch::asm!(
                    concat!($bc, " ", $p, "10, [rip + {bswap}]"),
                    "vmovdqu xmm15, [{y}]",
                    "vpshufd xmm15, xmm15, 0x4e",
                    ghash_first!($p, $w, $s, $rev),
                    "dec {n}",
                    "jz 8f",
                    "9:",
                    ghash_next!($p, $w, $s, $rev),
                    "dec {n}",
                    "jnz 9b",
                    "8:",
                    reduce!($fold),
                    "vpshufd xmm15, xmm15, 0x4e",
                    "vmovdqu [{y}], xmm15",
                    $zero,
                    y = in(reg) y,
                    pw = inout(reg) pw => _,
                    hash = inout(reg) data => _,
                    n = inout(reg) steps => _,
                    bswap = sym BSWAP,
                    poly = sym POLYNOMIAL,
                    out("ymm10") _, out("ymm11") _, out("ymm12") _,
                    out("ymm13") _, out("ymm14") _, out("ymm15") _,
                    options(nostack),
                );
            }
        }
    };
}

hash_run!(
    hash_blocks,
    "xmm",
    "16",
    "32",
    "vmovdqu",
    narrow,
    reversed,
    ""
);
hash_run!(kept_blocks, "xmm", "16", "32", "vmovdqu", narrow, kept, "");
hash_run!(
    wide_hash_blocks,
    "ymm",
    "32",
    "64",
    "vbroadcasti128",
    wide,
    reversed,
    "vzeroupper"
);
hash_run!(
    wide_kept_blocks,
    "ymm",
    "32",
    "64",
    "vbroadcasti128",
    wide,
    kept,
    "vzeroupper"
);

/// Defines the counter body for a tail of exactly the listed
/// registers: fewer blocks than a group, so there is nothing to hash
/// alongside them and they are simply encrypted and XORed over the
/// data.
///
/// Advancing the counter is left to the caller, which knows the
/// width. `$add` is how the offsets are added: a byte at a time for
/// GCM, whose caller cuts the tail where that would carry, and as
/// 32-bit numbers for GCM-SIV, where that is how the counter lies.
macro_rules! tail {
    ($name:ident, [$(($r:literal, $off:literal)),+]) => {
        tail!($name, "vpaddb", OFFSETS, [$(($r, $off)),+]);
    };
    ($name:ident, $add:literal, $offs:ident,
     [$(($r:literal, $off:literal)),+]) => {
        /// # Safety
        /// Requires AES-NI and SSSE3; `rk` must point at `rounds + 1`
        /// round keys, `counter` at a block, and `data` at the blocks
        /// this body handles.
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
                        $add, " ", $r, ", xmm9, [rip + {offs} + ",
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
                    offs = sym $offs,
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

/// The bodies by block count, so a tail of `n` blocks is one pass.
static TAILS: [unsafe fn(*const u32, usize, *const u8, *mut u8); 7] =
    [tail1, tail2, tail3, tail4, tail5, tail6, tail7];

/// One block of a tail, at the counter `offset` points to among the
/// [`OFFSETS`]: the part of a block a message ends in, which comes
/// after whole ones that went through a body of their own.
///
/// # Safety
/// As the bodies above; `offset` must point at sixteen bytes and
/// `data` at one block.
unsafe fn tail_at(
    rk: *const u32,
    rounds: usize,
    counter: *const u8,
    offset: *const u8,
    data: *mut u8,
) {
    unsafe {
        core::arch::asm!(
            "vmovdqu xmm0, [{counter}]",
            "vpaddb xmm0, xmm0, [{offset}]",
            "vmovdqu xmm8, [{rk}]",
            "vpxor xmm0, xmm0, xmm8",
            crate::cipher::aes::x86_64::straight_rounds!(
                vex, "vmovdqu", "xmm8", "vaesenc", "vaesenclast",
                ["xmm0"]),
            "vpxor xmm0, xmm0, [{data}]",
            "vmovdqu [{data}], xmm0",
            rk = in(reg) rk,
            nr = in(reg) rounds,
            last = in(reg) rk.add(4 * rounds),
            counter = in(reg) counter,
            offset = in(reg) offset,
            data = in(reg) data,
            out("xmm0") _, out("xmm8") _,
            options(nostack),
        );
    }
}

/// One step of the hash over the block in register 14, already in the
/// order the multiplication wants, added to sums that already hold
/// something. Register 9 is whatever the block is to be joined by
/// first, which is the running hash for the first block of a run and
/// nothing after it, so the step leaves it clear.
macro_rules! ghash_step {
    () => {
        concat!(
            "vpxor xmm14, xmm14, xmm9\n",
            "vpxor xmm9, xmm9, xmm9\n",
            "vpshufd xmm15, xmm14, 0x4e\n",
            "vpxor xmm15, xmm15, xmm14\n",
            "vpclmulqdq xmm15, xmm15, [{pw} + 16], 0x00\n",
            "vpxor xmm12, xmm12, xmm15\n",
            "vpclmulqdq xmm15, xmm14, [{pw}], 0x00\n",
            "vpxor xmm11, xmm11, xmm15\n",
            "vpclmulqdq xmm14, xmm14, [{pw}], 0x11\n",
            "vpxor xmm13, xmm13, xmm14\n",
            "sub {pw}, 32\n",
        )
    };
}

/// The end of a message's hash, and its tag: the block at `first`
/// where that is not null, then `blocks` blocks at `data`, then the
/// block at `last` where that is not null, cut to the bytes `keep`
/// has ones for, then the lengths, all under one reduction. The
/// result goes to `tag` under `mask`, which is then wiped, and never
/// to memory on its own.
///
/// The lengths are made in a register from `bits`, the additional
/// data's and then the message's. Written to memory as two words and
/// read back as a block, they would not be forwarded.
///
/// # Safety
/// Requires the instructions [`NARROW`] asks for. `y` must point at
/// the running hash; `pw` at the power the first block hashed meets,
/// counting the lengths as a block; `first` and `last` each at a
/// block, or be null; `data` at `blocks` blocks; `keep` at sixteen
/// bytes; and `mask` and `tag` at a block each.
#[allow(clippy::too_many_arguments)]
unsafe fn close_hash(
    y: *const u64,
    pw: *const u8,
    first: *const u8,
    data: *const u8,
    blocks: usize,
    last: *const u8,
    keep: *const u8,
    bits: [u64; 2],
    mask: *mut u8,
    tag: *mut u8,
) {
    unsafe {
        core::arch::asm!(
            "vmovdqu xmm10, [rip + {bswap}]",
            "vmovdqu xmm9, [{y}]",
            "vpshufd xmm9, xmm9, 0x4e",
            "vpxor xmm11, xmm11, xmm11",
            "vpxor xmm12, xmm12, xmm12",
            "vpxor xmm13, xmm13, xmm13",
            "test {first}, {first}",
            "jz 5f",
            "vmovdqu xmm14, [{first}]",
            "vpshufb xmm14, xmm14, xmm10",
            ghash_step!(),
            "5:",
            "test {n}, {n}",
            "jz 3f",
            "2:",
            "vmovdqu xmm14, [{hash}]",
            "vpshufb xmm14, xmm14, xmm10",
            ghash_step!(),
            "add {hash}, 16",
            "dec {n}",
            "jnz 2b",
            "3:",
            "test {last}, {last}",
            "jz 4f",
            "vmovdqu xmm14, [{last}]",
            "vpand xmm14, xmm14, [{keep}]",
            "vpshufb xmm14, xmm14, xmm10",
            ghash_step!(),
            "4:",
            // Reversed as a block is, the lengths are the message's
            // in the low half and the additional data's above it.
            "vmovq xmm14, {message}",
            "vpinsrq xmm14, xmm14, {aad}, 1",
            ghash_step!(),
            reduce!(narrow),
            "vpshufb xmm15, xmm15, xmm10",
            "vpxor xmm15, xmm15, [{mask}]",
            "vmovdqu [{tag}], xmm15",
            "vpxor xmm14, xmm14, xmm14",
            "vmovdqu [{mask}], xmm14",
            y = in(reg) y,
            pw = inout(reg) pw => _,
            hash = inout(reg) data => _,
            n = inout(reg) blocks => _,
            first = in(reg) first,
            last = in(reg) last,
            keep = in(reg) keep,
            aad = in(reg) bits[0],
            message = in(reg) bits[1],
            mask = in(reg) mask,
            tag = in(reg) tag,
            bswap = sym BSWAP,
            poly = sym POLYNOMIAL,
            out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _,
            out("xmm15") _,
            options(nostack),
        );
    }
}

tail!(siv_tail1, "vpaddd", SIV_OFFSETS, [("xmm0", "0")]);
tail!(
    siv_tail2,
    "vpaddd",
    SIV_OFFSETS,
    [("xmm0", "0"), ("xmm1", "16")]
);
tail!(
    siv_tail3,
    "vpaddd",
    SIV_OFFSETS,
    [("xmm0", "0"), ("xmm1", "16"), ("xmm2", "32")]
);
tail!(
    siv_tail4,
    "vpaddd",
    SIV_OFFSETS,
    [
        ("xmm0", "0"),
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48")
    ]
);
tail!(
    siv_tail5,
    "vpaddd",
    SIV_OFFSETS,
    [
        ("xmm0", "0"),
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48"),
        ("xmm4", "64")
    ]
);
tail!(
    siv_tail6,
    "vpaddd",
    SIV_OFFSETS,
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
    siv_tail7,
    "vpaddd",
    SIV_OFFSETS,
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

/// The same for GCM-SIV, which counts in the other end of the block.
static SIV_TAILS: [unsafe fn(*const u32, usize, *const u8, *mut u8); 7] = [
    siv_tail1, siv_tail2, siv_tail3, siv_tail4, siv_tail5, siv_tail6, siv_tail7,
];

/// One group: a step of the hash, then eight registers of counter
/// blocks through the rounds with seven more steps beside them.
///
/// `single` is one group between reductions, `double` two. The
/// second group's step adds to the sums the first started, so the
/// two share one reduction and the chain it costs is paid once for
/// twice the data.
macro_rules! passes {
    (single, $p:literal, $w:literal, $s:literal, $span:literal,
     $bc:literal, $rev:ident) => {
        concat!(
            ghash_first!($p, $w, $s, $rev),
            counters!($rev, $p, $w, $bc),
            rounds_and_hash!("2", $p, $w, $s, $bc, $rev),
            rounds!("4", "{nr}", $p, $bc),
            finish_group!($p, $w, $span, $bc),
        )
    };
    (double, $p:literal, $w:literal, $s:literal, $span:literal,
     $bc:literal, $rev:ident) => {
        concat!(
            passes!(single, $p, $w, $s, $span, $bc, $rev),
            ghash_next!($p, $w, $s, $rev),
            counters!($rev, $p, $w, $bc),
            rounds_and_hash!("2", $p, $w, $s, $bc, $rev),
            rounds!("4", "{nr}", $p, $bc),
            finish_group!($p, $w, $span, $bc),
        )
    };
}

/// The same groups with nothing hashed beside them, for the first
/// run of an encryption, which has no ciphertext behind it yet.
macro_rules! cipher_only {
    (@one, $p:literal, $w:literal, $span:literal, $bc:literal,
     $rev:ident) => {
        concat!(
            counters!($rev, $p, $w, $bc),
            "mov {n}, {nr}\n",
            "add {n}, 7\n",
            "5:\n",
            round!($p, $bc),
            "dec {n}\n",
            "jnz 5b\n",
            finish_group!($p, $w, $span, $bc),
        )
    };
    (single, $p:literal, $w:literal, $span:literal, $bc:literal,
     $rev:ident) => {
        cipher_only!(@one, $p, $w, $span, $bc, $rev)
    };
    (double, $p:literal, $w:literal, $span:literal, $bc:literal,
     $rev:ident) => {
        concat!(
            cipher_only!(@one, $p, $w, $span, $bc, $rev),
            cipher_only!(@one, $p, $w, $span, $bc, $rev),
        )
    };
}

/// Defines a loop that runs the counter and nothing else, for the
/// direction of GCM-SIV that cannot hash as it goes: encrypting, the
/// tag covers the plaintext and the counter comes from the tag, so the
/// hash has to finish before the cipher may start.
macro_rules! counter_groups {
    ($name:ident, $offs:ident, $p:literal, $w:literal, $span:literal,
     $bc:literal, $zero:literal) => {
        /// # Safety
        /// Requires the instructions [`NARROW`] asks for. `rk`
        /// must point at `rounds + 1` round keys and `counter` at a
        /// block; `data` must be `groups` groups of writable bytes
        /// with `groups >= 1`. The counter is left to the caller.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            counter: *const u8,
            data: *mut u8,
            groups: usize,
        ) {
            unsafe {
                core::arch::asm!(
                    concat!($bc, " ", $p, "9, [{counter}]"),
                    "3:",
                    cipher_only!(single, $p, $w, $span, $bc, kept),
                    "dec {groups}",
                    "jnz 3b",
                    $zero,
                    rk = in(reg) rk,
                    nr = in(reg) rounds - 8,
                    counter = in(reg) counter,
                    data = inout(reg) data => _,
                    groups = inout(reg) groups => _,
                    k = out(reg) _,
                    n = out(reg) _,
                    offs = sym $offs,
                    out("ymm0") _, out("ymm1") _, out("ymm2") _,
                    out("ymm3") _, out("ymm4") _, out("ymm5") _,
                    out("ymm6") _, out("ymm7") _, out("ymm8") _,
                    out("ymm9") _,
                    options(nostack),
                );
            }
        }
    };
}

counter_groups!(
    siv_counter_groups,
    SIV_OFFSETS,
    "xmm",
    "16",
    "128",
    "vmovdqu",
    ""
);

counter_groups!(
    siv_wide_counter_groups,
    SIV_WIDE_OFFSETS,
    "ymm",
    "32",
    "256",
    "vbroadcasti128",
    // Leaving the upper halves dirty would slow down whatever plain
    // SSE code runs next, so they are cleared on the way out.
    "vzeroupper"
);

/// Defines a loop that hashes each run where it lies, before the
/// cipher overwrites it.
///
/// What decrypting GCM wants: the ciphertext the hash covers is what
/// arrived, so there is nothing to wait for.
macro_rules! immediate_groups {
    ($name:ident, $offs:ident, $p:literal, $w:literal,
     $span:literal, $s:literal, $top:literal, $back:literal,
     $bc:literal, $fold:ident, $passes:ident, $rev:ident,
     $zero:literal) => {
        /// Decrypts `runs` runs in place and hashes them as it goes.
        ///
        /// # Safety
        /// Requires the instructions [`NARROW`] asks for. `rk`
        /// must point at `rounds + 1` round keys and `counter` at a
        /// block. `data` must be `runs` runs of writable bytes with
        /// `runs >= 1`. `y` is the running hash and `powers` the
        /// prepared powers of the subkey this width wants. The
        /// counter is left to the caller.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            counter: *const u8,
            data: *mut u8,
            groups: usize,
            y: *mut u64,
            powers: *const u8,
        ) {
            unsafe {
                core::arch::asm!(
                    prologue!($p, $top, $bc, $rev),
                    "3:",
                    passes!($passes, $p, $w, $s, $span, $bc, $rev),
                    reduce!($fold),
                    concat!("add {pw}, ", $back),
                    "dec {groups}",
                    "jnz 3b",
                    epilogue!(),
                    $zero,
                    rk = in(reg) rk,
                    nr = in(reg) rounds - 8,
                    counter = inout(reg) counter => _,
                    data = inout(reg) data => _,
                    hash = inout(reg) data => _,
                    groups = inout(reg) groups => _,
                    y = in(reg) y,
                    pw = inout(reg) powers => _,
                    k = out(reg) _,
                    n = out(reg) _,
                    bswap = sym BSWAP,
                    offs = sym $offs,
                    poly = sym POLYNOMIAL,
                    out("ymm0") _, out("ymm1") _, out("ymm2") _,
                    out("ymm3") _, out("ymm4") _, out("ymm5") _,
                    out("ymm6") _, out("ymm7") _, out("ymm8") _,
                    out("ymm9") _, out("ymm10") _, out("ymm11") _,
                    out("ymm12") _, out("ymm13") _, out("ymm14") _,
                    out("ymm15") _,
                    options(nostack),
                );
            }
        }

    };
}

/// Defines a loop that hashes the run before the one it is working
/// on, because what the hash covers is what the cipher produces.
///
/// What encrypting GCM wants, and what decrypting GCM-SIV wants: in
/// both the hash covers the side of the message the cipher is about
/// to write. The first run goes through the rounds with nothing
/// beside it, every run after it is run while its predecessor is
/// hashed, and the last is hashed on the way out.
macro_rules! lagging_groups {
    ($name:ident, $offs:ident, $p:literal, $w:literal,
     $span:literal, $s:literal, $top:literal, $back:literal,
     $bc:literal, $fold:ident, $passes:ident, $rest:literal,
     $rev:ident, $zero:literal) => {
        /// Encrypts `runs` runs in place and hashes them as it goes,
        /// a run behind.
        ///
        /// # Safety
        /// As the decrypting loop above.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            counter: *const u8,
            data: *mut u8,
            groups: usize,
            y: *mut u64,
            powers: *const u8,
        ) {
            unsafe {
                core::arch::asm!(
                    prologue!($p, $top, $bc, $rev),
                    cipher_only!($passes, $p, $w, $span, $bc, $rev),
                    "dec {groups}",
                    "jz 6f",
                    "3:",
                    passes!($passes, $p, $w, $s, $span, $bc, $rev),
                    reduce!($fold),
                    concat!("add {pw}, ", $back),
                    "dec {groups}",
                    "jnz 3b",
                    // Which leaves the last run unhashed.
                    "6:",
                    ghash_first!($p, $w, $s, $rev),
                    hash_rest!("7", $rest, $p, $w, $s, $rev),
                    reduce!($fold),
                    epilogue!(),
                    $zero,
                    rk = in(reg) rk,
                    nr = in(reg) rounds - 8,
                    counter = inout(reg) counter => _,
                    data = inout(reg) data => _,
                    hash = inout(reg) data => _,
                    groups = inout(reg) groups => _,
                    y = in(reg) y,
                    pw = inout(reg) powers => _,
                    k = out(reg) _,
                    n = out(reg) _,
                    bswap = sym BSWAP,
                    offs = sym $offs,
                    poly = sym POLYNOMIAL,
                    out("ymm0") _, out("ymm1") _, out("ymm2") _,
                    out("ymm3") _, out("ymm4") _, out("ymm5") _,
                    out("ymm6") _, out("ymm7") _, out("ymm8") _,
                    out("ymm9") _, out("ymm10") _, out("ymm11") _,
                    out("ymm12") _, out("ymm13") _, out("ymm14") _,
                    out("ymm15") _,
                    options(nostack),
                );
            }
        }
    };
}

/// Defines both shapes at one width, which is what GCM needs.
macro_rules! groups {
    ($decrypt:ident, $encrypt:ident, $offs:ident, $p:literal,
     $w:literal, $span:literal, $s:literal, $top:literal,
     $back:literal, $bc:literal, $fold:ident, $passes:ident,
     $rest:literal, $rev:ident, $zero:literal) => {
        immediate_groups!(
            $decrypt, $offs, $p, $w, $span, $s, $top, $back, $bc, $fold,
            $passes, $rev, $zero
        );
        lagging_groups!(
            $encrypt, $offs, $p, $w, $span, $s, $top, $back, $bc, $fold,
            $passes, $rest, $rev, $zero
        );
    };
}

groups!(
    decrypt_groups,
    encrypt_groups,
    OFFSETS,
    "xmm",
    "16",
    "128",
    "32",
    "224",
    "256",
    "vmovdqu",
    narrow,
    single,
    "7",
    reversed,
    ""
);

groups!(
    wide_decrypt_groups,
    wide_encrypt_groups,
    WIDE_OFFSETS,
    "ymm",
    "32",
    "256",
    "64",
    "960",
    "1024",
    "vbroadcasti128",
    wide,
    double,
    "15",
    reversed,
    // Leaving the upper halves dirty would slow down whatever plain
    // SSE code runs next, so they are cleared on the way out.
    "vzeroupper"
);

lagging_groups!(
    siv_decrypt_groups,
    SIV_OFFSETS,
    "xmm",
    "16",
    "128",
    "32",
    "224",
    "256",
    "vmovdqu",
    narrow,
    single,
    "7",
    // POLYVAL reads a block's bytes as they lie.
    kept,
    ""
);

lagging_groups!(
    siv_wide_decrypt_groups,
    SIV_WIDE_OFFSETS,
    "ymm",
    "32",
    "256",
    "64",
    "960",
    "1024",
    "vbroadcasti128",
    wide,
    double,
    "15",
    kept,
    "vzeroupper"
);

//! GHASH, the universal hash that GCM authenticates with.
//!
//! GHASH works in the field GF(2^128) with the polynomial
//! `x^128 + x^7 + x^2 + x + 1`. Its bit order is the reverse of the
//! usual one: the most significant bit of the first byte is the
//! coefficient of `x^0`. The hash of a sequence of blocks is
//! `Y_i = (Y_{i-1} + X_i) * H`, starting from zero, where `H` is a
//! key derived from the block cipher key.
//!
//! # Speed
//!
//! The portable multiplication is built out of integer multiplies
//! over masked operands, with no branches and no lookup tables, so
//! it leaks nothing through the cache and takes the same time
//! whatever the key wherever the processor's own multiply does; see
//! [`multiply`]. It is still tens of times slower than a carry-less
//! multiply instruction, and where the processor has one, that is
//! used instead.
//!
//! Each block's hash depends on the one before it, so the multiplies
//! cannot overlap and the cost is the whole latency of the chain.
//! Where an architecture offers it, whole groups of blocks are hashed
//! at once instead: the identity
//!
//! ```text
//! Y_8 = (Y_0 + X_1) H^8 + X_2 H^7 + ... + X_8 H
//! ```
//!
//! turns eight dependent multiplications into eight independent ones,
//! which the processor can run at once, and needs only one reduction
//! at the end rather than eight.

/// GHASH works only on 128-bit blocks, whatever the cipher's block.
pub(crate) const BLOCK: usize = 16;

/// The reduction constant: the polynomial's low terms, in GHASH's
/// reversed bit order.
const REDUCE: u64 = 0xe100_0000_0000_0000;

/// The most blocks any architecture here hashes in one group. It
/// fixes the size of the table of powers of the subkey.
///
/// Visible to the rest of the modes so that a caller which has to
/// transform blocks on their way in, as POLYVAL does, can work in
/// batches that reach the group multiply rather than block by block.
pub(crate) const MAX_GROUP: usize = 8;

// The accelerated multiply for whichever architecture this is. Each
// offers the same set of items, so the code below needs no
// conditionals; `none` stands in where there is nothing to use.
#[cfg(target_arch = "aarch64")]
pub(crate) mod aarch64;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
)))]
mod none;
#[cfg(target_arch = "riscv64")]
pub(crate) mod riscv64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
use self::aarch64 as arch;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
)))]
use self::none as arch;
#[cfg(target_arch = "riscv64")]
use self::riscv64 as arch;
#[cfg(target_arch = "x86_64")]
use self::x86_64 as arch;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Context;
use crate::features::{self, Features};

/// Which carry-less multiply a hash runs on, named for the
/// instructions, or the portable multiply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kernel {
    /// PCLMULQDQ.
    #[cfg(target_arch = "x86_64")]
    Pclmul,
    /// The polynomial multiply of the ARMv8 cryptography extension.
    #[cfg(target_arch = "aarch64")]
    Pmull,
    /// The whole field multiplication in one instruction.
    #[cfg(target_arch = "riscv64")]
    Zvkg,
    /// A vector carry-less multiply.
    #[cfg(target_arch = "riscv64")]
    Zvbc,
    /// A scalar carry-less multiply, from Zbc or Zbkc.
    #[cfg(target_arch = "riscv64")]
    Zbc,
    /// Plain Rust, on any processor.
    Portable,
}

features::kernels! {
    enum Kernel;

    /// Every multiply, best first. PCLMULQDQ with SSSE3 for the byte
    /// swaps. Vector GHASH whole (Zvkg), or the vector carry-less
    /// multiply with Zvkb's byte reverse, on registers of a block or
    /// more; the scalar carry-less multiply is Zbc's, and Zbkc's as
    /// well, so that row is listed twice.
    pub(crate) const KERNELS for ghash tested by tests::kernel = [
        #[cfg(target_arch = "x86_64")]
        Pclmul => (x86_64: Pclmulqdq, Ssse3),
        #[cfg(target_arch = "aarch64")]
        Pmull => (aarch64: Pmull),
        #[cfg(target_arch = "riscv64")]
        Zvkg => (riscv64: V, Zvkg),
        #[cfg(target_arch = "riscv64")]
        Zvbc => (riscv64: V, Zvbc, Zvkb),
        #[cfg(target_arch = "riscv64")]
        Zbc => (riscv64: Zbc),
        #[cfg(target_arch = "riscv64")]
        Zbc => (riscv64: Zbkc),
        Portable => (),
    ];
}

/// What the list publishes: its rows' needs.
pub(crate) const PROFILES: [Features; KERNELS.len()] =
    features::profiles_of(KERNELS);

/// Divides the subkey by `x` and puts its halves in the order a
/// vector register wants them, least significant first.
///
/// The multiplies built out of carry-less multiplication use this so
/// that no product needs shifting afterwards. Division by `x` is the
/// reverse of multiplication by it: the top bit says whether the
/// polynomial was folded in on the way, so it both selects the term
/// to undo and supplies the bit that comes back at the bottom.
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
fn divide_by_x(h: &[u64; 2]) -> [u64; 2] {
    let bit = h[0] >> 63;
    // A mask rather than a branch: the subkey is secret.
    let mask = 0u64.wrapping_sub(bit);
    let high = h[0] ^ (mask & (0xe1 << 56));
    let low = h[1];
    [(low << 1) | bit, (high << 1) | (low >> 63)]
}

/// A GHASH computation in progress.
#[derive(Clone)]
pub(crate) struct Ghash {
    /// The hash subkey.
    h: [u64; 2],
    /// The running hash.
    y: [u64; 2],
    /// Bytes of a block not yet complete.
    block: [u8; BLOCK],
    used: usize,
    /// The processor's carry-less multiply, and the subkey prepared
    /// for it, present only when there is one to use. Decided when
    /// the hash starts rather than per block; the multiply is a
    /// value that exists only where the processor has it, so using
    /// it needs no further check.
    fast: Option<(arch::Multiply, [u64; 2])>,
    /// Prepared powers of the subkey, `H` first, for hashing a whole
    /// group of blocks at once. Built the first time a group turns
    /// up, so that short messages never pay for it.
    powers: Option<[[u64; 2]; MAX_GROUP]>,
    /// Whole blocks taken in and not yet multiplied, where the
    /// multiply takes a run of any length under one reduction: see
    /// [`Ghash::keeps`].
    ///
    /// Each is its bytes as they came, as two words: the hash is
    /// wiped when it goes, and that is done a word at a time here
    /// and was a byte at a time for bytes, which cost a short
    /// message as much as hashing it.
    kept: [[u64; 2]; KEPT],
    held: usize,
}

/// How many blocks a hash keeps before it multiplies them in.
const KEPT: usize = 8;

// The subkey is the key of the hash: anyone holding it can forge a
// tag under the cipher key it came from, so it goes when the hash
// does, along with everything prepared from it.
impl Drop for Ghash {
    fn drop(&mut self) {
        self.h.zeroize();
        self.y.zeroize();
        self.block.zeroize();
        self.used.zeroize();
        self.kept.zeroize();
        self.held.zeroize();
        if let Some((_, prepared)) = self.fast.as_mut() {
            prepared.zeroize();
        }
        if let Some(powers) = self.powers.as_mut() {
            for power in powers.iter_mut() {
                power.zeroize();
            }
        }
    }
}

impl ZeroizeOnDrop for Ghash {}

/// A subkey with everything a hash under it works out from it, done
/// once: for a mode that hashes many messages under one key, each of
/// which would otherwise prepare the subkey again and, on meeting a
/// group of blocks, its powers. On x86-64 that was a thousand cycles
/// a message, as much as hashing a kilobyte.
#[derive(Clone)]
pub(crate) struct Subkey {
    h: [u64; 2],
    fast: Option<(arch::Multiply, [u64; 2])>,
    powers: Option<[[u64; 2]; MAX_GROUP]>,
}

// As the hash's own: the subkey is enough to forge a tag.
impl Drop for Subkey {
    fn drop(&mut self) {
        self.h.zeroize();
        if let Some((_, prepared)) = self.fast.as_mut() {
            prepared.zeroize();
        }
        if let Some(powers) = self.powers.as_mut() {
            for power in powers.iter_mut() {
                power.zeroize();
            }
        }
    }
}

impl ZeroizeOnDrop for Subkey {}

impl Subkey {
    /// Prepares subkey `h`, which is one block, for the best
    /// multiplication `ctx` allows.
    pub(crate) fn new(ctx: Context, h: &[u8]) -> Self {
        debug_assert_eq!(h.len(), BLOCK);
        let h = [halve(&h[..8]), halve(&h[8..])];
        let fast = features::choose(ctx, KERNELS)
            .and_then(arch::Multiply::of)
            .map(|m| (m, m.prepare(&h)));
        // The powers only where there is a multiply that takes a
        // group of blocks at once.
        let powers = fast
            .as_ref()
            .filter(|(fast, _)| fast.group() > 1)
            .map(|(fast, prepared)| powers_of(*fast, prepared));
        Subkey { h, fast, powers }
    }
}

impl Ghash {
    /// Starts a hash under a subkey already prepared.
    pub(crate) fn under(key: &Subkey) -> Self {
        Ghash {
            h: key.h,
            y: [0, 0],
            block: [0; BLOCK],
            used: 0,
            fast: key.fast,
            powers: key.powers,
            kept: [[0; 2]; KEPT],
            held: 0,
        }
    }

    /// Starts a hash under subkey `h`, which is one block, with the
    /// best multiplication `ctx` allows.
    pub(crate) fn new(ctx: Context, h: &[u8]) -> Self {
        debug_assert_eq!(h.len(), BLOCK);
        let h = [halve(&h[..8]), halve(&h[8..])];
        Ghash {
            h,
            y: [0, 0],
            block: [0; BLOCK],
            used: 0,
            fast: features::choose(ctx, KERNELS)
                .and_then(arch::Multiply::of)
                .map(|m| (m, m.prepare(&h))),
            powers: None,
            kept: [[0; 2]; KEPT],
            held: 0,
        }
    }

    /// Adds more of the current field.
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        // Finish a block a previous call left part way through.
        if self.used > 0 {
            let take = data.len().min(BLOCK - self.used);
            self.block[self.used..self.used + take]
                .copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used < BLOCK {
                // Still not a whole block. Keep what we have: the
                // code below would otherwise reset the count and
                // throw these bytes away.
                return;
            }
            let block = self.block;
            self.take(&block);
            self.used = 0;
        }
        // What is kept goes in before anything that follows it, so
        // it is made up to a run from the front of the data.
        if self.held > 0 {
            let (whole, _) = data.as_chunks::<BLOCK>();
            let take = whole.len().min(KEPT - self.held);
            for block in &whole[..take] {
                self.keep(block);
            }
            data = &data[take * BLOCK..];
        }
        let data = self.absorb_groups(data);
        let mut blocks = data.chunks_exact(BLOCK);
        for block in &mut blocks {
            self.take(block);
        }
        let rest = blocks.remainder();
        self.block[..rest.len()].copy_from_slice(rest);
        self.used = rest.len();
    }

    /// Ends the current field, padding it with zeros to a block.
    ///
    /// GCM hashes the additional data and the ciphertext as separate
    /// fields, each padded, so this is called between them.
    pub(crate) fn pad(&mut self) {
        if self.used > 0 {
            let mut block = self.block;
            block[self.used..].fill(0);
            self.take(&block);
            self.used = 0;
        }
    }

    /// The hash so far. Every field must have been padded first.
    pub(crate) fn finish(&self) -> [u8; BLOCK] {
        debug_assert_eq!(self.used, 0);
        let mut y = self.y;
        self.run(&mut y);
        let mut out = [0u8; BLOCK];
        out[..8].copy_from_slice(&y[0].to_be_bytes());
        out[8..BLOCK].copy_from_slice(&y[1].to_be_bytes());
        out
    }

    /// Whether whole blocks are kept and multiplied in as a run.
    ///
    /// Where the multiply takes any number of blocks under one
    /// reduction and the subkey's powers are made already, a block
    /// waits for the ones after it: the end of a message, and the
    /// lengths after that, then cost one reduction and not one each.
    /// A message of four blocks took five multiplications in turn,
    /// each waiting on the last, and they were half its cost.
    fn keeps(&self) -> bool {
        cfg!(target_arch = "x86_64")
            && self.fast.is_some()
            && self.powers.is_some()
    }

    /// Takes in one whole block, now or with the run it is kept for.
    fn take(&mut self, block: &[u8]) {
        if !self.keeps() {
            self.absorb(block);
            return;
        }
        self.keep(block);
    }

    /// Keeps one whole block, and multiplies the run in once it is
    /// as long as a run gets.
    fn keep(&mut self, block: &[u8]) {
        let word = |half: &[u8]| {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(half);
            u64::from_ne_bytes(bytes)
        };
        self.kept[self.held] = [word(&block[..8]), word(&block[8..BLOCK])];
        self.held += 1;
        if self.held == KEPT {
            self.settle();
        }
    }

    /// Multiplies in whatever is kept.
    fn settle(&mut self) {
        let mut y = self.y;
        self.run(&mut y);
        self.y = y;
        self.held = 0;
    }

    /// The blocks kept, multiplied into `y` as one run.
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_variables))]
    fn run(&self, y: &mut [u64; 2]) {
        #[cfg(target_arch = "x86_64")]
        if let (Some((fast, _)), Some(powers), true) =
            (&self.fast, &self.powers, self.held > 0)
        {
            fast.multiply_run(y, powers, &self.kept[..self.held]);
        }
    }

    /// Adds as many whole groups of blocks as `data` holds, and
    /// returns what is left over. Does nothing where the architecture
    /// has no group multiply.
    fn absorb_groups<'a>(&mut self, data: &'a [u8]) -> &'a [u8] {
        let Some((fast, h)) = self.fast.as_ref() else {
            return data;
        };
        let fast = *fast;
        let group = fast.group();
        if group == 1 || data.len() < group * BLOCK {
            return data;
        }
        let span = group * BLOCK;
        // Borrowed where they lie, field by field, so that no copy of
        // the subkey or its powers is left on this frame for the
        // `Drop` below to miss.
        let powers = self.powers.get_or_insert_with(|| powers_of(fast, h));
        let y = &mut self.y;
        let mut groups = data.chunks_exact(span);
        for group in &mut groups {
            fast.multiply_group(y, powers, group);
        }
        groups.remainder()
    }

    /// Adds one whole block: `y = (y + block) * h`.
    fn absorb(&mut self, block: &[u8]) {
        self.y[0] ^= halve(&block[..8]);
        self.y[1] ^= halve(&block[8..BLOCK]);
        if let Some((fast, h)) = &self.fast {
            fast.multiply(&mut self.y, h);
            return;
        }
        multiply(&mut self.y, &self.h);
    }
}

/// The first [`MAX_GROUP`] powers of the subkey, each prepared for
/// the architecture's multiply `fast`, given the subkey already
/// prepared.
pub(crate) fn powers_of(
    fast: arch::Multiply,
    h: &[u64; 2],
) -> [[u64; 2]; MAX_GROUP] {
    // The powers are built with the accelerated multiply rather than
    // the portable one: this runs once per hash that sees a whole
    // group, and the portable version would cost more than the group
    // it is about to speed up.
    let mut powers = [[0u64; 2]; MAX_GROUP];
    let mut power = [1u64 << 63, 0];
    for slot in powers.iter_mut() {
        fast.multiply(&mut power, h);
        *slot = fast.prepare(&power);
    }
    // The highest power of the subkey, left on this frame otherwise.
    power.zeroize();
    powers
}

/// Multiplies a block by `x` in the GHASH field, in place.
///
/// POLYVAL is defined in terms of GHASH and needs this to convert its
/// key; see [`polyval`](super::polyval).
pub(crate) fn multiply_by_x(block: &mut [u8; BLOCK]) {
    let mut high = halve(&block[..8]);
    let mut low = halve(&block[8..]);
    let overflow = 0u64.wrapping_sub(low & 1);
    low = (low >> 1) | (high << 63);
    high = (high >> 1) ^ (REDUCE & overflow);
    block[..8].copy_from_slice(&high.to_be_bytes());
    block[8..].copy_from_slice(&low.to_be_bytes());
}

/// Reads eight bytes as a big-endian word, which is how GHASH's bit
/// order maps onto integers.
pub(crate) fn halve(bytes: &[u8]) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(bytes);
    u64::from_be_bytes(word)
}

/// Every fourth bit of a word, from the lowest.
const STRIPE: u64 = 0x1111_1111_1111_1111;

/// The low half of the carry-less product of `x` and `y`.
///
/// An integer multiply is a carry-less one with carries added, and
/// the carries are what this keeps out of the way. Each operand is
/// split into four words holding every fourth bit, so the set bits
/// of any one are four places apart. Multiplying two of those adds
/// at most fifteen ones into any place of the product but the top
/// one, and fifteen fits in the place and the three clear bits above
/// it; the top place can take sixteen, and what that carries leaves
/// the word. So no carry reaches the next place that matters, and
/// the lowest bit of each is the sum of that place without carries.
/// Sixteen such products, gathered by which places they land on and
/// masked back to those places, make the whole.
///
/// The high half of the product is the low half of the product of
/// the operands with their bits turned round, turned round again;
/// see [`multiply`].
#[inline]
fn carryless(x: u64, y: u64) -> u64 {
    let x = [
        x & STRIPE,
        x & STRIPE << 1,
        x & STRIPE << 2,
        x & STRIPE << 3,
    ];
    let y = [
        y & STRIPE,
        y & STRIPE << 1,
        y & STRIPE << 2,
        y & STRIPE << 3,
    ];
    let mut z = 0;
    // Place `k` of the product takes every pair whose places add to
    // it, or to four more.
    for k in 0..4 {
        let mut sum = 0u64;
        for i in 0..4 {
            sum ^= x[i].wrapping_mul(y[(k + 4 - i) % 4]);
        }
        z |= sum & STRIPE << k;
    }
    z
}

/// Multiplies `value` by `h` in the field, in place.
///
/// Three carry-less multiplications of 64 bits by 64, as Karatsuba
/// has it, each made of integer multiplies over masked operands; see
/// [`carryless`]. That gives low halves only, so each is done twice,
/// the second time with the bits of both operands turned round, which
/// gives the high half turned round. The method is BearSSL's
/// `ghash_ctmul64`, by Thomas Pornin.
///
/// There are no branches and no tables, and every operation is one
/// whose time does not depend on its operands, on one condition:
/// that the processor's integer multiply is such an operation. It is
/// on the processors this is likely to run on, and is not on some
/// small cores, which stop early for small operands, nor where the
/// target has no multiplier and the compiler calls a routine;
/// `SECURITY.md` says more. The code this replaced walked the 128
/// bits of one operand with a mask and multiplied nothing, and was
/// about seven times slower.
fn multiply(value: &mut [u64; 2], h: &[u64; 2]) {
    // GHASH numbers bits from the top, so the words as they are read
    // hold the polynomials turned round. The product of two of 128
    // bits has 255, so turned round in 256 it lies one place low,
    // and the shift by one below puts that right.
    let (y1, y0) = (value[0], value[1]);
    let (h1, h0) = (h[0], h[1]);
    let (y0r, y1r) = (y0.reverse_bits(), y1.reverse_bits());
    let (h0r, h1r) = (h0.reverse_bits(), h1.reverse_bits());

    let z0 = carryless(y0, h0);
    let z1 = carryless(y1, h1);
    let z2 = carryless(y0 ^ y1, h0 ^ h1) ^ z0 ^ z1;
    let z0h = carryless(y0r, h0r);
    let z1h = carryless(y1r, h1r);
    let z2h = carryless(y0r ^ y1r, h0r ^ h1r) ^ z0h ^ z1h;
    // The top bit of a turned low half belongs to the half below.
    let z0h = z0h.reverse_bits() >> 1;
    let z1h = z1h.reverse_bits() >> 1;
    let z2h = z2h.reverse_bits() >> 1;

    // The 256-bit product, least significant word first.
    let v = [z0, z0h ^ z2, z1 ^ z2h, z1h];
    let v = [
        v[0] << 1,
        v[1] << 1 | v[0] >> 63,
        v[2] << 1 | v[1] >> 63,
        v[3] << 1 | v[2] >> 63,
    ];

    // The low half folded into the high one, a word at a time: each
    // bit comes back at the four places the polynomial names.
    let fold = |low: u64| low ^ low >> 1 ^ low >> 2 ^ low >> 7;
    let spill = |low: u64| low << 63 ^ low << 62 ^ low << 57;
    let v1 = v[1] ^ spill(v[0]);
    let v2 = v[2] ^ fold(v[0]) ^ spill(v1);
    let v3 = v[3] ^ fold(v1);

    value[0] = v3;
    value[1] = v2;
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;

    use super::*;

    /// Multiplies `value` by `h` in the field, in place, the way the
    /// standard writes it down, to check the multiplies against.
    ///
    /// This is the schoolbook method of SP 800-38D: walk the bits of
    /// one operand, adding a running double of the other wherever a
    /// bit is set. It was the portable multiply until the one above
    /// replaced it, and shares nothing with it.
    fn by_the_book(value: &mut [u64; 2], h: &[u64; 2]) {
        let (mut zh, mut zl) = (0u64, 0u64);
        let (mut vh, mut vl) = (h[0], h[1]);

        for i in 0..128 {
            // Bit i of `value`, counting from the most significant bit of
            // its first byte, as GHASH numbers bits.
            let bit = if i < 64 {
                (value[0] >> (63 - i)) & 1
            } else {
                (value[1] >> (127 - i)) & 1
            };
            let add = 0u64.wrapping_sub(bit);
            zh ^= vh & add;
            zl ^= vl & add;

            // Double `v`, reducing when it overflows the field.
            let overflow = 0u64.wrapping_sub(vl & 1);
            vl = (vl >> 1) | (vh << 63);
            vh = (vh >> 1) ^ (REDUCE & overflow);
        }

        value[0] = zh;
        value[1] = zl;
    }

    /// The carry-less product of two words, a bit at a time.
    fn product(x: u64, y: u64) -> u128 {
        let mut z = 0u128;
        for i in 0..64 {
            z ^=
                u128::from(y) << i & 0u128.wrapping_sub(u128::from(x >> i & 1));
        }
        z
    }

    /// The masked multiplies give the low half of the product, and
    /// the high half through turning the bits round: on a spread of
    /// values, and on the ones that make the most carries to keep
    /// out, which are the ones with every bit set.
    #[test]
    fn masked_multiplies_are_carryless() {
        let mut words =
            std::vec![0, 1, !0, STRIPE, !STRIPE, 1 << 63, 0xf << 60];
        for seed in 0..200 {
            words.extend(values(seed));
        }
        for &x in &words {
            for &y in &words {
                let want = product(x, y);
                assert_eq!(carryless(x, y), want as u64, "{x:x} {y:x}");
                let high = carryless(x.reverse_bits(), y.reverse_bits());
                assert_eq!(
                    high.reverse_bits() >> 1,
                    (want >> 64) as u64,
                    "high, {x:x} {y:x}"
                );
            }
        }
    }

    /// The portable multiply against the standard's own method: a
    /// spread of values, the edges, and every pair of single bits,
    /// which between them reach every term of the product and of the
    /// reduction one at a time.
    #[test]
    fn multiply_agrees_with_the_book() {
        let check = |a: [u64; 2], b: [u64; 2]| {
            let mut want = a;
            by_the_book(&mut want, &b);
            let mut got = a;
            multiply(&mut got, &b);
            assert_eq!(got, want, "{a:x?} * {b:x?}");
        };
        for seed in 0..2000 {
            check(values(seed), values(seed ^ 0x5555_5555));
        }
        let edges = [[0, 0], [1 << 63, 0], [0, 1], [!0, !0], [!0, 0], [0, !0]];
        for a in edges {
            for b in edges {
                check(a, b);
            }
        }
        let bit = |i: u32| {
            let v = 1u128 << i;
            [(v >> 64) as u64, v as u64]
        };
        for i in 0..128 {
            for j in 0..128 {
                check(bit(i), bit(j));
            }
        }
    }

    /// A cheap spread of test values. The multiply is linear in each
    /// operand, so agreement on a varied sample is strong evidence.
    fn values(seed: u64) -> [u64; 2] {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        [next(), next()]
    }

    /// GHASH under one multiply: the multiply against the standard's
    /// method on a spread of values and on the edges, and the hash at
    /// every length whole and in pieces.
    pub(crate) fn kernel(under: &features::Under) {
        let chosen = features::choose(under.ctx(), KERNELS);
        if let Some(fast) = chosen.and_then(arch::Multiply::of) {
            carryless_multiply_agrees_with_the_book(fast);
            carryless_multiply_handles_edges(fast);
        }
        hashes_agree_with_the_book_at_every_length(under);
    }

    fn carryless_multiply_agrees_with_the_book(fast: arch::Multiply) {
        for seed in 0..500 {
            let h = values(seed);
            let start = values(seed ^ 0x5555_5555);
            let mut want = start;
            by_the_book(&mut want, &h);
            let mut got = start;
            fast.multiply(&mut got, &fast.prepare(&h));
            assert_eq!(got, want, "seed {seed}");
        }
    }

    /// The hash of `data`, computed only with the standard's method.
    fn portably(key: &[u8; BLOCK], data: &[u8]) -> [u8; BLOCK] {
        let h = [halve(&key[..8]), halve(&key[8..])];
        let mut y = [0u64; 2];
        for block in data.chunks(BLOCK) {
            let mut whole = [0u8; BLOCK];
            whole[..block.len()].copy_from_slice(block);
            y[0] ^= halve(&whole[..8]);
            y[1] ^= halve(&whole[8..]);
            by_the_book(&mut y, &h);
        }
        let mut out = [0u8; BLOCK];
        out[..8].copy_from_slice(&y[0].to_be_bytes());
        out[8..].copy_from_slice(&y[1].to_be_bytes());
        out
    }

    /// Whatever path the processor takes must agree with the
    /// standard's method, at every length either side of a group boundary and
    /// whether the data arrives whole or in pieces.
    fn hashes_agree_with_the_book_at_every_length(under: &features::Under) {
        let key: [u8; BLOCK] = core::array::from_fn(|i| (i as u8) | 1);
        let data: [u8; 40 * BLOCK] =
            core::array::from_fn(|i| (i * 7 + 3) as u8);

        for len in 0..data.len() {
            let want = portably(&key, &data[..len]);

            let mut hash = Ghash::new(under.ctx(), &key);
            hash.update(&data[..len]);
            hash.pad();
            assert_eq!(hash.finish(), want, "one call, {len} bytes");

            // Pieces that do not line up with blocks or groups, so
            // the group path meets every kind of leftover.
            for piece in [1, 7, 16, 17, 63, 129] {
                let mut hash = Ghash::new(under.ctx(), &key);
                for part in data[..len].chunks(piece) {
                    hash.update(part);
                }
                hash.pad();
                assert_eq!(
                    hash.finish(),
                    want,
                    "{len} bytes in pieces of {piece}"
                );
            }
        }
    }

    /// Zero and one are the cases the folding is most likely to get
    /// wrong, and the random sample is unlikely to hit them.
    fn carryless_multiply_handles_edges(fast: arch::Multiply) {
        // In this bit order the identity is the top bit of the first
        // word, and the all-ones value exercises every fold term.
        let edges = [[0, 0], [1 << 63, 0], [0, 1], [!0, !0]];
        for a in edges {
            for b in edges {
                let mut want = a;
                by_the_book(&mut want, &b);
                let mut got = a;
                fast.multiply(&mut got, &fast.prepare(&b));
                assert_eq!(got, want, "{a:x?} * {b:x?}");
            }
        }
    }
}

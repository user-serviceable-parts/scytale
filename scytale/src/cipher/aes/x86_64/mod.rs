//! AES implementations for x86-64.
//!
//! [`aesni`] uses the AES-NI instructions on 128-bit registers;
//! [`vaes`] uses the VAES extension on 256-bit registers. Both check
//! for their instructions at run time and share the key schedule here.

#![allow(unsafe_code)]

pub mod aesni;
pub mod vaes;

use zeroize::ZeroizeOnDrop;

use core::any::Any;

use super::{Aes, Aes128, Aes192, Aes256, KeySize, MAX_WORDS};
use crate::cipher::{BlockCipher, is};

/// One round of the listed registers under the round key at `$at`,
/// which goes through `$key` on the way: a legacy encoding wants its
/// memory operand aligned, and the schedule need not be.
macro_rules! keyed_round {
    (legacy, $load:expr, $key:expr, $op:expr, $at:expr,
     [$($r:expr),+]) => {
        concat!(
            $load, " ", $key, ", [", $at, "]\n",
            $($op, " ", $r, ", ", $key, "\n"),+
        )
    };
    (vex, $load:expr, $key:expr, $op:expr, $at:expr,
     [$($r:expr),+]) => {
        concat!(
            $load, " ", $key, ", [", $at, "]\n",
            $($op, " ", $r, ", ", $r, ", ", $key, "\n"),+
        )
    };
}
pub(crate) use keyed_round;

/// Every round but the first key's XOR and the last, written out one
/// after another and not as a loop over the round keys.
///
/// A loop takes a jump a round, and a processor follows about one
/// jump a cycle. That, not the AES units, is what bounds a call for a
/// block or two that does not wait on the one before: on an Arrow
/// Lake P-core a looped one-block body takes 2.5 ns under a 128-bit
/// key and the same rounds in line 1.15, and the loop's cost moves by
/// a tenth or more with where the linker happens to put it. From
/// three registers up the AES units are the bound and the two forms
/// cost the same; the bodies for a tail are all written this way so
/// that there is one form, and none whose speed depends on its
/// address. A loop over whole groups keeps its round loop, and so
/// does a chained mode, which waits on each block's result.
///
/// Wants `{rk}` at the first round key and `{nr}` holding the round
/// count, and uses local label 3. The last round key is at
/// `{rk} + 16 * rounds`, which the caller has to hand.
macro_rules! straight_middle {
    ($enc:tt, $load:expr, $key:expr, $mid:expr, $regs:tt) => {
        concat!(
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 16",
                $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 32",
                $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 48",
                $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 64",
                $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 80",
                $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 96",
                $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 112",
                $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 128",
                $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 144",
                $regs
            ),
            // Ten rounds, twelve or fourteen: the AES instructions
            // leave the flags alone, so one comparison serves both
            // branches.
            "cmp {nr:e}, 12\n",
            "jb 3f\n",
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 160",
                $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 176",
                $regs
            ),
            "je 3f\n",
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 192",
                $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc,
                $load,
                $key,
                $mid,
                "{rk} + 208",
                $regs
            ),
            "3:\n",
        )
    };
}
pub(crate) use straight_middle;

/// [`straight_middle!`] and the last round after it, under the key
/// at `{last}`.
macro_rules! straight_rounds {
    ($enc:tt, $load:expr, $key:expr, $mid:expr, $last:expr, $regs:tt) => {
        concat!(
            $crate::cipher::aes::x86_64::straight_middle!(
                $enc, $load, $key, $mid, $regs
            ),
            $crate::cipher::aes::x86_64::keyed_round!(
                $enc, $load, $key, $last, "{last}", $regs
            ),
        )
    };
}
pub(crate) use straight_rounds;

/// A cipher whose expanded key the AES instructions can read.
///
/// Implemented by the implementations that run on them and by the
/// dispatching types over those, which answer `None` when the
/// processor sent them to portable code instead. A mode with a loop
/// of its own over the cipher and something else asks this when it is
/// built.
pub(crate) trait Keyed {
    /// The keys the rounds run forwards under.
    fn schedule(&self) -> Option<Schedule<'_>>;

    /// The keys the rounds run backwards under, for a mode with a
    /// loop of its own over decryption.
    fn decryption(&self) -> Option<Schedule<'_>>;
}

/// A borrowed view of an expanded encryption key.
///
/// What a loop written straight against the AES instructions needs,
/// and nothing else: where the round keys are and how many rounds
/// there are. The lifetime is the cipher's, so such a loop cannot
/// outlive the key it runs under, and the key itself never leaves the
/// crate.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Schedule<'a> {
    keys: &'a [u32; MAX_WORDS],
    rounds: usize,
}

impl<'a> Schedule<'a> {
    fn new(keys: &'a RoundKeys) -> Self {
        Schedule {
            keys: &keys.enc,
            rounds: keys.size.rounds(),
        }
    }

    /// The same for the equivalent inverse cipher, whose keys run
    /// backwards and have been through `InvMixColumns`.
    fn inverse(keys: &'a RoundKeys) -> Self {
        Schedule {
            keys: &keys.dec,
            rounds: keys.size.rounds(),
        }
    }

    /// The first round key; the rest follow it, sixteen bytes apart.
    pub(crate) fn keys(&self) -> *const u32 {
        self.keys.as_ptr()
    }

    /// Rounds, so `rounds + 1` round keys.
    pub(crate) fn rounds(&self) -> usize {
        self.rounds
    }
}

/// Expanded encryption and decryption round keys, as words in memory
/// order; the round loops load them straight from memory.
#[derive(Clone)]
struct RoundKeys {
    enc: [u32; MAX_WORDS],
    dec: [u32; MAX_WORDS],
    size: KeySize,
}

// By hand, not derived: the derived wipe writes one word at a time,
// which is a hundred and twenty stores the compiler may not join,
// and GCM-SIV builds and drops a schedule for every message.
impl Drop for RoundKeys {
    fn drop(&mut self) {
        wipe(&mut self.enc);
        wipe(&mut self.dec);
    }
}

/// Zeroes a schedule, a register at a time.
///
/// Written out because nothing the compiler is given does this well.
/// A volatile write of the whole array is kept, as it must be, but
/// comes out as a block of zeros made on the stack and then copied
/// over the keys by the C library, in loads wider than the stores
/// that made the zeros, which the processor cannot forward and has
/// to wait out. These stores are not the compiler's to drop or to
/// rearrange.
fn wipe(words: &mut [u32; MAX_WORDS]) {
    const { assert!(MAX_WORDS == 60) };
    // SAFETY: SSE2 is part of the architecture, and sixty words are
    // the fifteen registers written.
    unsafe {
        core::arch::asm!(
            "pxor xmm0, xmm0",
            "movdqu [{p}], xmm0",
            "movdqu [{p} + 16], xmm0",
            "movdqu [{p} + 32], xmm0",
            "movdqu [{p} + 48], xmm0",
            "movdqu [{p} + 64], xmm0",
            "movdqu [{p} + 80], xmm0",
            "movdqu [{p} + 96], xmm0",
            "movdqu [{p} + 112], xmm0",
            "movdqu [{p} + 128], xmm0",
            "movdqu [{p} + 144], xmm0",
            "movdqu [{p} + 160], xmm0",
            "movdqu [{p} + 176], xmm0",
            "movdqu [{p} + 192], xmm0",
            "movdqu [{p} + 208], xmm0",
            "movdqu [{p} + 224], xmm0",
            p = in(reg) words.as_mut_ptr(),
            out("xmm0") _,
            options(nostack, preserves_flags),
        );
    }
}

impl ZeroizeOnDrop for RoundKeys {}

// The key schedule, written for the instructions rather than as a
// word loop with a hardware S-box dropped in. What remains after
// `SubWord` and `RotWord` is the running XOR down the four words of
// a round key, which two shift-and-XOR steps do in place. Nothing
// leaves the vector registers until a round key is whole and is
// stored. The old form moved each word out to a general register
// and back again, ten times a key, and that was most of the cost of
// building one, which GCM-SIV pays for every message.
//
// `SubWord` is `aesenclast`, not `aeskeygenassist`, which is the
// instruction made for this and is a dozen cycles of microcode on
// the path every later round key waits on. A shuffle puts the word
// wanted, rotated, in all four lanes; with every column the same,
// `ShiftRows` moves nothing, so the last round leaves `SubWord` of
// that word in each lane, and the round key it adds is the round
// constant. That is a third of the wait.
//
// Legacy SSE encodings throughout, as in `aesni`: this runs wherever
// AES-NI does, which does not imply AVX. The shuffle is SSSE3,
// which every row of AES's list with these instructions has.

/// A constant the schedule takes as a memory operand, which a legacy
/// encoding wants on a sixteen-byte boundary.
#[repr(C, align(16))]
struct Lanes<T>(T);

/// The shuffle that puts `RotWord` of a register's last word in
/// every lane.
static ROTATE_LAST: Lanes<[u8; 16]> = Lanes([
    13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12, 13, 14, 15, 12,
]);

/// The same for its second word, where AES-192 keeps the last of
/// its six.
static ROTATE_SECOND: Lanes<[u8; 16]> =
    Lanes([5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7, 4]);

/// The round constants, each in every lane, sixteen bytes apart.
static RCON: Lanes<[[u32; 4]; 10]> = Lanes([
    [0x01; 4], [0x02; 4], [0x04; 4], [0x08; 4], [0x10; 4], [0x20; 4],
    [0x40; 4], [0x80; 4], [0x1b; 4], [0x36; 4],
]);

/// Two shift-and-XOR steps: XORs each word of a register into every
/// word above it, which is the running sum FIPS 197 section 5.2
/// forms one word at a time. The first step adds each word to the
/// next, and the second adds each of those pairs to the pair above.
macro_rules! fold {
    ($r:literal) => {
        concat!(
            "movdqa xmm4, ",
            $r,
            "\n",
            "pslldq xmm4, 4\n",
            "pxor ",
            $r,
            ", xmm4\n",
            "movdqa xmm4, ",
            $r,
            "\n",
            "pslldq xmm4, 8\n",
            "pxor ",
            $r,
            ", xmm4\n",
        )
    };
}

/// `SubWord` of `RotWord` of the word of `$from` that the shuffle in
/// `xmm5` picks, with the round constant at `$rcon` bytes into the
/// table, in every lane of `xmm2`.
macro_rules! assist {
    ($from:literal, $rcon:literal) => {
        concat!(
            "movdqa xmm2, ",
            $from,
            "\n",
            "pshufb xmm2, xmm5\n",
            "aesenclast xmm2, [rip + {rcon} + ",
            $rcon,
            "]\n",
        )
    };
}

/// One AES-128 round key from the one before it: the assist on
/// the last word, folded in.
macro_rules! step128 {
    ($rcon:literal, $off:literal) => {
        concat!(
            assist!("xmm1", $rcon),
            fold!("xmm1"),
            "pxor xmm1, xmm2\n",
            "movdqu [{out} + ",
            $off,
            "], xmm1\n",
        )
    };
}

/// AES-128: ten round keys after the key itself.
///
/// # Safety
/// Requires AES-NI and SSSE3. `key` must point at 16 readable bytes
/// and `out` at 176 writable ones.
unsafe fn expand128(key: *const u8, out: *mut u32) {
    unsafe {
        core::arch::asm!(
            // In halves: a key put together from two words, as a
            // derived one is, cannot be forwarded to a load of the
            // whole, which would wait for both to reach the cache.
            "movq xmm1, [{key}]",
            "movq xmm4, [{key} + 8]",
            "punpcklqdq xmm1, xmm4",
            "movdqu [{out}], xmm1",
            "movdqa xmm5, [rip + {rotate}]",
            step128!("0", "16"),
            step128!("16", "32"),
            step128!("32", "48"),
            step128!("48", "64"),
            step128!("64", "80"),
            step128!("80", "96"),
            step128!("96", "112"),
            step128!("112", "128"),
            step128!("128", "144"),
            step128!("144", "160"),
            key = in(reg) key,
            out = in(reg) out,
            rotate = sym ROTATE_LAST,
            rcon = sym RCON,
            out("xmm1") _, out("xmm2") _, out("xmm4") _, out("xmm5") _,
            options(nostack),
        );
    }
}

/// Six words of AES-192 schedule from the six before them. `xmm1`
/// holds four words and `xmm3` two, in its low half; the assist is
/// on the last of the six, so lane 1 of `xmm3`. After the four are
/// folded, their last word is broadcast into the two.
macro_rules! step192 {
    ($rcon:literal, $off:literal, $store:literal) => {
        concat!(
            assist!("xmm3", $rcon),
            fold!("xmm1"),
            "pxor xmm1, xmm2\n",
            "movdqu [{out} + ",
            $off,
            "], xmm1\n",
            "pshufd xmm2, xmm1, 0xff\n",
            "movdqa xmm4, xmm3\n",
            "pslldq xmm4, 4\n",
            "pxor xmm3, xmm4\n",
            "pxor xmm3, xmm2\n",
            $store,
        )
    };
}

/// AES-192: fifty-two words, six at a step, so the last step wants
/// only four and the two it would go on to make are not stored.
///
/// # Safety
/// Requires AES-NI and SSSE3. `key` must point at 24 readable bytes
/// and `out` at 208 writable ones.
unsafe fn expand192(key: *const u8, out: *mut u32) {
    unsafe {
        core::arch::asm!(
            // In halves, as in `expand128`.
            "movq xmm1, [{key}]",
            "movq xmm4, [{key} + 8]",
            "punpcklqdq xmm1, xmm4",
            "movq xmm3, [{key} + 16]",
            "movdqu [{out}], xmm1",
            "movq [{out} + 16], xmm3",
            "movdqa xmm5, [rip + {rotate}]",
            step192!("0", "24", "movq [{out} + 40], xmm3\n"),
            step192!("16", "48", "movq [{out} + 64], xmm3\n"),
            step192!("32", "72", "movq [{out} + 88], xmm3\n"),
            step192!("48", "96", "movq [{out} + 112], xmm3\n"),
            step192!("64", "120", "movq [{out} + 136], xmm3\n"),
            step192!("80", "144", "movq [{out} + 160], xmm3\n"),
            step192!("96", "168", "movq [{out} + 184], xmm3\n"),
            step192!("112", "192", ""),
            key = in(reg) key,
            out = in(reg) out,
            rotate = sym ROTATE_SECOND,
            rcon = sym RCON,
            out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _,
            out("xmm5") _,
            options(nostack),
        );
    }
}

/// Two AES-256 round keys from the two before them. The first takes
/// the rotated assist with the round constant, as AES-128 does; the
/// second takes the plain `SubWord` of the first's last word, with
/// no rotation and no constant.
macro_rules! step256 {
    ($rcon:literal, $off:literal, $second:expr) => {
        concat!(
            assist!("xmm3", $rcon),
            fold!("xmm1"),
            "pxor xmm1, xmm2\n",
            "movdqu [{out} + ",
            $off,
            "], xmm1\n",
            $second,
        )
    };
}

/// The second round key of a [`step256`] pair. The last word goes
/// into every lane as it is, and the round key added is `xmm6`,
/// which is zero.
macro_rules! step256b {
    ($off:literal) => {
        concat!(
            "pshufd xmm2, xmm1, 0xff\n",
            "aesenclast xmm2, xmm6\n",
            fold!("xmm3"),
            "pxor xmm3, xmm2\n",
            "movdqu [{out} + ",
            $off,
            "], xmm3\n",
        )
    };
}

/// AES-256: fourteen round keys after the two the key itself makes.
///
/// # Safety
/// Requires AES-NI and SSSE3. `key` must point at 32 readable bytes
/// and `out` at 240 writable ones.
unsafe fn expand256(key: *const u8, out: *mut u32) {
    unsafe {
        core::arch::asm!(
            // In halves, as in `expand128`.
            "movq xmm1, [{key}]",
            "movq xmm4, [{key} + 8]",
            "punpcklqdq xmm1, xmm4",
            "movq xmm3, [{key} + 16]",
            "movq xmm4, [{key} + 24]",
            "punpcklqdq xmm3, xmm4",
            "movdqu [{out}], xmm1",
            "movdqu [{out} + 16], xmm3",
            "movdqa xmm5, [rip + {rotate}]",
            "pxor xmm6, xmm6",
            step256!("0", "32", step256b!("48")),
            step256!("16", "64", step256b!("80")),
            step256!("32", "96", step256b!("112")),
            step256!("48", "128", step256b!("144")),
            step256!("64", "160", step256b!("176")),
            step256!("80", "192", step256b!("208")),
            step256!("96", "224", ""),
            key = in(reg) key,
            out = in(reg) out,
            rotate = sym ROTATE_LAST,
            rcon = sym RCON,
            out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _,
            out("xmm5") _, out("xmm6") _,
            options(nostack),
        );
    }
}

/// The inverse schedule: the round keys backwards, the inner ones
/// through `InvMixColumns` so that `aesdec` can take them as they
/// are. Copies the first and last, which are not transformed.
///
/// # Safety
/// Requires AES-NI. Both pointers must address `4 * (rounds + 1)`
/// words.
unsafe fn invert(enc: *const u32, dec: *mut u32, rounds: usize) {
    unsafe {
        let last = enc.add(4 * rounds);
        core::arch::asm!(
            "movdqu xmm0, [{last}]",
            "movdqu [{dec}], xmm0",
            "movdqu xmm0, [{enc}]",
            "movdqu [{dec} + {tail}], xmm0",
            // Round `rounds - 1` down to 1, into `dec` slots 1 up.
            "2:",
            "sub {src}, 16",
            "add {dec}, 16",
            "movdqu xmm0, [{src}]",
            "aesimc xmm0, xmm0",
            "movdqu [{dec}], xmm0",
            "dec {n}",
            "jnz 2b",
            enc = in(reg) enc,
            last = in(reg) last,
            src = inout(reg) last => _,
            dec = inout(reg) dec => _,
            tail = in(reg) 16 * rounds,
            n = inout(reg) rounds - 1 => _,
            out("xmm0") _,
            options(nostack),
        );
    }
}

impl RoundKeys {
    /// The expanded key both ways round.
    ///
    /// # Safety
    /// Requires AES-NI and SSSE3.
    unsafe fn new(key: &[u8], size: KeySize) -> Self {
        let mut keys = RoundKeys {
            enc: [0; MAX_WORDS],
            dec: [0; MAX_WORDS],
            size,
        };
        // SAFETY: the caller confirmed the instructions, and both
        // arrays hold `MAX_WORDS`, which is the widest schedule.
        unsafe {
            let (k, enc) = (key.as_ptr(), keys.enc.as_mut_ptr());
            match size {
                KeySize::Aes128 => expand128(k, enc),
                KeySize::Aes192 => expand192(k, enc),
                KeySize::Aes256 => expand256(k, enc),
            }
            invert(keys.enc.as_ptr(), keys.dec.as_mut_ptr(), size.rounds());
        }
        keys
    }
}

/// The encryption round keys alone, held by whoever asked for them.
///
/// For a mode that builds a key for every message and never runs the
/// cipher backwards, which is GCM-SIV: the dispatching type is four
/// times this size, since it has room for the portable schedules too,
/// and building one, handing it back and wiping it was a large part
/// of what a short message cost.
pub(crate) struct Forward {
    enc: [u32; MAX_WORDS],
    size: KeySize,
}

impl Forward {
    /// Room for a schedule, with none in it yet.
    ///
    /// Apart from [`expand`](Self::expand), so that the keys are
    /// made where they are kept: handed back whole, they are copied
    /// on the way, in loads wider than the stores that had just
    /// written them, which the processor has to wait out.
    pub(crate) fn blank() -> Self {
        Forward {
            enc: [0; MAX_WORDS],
            size: KeySize::Aes128,
        }
    }

    /// Expands `key`, which is 16, 24 or 32 bytes.
    ///
    /// # Safety
    /// Requires AES-NI and SSSE3.
    pub(crate) unsafe fn expand(&mut self, key: &[u8]) {
        self.size = KeySize::for_key(key);
        // SAFETY: the caller confirmed the instructions, and the
        // array holds `MAX_WORDS`, which is the widest schedule.
        unsafe {
            let (k, enc) = (key.as_ptr(), self.enc.as_mut_ptr());
            match self.size {
                KeySize::Aes128 => expand128(k, enc),
                KeySize::Aes192 => expand192(k, enc),
                KeySize::Aes256 => expand256(k, enc),
            }
        }
    }

    /// The view of the keys a loop takes.
    pub(crate) fn schedule(&self) -> Schedule<'_> {
        Schedule {
            keys: &self.enc,
            rounds: self.size.rounds(),
        }
    }
}

// By hand for the reason `RoundKeys` has.
impl Drop for Forward {
    fn drop(&mut self) {
        wipe(&mut self.enc);
    }
}

impl ZeroizeOnDrop for Forward {}

/// How to reach the round keys of the cipher a mode was built over.
pub(crate) type Keys<C> = for<'a> fn(&'a C) -> Option<Schedule<'a>>;

/// The same, either way round: `true` asks for the keys decryption
/// runs under.
pub(crate) type KeysEitherWay<C> =
    for<'a> fn(&'a C, bool) -> Option<Schedule<'a>>;

/// Every cipher here whose expanded key these instructions can read.
///
/// The dispatching widths and the generic type over them come first,
/// because that is what a caller normally names; the implementations
/// beneath them are here too, for a caller that named one directly.
/// The portable ciphers are not, because their schedules are nothing
/// these instructions could load.
///
/// One list, because a mode that missed an entry would quietly take
/// its portable path for a cipher it could have run its own loop over,
/// and nothing would fail.
macro_rules! keyed {
    ($mac:ident) => {
        $mac!(Aes128, Aes192, Aes256, Aes<16>, Aes<24>, Aes<32>,);
    };
}

/// Answers [`keys`] for one group of types.
macro_rules! forwards {
    ($($ty:ty),* $(,)?) => {
        $(
            if is::<$ty, C>() {
                return Some(|cipher| {
                    let any = cipher as &dyn Any;
                    any.downcast_ref::<$ty>().and_then(Keyed::schedule)
                });
            }
        )*
    };
}

/// Answers [`keys_either_way`] for one group of types.
macro_rules! either_way {
    ($($ty:ty),* $(,)?) => {
        $(
            if is::<$ty, C>() {
                return Some(|cipher, backwards| {
                    let any = cipher as &dyn Any;
                    let cipher = any.downcast_ref::<$ty>()?;
                    if backwards {
                        Keyed::decryption(cipher)
                    } else {
                        Keyed::schedule(cipher)
                    }
                });
            }
        )*
    };
}

/// How to reach `C`'s round keys, or `None` if `C` is not a cipher
/// whose keys these instructions could read.
///
/// Asked once, when a mode is built. `C` is a type parameter, so every
/// comparison is a constant and all but one folds away.
pub(crate) fn keys<C: BlockCipher>() -> Option<Keys<C>> {
    keyed!(forwards);
    None
}

/// As [`keys`], for a mode with a loop over decryption as well.
pub(crate) fn keys_either_way<C: BlockCipher>() -> Option<KeysEitherWay<C>> {
    keyed!(either_way);
    None
}

/// The schedule the instructions build is FIPS 197's, word for word,
/// encryption and decryption both, where AES's list chose one of this
/// file's rows; run by AES's kernel test under that choice.
#[cfg(test)]
pub(crate) fn schedule_is_standard(
    chosen: crate::features::Chosen<super::Kernel>,
) {
    use crate::cipher::aes::expand_words;
    use crate::cipher::aes::portable::bitsliced::sub_word;
    if !matches!(chosen.kernel(), super::Kernel::AesNi | super::Kernel::Vaes) {
        return;
    }
    for (len, size) in [
        (16, KeySize::Aes128),
        (24, KeySize::Aes192),
        (32, KeySize::Aes256),
    ] {
        for i in 0..100u32 {
            let key: std::vec::Vec<u8> = (0..len)
                .map(|j| (i.wrapping_mul(97).wrapping_add(j * 31)) as u8)
                .collect();
            let want = expand_words(&key, size, sub_word);
            // SAFETY: the list chose a row whose features include the
            // AES instructions and SSSE3, which the schedule uses.
            let keys = unsafe { RoundKeys::new(&key, size) };
            assert_eq!(keys.enc, want, "{size:?} key {i}");
            let rounds = size.rounds();
            assert_eq!(keys.dec[..4], want[4 * rounds..4 * rounds + 4]);
            assert_eq!(keys.dec[4 * rounds..4 * rounds + 4], want[..4]);
            assert_eq!(keys.dec[4 * rounds + 4..], want[4 * rounds + 4..]);

            // The encryption keys by themselves are the same keys.
            let mut forward = Forward::blank();
            // SAFETY: as above.
            unsafe { forward.expand(&key) };
            assert_eq!(forward.enc, want, "{size:?} key {i}, forward");
            assert_eq!(forward.schedule().rounds(), rounds);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wipe reaches every word of a schedule.
    #[test]
    fn wipe_zeroes_the_whole_schedule() {
        let mut words = [0xa5a5_a5a5u32; MAX_WORDS];
        wipe(&mut words);
        assert_eq!(words, [0; MAX_WORDS]);
    }
}

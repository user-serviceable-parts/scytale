//! Cipher feedback written out for processors with the AES
//! instructions.
//!
//! Everything the loops need they own: the round keys come in as a
//! pointer and nothing else is taken from elsewhere. Both directions
//! run the cipher forwards, so only the encryption keys are read.
//!
//! # Why the two directions look nothing alike
//!
//! Encryption chains: the register a block is made from is the
//! ciphertext of the one before, so there is nothing to interleave
//! and the loop is one block at a time. What it saves over the
//! construction on the cipher's own calls is everything between the
//! blocks: the call, the register's trip through memory, and two of
//! the three exclusive ors on the chain's path.
//!
//! Decryption does not chain through the cipher. Every register is
//! known before anything runs, the IV and then each ciphertext
//! block, so the loop runs eight registers together like any bulk
//! path. What a block is made from is the ciphertext before it,
//! which is the same bytes sixteen earlier in the buffer, so it is
//! read straight from there: the whole group is in registers before
//! anything is stored over it.
//!
//! # Availability
//!
//! [`Engine::of`] hands back nothing where the processor lacks
//! the instructions or the cipher is not one of ours, and the mode
//! then uses the construction over the cipher's own calls.

#![allow(unsafe_code)]

use crate::cipher::BlockCipher;
use crate::cipher::aes::x86_64::Keys;
pub(super) use crate::cipher::aes::x86_64::keys;
use crate::kernel::Kernel;

/// The block these loops work in.
const BLOCK: usize = 16;

/// Registers a group keeps in flight.
const REGISTERS: usize = 8;

/// Blocks in a group at the narrower width, and bytes in one.
const GROUP: usize = REGISTERS;
const SPAN: usize = GROUP * BLOCK;

/// The same at the wider width, where a register holds two blocks.
const WIDE_GROUP: usize = 2 * REGISTERS;
const WIDE_SPAN: usize = WIDE_GROUP * BLOCK;

/// The feedback loops, and how to reach the key they run under.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
    /// Whether the wider loop can run here as well. Decryption only:
    /// encryption has nothing to widen.
    wide: bool,
    /// Whether the processor has AVX, which every loop here but the
    /// chain in the older encoding is written in.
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

    /// Encrypts `data`, a whole number of blocks, feeding back from
    /// `register` and leaving the last block of ciphertext there.
    pub(crate) fn encrypt(
        &self,
        cipher: &C,
        register: &mut [u8; BLOCK],
        data: &mut [u8],
    ) {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let Some(schedule) = (self.keys)(cipher) else {
            // The engine is built for one cipher type, and only
            // where the probe found these instructions, so that
            // cipher's own backend is this one and the lookup
            // cannot miss. Returning quietly would leave `data`
            // exactly as it came in: plaintext, with nothing said.
            unreachable!("the cipher changed under the mode");
        };
        if data.is_empty() {
            return;
        }
        let chain = if self.vex {
            encrypt_chain
        } else {
            encrypt_chain_sse
        };
        // SAFETY: the instructions were confirmed when the mode was
        // built, the schedule holds `rounds + 1` round keys, and
        // `data` is a whole number of blocks, at least one.
        unsafe {
            chain(
                schedule.keys(),
                schedule.rounds(),
                register.as_mut_ptr(),
                data.as_mut_ptr(),
                data.len() / BLOCK,
            );
        }
    }

    /// Decrypts `data`, a whole number of blocks, feeding back from
    /// `register` and leaving the last block of ciphertext there.
    pub(crate) fn decrypt(
        &self,
        cipher: &C,
        register: &mut [u8; BLOCK],
        data: &mut [u8],
    ) {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let Some(schedule) = (self.keys)(cipher) else {
            // As in `encrypt`: this cannot miss, and returning
            // quietly would hand ciphertext back as the answer.
            unreachable!("the cipher changed under the mode");
        };
        let (rk, rounds) = (schedule.keys(), schedule.rounds());
        if !self.vex {
            // SAFETY: as in `encrypt`.
            unsafe { decrypt_sse(rk, rounds, register, data) };
            return;
        }

        // The widest loop this processor has, then the narrower one
        // for what a group of that width could not cover, then the
        // odd blocks. Each leaves the register on its own last block
        // of ciphertext, so they follow one another with nothing to
        // arrange in between.
        let mut rest = data;
        if self.wide {
            let groups = rest.len() / WIDE_SPAN;
            if groups > 0 {
                let (whole, after) = rest.split_at_mut(groups * WIDE_SPAN);
                // SAFETY: as in `encrypt`, with `groups` whole groups
                // and at least one.
                unsafe {
                    wide_decrypt_groups(
                        rk,
                        rounds,
                        register.as_mut_ptr(),
                        whole.as_mut_ptr(),
                        groups,
                    );
                }
                rest = after;
            }
        }

        let groups = rest.len() / SPAN;
        if groups > 0 {
            let (whole, after) = rest.split_at_mut(groups * SPAN);
            // SAFETY: as above, at the narrower width.
            unsafe {
                decrypt_groups(
                    rk,
                    rounds,
                    register.as_mut_ptr(),
                    whole.as_mut_ptr(),
                    groups,
                );
            }
            rest = after;
        }

        if !rest.is_empty() {
            let blocks = rest.len() / BLOCK;
            // SAFETY: as above, and `blocks` is 1 to 7, which indexes
            // the table, with `rest` exactly that many blocks.
            unsafe {
                TAILS[blocks - 1](
                    rk,
                    rounds,
                    register.as_mut_ptr(),
                    rest.as_mut_ptr(),
                );
            }
        }
    }
}

/// Encrypts a whole message, one block at a time, since each waits on
/// the one before it.
///
/// The chain waits on every round of the block before it, so its
/// latency is the whole cost. AESENCLAST ends by XORing in its round
/// key, and what happens to the chain next is two more XORs: the
/// plaintext, which makes the ciphertext, and the first round key,
/// which starts the next block. All three are folded into one key
/// made off the chain's path, so the register holds the next block
/// already in its first round, and the ciphertext is that less the
/// first round key, taken aside to be stored.
///
/// # Safety
/// Requires AES-NI and AVX; `rk` must point at `rounds + 1` round
/// keys, `register` at a block, and `data` at `blocks` blocks, with
/// `blocks >= 1`.
unsafe fn encrypt_chain(
    rk: *const u32,
    rounds: usize,
    register: *mut u8,
    data: *mut u8,
    blocks: usize,
) {
    unsafe {
        core::arch::asm!(
            "vmovdqu xmm2, [{rk}]",
            "vpxor xmm4, xmm2, [{last}]",
            "vpxor xmm0, xmm2, [{register}]",
            "3:",
            "lea {k}, [{rk} + 16]",
            "mov {n}, {nr}",
            "2:",
            "vaesenc xmm0, xmm0, [{k}]",
            "add {k}, 16",
            "dec {n}",
            "jnz 2b",
            "vpxor xmm3, xmm4, [{data}]",
            "vaesenclast xmm0, xmm0, xmm3",
            "vpxor xmm5, xmm0, xmm2",
            "vmovdqu [{data}], xmm5",
            "add {data}, 16",
            "dec {blocks}",
            "jnz 3b",
            "vmovdqu [{register}], xmm5",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            nr = in(reg) rounds - 1,
            register = in(reg) register,
            data = inout(reg) data => _,
            blocks = inout(reg) blocks => _,
            k = out(reg) _,
            n = out(reg) _,
            out("xmm0") _,
            out("xmm2") _,
            out("xmm3") _,
            out("xmm4") _,
            out("xmm5") _,
            options(nostack),
        );
    }
}

// The sequences below are written once and used at both widths. The
// register prefix `$p` is "xmm" or "ymm" and `$w` is how many bytes
// one of them holds, so the same text names one block or two; `$bc`
// is how a 128-bit constant is brought in, which at the wider width
// means broadcasting it into both halves.
//
// Blocks live in registers 0 to 7 and round keys stream through 8; 9
// holds the feedback register, 10 the one this group will leave
// there, and 11 is scratch.

/// Brings in what one register past the first is made from: the
/// ciphertext sixteen bytes before its own.
macro_rules! load_one {
    ($p:literal, $w:literal, $i:literal) => {
        concat!("vmovdqu ", $p, $i, ", [{data} + ", $i, "*", $w, " - 16]\n")
    };
}

/// One instruction over each of the eight registers, with the round
/// key in register 8 as its last operand.
macro_rules! keyed {
    ($op:literal, $p:literal) => {
        concat!(
            keyed!($op, $p, "0"),
            keyed!($op, $p, "1"),
            keyed!($op, $p, "2"),
            keyed!($op, $p, "3"),
            keyed!($op, $p, "4"),
            keyed!($op, $p, "5"),
            keyed!($op, $p, "6"),
            keyed!($op, $p, "7"),
        )
    };
    ($op:literal, $p:literal, $i:literal) => {
        concat!($op, " ", $p, $i, ", ", $p, $i, ", ", $p, "8\n")
    };
}

/// The last round of one register, the ciphertext it answers folded
/// into the round key, and the plaintext stored over that ciphertext.
macro_rules! finish_one {
    ($p:literal, $w:literal, $i:literal) => {
        concat!(
            "vpxor ",
            $p,
            "11, ",
            $p,
            "8, [{data} + ",
            $i,
            "*",
            $w,
            "]\n",
            "vaesenclast ",
            $p,
            $i,
            ", ",
            $p,
            $i,
            ", ",
            $p,
            "11\n",
            "vmovdqu [{data} + ",
            $i,
            "*",
            $w,
            "], ",
            $p,
            $i,
            "\n",
        )
    };
}

/// Defines the decrypting loop at one width.
///
/// What each register is made from is the ciphertext before its own:
/// the bytes sixteen earlier in the buffer, except for the first,
/// where that is the feedback register and `$first` brings it in.
macro_rules! groups {
    ($name:ident, $p:literal, $w:literal, $span:literal, $bc:literal,
     $first:expr, $zero:literal) => {
        /// # Safety
        /// Requires AES-NI and AVX, and at the wider width VAES and
        /// AVX2. `rk` must point at `rounds + 1` round keys,
        /// `register` at a block, and `data` at `groups` groups of
        /// writable bytes, with `groups >= 1`.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            register: *mut u8,
            data: *mut u8,
            groups: usize,
        ) {
            unsafe {
                core::arch::asm!(
                    "vmovdqu xmm9, [{register}]",
                    "3:",
                    // The last block of this group's ciphertext,
                    // which the next group starts from. Taken before
                    // anything is stored over it.
                    concat!("vmovdqu xmm10, [{data} + ", $span, " - 16]"),
                    $first,
                    load_one!($p, $w, "1"),
                    load_one!($p, $w, "2"),
                    load_one!($p, $w, "3"),
                    load_one!($p, $w, "4"),
                    load_one!($p, $w, "5"),
                    load_one!($p, $w, "6"),
                    load_one!($p, $w, "7"),
                    concat!($bc, " ", $p, "8, [{rk}]"),
                    keyed!("vpxor", $p),
                    "lea {k}, [{rk} + 16]",
                    "mov {n}, {nr}",
                    "2:",
                    concat!($bc, " ", $p, "8, [{k}]"),
                    keyed!("vaesenc", $p),
                    "add {k}, 16",
                    "dec {n}",
                    "jnz 2b",
                    concat!($bc, " ", $p, "8, [{k}]"),
                    finish_one!($p, $w, "0"),
                    finish_one!($p, $w, "1"),
                    finish_one!($p, $w, "2"),
                    finish_one!($p, $w, "3"),
                    finish_one!($p, $w, "4"),
                    finish_one!($p, $w, "5"),
                    finish_one!($p, $w, "6"),
                    finish_one!($p, $w, "7"),
                    "vmovdqa xmm9, xmm10",
                    concat!("add {data}, ", $span),
                    "dec {groups}",
                    "jnz 3b",
                    "vmovdqu [{register}], xmm9",
                    $zero,
                    rk = in(reg) rk,
                    nr = in(reg) rounds - 1,
                    register = in(reg) register,
                    data = inout(reg) data => _,
                    groups = inout(reg) groups => _,
                    k = out(reg) _,
                    n = out(reg) _,
                    out("ymm0") _, out("ymm1") _, out("ymm2") _,
                    out("ymm3") _, out("ymm4") _, out("ymm5") _,
                    out("ymm6") _, out("ymm7") _, out("ymm8") _,
                    out("ymm9") _, out("ymm10") _, out("ymm11") _,
                    options(nostack),
                );
            }
        }
    };
}

groups!(
    decrypt_groups,
    "xmm",
    "16",
    "128",
    "vmovdqu",
    "vmovdqa xmm0, xmm9",
    ""
);

groups!(
    wide_decrypt_groups,
    "ymm",
    "32",
    "256",
    "vbroadcasti128",
    // The first register covers two blocks, so what it is made from
    // is the feedback register followed by the group's own first
    // block: one lane from each.
    "vinserti128 ymm0, ymm9, [{data}], 1",
    // Leaving the upper halves dirty would slow down whatever plain
    // SSE code runs next, so they are cleared on the way out.
    "vzeroupper"
);

/// Defines the body for a tail of fewer blocks than a group, one to a
/// register.
///
/// The first register is made from the feedback register; every
/// later one from the ciphertext sixteen bytes before its own, read
/// from the buffer before anything is stored over it.
macro_rules! tail {
    ($name:ident, $last:literal, [$(($r:literal, $off:literal)),*]) => {
        /// # Safety
        /// Requires AES-NI and AVX; `rk` must point at `rounds + 1`
        /// round keys, `register` at a block, and `data` at the
        /// blocks this body handles.
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            register: *mut u8,
            data: *mut u8,
        ) {
            unsafe {
                core::arch::asm!(
                    "vmovdqu xmm8, [{rk}]",
                    concat!("vmovdqu xmm10, [{data} + ", $last, "]"),
                    "vpxor xmm0, xmm8, [{register}]",
                    $(concat!(
                        "vpxor ", $r, ", xmm8, [{data} + ", $off,
                        " - 16]"),)*
                    crate::cipher::aes::x86_64::straight_middle!(
                        vex, "vmovdqu", "xmm8", "vaesenc",
                        ["xmm0" $(, $r)*]),
                    "vmovdqu xmm8, [{last}]",
                    "vpxor xmm11, xmm8, [{data}]",
                    "vaesenclast xmm0, xmm0, xmm11",
                    "vmovdqu [{data}], xmm0",
                    $(concat!(
                        "vpxor xmm11, xmm8, [{data} + ", $off, "]\n",
                        "vaesenclast ", $r, ", ", $r, ", xmm11\n",
                        "vmovdqu [{data} + ", $off, "], ", $r),)*
                    "vmovdqu [{register}], xmm10",
                    rk = in(reg) rk,
                    nr = in(reg) rounds,
                    last = in(reg) rk.add(4 * rounds),
                    register = in(reg) register,
                    data = in(reg) data,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _,
                    out("xmm3") _, out("xmm4") _, out("xmm5") _,
                    out("xmm6") _, out("xmm8") _, out("xmm10") _,
                    out("xmm11") _,
                    options(nostack),
                );
            }
        }
    };
}

tail!(tail1, "0", []);
tail!(tail2, "16", [("xmm1", "16")]);
tail!(tail3, "32", [("xmm1", "16"), ("xmm2", "32")]);
tail!(
    tail4,
    "48",
    [("xmm1", "16"), ("xmm2", "32"), ("xmm3", "48")]
);
tail!(
    tail5,
    "64",
    [
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48"),
        ("xmm4", "64")
    ]
);
tail!(
    tail6,
    "80",
    [
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48"),
        ("xmm4", "64"),
        ("xmm5", "80")
    ]
);
tail!(
    tail7,
    "96",
    [
        ("xmm1", "16"),
        ("xmm2", "32"),
        ("xmm3", "48"),
        ("xmm4", "64"),
        ("xmm5", "80"),
        ("xmm6", "96")
    ]
);

/// The bodies by block count, so a tail of `n` blocks is one pass.
static TAILS: [unsafe fn(*const u32, usize, *mut u8, *mut u8); 7] =
    [tail1, tail2, tail3, tail4, tail5, tail6, tail7];

/// [`encrypt_chain`] in the encoding older than AVX. An instruction
/// there overwrites one of its operands and reads memory only where
/// it is aligned, which the round keys and the data are not promised
/// to be, so each comes through a register first. None of that is on
/// the chain's path.
///
/// # Safety
/// Requires AES-NI; `rk` must point at `rounds + 1` round keys,
/// `register` at a block, and `data` at `blocks` blocks, with
/// `blocks >= 1`.
unsafe fn encrypt_chain_sse(
    rk: *const u32,
    rounds: usize,
    register: *mut u8,
    data: *mut u8,
    blocks: usize,
) {
    unsafe {
        core::arch::asm!(
            "movdqu xmm2, [{rk}]",
            "movdqu xmm4, [{last}]",
            "pxor xmm4, xmm2",
            "movdqu xmm0, [{register}]",
            "pxor xmm0, xmm2",
            "3:",
            "lea {k}, [{rk} + 16]",
            "mov {n}, {nr}",
            "2:",
            "movdqu xmm1, [{k}]",
            "aesenc xmm0, xmm1",
            "add {k}, 16",
            "dec {n}",
            "jnz 2b",
            "movdqu xmm3, [{data}]",
            "pxor xmm3, xmm4",
            "aesenclast xmm0, xmm3",
            "movdqa xmm5, xmm0",
            "pxor xmm5, xmm2",
            "movdqu [{data}], xmm5",
            "add {data}, 16",
            "dec {blocks}",
            "jnz 3b",
            "movdqu [{register}], xmm5",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            nr = in(reg) rounds - 1,
            register = in(reg) register,
            data = inout(reg) data => _,
            blocks = inout(reg) blocks => _,
            k = out(reg) _,
            n = out(reg) _,
            out("xmm0") _,
            out("xmm1") _,
            out("xmm2") _,
            out("xmm3") _,
            out("xmm4") _,
            out("xmm5") _,
            options(nostack),
        );
    }
}

/// Decryption without AVX: the keystream of a run of blocks is the
/// block before each put through the cipher, which is the cipher's
/// own bulk loop in the older encoding. Nothing chains through the
/// cipher this way round, so there is no loop of this file's to
/// gain by.
///
/// # Safety
/// Requires AES-NI; `rk` must point at `rounds + 1` round keys, and
/// `data` must be a whole number of blocks.
unsafe fn decrypt_sse(
    rk: *const u32,
    rounds: usize,
    register: &mut [u8; BLOCK],
    data: &mut [u8],
) {
    let mut keystream = [0u8; WIDE_SPAN];
    for run in data.chunks_mut(WIDE_SPAN) {
        let keystream = &mut keystream[..run.len()];
        keystream[..BLOCK].copy_from_slice(register);
        keystream[BLOCK..].copy_from_slice(&run[..run.len() - BLOCK]);
        register.copy_from_slice(&run[run.len() - BLOCK..]);
        // SAFETY: the caller's, and a run is whole blocks.
        unsafe {
            crate::cipher::aes::x86_64::aesni::encrypt_under(
                rk, rounds, keystream,
            )
        };
        for (byte, key) in run.iter_mut().zip(&*keystream) {
            *byte ^= key;
        }
    }
}

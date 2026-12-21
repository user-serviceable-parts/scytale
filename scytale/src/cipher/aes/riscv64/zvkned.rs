//! AES using the RISC-V vector cryptography extension (Zvkned), with
//! the key schedule and round loops in hand-written assembly.
//!
//! Each 128-bit element group of a vector register holds one block,
//! and one `vaesem.vs` instruction runs a round on every group in a
//! register group. With `LMUL=8` that is eight blocks per instruction
//! on a 128-bit machine and proportionally more on wider ones, so the
//! loop processes whatever the hardware fits in one register group
//! per iteration; the 15 round keys sit in `v16..v30`.
//!
//! The S-box lives in hardware, so this implementation does not leak
//! key material through cache timing.
//!
//! # Availability
//!
//! [`Aes::new`] accepts when the crate was compiled with the `v`
//! and `zvkned` target features, or, on Linux, when `riscv_hwprobe`
//! reports them; vector registers must be at least 128 bits wide.
//! Otherwise it returns [`Error::NotSupported`].
//!

use core::fmt;

use crate::cipher::aes::{BLOCK_SIZE, KeySize, MAX_WORDS, expand_words};
use crate::features::Chosen;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// An AES cipher with an expanded key, using the Zvkned instructions.
///
/// Supports 128, 192 and 256 bit keys. Key expansion happens once in
/// [`Aes::new`]; the key is wiped on drop. The vector inverse
/// cipher takes the round keys as they are, so one schedule serves
/// both directions.
#[derive(Clone, ZeroizeOnDrop)]
pub struct Aes<const K: usize> {
    keys: [u32; MAX_WORDS],
    #[zeroize(skip)]
    size: KeySize,
}

impl<const K: usize> fmt::Debug for Aes<K> {
    /// Deliberately omits the key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aes")
            .field("rounds", &self.rounds())
            .finish()
    }
}

impl<const K: usize> Aes<K> {
    /// Expands `key` where the kernel list chose this kernel, and
    /// `None` for any other choice.
    pub(crate) fn new(
        key: &[u8; K],
        chosen: Chosen<super::super::Kernel>,
    ) -> Option<Self> {
        // SAFETY: only the list makes a `Chosen`, and only for a row
        // whose features were in force; this is that row.
        (chosen.kernel() == super::super::Kernel::Zvkned)
            .then(|| unsafe { Self::new_unchecked(key) })
    }

    /// Expands `key` without checking for the instructions.
    ///
    /// # Safety
    /// The caller must have confirmed that the vector extension and
    /// Zvkned are available with `VLEN >= 128`.
    pub(crate) unsafe fn new_unchecked(key: &[u8; K]) -> Self {
        unsafe {
            let size = KeySize::for_key(key);
            let mut keys = [0u32; MAX_WORDS];
            match size {
                KeySize::Aes128 => expand128(key.as_ptr(), keys.as_mut_ptr()),
                KeySize::Aes256 => expand256(key.as_ptr(), keys.as_mut_ptr()),
                // No vector instruction covers AES-192; use the shared
                // schedule with a vector SubWord.
                KeySize::Aes192 => {
                    keys = expand_words(key, size, |w| sub_word(w))
                }
            }
            Aes { keys, size }
        }
    }

    /// Number of rounds: 10, 12 or 14 depending on key size.
    pub fn rounds(&self) -> usize {
        self.size.rounds()
    }

    /// Encrypts every block in place, independently (ECB).
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        let data = blocks.as_flattened_mut();
        if !data.is_empty() {
            // SAFETY: the struct only exists if try_new confirmed
            // support; the length is a whole number of blocks.
            unsafe { self.encrypt(data.as_mut_ptr(), data.len() / BLOCK_SIZE) }
        }
    }

    /// Decrypts every block in place, independently (ECB).
    pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        let data = blocks.as_flattened_mut();
        if !data.is_empty() {
            // SAFETY: as in encrypt_blocks.
            unsafe { self.decrypt(data.as_mut_ptr(), data.len() / BLOCK_SIZE) }
        }
    }

    /// # Safety
    /// Requires Zvkned; `data` must hold `blocks` writable blocks,
    /// `blocks >= 1`.
    #[inline]
    unsafe fn encrypt(&self, data: *mut u8, blocks: usize) {
        unsafe {
            let rk = self.keys.as_ptr();
            match self.size {
                KeySize::Aes128 => encrypt10(rk, data, blocks),
                KeySize::Aes192 => encrypt12(rk, data, blocks),
                KeySize::Aes256 => encrypt14(rk, data, blocks),
            }
        }
    }

    /// # Safety
    /// As [`Aes::encrypt`].
    #[inline]
    unsafe fn decrypt(&self, data: *mut u8, blocks: usize) {
        unsafe {
            let rk = self.keys.as_ptr();
            match self.size {
                KeySize::Aes128 => decrypt10(rk, data, blocks),
                KeySize::Aes192 => decrypt12(rk, data, blocks),
                KeySize::Aes256 => decrypt14(rk, data, blocks),
            }
        }
    }
}

impl<const K: usize> super::Keyed for Aes<K> {
    /// Always: this implementation exists only where the vector
    /// instructions do.
    fn schedule(&self) -> Option<super::Schedule<'_>> {
        Some(super::Schedule::new(&self.keys, self.rounds()))
    }
}

/// The round keys alone, held by whoever asked for them.
///
/// For a mode that builds a key for every message, which is GCM-SIV:
/// the dispatching type has room for the scalar and the portable
/// schedules too, and every message would pay to build and to wipe
/// them.
pub(crate) struct Forward {
    keys: [u32; MAX_WORDS],
    size: KeySize,
}

impl Forward {
    /// Room for a schedule, with none in it yet, so that the keys
    /// are made where they are kept and not copied there.
    pub(crate) fn blank() -> Self {
        Forward {
            keys: [0; MAX_WORDS],
            size: KeySize::Aes128,
        }
    }

    /// Expands `key`, which is 16, 24 or 32 bytes.
    ///
    /// # Safety
    /// Requires the vector extension and Zvkned with `VLEN >= 128`.
    pub(crate) unsafe fn expand(&mut self, key: &[u8]) {
        self.size = KeySize::for_key(key);
        // SAFETY: the caller confirmed the instructions, the key is
        // the length its size says, and the array holds `MAX_WORDS`,
        // which is the widest schedule.
        unsafe {
            let (k, out) = (key.as_ptr(), self.keys.as_mut_ptr());
            match self.size {
                KeySize::Aes128 => expand128(k, out),
                KeySize::Aes256 => expand256(k, out),
                // As `Aes::new_unchecked` has it.
                KeySize::Aes192 => {
                    self.keys = expand_words(key, self.size, |w| sub_word(w))
                }
            }
        }
    }

    /// The view of the keys a loop takes.
    pub(crate) fn schedule(&self) -> super::Schedule<'_> {
        super::Schedule::new(&self.keys, self.size.rounds())
    }
}

impl Drop for Forward {
    fn drop(&mut self) {
        // As a slice, which is wiped whole; an array is wiped an
        // element at a time.
        self.keys[..].zeroize();
    }
}

impl ZeroizeOnDrop for Forward {}

// The key schedules use the dedicated instructions:
// `vaeskf1.vi` derives each AES-128 round key from the previous one,
// and `vaeskf2.vi` each AES-256 round key from the previous two.
// Round keys are written straight into the word array.

/// AES-128 key schedule.
///
/// # Safety
/// Requires the vector extension and Zvkned; `key` must point at 16
/// key bytes and `out` at 44 writable words.
unsafe fn expand128(key: *const u8, out: *mut u32) {
    unsafe {
        core::arch::asm!(
            ".option push",
            ".option arch, +v, +zvkned",
            "vsetivli zero, 4, e32, m1, tu, mu",
            "vle32.v v10, ({key})",
            "vaeskf1.vi v11, v10, 1",
            "vaeskf1.vi v12, v11, 2",
            "vaeskf1.vi v13, v12, 3",
            "vaeskf1.vi v14, v13, 4",
            "vaeskf1.vi v15, v14, 5",
            "vaeskf1.vi v16, v15, 6",
            "vaeskf1.vi v17, v16, 7",
            "vaeskf1.vi v18, v17, 8",
            "vaeskf1.vi v19, v18, 9",
            "vaeskf1.vi v20, v19, 10",
            "vse32.v v10, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v11, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v12, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v13, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v14, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v15, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v16, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v17, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v18, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v19, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v20, ({out})",
            ".option pop",
            key = in(reg) key,
            out = inout(reg) out => _,
            out("v10") _,
            out("v11") _,
            out("v12") _,
            out("v13") _,
            out("v14") _,
            out("v15") _,
            out("v16") _,
            out("v17") _,
            out("v18") _,
            out("v19") _,
            out("v20") _,
            options(nostack),
        );
    }
}

/// AES-256 key schedule.
///
/// # Safety
/// Requires the vector extension and Zvkned; `key` must point at 32
/// key bytes and `out` at 60 writable words.
unsafe fn expand256(key: *const u8, out: *mut u32) {
    unsafe {
        core::arch::asm!(
            ".option push",
            ".option arch, +v, +zvkned",
            "vsetivli zero, 4, e32, m1, tu, mu",
            "vle32.v v10, ({key})",
            "addi {key}, {key}, 16",
            "vle32.v v11, ({key})",
            "vmv.v.v v12, v10",
            "vaeskf2.vi v12, v11, 2",
            "vmv.v.v v13, v11",
            "vaeskf2.vi v13, v12, 3",
            "vmv.v.v v14, v12",
            "vaeskf2.vi v14, v13, 4",
            "vmv.v.v v15, v13",
            "vaeskf2.vi v15, v14, 5",
            "vmv.v.v v16, v14",
            "vaeskf2.vi v16, v15, 6",
            "vmv.v.v v17, v15",
            "vaeskf2.vi v17, v16, 7",
            "vmv.v.v v18, v16",
            "vaeskf2.vi v18, v17, 8",
            "vmv.v.v v19, v17",
            "vaeskf2.vi v19, v18, 9",
            "vmv.v.v v20, v18",
            "vaeskf2.vi v20, v19, 10",
            "vmv.v.v v21, v19",
            "vaeskf2.vi v21, v20, 11",
            "vmv.v.v v22, v20",
            "vaeskf2.vi v22, v21, 12",
            "vmv.v.v v23, v21",
            "vaeskf2.vi v23, v22, 13",
            "vmv.v.v v24, v22",
            "vaeskf2.vi v24, v23, 14",
            "vse32.v v10, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v11, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v12, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v13, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v14, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v15, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v16, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v17, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v18, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v19, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v20, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v21, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v22, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v23, ({out})",
            "addi {out}, {out}, 16",
            "vse32.v v24, ({out})",
            ".option pop",
            key = inout(reg) key => _,
            out = inout(reg) out => _,
            out("v10") _,
            out("v11") _,
            out("v12") _,
            out("v13") _,
            out("v14") _,
            out("v15") _,
            out("v16") _,
            out("v17") _,
            out("v18") _,
            out("v19") _,
            out("v20") _,
            out("v21") _,
            out("v22") _,
            out("v23") _,
            out("v24") _,
            options(nostack),
        );
    }
}

/// `SubWord` via a final AES round with a zero key on a vector holding
/// the word in every column: ShiftRows then only moves equal bytes
/// around, so every column ends up as `SubWord(w)`.
///
/// # Safety
/// Requires the vector extension and Zvkned.
unsafe fn sub_word(w: u32) -> u32 {
    unsafe {
        let out: u64;
        core::arch::asm!(
            ".option push",
            ".option arch, +v, +zvkned",
            "vsetivli zero, 4, e32, m1, ta, ma",
            "vmv.v.x v8, {w}",
            "vmv.v.i v9, 0",
            "vaesef.vv v8, v9",
            "vmv.x.s {out}, v8",
            ".option pop",
            w = in(reg) w,
            out = lateout(reg) out,
            out("v8") _, out("v9") _,
            options(nomem, nostack),
        );
        out as u32
    }
}

// The round loops below are hand-written so the instruction order can
// be tuned. Vector register names cannot be chosen at run time, so
// there is one body per key size, generated by `vaes_body!`. Each
// loads its round keys into v16.. (one 128-bit group each), then
// loops: set vl for up to a whole LMUL=8 register group of blocks,
// load them into v8..v15, run the rounds with the `.vs` forms (one
// key group applied to every block group), store, advance. `avl` is
// counted in 32-bit elements, four per block, and no pass asks for
// more than a register group holds, so every `vl` is exactly what
// was asked for and a whole number of blocks. The `.option arch`
// directive only tells the assembler the instructions are allowed.

/// Defines `fn $name(rk, data, blocks)` running the rounds given as
/// (instruction, key register) pairs.
macro_rules! vaes_body {
    ($name:ident, $first:literal, [$($mid:literal),*], $last:literal,
     $midop:literal, $lastop:literal, [$($more:literal),*]) => {
        /// # Safety
        /// Requires the vector extension and Zvkned with VLEN >= 128;
        /// `rk` must point at the round keys of this body's key
        /// size and `data` at `blocks` writable blocks,
        /// `blocks >= 1`.
        unsafe fn $name(rk: *const u32, data: *mut u8, blocks: usize) {
            unsafe {
                core::arch::asm!(
                    ".option push",
                    ".option arch, +v, +zvkned",
                    "vsetivli zero, 4, e32, m1, ta, ma",
                    "vle32.v v16, ({rk})",
                    "addi {rk}, {rk}, 16",
                    "vle32.v v17, ({rk})",
                    "addi {rk}, {rk}, 16",
                    "vle32.v v18, ({rk})",
                    "addi {rk}, {rk}, 16",
                    "vle32.v v19, ({rk})",
                    "addi {rk}, {rk}, 16",
                    "vle32.v v20, ({rk})",
                    "addi {rk}, {rk}, 16",
                    "vle32.v v21, ({rk})",
                    "addi {rk}, {rk}, 16",
                    "vle32.v v22, ({rk})",
                    "addi {rk}, {rk}, 16",
                    "vle32.v v23, ({rk})",
                    "addi {rk}, {rk}, 16",
                    "vle32.v v24, ({rk})",
                    "addi {rk}, {rk}, 16",
                    "vle32.v v25, ({rk})",
                    "addi {rk}, {rk}, 16",
                    "vle32.v v26, ({rk})",
                    // The keys a longer key adds, and no others: a
                    // call for one block would otherwise spend a
                    // quarter of its loads on keys it never uses.
                    $(concat!(
                        "addi {rk}, {rk}, 16\n",
                        "vle32.v ", $more, ", ({rk})"),)*
                    // Never ask for more than a register group holds. Asked
                    // for more than that and less than twice it, a processor
                    // may hand back any length from half the request up, and
                    // one that is not a whole number of blocks is not a
                    // length these instructions can run at.
                    "vsetvli {max}, zero, e32, m8, ta, ma",
                    "2:",
                    "mv {vl}, {avl}",
                    "bltu {avl}, {max}, 3f",
                    "mv {vl}, {max}",
                    "3:",
                    "vsetvli {vl}, {vl}, e32, m8, ta, ma",
                    "vle32.v v8, ({data})",
                    concat!("vaesz.vs v8, ", $first),
                    $(concat!($midop, " v8, ", $mid),)*
                    concat!($lastop, " v8, ", $last),
                    "vse32.v v8, ({data})",
                    "slli {t}, {vl}, 2",
                    "add {data}, {data}, {t}",
                    "sub {avl}, {avl}, {vl}",
                    "bnez {avl}, 2b",
                    ".option pop",
                    rk = inout(reg) rk => _,
                    data = inout(reg) data => _,
                    avl = inout(reg) 4 * blocks => _,
                    vl = out(reg) _,
                    max = out(reg) _,
                    t = out(reg) _,
                    out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                    out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                    out("v16") _, out("v17") _, out("v18") _, out("v19") _,
                    out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                    out("v24") _, out("v25") _, out("v26") _, out("v27") _,
                    out("v28") _, out("v29") _, out("v30") _,
                    options(nostack),
                );
            }
        }
    };
}

// Encryption: key 0, middle rounds with keys 1..R-1, final with R.
vaes_body!(
    encrypt10,
    "v16",
    [
        "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25"
    ],
    "v26",
    "vaesem.vs",
    "vaesef.vs",
    []
);
vaes_body!(
    encrypt12,
    "v16",
    [
        "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26",
        "v27"
    ],
    "v28",
    "vaesem.vs",
    "vaesef.vs",
    ["v27", "v28"]
);
vaes_body!(
    encrypt14,
    "v16",
    [
        "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26",
        "v27", "v28", "v29"
    ],
    "v30",
    "vaesem.vs",
    "vaesef.vs",
    ["v27", "v28", "v29", "v30"]
);

// Decryption runs the same keys backwards: `vaesdm` adds the key
// before InvMixColumns, so the keys need no transformation.
vaes_body!(
    decrypt10,
    "v26",
    [
        "v25", "v24", "v23", "v22", "v21", "v20", "v19", "v18", "v17"
    ],
    "v16",
    "vaesdm.vs",
    "vaesdf.vs",
    []
);
vaes_body!(
    decrypt12,
    "v28",
    [
        "v27", "v26", "v25", "v24", "v23", "v22", "v21", "v20", "v19", "v18",
        "v17"
    ],
    "v16",
    "vaesdm.vs",
    "vaesdf.vs",
    ["v27", "v28"]
);
vaes_body!(
    decrypt14,
    "v30",
    [
        "v29", "v28", "v27", "v26", "v25", "v24", "v23", "v22", "v21", "v20",
        "v19", "v18", "v17"
    ],
    "v16",
    "vaesdm.vs",
    "vaesdf.vs",
    ["v27", "v28", "v29", "v30"]
);

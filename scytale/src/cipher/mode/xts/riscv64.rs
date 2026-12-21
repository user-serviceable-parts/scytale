//! XTS written out for the RISC-V vector AES instructions, Zvkned.
//!
//! Everything the loop needs it owns: the round keys come in as a
//! pointer and nothing else is taken from elsewhere. The vector
//! inverse cipher takes the round keys as they are, so both
//! directions read one schedule.
//!
//! # What the loop saves
//!
//! Every block is independent once its tweak is known, so the loop
//! takes as many as a register group holds. What it saves over the
//! construction on the cipher's own bulk calls is the call around
//! each few blocks, and with it the loading of every round key again:
//! here they are loaded once and stay in their registers.
//!
//! # Where the tweaks come from
//!
//! Each is the one before it multiplied by the field element the
//! standard calls alpha, which is a shift and a conditional exclusive
//! or: a handful of instructions on the general registers, which the
//! cipher is not using. The loop works a group's worth out there,
//! leaves them in a buffer, and loads them as one vector.
//!
//! # Availability
//!
//! [`Engine::of`] hands back nothing where the cipher is not one of
//! ours, and the mode then uses the construction over the cipher's
//! own bulk calls.

#![allow(unsafe_code)]

use crate::cipher::BlockCipher;
use crate::cipher::aes::riscv64::KeysEitherWay as Keys;
pub(super) use crate::cipher::aes::riscv64::keys_either_way;
use crate::kernel::Kernel;
use zeroize::Zeroize;

/// The block the loop works in.
const BLOCK: usize = 16;

/// The most blocks one pass takes, which is what the tweak buffer
/// holds: a whole register group up to a vector length of 512 bits,
/// and a part of one beyond.
const PASS: usize = 32;

/// XTS written out, and how to reach the key it runs under.
pub(crate) struct Engine<C> {
    keys: Keys<C>,
}

/// By hand rather than derived: nothing here is a cipher, only a
/// pointer to the way to reach one's round keys, so this clones
/// whatever `C` is.
impl<C> Clone for Engine<C> {
    fn clone(&self) -> Self {
        Engine { keys: self.keys }
    }
}

/// A loop here: the round keys, the tweak's two halves, the buffer
/// for a pass's tweaks, the data and its blocks; the tweak after the
/// last block comes back.
type Body =
    unsafe fn(*const u32, [u64; 2], *mut u64, *mut u8, usize) -> [u64; 2];

impl<C: BlockCipher<Block = [u8; BLOCK]>> Engine<C> {
    /// The engine for this cipher, or `None` where `C` is not a cipher
    /// this is written for. That the processor has the instructions
    /// is settled by whoever chose the kernel, from its row in the
    /// mode's list.
    ///
    /// The loop takes whatever vector length it finds, so there is
    /// one kernel here, and anything but [`Kernel::Zvkned`] is
    /// answered with nothing.
    pub(crate) fn of(kernel: Kernel) -> Option<Self> {
        if kernel != Kernel::Zvkned {
            return None;
        }
        Some(Engine {
            keys: keys_either_way::<C>()?,
        })
    }

    /// Which kernel this engine runs: the one there is.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        Kernel::Zvkned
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
        if data.is_empty() {
            return;
        }
        let run: Body = match (schedule.rounds(), encrypt) {
            (10, true) => encrypt10,
            (12, true) => encrypt12,
            (_, true) => encrypt14,
            (10, false) => decrypt10,
            (12, false) => decrypt12,
            (_, false) => decrypt14,
        };
        let value = u128::from_le_bytes(*t);
        let mut tweaks = [0u64; 2 * PASS];
        // SAFETY: the instructions were confirmed when the mode was
        // built, the schedule holds the round keys of the size the
        // body was chosen by, the buffer holds a pass's tweaks, and
        // `data` is a whole number of blocks, at least one.
        let [low, high] = unsafe {
            run(
                schedule.keys(),
                [value as u64, (value >> 64) as u64],
                tweaks.as_mut_ptr(),
                data.as_mut_ptr(),
                data.len() / BLOCK,
            )
        };
        // The tweaks come from the tweak key, and are what hides one
        // block's position from another's.
        tweaks.zeroize();
        *t = (u128::from(low) | u128::from(high) << 64).to_le_bytes();
    }
}

/// Loads the round keys into v16 onwards, one register each: the
/// eleven every key size has, and the ones named for a longer key.
macro_rules! load_keys {
    ([$($more:literal),*]) => {
        concat!(
            "vsetivli zero, 4, e32, m1, ta, ma\n",
            "vle32.v v16, ({rk})\n",
            "addi {rk}, {rk}, 16\n",
            "vle32.v v17, ({rk})\n",
            "addi {rk}, {rk}, 16\n",
            "vle32.v v18, ({rk})\n",
            "addi {rk}, {rk}, 16\n",
            "vle32.v v19, ({rk})\n",
            "addi {rk}, {rk}, 16\n",
            "vle32.v v20, ({rk})\n",
            "addi {rk}, {rk}, 16\n",
            "vle32.v v21, ({rk})\n",
            "addi {rk}, {rk}, 16\n",
            "vle32.v v22, ({rk})\n",
            "addi {rk}, {rk}, 16\n",
            "vle32.v v23, ({rk})\n",
            "addi {rk}, {rk}, 16\n",
            "vle32.v v24, ({rk})\n",
            "addi {rk}, {rk}, 16\n",
            "vle32.v v25, ({rk})\n",
            "addi {rk}, {rk}, 16\n",
            "vle32.v v26, ({rk})\n",
            $(concat!(
                "addi {rk}, {rk}, 16\n",
                "vle32.v ", $more, ", ({rk})\n"),)*
        )
    };
}

/// Defines `fn $name(rk, tweak, buffer, data, blocks)`: XTS over
/// `blocks` blocks, a register group at a time, with the rounds
/// given as key registers.
///
/// v8 holds the group and v0 its tweaks, which go on before the
/// rounds and again after. Groups are eight registers, since there
/// are two of them beside the round keys.
macro_rules! xts_body {
    ($name:ident, $first:literal, [$($mid:literal),*], $last:literal,
     $midop:literal, $lastop:literal, [$($more:literal),*]) => {
        /// # Safety
        /// Requires the vector extension and Zvkned with VLEN >= 128;
        /// `rk` must point at the round keys of this body's key
        /// size, `buffer` at room for [`PASS`] tweaks, and `data` at
        /// `blocks` writable blocks, with `blocks >= 1`.
        unsafe fn $name(
            rk: *const u32,
            tweak: [u64; 2],
            buffer: *mut u64,
            data: *mut u8,
            blocks: usize,
        ) -> [u64; 2] {
            let (low, high): (u64, u64);
            unsafe {
                core::arch::asm!(
                    ".option push",
                    ".option arch, +v, +zvkned",
                    load_keys!([$($more),*]),
                    // Never ask for more than a register group
                    // holds: asked for more than that and less than
                    // twice it, a processor may hand back a length
                    // that is not a whole number of blocks. Nor for
                    // more than the buffer has tweaks for.
                    "vsetvli {max}, zero, e32, m8, ta, ma",
                    "bleu {max}, {cap}, 2f",
                    "mv {max}, {cap}",
                    "2:",
                    "mv {vl}, {avl}",
                    "bltu {avl}, {max}, 3f",
                    "mv {vl}, {max}",
                    "3:",
                    // This pass's tweaks, each the one before times
                    // alpha: shifted up one bit, and the bit that
                    // falls off the top fed back as 0x87, by a mask
                    // and not a branch, since they depend on the key.
                    "srli {n}, {vl}, 2",
                    "mv {p}, {buffer}",
                    "4:",
                    "sd {tl}, 0({p})",
                    "sd {th}, 8({p})",
                    "srai {c}, {th}, 63",
                    "andi {c}, {c}, 0x87",
                    "srli {u}, {tl}, 63",
                    "slli {th}, {th}, 1",
                    "or {th}, {th}, {u}",
                    "slli {tl}, {tl}, 1",
                    "xor {tl}, {tl}, {c}",
                    "addi {p}, {p}, 16",
                    "addi {n}, {n}, -1",
                    "bnez {n}, 4b",
                    "vsetvli {vl}, {vl}, e32, m8, ta, ma",
                    "vle32.v v0, ({buffer})",
                    "vle32.v v8, ({data})",
                    "vxor.vv v8, v8, v0",
                    concat!("vaesz.vs v8, ", $first),
                    $(concat!($midop, " v8, ", $mid),)*
                    concat!($lastop, " v8, ", $last),
                    "vxor.vv v8, v8, v0",
                    "vse32.v v8, ({data})",
                    "slli {u}, {vl}, 2",
                    "add {data}, {data}, {u}",
                    "sub {avl}, {avl}, {vl}",
                    "bnez {avl}, 2b",
                    ".option pop",
                    rk = inout(reg) rk => _,
                    tl = inout(reg) tweak[0] => low,
                    th = inout(reg) tweak[1] => high,
                    buffer = in(reg) buffer,
                    data = inout(reg) data => _,
                    avl = inout(reg) 4 * blocks => _,
                    cap = in(reg) 4 * PASS,
                    vl = out(reg) _,
                    max = out(reg) _,
                    n = out(reg) _,
                    p = out(reg) _,
                    c = out(reg) _,
                    u = out(reg) _,
                    out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                    out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                    out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                    out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                    out("v16") _, out("v17") _, out("v18") _, out("v19") _,
                    out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                    out("v24") _, out("v25") _, out("v26") _, out("v27") _,
                    out("v28") _, out("v29") _, out("v30") _,
                    options(nostack),
                );
            }
            [low, high]
        }
    };
}

xts_body!(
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
xts_body!(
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
xts_body!(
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
xts_body!(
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
xts_body!(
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
xts_body!(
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

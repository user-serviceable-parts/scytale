//! Cipher block chaining written out for the RISC-V vector AES
//! instructions, Zvkned.
//!
//! Everything the loops need they own: the round keys come in as a
//! pointer and nothing else is taken from elsewhere. The vector
//! inverse cipher takes the round keys as they are, so both
//! directions read one schedule.
//!
//! # Why the two directions look nothing alike
//!
//! Encryption chains: a block cannot start until the one before it
//! has finished, so the loop is one block at a time, in one
//! register. What it saves over the construction on the cipher's own
//! calls is the call around each block, and with it the loading of
//! every round key again for every block: here they are loaded once
//! and stay in their registers.
//!
//! Decryption does not chain through the cipher. Every block can be
//! decrypted at once and only the exclusive or afterwards looks back,
//! so the loop takes as many blocks as a register group holds. What
//! each is combined with is the ciphertext before it, which is the
//! group itself moved up one block, with the chain in the gap.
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

/// The block these loops work in.
const BLOCK: usize = 16;

/// Chaining written out, and how to reach the key it runs under.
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

/// A loop here: the round keys, the chain, the data and its blocks.
type Body = unsafe fn(*const u32, *mut u8, *mut u8, usize);

impl<C: BlockCipher> Engine<C> {
    /// The engine for this cipher, or `None` where `C` is not a cipher
    /// this is written for. That the processor has the instructions
    /// is settled by whoever chose the kernel, from its row in the
    /// mode's list.
    ///
    /// The loops take whatever vector length they find, so there is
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

    /// Encrypts `data`, a whole number of blocks, chaining from
    /// `chain` and leaving the last block of ciphertext there.
    pub(crate) fn encrypt(
        &self,
        cipher: &C,
        chain: &mut [u8; BLOCK],
        data: &mut [u8],
    ) {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let Some(schedule) = (self.keys)(cipher, false) else {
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
        let run: Body = match schedule.rounds() {
            10 => encrypt10,
            12 => encrypt12,
            _ => encrypt14,
        };
        // SAFETY: the instructions were confirmed when the mode was
        // built, the schedule holds the round keys of the size the
        // body was chosen by, and `data` is a whole number of
        // blocks, at least one.
        unsafe {
            run(
                schedule.keys(),
                chain.as_mut_ptr(),
                data.as_mut_ptr(),
                data.len() / BLOCK,
            );
        }
    }

    /// Folds `data`, a whole number of blocks, into a CBC-MAC chain:
    /// encryption that keeps only the last block, so nothing is
    /// written back. Returns whether it ran, which it does wherever
    /// the engine was built for this cipher.
    pub(crate) fn mac(
        &self,
        cipher: &C,
        chain: &mut [u8; BLOCK],
        data: &[u8],
    ) -> bool {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let Some(schedule) = (self.keys)(cipher, false) else {
            return false;
        };
        if data.len() >= BLOCK {
            let run = match schedule.rounds() {
                10 => mac10,
                12 => mac12,
                _ => mac14,
            };
            // SAFETY: as in `encrypt`; the body only reads `data`.
            unsafe {
                run(
                    schedule.keys(),
                    chain.as_mut_ptr(),
                    data.as_ptr().cast_mut(),
                    data.len() / BLOCK,
                );
            }
        }
        true
    }

    /// Decrypts `data`, a whole number of blocks, chaining from
    /// `chain` and leaving the last block of ciphertext there.
    pub(crate) fn decrypt(
        &self,
        cipher: &C,
        chain: &mut [u8; BLOCK],
        data: &mut [u8],
    ) {
        debug_assert_eq!(data.len() % BLOCK, 0);
        let Some(schedule) = (self.keys)(cipher, true) else {
            // As in `encrypt`: this cannot miss, and returning
            // quietly would hand ciphertext back as the answer.
            unreachable!("the cipher changed under the mode");
        };
        if data.is_empty() {
            return;
        }
        let run: Body = match schedule.rounds() {
            10 => decrypt10,
            12 => decrypt12,
            _ => decrypt14,
        };
        // SAFETY: as in `encrypt`.
        unsafe {
            run(
                schedule.keys(),
                chain.as_mut_ptr(),
                data.as_mut_ptr(),
                data.len() / BLOCK,
            );
        }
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

/// Defines `fn $name(rk, chain, data, blocks)`: the chain through
/// the cipher once for each block, one block at a time, with the
/// rounds given as key registers. `$store` is what is done with each
/// result: stored over its block, or for a MAC nothing.
macro_rules! chain_body {
    ($name:ident, $first:literal, [$($mid:literal),*], $last:literal,
     $midop:literal, $lastop:literal, [$($more:literal),*],
     $store:literal) => {
        /// # Safety
        /// Requires the vector extension and Zvkned with VLEN >= 128;
        /// `rk` must point at the round keys of this body's key
        /// size, `chain` at a block, and `data` at `blocks` blocks,
        /// writable where this body stores, with `blocks >= 1`.
        unsafe fn $name(
            rk: *const u32,
            chain: *mut u8,
            data: *mut u8,
            blocks: usize,
        ) {
            unsafe {
                core::arch::asm!(
                    ".option push",
                    ".option arch, +v, +zvkned",
                    load_keys!([$($more),*]),
                    "vle32.v v8, ({chain})",
                    "2:",
                    "vle32.v v9, ({data})",
                    "vxor.vv v8, v8, v9",
                    concat!("vaesz.vs v8, ", $first),
                    $(concat!($midop, " v8, ", $mid),)*
                    concat!($lastop, " v8, ", $last),
                    $store,
                    "addi {data}, {data}, 16",
                    "addi {blocks}, {blocks}, -1",
                    "bnez {blocks}, 2b",
                    "vse32.v v8, ({chain})",
                    ".option pop",
                    rk = inout(reg) rk => _,
                    chain = in(reg) chain,
                    data = inout(reg) data => _,
                    blocks = inout(reg) blocks => _,
                    out("v8") _, out("v9") _,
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

chain_body!(
    encrypt10,
    "v16",
    [
        "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25"
    ],
    "v26",
    "vaesem.vs",
    "vaesef.vs",
    [],
    "vse32.v v8, ({data})"
);
chain_body!(
    encrypt12,
    "v16",
    [
        "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26",
        "v27"
    ],
    "v28",
    "vaesem.vs",
    "vaesef.vs",
    ["v27", "v28"],
    "vse32.v v8, ({data})"
);
chain_body!(
    encrypt14,
    "v16",
    [
        "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26",
        "v27", "v28", "v29"
    ],
    "v30",
    "vaesem.vs",
    "vaesef.vs",
    ["v27", "v28", "v29", "v30"],
    "vse32.v v8, ({data})"
);
chain_body!(
    mac10,
    "v16",
    [
        "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25"
    ],
    "v26",
    "vaesem.vs",
    "vaesef.vs",
    [],
    ""
);
chain_body!(
    mac12,
    "v16",
    [
        "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26",
        "v27"
    ],
    "v28",
    "vaesem.vs",
    "vaesef.vs",
    ["v27", "v28"],
    ""
);
chain_body!(
    mac14,
    "v16",
    [
        "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26",
        "v27", "v28", "v29"
    ],
    "v30",
    "vaesem.vs",
    "vaesef.vs",
    ["v27", "v28", "v29", "v30"],
    ""
);

/// Defines `fn $name(rk, chain, data, blocks)`: decryption, a
/// register group of blocks at a time, with the rounds given as key
/// registers.
///
/// v8 holds the group's ciphertext, v12 the copy that goes through
/// the rounds, and v4 what each block is combined with: the chain in
/// its first block, and the ciphertext moved up one block after it.
/// The group's last block of ciphertext is then moved down to be the
/// next chain. Groups are four registers, since there are three of
/// them beside the round keys.
macro_rules! decrypt_body {
    ($name:ident, $first:literal, [$($mid:literal),*], $last:literal,
     $midop:literal, $lastop:literal, [$($more:literal),*]) => {
        /// # Safety
        /// Requires the vector extension and Zvkned with VLEN >= 128;
        /// `rk` must point at the round keys of this body's key
        /// size, `chain` at a block, and `data` at `blocks` writable
        /// blocks, with `blocks >= 1`.
        unsafe fn $name(
            rk: *const u32,
            chain: *mut u8,
            data: *mut u8,
            blocks: usize,
        ) {
            unsafe {
                core::arch::asm!(
                    ".option push",
                    ".option arch, +v, +zvkned",
                    load_keys!([$($more),*]),
                    "vle32.v v4, ({chain})",
                    // Never ask for more than a register group
                    // holds: asked for more than that and less than
                    // twice it, a processor may hand back a length
                    // that is not a whole number of blocks.
                    "vsetvli {max}, zero, e32, m4, ta, ma",
                    "2:",
                    "mv {vl}, {avl}",
                    "bltu {avl}, {max}, 3f",
                    "mv {vl}, {max}",
                    "3:",
                    "vsetvli {vl}, {vl}, e32, m4, ta, ma",
                    "vle32.v v8, ({data})",
                    "vmv.v.v v12, v8",
                    "vslideup.vi v4, v8, 4",
                    concat!("vaesz.vs v12, ", $first),
                    $(concat!($midop, " v12, ", $mid),)*
                    concat!($lastop, " v12, ", $last),
                    "vxor.vv v12, v12, v4",
                    "vse32.v v12, ({data})",
                    "addi {t}, {vl}, -4",
                    "vslidedown.vx v4, v8, {t}",
                    "slli {t}, {vl}, 2",
                    "add {data}, {data}, {t}",
                    "sub {avl}, {avl}, {vl}",
                    "bnez {avl}, 2b",
                    "vsetivli zero, 4, e32, m1, ta, ma",
                    "vse32.v v4, ({chain})",
                    ".option pop",
                    rk = inout(reg) rk => _,
                    chain = in(reg) chain,
                    data = inout(reg) data => _,
                    avl = inout(reg) 4 * blocks => _,
                    vl = out(reg) _,
                    max = out(reg) _,
                    t = out(reg) _,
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
        }
    };
}

decrypt_body!(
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
decrypt_body!(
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
decrypt_body!(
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

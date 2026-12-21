//! Cipher feedback written out for the ARMv8 cryptography extension.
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
//! blocks: the call, the register's trip through memory, and one of
//! the two exclusive ors on the chain's path.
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
use crate::cipher::aes::aarch64::Keys;
pub(super) use crate::cipher::aes::aarch64::keys;
use crate::kernel::Kernel;

/// The block these loops work in.
const BLOCK: usize = 16;

/// Blocks a group keeps in flight, and bytes in one.
const GROUP: usize = 8;
const SPAN: usize = GROUP * BLOCK;

/// The feedback written out, and how to reach the key it runs under.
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

impl<C: BlockCipher> Engine<C> {
    /// Which kernel this engine runs: the one there is.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        Kernel::Armv8
    }

    /// The engine `kernel` names, or `None` where it is not this
    /// file's or `C` is not a cipher it is written for. That the
    /// processor has the instructions is settled by whoever chose the
    /// kernel, from its row in the mode's list.
    pub(crate) fn of(kernel: Kernel) -> Option<Self> {
        match kernel {
            Kernel::Armv8 => Some(Engine { keys: keys::<C>()? }),
            _ => None,
        }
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
        // SAFETY: the instructions were confirmed when the mode was
        // built, the schedule holds `rounds + 1` round keys, and
        // `data` is a whole number of blocks, at least one.
        unsafe {
            encrypt_chain(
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

        // Whole groups, then the odd blocks. Each leaves the register
        // on its own last block of ciphertext, so one follows the
        // other with nothing to arrange in between.
        let groups = data.len() / SPAN;
        let (whole, rest) = data.split_at_mut(groups * SPAN);
        if groups > 0 {
            // SAFETY: as in `encrypt`, with `groups` whole groups and
            // at least one.
            unsafe {
                decrypt8(
                    rk,
                    rounds,
                    register.as_mut_ptr(),
                    whole.as_mut_ptr(),
                    groups,
                );
            }
        }
        if !rest.is_empty() {
            // SAFETY: as above, and the block count is 1 to 7, which
            // indexes the table, with `rest` exactly that many
            // blocks.
            unsafe {
                TAILS[rest.len() / BLOCK - 1](
                    rk,
                    rounds,
                    register.as_mut_ptr(),
                    rest.as_mut_ptr(),
                    1,
                );
            }
        }
    }
}

/// Encrypts a whole message, one block at a time, since each waits on
/// the one before it.
///
/// The chain waits on every round of the block before it, so its
/// latency is the whole cost. The last round ends by XORing in its
/// round key, and what happens to the chain next is one more XOR,
/// the plaintext, which makes the ciphertext. The two are folded
/// into one value made aside from the chain, so one XOR stands
/// between a block's rounds and the next's; `aese` takes the first
/// round key itself.
///
/// # Safety
/// Requires the AES instructions; `rk` must point at `rounds + 1`
/// round keys, `register` at a block, and `data` at `blocks` blocks,
/// with `blocks >= 1`.
#[target_feature(enable = "aes")]
unsafe fn encrypt_chain(
    rk: *const u32,
    rounds: usize,
    register: *mut u8,
    data: *mut u8,
    blocks: usize,
) {
    unsafe {
        core::arch::asm!(
            "ld1 {{v4.16b}}, [{last}]",
            "ld1 {{v0.16b}}, [{register}]",
            "3:",
            "ld1 {{v1.16b}}, [{data}]",
            "eor v1.16b, v1.16b, v4.16b",
            "mov {k}, {rk}",
            "mov {n}, {nr}",
            "2:",
            "ld1 {{v2.16b}}, [{k}], #16",
            "aese v0.16b, v2.16b",
            "aesmc v0.16b, v0.16b",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            "ld1 {{v2.16b}}, [{k}]",
            "aese v0.16b, v2.16b",
            "eor v0.16b, v0.16b, v1.16b",
            "st1 {{v0.16b}}, [{data}], #16",
            "subs {blocks}, {blocks}, #1",
            "b.ne 3b",
            "st1 {{v0.16b}}, [{register}]",
            rk = in(reg) rk,
            last = in(reg) rk.add(4 * rounds),
            nr = in(reg) rounds - 1,
            register = in(reg) register,
            data = inout(reg) data => _,
            blocks = inout(reg) blocks => _,
            k = out(reg) _,
            n = out(reg) _,
            out("v0") _, out("v1") _, out("v2") _, out("v4") _,
            options(nostack),
        );
    }
}

/// Defines a decrypting body over `v0` and the listed registers.
///
/// What the first is made from is the feedback register; for every
/// other it is the ciphertext sixteen bytes before its own block,
/// whose offset is listed with it, read from the buffer before
/// anything is stored over it. Each block's own ciphertext is read
/// as its plaintext goes over it, and the last one read is what the
/// next group, or the next call, feeds back from.
macro_rules! decrypt_body {
    ($name:ident, [$(($r:literal, $off:literal)),*]) => {
        /// # Safety
        /// Requires the AES instructions; `rk` must point at
        /// `rounds + 1` round keys, `register` at a block, and
        /// `data` at `groups` runs of the blocks this body handles,
        /// with `groups >= 1`.
        #[target_feature(enable = "aes")]
        unsafe fn $name(
            rk: *const u32,
            rounds: usize,
            register: *mut u8,
            data: *mut u8,
            groups: usize,
        ) {
            unsafe {
                core::arch::asm!(
                    "ld1 {{v11.16b}}, [{register}]",
                    "3:",
                    "mov v0.16b, v11.16b",
                    $(concat!("ldr q", $r, ", [{data}, #", $off, "]"),)*
                    "mov {k}, {rk}",
                    "mov {n}, {nr}",
                    "2:",
                    "ld1 {{v8.16b}}, [{k}], #16",
                    "aese v0.16b, v8.16b",
                    "aesmc v0.16b, v0.16b",
                    $(concat!(
                        "aese v", $r, ".16b, v8.16b\n",
                        "aesmc v", $r, ".16b, v", $r, ".16b"),)*
                    "subs {n}, {n}, #1",
                    "b.ne 2b",
                    "ld1 {{v8.16b, v9.16b}}, [{k}]",
                    "aese v0.16b, v8.16b",
                    "eor v0.16b, v0.16b, v9.16b",
                    $(concat!(
                        "aese v", $r, ".16b, v8.16b\n",
                        "eor v", $r, ".16b, v", $r, ".16b, v9.16b"),)*
                    "ld1 {{v11.16b}}, [{data}]",
                    "eor v0.16b, v0.16b, v11.16b",
                    "st1 {{v0.16b}}, [{data}], #16",
                    $(concat!(
                        "ld1 {{v11.16b}}, [{data}]\n",
                        "eor v", $r, ".16b, v", $r, ".16b, v11.16b\n",
                        "st1 {{v", $r, ".16b}}, [{data}], #16"),)*
                    "subs {groups}, {groups}, #1",
                    "b.ne 3b",
                    "st1 {{v11.16b}}, [{register}]",
                    rk = in(reg) rk,
                    nr = in(reg) rounds - 1,
                    register = in(reg) register,
                    data = inout(reg) data => _,
                    groups = inout(reg) groups => _,
                    k = out(reg) _,
                    n = out(reg) _,
                    out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                    out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                    out("v8") _, out("v9") _, out("v11") _,
                    options(nostack),
                );
            }
        }
    };
}

decrypt_body!(decrypt1, []);
decrypt_body!(decrypt2, [("1", "0")]);
decrypt_body!(decrypt3, [("1", "0"), ("2", "16")]);
decrypt_body!(decrypt4, [("1", "0"), ("2", "16"), ("3", "32")]);
decrypt_body!(
    decrypt5,
    [("1", "0"), ("2", "16"), ("3", "32"), ("4", "48")]
);
decrypt_body!(
    decrypt6,
    [
        ("1", "0"),
        ("2", "16"),
        ("3", "32"),
        ("4", "48"),
        ("5", "64")
    ]
);
decrypt_body!(
    decrypt7,
    [
        ("1", "0"),
        ("2", "16"),
        ("3", "32"),
        ("4", "48"),
        ("5", "64"),
        ("6", "80")
    ]
);
decrypt_body!(
    decrypt8,
    [
        ("1", "0"),
        ("2", "16"),
        ("3", "32"),
        ("4", "48"),
        ("5", "64"),
        ("6", "80"),
        ("7", "96")
    ]
);

/// A decrypting body: the round keys, the round count, the feedback
/// register, the data, and how many runs of its blocks there are.
type Body = unsafe fn(*const u32, usize, *mut u8, *mut u8, usize);

/// The bodies by block count, so that a tail of `n` blocks is one
/// call.
static TAILS: [Body; 7] = [
    decrypt1, decrypt2, decrypt3, decrypt4, decrypt5, decrypt6, decrypt7,
];

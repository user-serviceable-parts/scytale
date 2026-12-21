//! Counter with CBC-MAC (NIST SP 800-38C, RFC 3610).
//!
//! Counter mode for secrecy and a CBC-MAC over the plaintext for the
//! tag, both under one key. It is what Bluetooth LE, IEEE 802.15.4,
//! WPA2's CCMP and the CCM suites of IPsec and TLS speak.
//!
//! # Parameters
//!
//! CCM is a family. The nonce is 7 to 13 bytes and the tag an even
//! 4 to 16, and both lengths are written into the first block the MAC
//! sees, so a message sealed with one choice does not open under
//! another. The lengths of the slices given to
//! [`encrypt`](Ccm::encrypt) and [`decrypt`](Ccm::decrypt) are those
//! parameters. A shorter nonce leaves more room for the length of the
//! message: 15 bytes less the nonce hold it, so a 13-byte nonce limits
//! a message to 65,535 bytes.
//!
//! Through [`Aead`], the nonce is 12 bytes and the tag 16, as TLS
//! uses it.
//!
//! # One-shot only
//!
//! The first block the MAC sees carries the length of the message,
//! and the MAC covers the plaintext, so nothing can be sealed until
//! the whole message is known. Decryption is kept one-shot to match,
//! and so that no plaintext is released before its tag is checked.
//!
//! # Speed
//!
//! A CBC-MAC chains, so the tag is one block cipher call after
//! another, however fast the processor is. On x86-64 and on AArch64
//! with the AES instructions the MAC and the keystream run as one
//! loop, a keystream block beside each MAC block, so the processor
//! overlaps them; elsewhere runs of whole blocks go to the chaining
//! loop CBC encryption has written out, and the keystream runs in
//! bulk as [`Ctr`] does. [`Gcm`](super::Gcm) is the faster of the two
//! wherever there is a choice.
//!
//! # Using it safely
//!
//! - **Never reuse a nonce with the same key.** The keystream repeats
//!   and the two messages leak into each other.
//!   [`Nonces`](crate::cipher::Nonces) makes that impossible.
//! - A shorter tag is a weaker one. Protocols that choose eight
//!   bytes or fewer do so for the sake of overhead.
//!
//! # Example
//!
//! ```
//! use scytale::Context;
//! use scytale::Key;
//! use scytale::aead::Ccm;
//! use scytale::cipher::aes::Aes128;
//!
//! # fn main() -> Result<(), scytale::Error> {
//! let ctx = Context::default();
//! let ccm = Ccm::<Aes128>::new(ctx, &Key::from([0u8; 16]));
//! // A 13-byte nonce and an 8-byte tag, as RFC 3610's examples use.
//! let nonce = [0u8; 13];
//!
//! let mut message = *b"hello";
//! let mut tag = [0u8; 8];
//! ccm.encrypt(&nonce, b"header", &mut message, &mut tag)?;
//!
//! ccm.decrypt(&nonce, b"header", &mut message, &tag)?;
//! assert_eq!(&message, b"hello");
//! # Ok(())
//! # }
//! ```
//!
//! [`Ctr`]: crate::cipher::mode::Ctr

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

use core::fmt;

use super::Aead;
use crate::cipher::mode::cbc::MacEngine;
use crate::cipher::mode::{Ctr, ctr, xor};
use crate::cipher::{BlockCipher, OneBlock};
use crate::constant_time;
use crate::features::{self, Dispatcher, Features};
#[cfg(test)]
use crate::kernel::Kernel;
use crate::{Context, Error, KeyType};

/// The block width CCM is defined over.
const BLOCK: usize = 16;

/// The nonce lengths the standard allows, in bytes.
const MIN_NONCE: usize = 7;
const MAX_NONCE: usize = 13;

/// The tag lengths the standard allows, in bytes; even ones only.
const MIN_TAG: usize = 4;
const MAX_TAG: usize = BLOCK;

/// The nonce and tag through [`Aead`]: TLS's choice.
const NONCE: usize = 12;
const TAG: usize = BLOCK;

/// Every kernel, best first, with what each needs.
///
/// These are counter mode's; the MAC takes the chaining loop of the
/// same name where CBC has one, and the portable chain where not.
#[cfg(test)]
pub(crate) const KERNELS: &[(Kernel, Features)] = ctr::KERNELS;

/// CCM over a block cipher.
#[derive(Clone)]
pub struct Ccm<C: BlockCipher<Block = [u8; BLOCK]>> {
    /// The keystream, and the cipher the MAC borrows from it.
    ctr: Ctr<C>,
    /// The MAC's chaining loop, which needs no key of its own.
    chain: MacEngine<C>,
    /// Both halves as one loop, where the processor has one written.
    #[cfg(target_arch = "aarch64")]
    native: Option<aarch64::Engine<C>>,
    #[cfg(target_arch = "x86_64")]
    native: Option<x86_64::Engine<C>>,
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> fmt::Debug for Ccm<C> {
    /// Deliberately omits everything: it is all derived from the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ccm").finish_non_exhaustive()
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> features::sealed::Sealed for Ccm<C> {}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Dispatcher for Ccm<C> {
    fn profiles() -> &'static [Features] {
        Ccm::<C>::profiles()
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> KeyType for Ccm<C> {
    type Key = C::Key;

    fn zero_key() -> Self::Key {
        C::zero_key()
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Aead for Ccm<C> {
    type Nonce = [u8; NONCE];
    type Tag = [u8; TAG];

    fn new(ctx: Context, key: &Self::Key) -> Self {
        // The inherent constructor, which takes precedence here.
        Ccm::new(ctx, key)
    }

    fn encrypt(
        &self,
        nonce: &Self::Nonce,
        aad: &[u8],
        data: &mut [u8],
        tag: &mut Self::Tag,
    ) -> Result<(), Error> {
        Ccm::encrypt(self, nonce, aad, data, tag)
    }

    fn decrypt(
        &self,
        nonce: &Self::Nonce,
        aad: &[u8],
        data: &mut [u8],
        tag: &Self::Tag,
    ) -> Result<(), Error> {
        Ccm::decrypt(self, nonce, aad, data, tag)
    }
}

impl<C: BlockCipher<Block = [u8; BLOCK]>> Ccm<C> {
    /// Takes the key the cipher runs under.
    pub fn new(ctx: Context, key: &C::Key) -> Self {
        Ccm {
            ctr: Ctr::new(ctx, key),
            chain: MacEngine::new(ctx),
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
            native: best_native(ctx),
        }
    }

    /// The feature profiles this mode tells apart, best first; see
    /// [`Dispatcher`]. They are counter mode's: for a cipher whose
    /// key schedule the AES instructions cannot read, the portable
    /// one alone.
    pub fn profiles() -> &'static [Features] {
        ctr::profiles::<C>()
    }

    /// Which kernel this mode was built with: counter mode's, which
    /// the MAC and the interleaved loop follow.
    #[cfg(test)]
    pub(crate) fn kernel(&self) -> Kernel {
        self.ctr.kernel()
    }

    /// Encrypts `data` in place and writes its tag.
    ///
    /// The nonce is 7 to 13 bytes and the tag 4 to 16, even; their
    /// lengths are part of what is authenticated. `aad` is
    /// authenticated but not encrypted.
    pub fn encrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        check(nonce, data.len(), tag.len())?;
        let mut full = [0u8; BLOCK];
        self.crypt(nonce, aad, data, tag.len(), true, &mut full);
        tag.copy_from_slice(&full[..tag.len()]);
        Ok(())
    }

    /// Checks `tag` and, if it is right, decrypts `data` in place.
    ///
    /// The nonce and tag lengths must be those the message was sealed
    /// with. On failure the buffer is wiped and
    /// [`Error::AuthenticationFailed`] returned.
    pub fn decrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        check(nonce, data.len(), tag.len())?;
        // The MAC covers the plaintext, so the message is decrypted
        // as the tag is taken and checked over the result.
        let mut expected = [0u8; BLOCK];
        self.crypt(nonce, aad, data, tag.len(), false, &mut expected);
        if constant_time::equal(&expected[..tag.len()], tag) {
            Ok(())
        } else {
            data.fill(0);
            Err(Error::AuthenticationFailed)
        }
    }

    /// Runs the keystream over `data` from counter one and the MAC
    /// over its plaintext, which is `data` before the keystream when
    /// `encrypt` and after it otherwise. Writes the tag at its
    /// longest to `full`: the MAC under counter zero encrypted.
    ///
    /// # Why the blocks stay where they are written
    ///
    /// The message's first blocks leave the cipher in one store
    /// each, and each is read where it lies by a read of its own
    /// size. Handed on by value, two at a time, they were moved by a
    /// read as wide as both, which no one store can be forwarded to:
    /// the read then waits for both stores to leave the store buffer,
    /// which they do only once everything before them has, the whole
    /// of the last message included. Decrypting, where the MAC waits
    /// on the keystream, that made every message wait for the one
    /// before, and cost one of 64 bytes three quarters as much again.
    /// The tag is made here for the same reason, from the MAC and
    /// its mask in place.
    fn crypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag_len: usize,
        encrypt: bool,
        full: &mut [u8; BLOCK],
    ) {
        let (a0, b0) = first_blocks(nonce, aad, data.len(), tag_len);
        // Counter zero encrypted, which masks the tag; the MAC's
        // first block encrypted, which is its chain so far; counter
        // one, where the keystream starts; and, where `ahead` says
        // so, the keystream block at the counter, which the loop
        // written out keeps in hand.
        //
        // `check` has bounded the message to the counter field, so
        // counting across the whole block never reaches the nonce.
        let mut first = [[0u8; BLOCK]; 4];
        let mut ahead = self.start(a0, b0, &mut first);
        let [s0, chain, counter, keystream] = &mut first;

        let mut mac = self.header(chain, aad);
        let (whole, tail) = data.split_at_mut(data.len() / BLOCK * BLOCK);
        if !whole.is_empty() {
            let kept = ahead.then_some(&mut *keystream);
            let chain = &mut mac.chain;
            // Without the loop the block in hand is the keystream
            // of a counter this is about to pass.
            let left = self.interleaved(chain, counter, kept, whole, encrypt);
            ahead = left.unwrap_or(false);
            if left.is_none() {
                if encrypt {
                    mac.update(whole);
                    self.ctr.apply_blocks(counter, whole);
                } else {
                    self.ctr.apply_blocks(counter, whole);
                    mac.update(whole);
                }
            }
        }
        // A message of whole blocks has no more to do, and is not
        // made to set a keystream up to find that out.
        if !tail.is_empty() {
            let apply = |tail: &mut [u8]| {
                if ahead {
                    xor(tail, &keystream[..tail.len()]);
                } else {
                    self.ctr.encrypt(counter, tail);
                }
            };
            if encrypt {
                mac.update(tail);
                apply(tail);
            } else {
                apply(tail);
                mac.update(tail);
            }
            mac.pad();
        }
        for (f, (m, s)) in full.iter_mut().zip(mac.chain.iter().zip(&*s0)) {
            *f = m ^ s;
        }
    }

    /// Both halves over whole blocks in one loop, where there is one.
    /// `ahead` is the keystream block at `counter` where the start
    /// left one. Returns `None` where no loop ran, and otherwise
    /// whether `ahead` was left at the new counter's keystream.
    fn interleaved(
        &self,
        chain: &mut [u8; BLOCK],
        counter: &mut [u8; BLOCK],
        ahead: Option<&mut [u8; BLOCK]>,
        whole: &mut [u8],
        encrypt: bool,
    ) -> Option<bool> {
        let cipher = self.ctr.cipher();
        // The loops start from a keystream block already made, which
        // only their own start leaves.
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        let (native, ahead) = (self.native.as_ref()?, ahead?);
        #[cfg(target_arch = "x86_64")]
        return native
            .run(cipher, chain, counter, ahead, whole, encrypt)
            .then_some(true);
        #[cfg(target_arch = "aarch64")]
        return native.run(cipher, chain, counter, ahead, whole, encrypt);
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            let _ = (cipher, chain, counter, ahead, whole, encrypt);
            None
        }
    }

    /// A message's first blocks through the cipher, into `first`:
    /// counter zero encrypted, the MAC's first block encrypted, and
    /// counter one. `a0` and `b0` are counter zero and the MAC's
    /// first block, as [`first_blocks`] makes them. Returns whether
    /// the fourth was written too: counter one encrypted, the first
    /// block of keystream.
    ///
    /// Neither encryption waits on the other, and the MAC's first
    /// block is chained from nothing, so where there is a loop
    /// written out they go through the cipher side by side, and
    /// counter one with them, from registers and to one store each.
    /// Through the cipher's own call a block at a time, and with the
    /// blocks built in memory a byte at a time, they were a third of
    /// a short message's cost, and the loop that came next read each
    /// block back whole before its bytes had landed, and waited for
    /// them.
    fn start(&self, a0: u128, b0: u128, first: &mut [[u8; BLOCK]; 4]) -> bool {
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        if let Some(native) = &self.native
            && native.start(self.ctr.cipher(), a0, b0, first)
        {
            return true;
        }
        let [s0, chain, counter, _] = first;
        (*s0, *chain) = (a0.to_le_bytes(), b0.to_le_bytes());
        *counter = (a0 | ONE).to_le_bytes();
        // Each is read whole by what comes next, and written as the
        // two halves of a number it would not be there to read.
        #[cfg(target_arch = "x86_64")]
        for block in [&mut *s0, &mut *chain, &mut *counter] {
            crate::aead::gcm::native::whole(block);
        }
        self.ctr.cipher().encrypt_one(chain);
        self.ctr.cipher().encrypt_one(s0);
        false
    }

    /// The CBC-MAC from `chain`, its first block already through the
    /// cipher, over `aad`: ready for the plaintext.
    fn header(&self, chain: &[u8; BLOCK], aad: &[u8]) -> Mac<'_, C> {
        let mut mac = Mac::new(self.ctr.cipher(), &self.chain);
        mac.chain = *chain;
        if !aad.is_empty() {
            let (prefix, n) = aad_length(aad.len() as u64);
            mac.update(&prefix[..n]);
            mac.update(aad);
            mac.pad();
        }
        mac
    }
}

/// A counter of one in a block held as a little-endian number: the
/// counter field is big-endian and ends the block.
const ONE: u128 = 1 << 120;

/// A nonce of 7 to 13 bytes where a block has it, from the second
/// byte, with the block held as a little-endian number.
///
/// Made from three reads that overlap and no writes. Copied into a
/// block a byte at a time and read back whole, it is not there yet
/// when the read comes.
fn place(nonce: &[u8]) -> u128 {
    let word = |at: usize| {
        let b = [nonce[at], nonce[at + 1], nonce[at + 2], nonce[at + 3]];
        u64::from(u32::from_le_bytes(b))
    };
    let len = nonce.len();
    debug_assert!((MIN_NONCE..=MAX_NONCE).contains(&len));
    // The first seven bytes, which every nonce has.
    let head = word(0) | word(3) << 24;
    // The rest are the end of the last eight, where there are eight.
    // How long the nonce is is no secret.
    let rest = if len > MIN_NONCE {
        (word(len - 8) | word(len - 4) << 32) >> (8 * (15 - len))
    } else {
        0
    };
    (u128::from(head) | u128::from(rest) << 56) << 8
}

/// Counter zero, and the MAC's first block, each as a little-endian
/// number. The first is the width of the counter field and the
/// nonce, with the counter at nothing. The second has the same two,
/// and with them the length of the tag, whether there is additional
/// data, and the length of the message where the counter would be.
fn first_blocks(
    nonce: &[u8],
    aad: &[u8],
    length: usize,
    tag_len: usize,
) -> (u128, u128) {
    let q = 15 - nonce.len();
    let a0 = place(nonce) | (q - 1) as u128;
    let adata = if aad.is_empty() { 0 } else { 0x40 };
    let flags = adata | ((tag_len - 2) / 2) << 3;
    // The length is at most q bytes wide, which `check` enforced, so
    // written big-endian at the end of the block it stays clear of
    // the nonce.
    let b0 = a0 | flags as u128 | (length as u128).swap_bytes();
    (a0, b0)
}

/// The interleaved loop for the kernel counter mode would take, where
/// there is one written for it.
#[cfg(target_arch = "aarch64")]
fn best_native<C: BlockCipher>(ctx: Context) -> Option<aarch64::Engine<C>> {
    features::choose(ctx, ctr::kernels::<C>()).and_then(aarch64::Engine::of)
}

/// The interleaved loop for the kernel counter mode would take, where
/// there is one written for it.
#[cfg(target_arch = "x86_64")]
fn best_native<C: BlockCipher>(ctx: Context) -> Option<x86_64::Engine<C>> {
    features::choose(ctx, ctr::kernels::<C>()).and_then(x86_64::Engine::of)
}

/// Refuses nonce and tag lengths the standard does not define, and a
/// message too long for the counter field the nonce leaves.
fn check(nonce: &[u8], message: usize, tag: usize) -> Result<(), Error> {
    if !(MIN_NONCE..=MAX_NONCE).contains(&nonce.len()) {
        return Err(Error::InvalidNonceLength(nonce.len()));
    }
    if !(MIN_TAG..=MAX_TAG).contains(&tag) || !tag.is_multiple_of(2) {
        return Err(Error::InvalidTagLength(tag));
    }
    let q = 15 - nonce.len();
    if q < 8 && (message as u64) >> (8 * q) != 0 {
        return Err(Error::MessageTooLong);
    }
    Ok(())
}

/// How the length of the additional data is written before it: two
/// bytes where it fits below 2^16 - 2^8, and a marker followed by
/// four or eight bytes above. Returns the bytes and how many to use.
fn aad_length(len: u64) -> ([u8; 10], usize) {
    let mut out = [0u8; 10];
    if len < (1 << 16) - (1 << 8) {
        out[..2].copy_from_slice(&(len as u16).to_be_bytes());
        (out, 2)
    } else if len < 1 << 32 {
        out[..2].copy_from_slice(&[0xff, 0xfe]);
        out[2..6].copy_from_slice(&(len as u32).to_be_bytes());
        (out, 6)
    } else {
        out[..2].copy_from_slice(&[0xff, 0xff]);
        out[2..].copy_from_slice(&len.to_be_bytes());
        (out, 10)
    }
}

/// A CBC-MAC with a zero IV, taking its input in pieces.
///
/// The chain is the running state and the pending block at once:
/// bytes are XORed straight into it, and it is encrypted each time a
/// block's worth has arrived.
struct Mac<'a, C: BlockCipher<Block = [u8; BLOCK]>> {
    cipher: &'a C,
    engine: &'a MacEngine<C>,
    chain: [u8; BLOCK],
    /// Bytes of the current block already XORed in.
    used: usize,
}

impl<'a, C: BlockCipher<Block = [u8; BLOCK]>> Mac<'a, C> {
    fn new(cipher: &'a C, engine: &'a MacEngine<C>) -> Self {
        Mac {
            cipher,
            engine,
            chain: [0u8; BLOCK],
            used: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.used > 0 {
            let n = data.len().min(BLOCK - self.used);
            xor(&mut self.chain[self.used..], &data[..n]);
            self.used += n;
            data = &data[n..];
            if self.used < BLOCK {
                return;
            }
            self.cipher.encrypt_one(&mut self.chain);
            self.used = 0;
        }
        let (blocks, rest) = data.split_at(data.len() / BLOCK * BLOCK);
        self.engine.fold(self.cipher, &mut self.chain, blocks);
        xor(&mut self.chain, rest);
        self.used = rest.len();
    }

    /// Ends the current field, padding it with zeros to a block.
    fn pad(&mut self) {
        if self.used > 0 {
            self.cipher.encrypt_one(&mut self.chain);
            self.used = 0;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Key;
    use crate::cipher::aes::{Aes128, Aes256};

    #[allow(unused_imports)]
    use std::{vec, vec::Vec};

    fn unhex(text: &str) -> Vec<u8> {
        let text: Vec<u8> =
            text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        text.chunks(2)
            .map(|pair| {
                let pair = core::str::from_utf8(pair).expect("ascii");
                u8::from_str_radix(pair, 16).expect("hex")
            })
            .collect()
    }

    /// Seals `pt`, checks the ciphertext and tag against `expected`
    /// (ciphertext followed by tag), and opens it again.
    fn known(
        under: &crate::features::Under,
        key: &[u8; 16],
        nonce: &str,
        aad: &[u8],
        pt: &[u8],
        expected: &str,
        tag_len: usize,
    ) {
        let nonce = unhex(nonce);
        let expected = unhex(expected);
        let (ct, tag) = expected.split_at(expected.len() - tag_len);
        {
            let ccm = { Ccm::<Aes128>::new(under.ctx(), &Key::from(*key)) };
            let mut data = pt.to_vec();
            let mut got = vec![0u8; tag_len];
            ccm.encrypt(&nonce, aad, &mut data, &mut got)
                .expect("encrypt");
            assert_eq!(data, ct);
            assert_eq!(got, tag);
            ccm.decrypt(&nonce, aad, &mut data, &got).expect("decrypt");
            assert_eq!(data, pt);
        }
    }

    const SP800_38C_KEY: [u8; 16] = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
        0x4c, 0x4d, 0x4e, 0x4f,
    ];

    /// `n` bytes counting up from `start`, wrapping, the pattern the
    /// published examples are built from.
    /// CCM under one of counter mode's kernels, whose loops it
    /// borrows, through the public type: NIST's and RFC 3610's
    /// examples. Run by CTR's meta test.
    pub(crate) fn kernel(under: &crate::features::Under) {
        sp800_38c_example_1(under);
        sp800_38c_example_2(under);
        sp800_38c_example_3(under);
        sp800_38c_example_4(under);
        rfc3610_packets_1_to_3(under);
        kernels_agree(under);
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        the_loop_stops_short_of_the_carry(under);
    }

    fn counting(start: u8, n: usize) -> Vec<u8> {
        (0..n).map(|i| start.wrapping_add(i as u8)).collect()
    }

    /// SP 800-38C appendix C, example 1: the shortest nonce and tag.
    fn sp800_38c_example_1(under: &crate::features::Under) {
        known(
            under,
            &SP800_38C_KEY,
            "10111213141516",
            &counting(0, 8),
            &counting(0x20, 4),
            "7162015b 4dac255d",
            4,
        );
    }

    /// Example 2: an 8-byte nonce and 6-byte tag.
    fn sp800_38c_example_2(under: &crate::features::Under) {
        known(
            under,
            &SP800_38C_KEY,
            "1011121314151617",
            &counting(0, 16),
            &counting(0x20, 16),
            "d2a1f0e051ea5f62081a7792073d593d 1fc64fbfaccd",
            6,
        );
    }

    /// Example 3: a 12-byte nonce and 8-byte tag.
    fn sp800_38c_example_3(under: &crate::features::Under) {
        known(
            under,
            &SP800_38C_KEY,
            "101112131415161718191a1b",
            &counting(0, 20),
            &counting(0x20, 24),
            "e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5
             484392fbc1b09951",
            8,
        );
    }

    /// Example 4: 65,536 bytes of additional data, past the two-byte
    /// length, so the `ff fe` form is what is exercised.
    fn sp800_38c_example_4(under: &crate::features::Under) {
        known(
            under,
            &SP800_38C_KEY,
            "101112131415161718191a1b1c",
            &counting(0, 65536),
            &counting(0x20, 32),
            "69915dad1e84c6376a68c2967e4dab615ae0fd1faec44cc484828529463ccf72
             b4ac6bec93e8598e7f0dadbcea5b",
            14,
        );
    }

    const RFC3610_KEY: [u8; 16] = [
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb,
        0xcc, 0xcd, 0xce, 0xcf,
    ];

    /// RFC 3610 packet vectors 1 to 3: an 8-byte header, a 13-byte
    /// nonce and an 8-byte tag, over payloads either side of a block.
    fn rfc3610_packets_1_to_3(under: &crate::features::Under) {
        known(
            under,
            &RFC3610_KEY,
            "00000003020100a0a1a2a3a4a5",
            &counting(0, 8),
            &counting(8, 23),
            "588c979a61c663d2f066d0c2c0f989806d5f6b61dac384
             17e8d12cfdf926e0",
            8,
        );
        known(
            under,
            &RFC3610_KEY,
            "00000004030201a0a1a2a3a4a5",
            &counting(0, 8),
            &counting(8, 24),
            "72c91a36e135f8cf291ca894085c87e3cc15c439c9e43a3b
             a091d56e10400916",
            8,
        );
        known(
            under,
            &RFC3610_KEY,
            "00000005040302a0a1a2a3a4a5",
            &counting(0, 8),
            &counting(8, 25),
            "51b1e5f44a197d1da46b0f8e2d282ae871e838bb64da859657
             4adaa76fbd9fb0c5",
            8,
        );
    }

    /// The length prefix switches form exactly where the standard
    /// says.
    /// The first blocks made as numbers are the ones the standard
    /// lays out a byte at a time: for every length of nonce, with
    /// and without additional data, at each length of tag and at
    /// message lengths that fill the counter field.
    #[test]
    fn first_blocks_are_the_standards() {
        let nonce: [u8; MAX_NONCE] =
            core::array::from_fn(|i| 0xa1u8.wrapping_add(17 * i as u8));
        for len in MIN_NONCE..=MAX_NONCE {
            let nonce = &nonce[..len];
            let q = 15 - len;
            let most = if q >= 8 { u64::MAX } else { (1 << (8 * q)) - 1 };
            for length in [0, 1, 0x1234, most / 3, most] {
                // What a 32-bit target cannot hold it cannot be asked.
                let Ok(length) = usize::try_from(length) else {
                    continue;
                };
                for tag_len in (MIN_TAG..=MAX_TAG).step_by(2) {
                    for aad in [&[][..], &[7u8][..]] {
                        let mut a = [0u8; BLOCK];
                        a[0] = (q - 1) as u8;
                        a[1..=len].copy_from_slice(nonce);
                        let mut b = a;
                        b[0] |= (((tag_len - 2) / 2) << 3) as u8;
                        b[0] |= if aad.is_empty() { 0 } else { 0x40 };
                        let bytes = (length as u64).to_be_bytes();
                        b[BLOCK - q..].copy_from_slice(&bytes[8 - q.min(8)..]);

                        let (a0, b0) =
                            first_blocks(nonce, aad, length, tag_len);
                        let at = (len, length, tag_len, aad.len());
                        assert_eq!(a0.to_le_bytes(), a, "{at:?}");
                        assert_eq!(b0.to_le_bytes(), b, "{at:?}");
                        a[BLOCK - 1] = 1;
                        assert_eq!((a0 | ONE).to_le_bytes(), a, "{at:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn aad_length_forms() {
        assert_eq!(
            aad_length(0xfeff),
            ([0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0], 2)
        );
        let (bytes, n) = aad_length(0xff00);
        assert_eq!(&bytes[..n], &[0xff, 0xfe, 0, 0, 0xff, 0]);
        let (bytes, n) = aad_length(1 << 32);
        assert_eq!(&bytes[..n], &[0xff, 0xff, 0, 0, 0, 1, 0, 0, 0, 0]);
    }

    /// Nonce and tag lengths outside the standard are refused, before
    /// anything is written.
    #[test]
    fn refuses_bad_lengths() {
        let ccm = Ccm::<Aes128>::new(Context::default(), &Key::from([0u8; 16]));
        let mut data = *b"data";
        for n in [0, 6, 14, 16] {
            let nonce = vec![0u8; n];
            assert_eq!(
                ccm.encrypt(&nonce, &[], &mut data, &mut [0u8; 8]),
                Err(Error::InvalidNonceLength(n))
            );
        }
        for t in [0, 2, 5, 15, 18] {
            let mut tag = vec![0u8; t];
            assert_eq!(
                ccm.encrypt(&[0u8; 12], &[], &mut data, &mut tag),
                Err(Error::InvalidTagLength(t))
            );
            assert_eq!(
                ccm.decrypt(&[0u8; 12], &[], &mut data, &tag),
                Err(Error::InvalidTagLength(t))
            );
        }
        assert_eq!(&data, b"data");
    }

    /// A 13-byte nonce leaves two bytes for the length, so 65,535
    /// bytes is the longest message and one more is refused.
    #[test]
    fn message_limit_follows_the_nonce() {
        let ccm = Ccm::<Aes128>::new(Context::default(), &Key::from([0u8; 16]));
        let mut tag = [0u8; 8];
        let mut data = vec![0u8; 1 << 16];
        assert_eq!(
            ccm.encrypt(&[0u8; 13], &[], &mut data, &mut tag),
            Err(Error::MessageTooLong)
        );
        ccm.encrypt(&[0u8; 13], &[], &mut data[1..], &mut tag)
            .expect("encrypt");
        ccm.encrypt(&[0u8; 12], &[], &mut data, &mut tag)
            .expect("encrypt");
    }

    /// Any change to the tag, the additional data or the ciphertext is
    /// refused, and the buffer wiped rather than left holding
    /// unauthenticated plaintext.
    #[test]
    fn rejects_tampering() {
        let ccm = Ccm::<Aes256>::new(Context::default(), &Key::from([7u8; 32]));
        let nonce = [9u8; 13];
        let mut sealed = *b"a message longer than a block";
        let mut tag = [0u8; 12];
        ccm.encrypt(&nonce, b"head", &mut sealed, &mut tag)
            .expect("encrypt");

        let fails = |aad: &[u8], data: &mut [u8], tag: &[u8]| {
            assert_eq!(
                ccm.decrypt(&nonce, aad, data, tag),
                Err(Error::AuthenticationFailed)
            );
            assert!(data.iter().all(|&b| b == 0));
        };
        let mut bad_tag = tag;
        bad_tag[11] ^= 1;
        fails(b"head", &mut sealed.clone(), &bad_tag);
        fails(b"heae", &mut sealed.clone(), &tag);
        fails(b"", &mut sealed.clone(), &tag);
        let mut bad_data = sealed;
        bad_data[20] ^= 0x80;
        fails(b"head", &mut bad_data, &tag);
        // The same tag bytes under a shorter tag length are a
        // different MAC, not a truncation of this one.
        fails(b"head", &mut sealed.clone(), &tag[..8]);

        ccm.decrypt(&nonce, b"head", &mut sealed, &tag)
            .expect("decrypt");
        assert_eq!(&sealed, b"a message longer than a block");
    }

    /// The loop written out adds to the counter's last four bytes
    /// alone, and makes the keystream of the block after the last as
    /// it goes. So it must decline a run that would take either past
    /// the end of those four bytes, touching nothing, and leave it
    /// to the code that carries; and one that stops just short must
    /// run, and leave the keystream of the last counter there is.
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn the_loop_stops_short_of_the_carry(under: &crate::features::Under) {
        // Whether the loop ran and left its block in hand, which is
        // said differently by each.
        #[cfg(target_arch = "x86_64")]
        let ran = |answer: bool| answer;
        #[cfg(target_arch = "aarch64")]
        let ran = |answer: Option<bool>| answer == Some(true);
        let ccm = Ccm::<Aes128>::new(under.ctx(), &Key::from([0x52u8; 16]));
        let Some(native) = &ccm.native else {
            return;
        };
        let cipher = ccm.ctr.cipher();
        let block = |counter: &[u8; BLOCK]| {
            let mut out = *counter;
            cipher.encrypt_one(&mut out);
            out
        };
        let mut counter = [0x17u8; BLOCK];
        counter[BLOCK - 4..].copy_from_slice(&0xffff_fffeu32.to_be_bytes());
        let mut ahead = block(&counter);
        let mut chain = [0x29u8; BLOCK];
        let plain: [u8; 2 * BLOCK] = core::array::from_fn(|i| i as u8 + 3);
        let before = (chain, counter, ahead);

        // Two blocks: the second is the last counter there is, and
        // the one after it would wrap.
        let mut data = plain;
        assert!(!ran(native.run(
            cipher,
            &mut chain,
            &mut counter,
            &mut ahead,
            &mut data,
            true
        )));
        assert_eq!((chain, counter, ahead), before);
        assert_eq!(data, plain);

        // One block: it runs, and what it leaves in hand is the
        // keystream of that last counter.
        let (first, rest) = data.split_at_mut(BLOCK);
        assert!(ran(native.run(
            cipher,
            &mut chain,
            &mut counter,
            &mut ahead,
            first,
            true
        )));
        let mut want = before.2;
        xor(&mut want, &plain[..BLOCK]);
        assert_eq!(first, want);
        assert_eq!(rest, &plain[BLOCK..]);
        let mut mac = before.0;
        xor(&mut mac, &plain[..BLOCK]);
        assert_eq!(chain, block(&mac));
        let mut last = before.1;
        last[BLOCK - 1] = 0xff;
        assert_eq!(counter, last);
        assert_eq!(ahead, block(&last));
    }

    /// One kernel agrees with the portable code, both ways: at every
    /// length through a few blocks and at some either side of block
    /// boundaries further on, so that the loop, the part of a block
    /// after it and the part of a block with no loop before it are
    /// each met; under every length of nonce; with additional data
    /// and without; and at the shortest tag and the longest.
    fn kernels_agree(under: &crate::features::Under) {
        let key = Key::from([0x33u8; 16]);
        let reference = { Ccm::<Aes128>::new(Context::portable(), &key) };
        let ccm = Ccm::<Aes128>::new(under.ctx(), &key);
        let nonce = counting(0x61, MAX_NONCE);
        let aad = counting(1, 37);
        for len in (0..=80).chain([255, 256, 257, 1000]) {
            let pt = counting(5, len);
            for nonce in (MIN_NONCE..=MAX_NONCE).map(|n| &nonce[..n]) {
                for aad in [&[][..], &aad[..]] {
                    for tag_len in [MIN_TAG, MAX_TAG] {
                        let at = (len, nonce.len(), aad.len(), tag_len);
                        let mut want = pt.clone();
                        let mut want_tag = [0u8; MAX_TAG];
                        let want_tag = &mut want_tag[..tag_len];
                        reference
                            .encrypt(nonce, aad, &mut want, want_tag)
                            .expect("encrypt");

                        let mut got = pt.clone();
                        let mut tag = [0u8; MAX_TAG];
                        let tag = &mut tag[..tag_len];
                        ccm.encrypt(nonce, aad, &mut got, tag)
                            .expect("encrypt");
                        assert_eq!(got, want, "ciphertext, {at:?}");
                        assert_eq!(tag, want_tag, "tag, {at:?}");

                        ccm.decrypt(nonce, aad, &mut got, tag)
                            .unwrap_or_else(|e| panic!("{at:?}: {e:?}"));
                        assert_eq!(got, pt, "plaintext, {at:?}");

                        // A tag wrong in its last bit is refused,
                        // and nothing of the message is left.
                        tag[tag_len - 1] ^= 1;
                        let mut refused = want;
                        assert_eq!(
                            ccm.decrypt(nonce, aad, &mut refused, tag),
                            Err(Error::AuthenticationFailed),
                            "{at:?}"
                        );
                        assert!(refused.iter().all(|&b| b == 0), "{at:?}");
                    }
                }
            }
        }
    }
}

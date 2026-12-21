//! A [rustls] crypto provider implemented with [scytale]: pure Rust,
//! no C compiler, no build script, post-quantum key exchange by
//! default, and CNSA's algorithms preferred.
//!
//! rustls 0.24 carries no cryptography of its own. A program names a
//! provider and hands it to the configuration it builds:
//!
//! ```
//! use std::sync::Arc;
//!
//! # fn main() -> Result<(), rustls::Error> {
//! let provider = Arc::new(rustls_scytale::DEFAULT_PROVIDER);
//! let config = rustls::ClientConfig::builder(provider)
//!     .with_root_certificates(rustls::RootCertStore::empty())
//!     .with_no_client_auth()?;
//! # let _ = config;
//! # Ok(())
//! # }
//! ```
//!
//! # What it offers
//!
//! TLS 1.3:
//!
//! - Cipher suites: AES-256-GCM-SHA384, AES-128-GCM-SHA256 and
//!   ChaCha20-Poly1305-SHA256 by default; AES-128-CCM-SHA256 and
//!   AES-128-CCM-8-SHA256 on request.
//! - QUIC: every suite but AES-128-CCM-8 also protects QUIC packets
//!   and their headers (RFC 9001), so rustls's QUIC support runs on
//!   this provider. RFC 9001 forbids the 8-byte tag in QUIC. rustls
//!   protects QUIC's first packets with AES-128-GCM-SHA256's parts,
//!   as RFC 9001 has it, and refuses QUIC to a provider without that
//!   suite; every provider here that has TLS 1.3 lists it.
//! - Key exchange: ML-KEM-1024 first, then SECP384R1MLKEM1024,
//!   X25519MLKEM768, P-384, P-521, P-256 and X25519.
//!   SECP256R1MLKEM768 and ML-KEM-768 are in [`ALL_KX_GROUPS`] for a
//!   program that asks for them.
//! - Handshake signatures: ML-DSA-87, -65 and -44; ECDSA on P-384,
//!   P-521 and P-256, each with its own hash; Ed25519; RSA-PSS.
//! - Encrypted Client Hello: HPKE with DHKEM over X25519, P-256,
//!   P-384 and P-521, each with its own hash, and AES-128-GCM,
//!   AES-256-GCM and ChaCha20-Poly1305, in [`hpke`].
//!
//! TLS 1.2:
//!
//! - Cipher suites: ECDHE-ECDSA and ECDHE-RSA, each with
//!   AES-256-GCM, AES-128-GCM and ChaCha20-Poly1305, by default;
//!   ECDHE-ECDSA with AES-128-CCM, AES-256-CCM, AES-128-CCM-8 and
//!   AES-256-CCM-8 on request.
//! - Key exchange: P-384, P-521, P-256 and X25519. The post-quantum
//!   groups are defined for TLS 1.3 only.
//! - Handshake signatures: ECDSA on P-256, P-384 and P-521, where a
//!   peer's may pair any of the curves with SHA-256, SHA-384 or
//!   SHA-512; Ed25519; RSA-PSS and RSA PKCS#1 v1.5.
//!
//! Both:
//!
//! - Certificate verification: ECDSA on P-256, P-384 and P-521 with
//!   SHA-256, SHA-384 or SHA-512; Ed25519; RSA PKCS#1 v1.5 and PSS,
//!   2048 to 8192 bits; ML-DSA.
//! - Private keys: RSA in PKCS#1 or PKCS#8; ECDSA in SEC 1 or
//!   PKCS#8; Ed25519 and ML-DSA in PKCS#8.
//! - Session tickets: sealed with AES-256-GCM, under a key rotated
//!   every six hours. These need the `std` feature, which is on by
//!   default: rustls rotates ticket keys behind a lock it has only
//!   with the standard library.
//!
//! # The order of the defaults
//!
//! Each default list, of suites, of groups and of signature schemes,
//! is in one order, and the crate's README gives the reasons at
//! length:
//!
//! 1. what CNSA 2.0 allows (draft-becker-cnsa2-tls-profile):
//!    AES-256-GCM with SHA-384, ML-KEM-1024, ML-DSA-87;
//! 2. what CNSA 1.0 allows (RFC 9151): P-384, and RSA with SHA-384;
//! 3. what else NIST approves, strongest first;
//! 4. the rest, strongest first: ChaCha20-Poly1305 and X25519.
//!
//! Key exchange has one exception: every post-quantum group comes
//! before every classical one, P-384 included, because traffic
//! recorded today can be decrypted once a quantum computer exists.
//!
//! Both profiles ask that a client put CNSA's algorithms first, and
//! this order does. They ask that a server choose them when they are
//! offered, and that is the server's setting, not a provider's:
//! rustls follows the client's order unless told otherwise.
//!
//! ```
//! # use std::sync::Arc;
//! # fn configure(mut config: rustls::ServerConfig) -> rustls::ServerConfig {
//! use rustls::server::PreferServerOrder;
//!
//! config.kx_selector = &PreferServerOrder;
//! config.cipher_suite_selector = &PreferServerOrder;
//! # config
//! # }
//! ```
//!
//! A client sends two key shares: ML-KEM-1024's first, CNSA 2.0's
//! group, and P-384's, CNSA 1.0's, as the backup. Those are the
//! first post-quantum group and the first classical one of this
//! order, which is what rustls sends unless a program sets its own
//! `ClientConfig::kx_selector`. A server with neither group asks for
//! the one it wants, at the cost of a round trip.
//!
//! # CNSA only
//!
//! The default provider prefers CNSA and talks to everyone. Two
//! others are held to CNSA, for a client or a server alike, with one
//! exception that the next paragraphs give:
//!
//! - [`CNSA2_PROVIDER`] is CNSA 2.0: TLS 1.3, AES-256-GCM with
//!   SHA-384, ML-KEM-1024, and ML-DSA-87 in the handshake and in
//!   every certificate.
//! - [`CNSA_PROVIDER`] adds what CNSA 1.0 allows: ECDH on P-384,
//!   ECDSA on P-384 and RSA of 3072 or 4096 bits with SHA-384, and
//!   TLS 1.2 with the two ECDHE suites of AES-256-GCM. A server on
//!   it sets `PreferServerOrder` for its key exchange as above, to
//!   choose CNSA 2.0 when a client offers both.
//!
//! ```
//! use std::sync::Arc;
//!
//! # fn main() -> Result<(), rustls::Error> {
//! let provider = Arc::new(rustls_scytale::CNSA2_PROVIDER);
//! let config = rustls::ClientConfig::builder(provider)
//!     .with_root_certificates(rustls::RootCertStore::empty())
//!     .with_no_client_auth()?;
//! # let _ = config;
//! # Ok(())
//! # }
//! ```
//!
//! Each refuses to load a key its profile does not sign with, and a
//! handshake with a peer that lacks its groups, its signature
//! algorithms, every suite it lists or, for [`CNSA2_PROVIDER`], TLS
//! 1.3 fails. Neither profile allows 0-RTT, which rustls leaves off
//! unless a program turns it on. Certificates that follow CNSA's
//! profiles, and checking them for revocation, are the program's to
//! arrange.
//!
//! The exception is TLS13_AES_128_GCM_SHA256, which neither profile
//! allows and both providers list, last. QUIC protects its first
//! packets with that suite's algorithms under keys anyone can derive
//! (RFC 9001 section 5.2), and rustls refuses QUIC to a provider that
//! does not list the suite. Listed, it is also offered and accepted
//! for the connection's own traffic, over QUIC and over TCP, and no
//! provider can prevent that: the choice is the server's.
//!
//! - A server sets [`ServerOrderWithoutTls13Aes128Gcm`], which never
//!   chooses the suite and otherwise follows the server's order. A
//!   client that offers nothing else is then refused. Without it
//!   rustls follows the client's order, and a client that lists
//!   AES-128-GCM first gets it.
//! - A client offers the suite after AES-256-GCM, and rustls gives a
//!   client no way to refuse the server's choice among what it
//!   offered. A server that chooses AES-128-GCM gets it. A client
//!   that must not go on reads `negotiated_cipher_suite()` when the
//!   handshake is done, before it sends anything.
//!
//! ```
//! # fn configure(mut config: rustls::ServerConfig) -> rustls::ServerConfig {
//! use rustls::server::PreferServerOrder;
//! use rustls_scytale::ServerOrderWithoutTls13Aes128Gcm;
//!
//! config.kx_selector = &PreferServerOrder;
//! config.cipher_suite_selector = &ServerOrderWithoutTls13Aes128Gcm;
//! # config
//! # }
//! ```
//!
//! # AES-CCM
//!
//! The CCM suites are for the constrained-device profiles that ask
//! for them; none is a default. The 16-byte-tag ones are in
//! [`ALL_TLS13_CIPHER_SUITES`] and [`ALL_TLS12_CIPHER_SUITES`]. The
//! CCM-8 ones, whose 8-byte tag lets a forgery succeed with
//! probability 2^-64 a try, are in no list: a program gets one only
//! by naming it in [`cipher_suite`], never by taking a whole list.
//! rustls has no form for CCM keys to be handed to kernel TLS in, so
//! extracting them is refused.
//!
//! Everything is a call into scytale; this crate holds only what
//! rustls asks of a provider: the record layouts, the lists, and the
//! traits between them. It is not FIPS validated, and says so.
//!
//! [rustls]: ::rustls
//! [scytale]: ::scytale

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

use alloc::borrow::Cow;

use rustls::crypto::kx::SupportedKxGroup;
use rustls::crypto::{CryptoProvider, KeyProvider, SecureRandom};
use rustls::{Tls12CipherSuite, Tls13CipherSuite};

mod aead;
mod hash;
mod hkdf;
pub mod hpke;
mod kx;
mod prf;
mod quic;
mod random;
mod record;
mod sign;
#[cfg(feature = "std")]
mod ticketer;
/// Session tickets without `std`: there are none. rustls rotates
/// ticket keys behind a lock that it has only with the standard
/// library, so a server built without it resumes nothing by ticket,
/// and says why when asked for a ticketer.
#[cfg(not(feature = "std"))]
mod ticketer {
    use alloc::sync::Arc;

    use rustls::Error;
    use rustls::crypto::{TicketProducer, TicketerFactory};

    /// The ticketer factory.
    #[derive(Debug)]
    pub(crate) struct Tickets;

    impl TicketerFactory for Tickets {
        fn ticketer(&self) -> Result<Arc<dyn TicketProducer>, Error> {
            Err(Error::General(
                "session tickets need rustls-scytale's `std` feature".into(),
            ))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn there_is_no_ticketer() {
            assert!(Tickets.ticketer().is_err());
        }
    }
}
mod tls12;
mod tls13;
mod verify;

pub use tls13::ServerOrderWithoutTls13Aes128Gcm;
pub use verify::{
    ALL_VERIFICATION_ALGS, CNSA_SIG_ALGS, CNSA2_SIG_ALGS, ECDSA_P256_SHA256,
    ECDSA_P256_SHA384, ECDSA_P256_SHA512, ECDSA_P384_SHA256, ECDSA_P384_SHA384,
    ECDSA_P384_SHA512, ECDSA_P521_SHA256, ECDSA_P521_SHA384, ECDSA_P521_SHA512,
    ED25519, ML_DSA_44, ML_DSA_65, ML_DSA_87, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS, RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS, RSA_PKCS1_2048_8192_SHA512,
    RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS, RSA_PKCS1_3072_OR_4096_SHA384,
    RSA_PKCS1_3072_OR_4096_SHA384_ABSENT_PARAMS,
    RSA_PSS_2048_8192_SHA256_LEGACY_KEY, RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    RSA_PSS_3072_OR_4096_SHA384_LEGACY_KEY, SUPPORTED_SIG_ALGS,
};

/// The provider, with the default TLS 1.3 and TLS 1.2 suites and key
/// exchange groups: CNSA's first, then everything else a peer may
/// need. See [the order](crate#the-order-of-the-defaults).
pub const DEFAULT_PROVIDER: CryptoProvider = CryptoProvider {
    tls12_cipher_suites: Cow::Borrowed(DEFAULT_TLS12_CIPHER_SUITES),
    tls13_cipher_suites: Cow::Borrowed(DEFAULT_TLS13_CIPHER_SUITES),
    kx_groups: Cow::Borrowed(DEFAULT_KX_GROUPS),
    signature_verification_algorithms: SUPPORTED_SIG_ALGS,
    secure_random: DEFAULT_SECURE_RANDOM,
    key_provider: DEFAULT_KEY_PROVIDER,
    ticketer_factory: &ticketer::Tickets,
};

/// The provider with TLS 1.3 only.
pub const DEFAULT_TLS13_PROVIDER: CryptoProvider = CryptoProvider {
    tls12_cipher_suites: Cow::Borrowed(&[]),
    ..DEFAULT_PROVIDER
};

/// The provider with TLS 1.2 only.
pub const DEFAULT_TLS12_PROVIDER: CryptoProvider = CryptoProvider {
    tls13_cipher_suites: Cow::Borrowed(&[]),
    ..DEFAULT_PROVIDER
};

/// The provider held to CNSA 2.0 (draft-becker-cnsa2-tls-profile):
/// TLS 1.3 with AES-256-GCM and SHA-384, ML-KEM-1024, and ML-DSA-87
/// for the handshake and every certificate. It loads no other kind
/// of key, and a connection to a peer without TLS 1.3, ML-KEM-1024
/// and ML-DSA-87 fails.
///
/// It also lists TLS13_AES_128_GCM_SHA256, last, which the profile
/// does not allow: see [`CNSA_TLS13_CIPHER_SUITES`] for why, and
/// [CNSA only](crate#cnsa-only) for what a program does about it.
pub const CNSA2_PROVIDER: CryptoProvider = CryptoProvider {
    tls12_cipher_suites: Cow::Borrowed(&[]),
    tls13_cipher_suites: Cow::Borrowed(CNSA_TLS13_CIPHER_SUITES),
    kx_groups: Cow::Borrowed(&[kx_group::MLKEM1024]),
    signature_verification_algorithms: CNSA2_SIG_ALGS,
    key_provider: CNSA2_KEY_PROVIDER,
    ..DEFAULT_PROVIDER
};

/// The provider held to CNSA 2.0 and CNSA 1.0, the first preferred:
/// what [`CNSA2_PROVIDER`] has, then what RFC 9151 allows. That adds
/// ECDH on P-384; ECDSA on P-384 and RSA of 3072 or 4096 bits, each
/// with SHA-384; and TLS 1.2 with the ECDHE suites of AES-256-GCM.
/// A connection to a peer with none of its groups or none of its
/// signature algorithms fails. It lists TLS13_AES_128_GCM_SHA256 as
/// [`CNSA2_PROVIDER`] does. See [CNSA only](crate#cnsa-only).
pub const CNSA_PROVIDER: CryptoProvider = CryptoProvider {
    tls12_cipher_suites: Cow::Borrowed(&[
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ]),
    tls13_cipher_suites: Cow::Borrowed(CNSA_TLS13_CIPHER_SUITES),
    kx_groups: Cow::Borrowed(&[kx_group::MLKEM1024, kx_group::SECP384R1]),
    signature_verification_algorithms: CNSA_SIG_ALGS,
    key_provider: CNSA_KEY_PROVIDER,
    ..DEFAULT_PROVIDER
};

/// The random source: a CTR_DRBG built from the system's entropy for
/// each request.
pub static DEFAULT_SECURE_RANDOM: &dyn SecureRandom = &random::Random;

/// The key loader: RSA in PKCS#1 or PKCS#8, ECDSA keys in SEC 1 or
/// PKCS#8, Ed25519 and ML-DSA in PKCS#8.
pub static DEFAULT_KEY_PROVIDER: &dyn KeyProvider = &sign::Keys;

/// The key loader of [`CNSA2_PROVIDER`]: an ML-DSA-87 key and no
/// other.
pub static CNSA2_KEY_PROVIDER: &dyn KeyProvider = &sign::Cnsa2Keys;

/// The key loader of [`CNSA_PROVIDER`]: ML-DSA-87, ECDSA on P-384, or
/// RSA of 3072 or 4096 bits with a public exponent above 2^16, which
/// signs with SHA-384 only.
pub static CNSA_KEY_PROVIDER: &dyn KeyProvider = &sign::CnsaKeys;

/// The TLS 1.3 suites a provider uses unless told otherwise, in
/// preference order: AES-256-GCM with SHA-384, the one suite CNSA
/// allows; then AES-128-GCM, which NIST approves; then
/// ChaCha20-Poly1305, which it does not.
pub static DEFAULT_TLS13_CIPHER_SUITES: &[&Tls13CipherSuite] = &[
    cipher_suite::TLS13_AES_256_GCM_SHA384,
    cipher_suite::TLS13_AES_128_GCM_SHA256,
    cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// The TLS 1.3 suites of [`CNSA2_PROVIDER`] and [`CNSA_PROVIDER`]:
/// AES-256-GCM with SHA-384, the one suite CNSA allows, and then
/// AES-128-GCM with SHA-256, which it does not.
///
/// The second is there for QUIC. RFC 9001 section 5.2 protects a
/// connection's first packets with AES-128-GCM and SHA-256 under
/// keys derived from a public salt and the connection ID on the
/// wire, so they keep nothing secret, and rustls takes those
/// algorithms from this suite: a provider that does not list it is
/// refused QUIC. rustls has no way to list a suite for that alone,
/// so it is also offered and accepted for traffic: see
/// [CNSA only](crate#cnsa-only).
pub static CNSA_TLS13_CIPHER_SUITES: &[&Tls13CipherSuite] = &[
    cipher_suite::TLS13_AES_256_GCM_SHA384,
    cipher_suite::TLS13_AES_128_GCM_SHA256,
];

/// Every TLS 1.3 suite here with a full-length tag: the defaults,
/// then AES-128-CCM. The CCM_8 suite is left out, so that a program
/// taking this whole list does not accept an 8-byte tag unawares;
/// it is in [`cipher_suite`] for a program that names it.
pub static ALL_TLS13_CIPHER_SUITES: &[&Tls13CipherSuite] = &[
    cipher_suite::TLS13_AES_256_GCM_SHA384,
    cipher_suite::TLS13_AES_128_GCM_SHA256,
    cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    cipher_suite::TLS13_AES_128_CCM_SHA256,
];

/// The TLS 1.2 suites a provider uses unless told otherwise, in
/// preference order: ECDHE only, AEADs only. AES-256-GCM with
/// SHA-384 comes first, CNSA 1.0's (RFC 9151 section 6); then
/// AES-128-GCM; then ChaCha20-Poly1305; ECDSA before RSA in each.
pub static DEFAULT_TLS12_CIPHER_SUITES: &[&Tls12CipherSuite] = &[
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// Every TLS 1.2 suite here with a full-length tag: the defaults,
/// then ECDHE-ECDSA with AES-256-CCM and AES-128-CCM. The CCM_8
/// suites are left out, as from [`ALL_TLS13_CIPHER_SUITES`].
pub static ALL_TLS12_CIPHER_SUITES: &[&Tls12CipherSuite] = &[
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_CCM,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
];

/// The cipher suites, one by one, the CCM_8 suites included.
pub mod cipher_suite {
    pub use crate::tls12::{
        TLS_ECDHE_ECDSA_WITH_AES_128_CCM, TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_256_CCM, TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8,
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    pub use crate::tls13::{
        TLS13_AES_128_CCM_8_SHA256, TLS13_AES_128_CCM_SHA256,
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
    };
}

/// The key exchange groups, one by one.
pub mod kx_group {
    pub use crate::kx::{
        MLKEM768, MLKEM1024, SECP256R1, SECP256R1MLKEM768, SECP384R1,
        SECP384R1MLKEM1024, SECP521R1, X25519, X25519MLKEM768,
    };
}

/// The key exchange groups offered by default, in preference order.
///
/// ML-KEM-1024 comes first, the one group CNSA 2.0 allows
/// (draft-becker-cnsa2-tls-profile section 7.2), and a client sends
/// its share. It sends a second, for the first classical group,
/// which is CNSA 1.0's P-384: that is rustls's choice of key shares,
/// which a program changes with `ClientConfig::kx_selector`.
///
/// The hybrids follow, the stronger first, ahead of every classical
/// group: traffic recorded today can be decrypted once a quantum
/// computer exists, so no classical group outranks a post-quantum
/// one, not even CNSA 1.0's P-384. The classical groups come last:
/// P-384, then P-521 and P-256, which NIST approves, then X25519,
/// which it does not. That tail is all of TLS 1.2's order, where no
/// post-quantum group exists.
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::MLKEM1024,
    kx_group::SECP384R1MLKEM1024,
    kx_group::X25519MLKEM768,
    kx_group::SECP384R1,
    kx_group::SECP521R1,
    kx_group::SECP256R1,
    kx_group::X25519,
];

/// Every key exchange group here, in the order of the defaults:
/// those, with SECP256R1MLKEM768 and ML-KEM-768 alone after the
/// other post-quantum groups.
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::MLKEM1024,
    kx_group::SECP384R1MLKEM1024,
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::MLKEM768,
    kx_group::SECP384R1,
    kx_group::SECP521R1,
    kx_group::SECP256R1,
    kx_group::X25519,
];

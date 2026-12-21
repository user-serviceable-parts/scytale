//! The TLS 1.3 cipher suites and their record protection
//! (RFC 8446 section 5.2).

use alloc::boxed::Box;
use alloc::vec::Vec;

use rustls::ConnectionTrafficSecrets;
use rustls::Error;
use rustls::crypto::CipherSuite;
use rustls::crypto::CipherSuiteCommon;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaque, Iv, Nonce, OutboundPlain, Record, RecordDecrypter,
    RecordEncrypter, Tls13AeadAlgorithm, UnsupportedOperationError,
    make_tls13_aad,
};
use rustls::enums::ContentType;
use rustls::server::{CipherSuiteSelector, PreferServerOrder};
use rustls::version::TLS13_VERSION;
use rustls::{Tls12CipherSuite, Tls13CipherSuite};

use crate::aead::{Algorithm, SealingKey};
use crate::{hash, hkdf, quic, record};

/// TLS13_AES_128_GCM_SHA256.
pub static TLS13_AES_128_GCM_SHA256: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &hash::SHA256,
        // RFC 8446 section 5.5, for AES-GCM.
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: &hkdf::HKDF_SHA256,
    aead_alg: &Aead(Algorithm::Aes128Gcm),
    quic: Some(&quic::AES_128_GCM),
};

/// TLS13_AES_256_GCM_SHA384.
pub static TLS13_AES_256_GCM_SHA384: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &hash::SHA384,
        confidentiality_limit: 1 << 24,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: &hkdf::HKDF_SHA384,
    aead_alg: &Aead(Algorithm::Aes256Gcm),
    quic: Some(&quic::AES_256_GCM),
};

/// TLS13_CHACHA20_POLY1305_SHA256.
pub static TLS13_CHACHA20_POLY1305_SHA256: &Tls13CipherSuite =
    &Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &hash::SHA256,
            // No limit of its own short of the sequence numbers.
            confidentiality_limit: u64::MAX,
        },
        protocol_version: TLS13_VERSION,
        hkdf_provider: &hkdf::HKDF_SHA256,
        aead_alg: &Aead(Algorithm::ChaCha20Poly1305),
        quic: Some(&quic::CHACHA20_POLY1305),
    };

/// TLS13_AES_128_CCM_SHA256.
///
/// In [`ALL_TLS13_CIPHER_SUITES`](crate::ALL_TLS13_CIPHER_SUITES) but
/// not the defaults: nothing on the open web negotiates it; it is
/// for the constrained-device profiles that ask for AES-CCM.
pub static TLS13_AES_128_CCM_SHA256: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_CCM_SHA256,
        hash_provider: &hash::SHA256,
        // CCM runs AES twice per block, so the bound that gives
        // AES-GCM 2^24 full records gives CCM 2^23.
        confidentiality_limit: 1 << 23,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: &hkdf::HKDF_SHA256,
    aead_alg: &Aead(Algorithm::Aes128Ccm),
    quic: Some(&quic::AES_128_CCM),
};

/// TLS13_AES_128_CCM_8_SHA256: AES-128-CCM with an 8-byte tag.
///
/// A forgery succeeds with probability 2^-64 a try rather than
/// 2^-128. That is the trade constrained-device profiles make for
/// eight bytes a record; TLS ends the connection at the first
/// failure, so tries do not accumulate under one key. RFC 9001
/// forbids it in QUIC, so it has no QUIC protection.
///
/// Neither in the defaults nor in
/// [`ALL_TLS13_CIPHER_SUITES`](crate::ALL_TLS13_CIPHER_SUITES): a
/// provider offers or accepts it only where a program names it.
pub static TLS13_AES_128_CCM_8_SHA256: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_CCM_8_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: 1 << 23,
    },
    protocol_version: TLS13_VERSION,
    hkdf_provider: &hkdf::HKDF_SHA256,
    aead_alg: &Aead(Algorithm::Aes128Ccm8),
    quic: None,
};

/// A server's choice of cipher suite: the server's order, as
/// rustls's `PreferServerOrder`, and never TLS13_AES_128_GCM_SHA256.
///
/// [`CNSA2_PROVIDER`](crate::CNSA2_PROVIDER) and
/// [`CNSA_PROVIDER`](crate::CNSA_PROVIDER) list that suite because
/// rustls will not run QUIC without it, and a server that lists a
/// suite may be asked for it. With this selector it answers a client
/// that offers nothing else with a `handshake_failure` alert. QUIC is
/// unaffected: its first packets are not protected with the suite
/// that is negotiated.
///
/// ```
/// # fn configure(mut config: rustls::ServerConfig) -> rustls::ServerConfig {
/// config.cipher_suite_selector =
///     &rustls_scytale::ServerOrderWithoutTls13Aes128Gcm;
/// # config
/// # }
/// ```
///
/// TLS 1.2 suites are chosen in the server's order, none left out.
#[derive(Clone, Copy, Debug, Default)]
pub struct ServerOrderWithoutTls13Aes128Gcm;

impl CipherSuiteSelector for ServerOrderWithoutTls13Aes128Gcm {
    fn select_tls12_cipher_suite(
        &self,
        client: &mut dyn Iterator<Item = &'static Tls12CipherSuite>,
        server: &[&'static Tls12CipherSuite],
    ) -> Option<&'static Tls12CipherSuite> {
        PreferServerOrder.select_tls12_cipher_suite(client, server)
    }

    fn select_tls13_cipher_suite(
        &self,
        client: &mut dyn Iterator<Item = &'static Tls13CipherSuite>,
        server: &[&'static Tls13CipherSuite],
    ) -> Option<&'static Tls13CipherSuite> {
        let mut allowed = client.filter(|suite| {
            suite.common.suite != CipherSuite::TLS13_AES_128_GCM_SHA256
        });
        PreferServerOrder.select_tls13_cipher_suite(&mut allowed, server)
    }
}

struct Aead(Algorithm);

impl Tls13AeadAlgorithm for Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
        Box::new(Protection::new(self.0, key, iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
        Box::new(Protection::new(self.0, key, iv))
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(match self.0 {
            Algorithm::Aes128Gcm => {
                ConnectionTrafficSecrets::Aes128Gcm { key, iv }
            }
            Algorithm::Aes256Gcm => {
                ConnectionTrafficSecrets::Aes256Gcm { key, iv }
            }
            Algorithm::ChaCha20Poly1305 => {
                ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }
            }
            // rustls has no form for CCM keys to be handed on in.
            Algorithm::Aes128Ccm
            | Algorithm::Aes256Ccm
            | Algorithm::Aes128Ccm8
            | Algorithm::Aes256Ccm8 => {
                return Err(UnsupportedOperationError);
            }
        })
    }
}

/// One direction's record protection: the keyed AEAD and the IV
/// each record's nonce is the sequence number XORed into.
struct Protection {
    key: Option<SealingKey>,
    iv: Iv,
    tag_len: usize,
}

impl Protection {
    fn new(algorithm: Algorithm, key: AeadKey, iv: Iv) -> Self {
        Protection {
            key: algorithm.key(key.as_ref()),
            iv,
            tag_len: algorithm.tag_len(),
        }
    }
}

impl RecordEncrypter for Protection {
    fn encrypt(
        &mut self,
        msg: Record<OutboundPlain<'_>>,
        seq: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let key = self.key.as_ref().ok_or(Error::EncryptError)?;
        let total = self.encrypted_payload_len(msg.payload.len());
        // Every protected record claims to be application data (RFC
        // 8446 section 5.1), and the header it goes out under is the
        // AAD.
        let typ = ContentType::ApplicationData;
        let nonce = Nonce::new(&self.iv, seq).to_array()?;
        let aad = make_tls13_aad(typ, msg.version.encode(), total);
        let start = record::start(out, typ, msg.version, total)?;
        // TLSInnerPlaintext: the content, then its real type, with no
        // padding; then the tag.
        msg.payload.copy_to_vec(out);
        out.extend_from_slice(&msg.typ.to_array());
        match key.seal(&nonce, &aad, &mut out[start..]) {
            Ok(tag) => {
                out.extend_from_slice(tag.as_ref());
                Ok(())
            }
            Err(_) => Err(record::abandon(out, start)),
        }
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + self.tag_len
    }
}

impl RecordDecrypter for Protection {
    fn decrypt<'a>(
        &mut self,
        mut msg: Record<InboundOpaque<'a>>,
        seq: u64,
    ) -> Result<Record<&'a [u8]>, Error> {
        // Exactly `DecryptError` for every failure of the AEAD: that
        // is what rustls looks for when it trial-decrypts rejected
        // early data.
        let key = self.key.as_ref().ok_or(Error::DecryptError)?;
        let payload = &mut msg.payload;
        let nonce = Nonce::new(&self.iv, seq).to_array()?;
        // The header as it arrived, so a record whose header was
        // altered fails to authenticate.
        let aad = make_tls13_aad(msg.typ, msg.version.version(), payload.len());
        let len = key
            .open(&nonce, &aad, payload)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(len);
        // Strips the padding, reads the real type, and checks the
        // record's size.
        msg.into_tls13_unpadded_record()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The selector follows the server's order, whatever the
    /// client's, and never takes AES-128-GCM-SHA256: not when the
    /// server lists it first, and not when the client offers nothing
    /// else.
    #[test]
    fn selector_never_takes_aes_128_gcm() {
        fn select(
            client: &[&'static Tls13CipherSuite],
            server: &[&'static Tls13CipherSuite],
        ) -> Option<CipherSuite> {
            ServerOrderWithoutTls13Aes128Gcm
                .select_tls13_cipher_suite(&mut client.iter().copied(), server)
                .map(|suite| suite.common.suite)
        }
        let (aes128, aes256, chacha) = (
            TLS13_AES_128_GCM_SHA256,
            TLS13_AES_256_GCM_SHA384,
            TLS13_CHACHA20_POLY1305_SHA256,
        );
        let server = [aes256, aes128, chacha];
        assert_eq!(
            select(&[aes128, chacha, aes256], &server),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        assert_eq!(
            select(&[aes128, chacha], &server),
            Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        );
        assert_eq!(select(&[aes128], &server), None);
        assert_eq!(select(&[], &server), None);
        assert_eq!(
            select(&[aes128, aes256], &[aes128, aes256]),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
    }

    /// TLS 1.2 is the server's order and nothing more: its
    /// AES-128-GCM suites are not this selector's business.
    #[test]
    fn selector_follows_server_order_in_tls12() {
        use crate::tls12::{
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 as AES128,
            TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 as AES256,
        };
        fn select(
            client: &[&'static Tls12CipherSuite],
            server: &[&'static Tls12CipherSuite],
        ) -> Option<CipherSuite> {
            ServerOrderWithoutTls13Aes128Gcm
                .select_tls12_cipher_suite(&mut client.iter().copied(), server)
                .map(|suite| suite.common.suite)
        }
        assert_eq!(
            select(&[AES128, AES256], &[AES256, AES128]),
            Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
        );
        assert_eq!(
            select(&[AES128], &[AES256, AES128]),
            Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
        );
    }
}

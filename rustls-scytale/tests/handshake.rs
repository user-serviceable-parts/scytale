//! Full handshakes with this provider on both ends: every cipher
//! suite, every key exchange group and every key type, with client
//! authentication and with resumption, over certificates and keys
//! that OpenSSL made (`tests/data/generate`).

use std::sync::Arc;

use rustls::crypto::kx::SupportedKxGroup;
use rustls::crypto::{CipherSuite, CryptoProvider, Identity};
use rustls::enums::ProtocolVersion;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer,
    PrivateSec1KeyDer, ServerName,
};
use rustls::server::{PreferServerOrder, WebPkiClientVerifier};
use rustls::{
    ClientConfig, ClientSide, Connection, HandshakeKind, RootCertStore,
    ServerConfig, ServerSide, SupportedCipherSuite, Tcp, VecInput,
};
use rustls_scytale as provider;

/// The key types, by their directory under `tests/data`.
const KEY_TYPES: [&str; 10] = [
    "ecdsa-p256",
    "ecdsa-p384",
    "ecdsa-p521",
    "ed25519",
    "rsa-2048",
    "rsa-3072",
    "rsa-4096",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
];

/// ML-DSA is defined for TLS 1.3 only (draft-ietf-tls-mldsa).
fn tls13_only(dir: &str) -> bool {
    dir.starts_with("ml-dsa")
}

fn read(dir: &str, file: &str) -> Vec<u8> {
    let path =
        format!("{}/tests/data/{dir}/{file}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn identity(dir: &str) -> Arc<Identity<'static>> {
    let end = CertificateDer::from(read(dir, "end.der"));
    Arc::new(Identity::from_cert_chain(vec![end]).unwrap())
}

fn roots(dir: &str) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(read(dir, "ca.der")))
        .unwrap();
    Arc::new(roots)
}

/// The key in each form OpenSSL wrote it in.
fn keys(dir: &str) -> Vec<PrivateKeyDer<'static>> {
    let mut keys = vec![PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(read(
        dir,
        "end.pkcs8.der",
    )))];
    if dir.starts_with("rsa") {
        keys.push(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(read(
            dir,
            "end.pkcs1.der",
        ))));
    }
    if dir.starts_with("ecdsa") {
        keys.push(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(read(
            dir,
            "end.sec1.der",
        ))));
    }
    keys
}

fn key(dir: &str) -> PrivateKeyDer<'static> {
    keys(dir).remove(0)
}

fn server_config(
    provider: &Arc<CryptoProvider>,
    dir: &str,
    client_auth: bool,
) -> ServerConfig {
    let builder = ServerConfig::builder(provider.clone());
    let builder = if client_auth {
        let verifier = WebPkiClientVerifier::builder(roots(dir), provider)
            .build()
            .unwrap();
        builder.with_client_cert_verifier(Arc::new(verifier))
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder.with_single_cert(identity(dir), key(dir)).unwrap();
    config.ticketer = Some(provider.ticketer_factory.ticketer().unwrap());
    config
}

fn client_config(
    provider: &Arc<CryptoProvider>,
    dir: &str,
    client_auth: bool,
) -> ClientConfig {
    let builder = ClientConfig::builder(provider.clone())
        .with_root_certificates(roots(dir));
    if client_auth {
        builder
            .with_client_auth_cert(identity(dir), key(dir))
            .unwrap()
    } else {
        builder.with_no_client_auth().unwrap()
    }
}

/// Moves everything one side has queued into the other's input.
fn transfer(from: &mut Vec<u8>, to: &mut VecInput) {
    let mut rest = &from[..];
    while !rest.is_empty() {
        to.read(&mut rest).unwrap();
    }
    from.clear();
}

/// One end: its connection, the input it reads from, what it has
/// queued to send, and the application data it has received.
struct End<Side: rustls::SideData> {
    conn: Connection<Side, Tcp>,
    input: VecInput,
    output: Vec<u8>,
    received: Vec<u8>,
}

impl<Side: rustls::SideData> End<Side> {
    fn new(conn: Connection<Side, Tcp>, output: Vec<u8>) -> Self {
        End {
            conn,
            input: VecInput::default(),
            output,
            received: Vec::new(),
        }
    }

    fn process(&mut self) -> Result<(), rustls::Error> {
        self.conn
            .read_tls(&mut self.input, &mut self.output)
            .handle_all(&mut self.received)?;
        Ok(())
    }

    fn write(&mut self, data: &[u8]) {
        self.conn.write(data.into(), &mut self.output).unwrap();
    }
}

/// A connected pair.
struct Pair {
    client: End<ClientSide>,
    server: End<ServerSide>,
}

impl Pair {
    /// A pair whose client has sent its hello and nothing more.
    fn start(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>) -> Self {
        let name = ServerName::try_from("localhost").unwrap();
        let mut hello = Vec::new();
        let client = client.connect(name).build(&mut hello).unwrap();
        Pair {
            client: End::new(client, hello),
            server: End::new(
                Connection::new(server.clone()).unwrap(),
                Vec::new(),
            ),
        }
    }

    /// A pair with the handshake done.
    fn connect(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>) -> Self {
        let mut pair = Pair::start(client, server);
        while pair.client.conn.is_handshaking()
            || pair.server.conn.is_handshaking()
        {
            pair.round().unwrap();
        }
        // The ticket, if any, follows the handshake.
        pair.round().unwrap();
        pair
    }

    fn round(&mut self) -> Result<(), rustls::Error> {
        transfer(&mut self.client.output, &mut self.server.input);
        self.server.process()?;
        transfer(&mut self.server.output, &mut self.client.input);
        self.client.process()
    }

    /// Application data each way, enough for several records.
    fn exchange(&mut self) {
        let message: Vec<u8> = (0..40_000u32).map(|i| i as u8).collect();
        self.client.write(&message);
        self.server.write(b"and back");
        self.round().unwrap();
        assert_eq!(self.server.received, message);
        assert_eq!(self.client.received, b"and back");
    }
}

fn with_suite(suite: SupportedCipherSuite) -> Arc<CryptoProvider> {
    let base = provider::DEFAULT_PROVIDER;
    Arc::new(match suite {
        SupportedCipherSuite::Tls13(s) => CryptoProvider {
            tls13_cipher_suites: vec![s].into(),
            tls12_cipher_suites: Vec::new().into(),
            ..base
        },
        SupportedCipherSuite::Tls12(s) => CryptoProvider {
            tls12_cipher_suites: vec![s].into(),
            tls13_cipher_suites: Vec::new().into(),
            ..base
        },
        _ => unreachable!("only TLS 1.2 and 1.3"),
    })
}

/// The CCM_8 suites, which no list holds: a program names them.
fn short_tag_suites() -> [SupportedCipherSuite; 3] {
    use provider::cipher_suite as cs;
    [
        SupportedCipherSuite::Tls13(cs::TLS13_AES_128_CCM_8_SHA256),
        SupportedCipherSuite::Tls12(cs::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8),
        SupportedCipherSuite::Tls12(cs::TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8),
    ]
}

/// Every suite the crate has: the `ALL_*` lists and the CCM_8 suites.
fn all_suites() -> Vec<SupportedCipherSuite> {
    let tls13 = provider::ALL_TLS13_CIPHER_SUITES
        .iter()
        .map(|s| SupportedCipherSuite::Tls13(s));
    let tls12 = provider::ALL_TLS12_CIPHER_SUITES
        .iter()
        .map(|s| SupportedCipherSuite::Tls12(s));
    tls13.chain(tls12).chain(short_tag_suites()).collect()
}

/// An 8-byte tag is never in a list a program might take whole, and
/// no CCM suite is a default: a program gets one only by naming it.
#[test]
fn short_tags_only_by_name() {
    let names = |suites: &mut dyn Iterator<Item = CipherSuite>| {
        suites.map(|s| format!("{s:?}")).collect::<Vec<_>>()
    };
    let all = names(
        &mut provider::ALL_TLS13_CIPHER_SUITES
            .iter()
            .map(|s| s.common.suite)
            .chain(
                provider::ALL_TLS12_CIPHER_SUITES
                    .iter()
                    .map(|s| s.common.suite),
            ),
    );
    let defaults = names(
        &mut provider::DEFAULT_TLS13_CIPHER_SUITES
            .iter()
            .map(|s| s.common.suite)
            .chain(
                provider::DEFAULT_TLS12_CIPHER_SUITES
                    .iter()
                    .map(|s| s.common.suite),
            ),
    );
    assert_eq!(all.iter().filter(|n| n.contains("CCM")).count(), 3);
    assert!(all.iter().all(|n| !n.contains("CCM_8")), "{all:?}");
    assert!(defaults.iter().all(|n| !n.contains("CCM")), "{defaults:?}");
    for suite in short_tag_suites() {
        assert!(format!("{:?}", suite.suite()).contains("CCM_8"));
    }
}

/// Whether a key type can sign for a suite: in TLS 1.2, ECDHE_RSA
/// suites take RSA keys and ECDHE_ECDSA suites the curves; TLS 1.3
/// suites take any.
fn fits(suite: SupportedCipherSuite, dir: &str) -> bool {
    match suite {
        SupportedCipherSuite::Tls12(s) => {
            let rsa_suite = format!("{:?}", s.common.suite).contains("_RSA_");
            !tls13_only(dir) && rsa_suite == dir.starts_with("rsa")
        }
        _ => true,
    }
}

/// Every suite with every key type it can use, data both ways,
/// and the suite and version the handshake says it chose.
#[test]
fn every_suite_with_every_key_type() {
    for suite in all_suites() {
        let provider = with_suite(suite);
        for dir in KEY_TYPES.iter().filter(|d| fits(suite, d)) {
            let server = Arc::new(server_config(&provider, dir, false));
            let client = Arc::new(client_config(&provider, dir, false));
            let mut pair = Pair::connect(&client, &server);
            assert_eq!(
                pair.client.conn.negotiated_cipher_suite(),
                Some(suite),
                "{dir}"
            );
            pair.exchange();
        }
    }
}

/// Every group, over TLS 1.3, and the classical ones over TLS 1.2,
/// where ML-KEM and the hybrids are not defined.
#[test]
fn every_key_exchange_group() {
    for group in provider::ALL_KX_GROUPS {
        for version in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
            if !group.name().usable_for_version(version) {
                continue;
            }
            let base = match version {
                ProtocolVersion::TLSv1_3 => provider::DEFAULT_TLS13_PROVIDER,
                _ => provider::DEFAULT_TLS12_PROVIDER,
            };
            let groups: Vec<&'static dyn SupportedKxGroup> = vec![*group];
            let provider = Arc::new(CryptoProvider {
                kx_groups: groups.into(),
                ..base
            });
            let server =
                Arc::new(server_config(&provider, "ecdsa-p256", false));
            let client =
                Arc::new(client_config(&provider, "ecdsa-p256", false));
            let mut pair = Pair::connect(&client, &server);
            assert_eq!(
                pair.client
                    .conn
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                Some(group.name())
            );
            assert_eq!(pair.client.conn.protocol_version(), Some(version));
            pair.exchange();
        }
    }
}

/// Where an algorithm stands in the order of the defaults: 0 for
/// CNSA 2.0, 1 for CNSA 1.0, 2 for the rest NIST approves, 3 for
/// what it does not. Every name is listed, so that an algorithm
/// added later must be placed before this compiles its verdict.
fn tier(name: &str) -> u8 {
    match name {
        "TLS13_AES_256_GCM_SHA384" | "MLKEM1024" | "ML_DSA_87" => 0,
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        | "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        | "secp384r1"
        | "ECDSA_NISTP384_SHA384"
        | "RSA_PSS_SHA384"
        | "RSA_PKCS1_SHA384" => 1,
        "TLS13_AES_128_GCM_SHA256"
        | "TLS13_AES_128_CCM_SHA256"
        | "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        | "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        | "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"
        | "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"
        | "secp384r1MLKEM1024"
        | "X25519MLKEM768"
        | "secp256r1MLKEM768"
        | "MLKEM768"
        | "secp521r1"
        | "secp256r1"
        | "ML_DSA_65"
        | "ML_DSA_44"
        | "ECDSA_NISTP521_SHA512"
        | "ECDSA_NISTP256_SHA256"
        | "ED25519"
        | "RSA_PSS_SHA512"
        | "RSA_PSS_SHA256"
        | "RSA_PKCS1_SHA512"
        | "RSA_PKCS1_SHA256" => 2,
        "TLS13_CHACHA20_POLY1305_SHA256"
        | "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        | "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        | "X25519" => 3,
        other => panic!("{other} has no place in the order"),
    }
}

/// No default list steps back up the order: CNSA 2.0, CNSA 1.0, what
/// else NIST approves, the rest. Among the groups a post-quantum one
/// outranks every classical one first, whatever their tiers; and the
/// `ALL_*` lists open with the defaults, in the same order.
#[test]
fn defaults_follow_the_order() {
    fn ascending<K: PartialOrd + std::fmt::Debug>(keys: &[K]) {
        assert!(keys.windows(2).all(|w| w[0] <= w[1]), "{keys:?}");
    }
    let names13 = |suites: &[&rustls::Tls13CipherSuite]| {
        suites
            .iter()
            .map(|s| format!("{:?}", s.common.suite))
            .collect::<Vec<_>>()
    };
    let names12 = |suites: &[&rustls::Tls12CipherSuite]| {
        suites
            .iter()
            .map(|s| format!("{:?}", s.common.suite))
            .collect::<Vec<_>>()
    };
    let groups = |groups: &[&dyn SupportedKxGroup]| {
        groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect::<Vec<_>>()
    };
    let tiers =
        |names: &[String]| names.iter().map(|n| tier(n)).collect::<Vec<_>>();

    let default13 = names13(provider::DEFAULT_TLS13_CIPHER_SUITES);
    let default12 = names12(provider::DEFAULT_TLS12_CIPHER_SUITES);
    let default_groups = groups(provider::DEFAULT_KX_GROUPS);
    ascending(&tiers(&default13));
    ascending(&tiers(&default12));
    assert_eq!(tier(&default13[0]), 0);
    assert_eq!(tier(&default12[0]), 1);

    let classical = |name: &String| !name.contains("MLKEM");
    let ranked = |names: &[String]| {
        names
            .iter()
            .map(|n| (classical(n), tier(n)))
            .collect::<Vec<_>>()
    };
    ascending(&ranked(&default_groups));
    assert_eq!(default_groups[0], "MLKEM1024");
    let all_groups = groups(provider::ALL_KX_GROUPS);
    ascending(&ranked(&all_groups));

    let schemes = provider::SUPPORTED_SIG_ALGS
        .supported_schemes()
        .iter()
        .map(|s| format!("{s:?}"))
        .collect::<Vec<_>>();
    ascending(&tiers(&schemes));
    assert_eq!(schemes[0], "ML_DSA_87");

    let all13 = names13(provider::ALL_TLS13_CIPHER_SUITES);
    let all12 = names12(provider::ALL_TLS12_CIPHER_SUITES);
    assert_eq!(all13[..default13.len()], default13);
    assert_eq!(all12[..default12.len()], default12);
    for group in &default_groups {
        assert!(all_groups.contains(group), "{group}");
    }
}

/// What a handshake settled on: group, suite, and whether it took
/// a `HelloRetryRequest`.
fn settled(pair: &Pair) -> (String, String, HandshakeKind) {
    let conn = &pair.client.conn;
    (
        format!("{:?}", conn.negotiated_key_exchange_group().unwrap().name()),
        format!("{:?}", conn.negotiated_cipher_suite().unwrap().suite()),
        conn.handshake_kind().unwrap(),
    )
}

/// Whether the handshake fails, on either side.
fn refused(client: ClientConfig, server: ServerConfig) -> bool {
    let mut pair = Pair::start(&Arc::new(client), &Arc::new(server));
    (0..4).any(|_| pair.round().is_err())
}

/// The default provider with these suites and groups in place of its
/// own.
fn limited(
    suites: &[SupportedCipherSuite],
    groups: &[&'static dyn SupportedKxGroup],
) -> Arc<CryptoProvider> {
    let mut tls13 = Vec::new();
    let mut tls12 = Vec::new();
    for suite in suites {
        match suite {
            SupportedCipherSuite::Tls13(s) => tls13.push(*s),
            SupportedCipherSuite::Tls12(s) => tls12.push(*s),
            _ => unreachable!("only TLS 1.2 and 1.3"),
        }
    }
    Arc::new(CryptoProvider {
        tls13_cipher_suites: tls13.into(),
        tls12_cipher_suites: tls12.into(),
        kx_groups: groups.to_vec().into(),
        ..provider::DEFAULT_PROVIDER
    })
}

fn tls13(suite: &'static rustls::Tls13CipherSuite) -> SupportedCipherSuite {
    SupportedCipherSuite::Tls13(suite)
}

fn tls12(suite: &'static rustls::Tls12CipherSuite) -> SupportedCipherSuite {
    SupportedCipherSuite::Tls12(suite)
}

/// The defaults agree on what CNSA 2.0 asks for, with no retry:
/// TLS 1.3, AES-256-GCM, ML-KEM-1024 and an ML-DSA-87 signature.
#[test]
fn defaults_negotiate_cnsa2() {
    let provider = Arc::new(provider::DEFAULT_PROVIDER);
    let server = Arc::new(server_config(&provider, "ml-dsa-87", false));
    let client = Arc::new(client_config(&provider, "ml-dsa-87", false));
    let mut pair = Pair::connect(&client, &server);
    assert_eq!(
        settled(&pair),
        (
            "MLKEM1024".into(),
            "TLS13_AES_256_GCM_SHA384".into(),
            HandshakeKind::Full
        )
    );
    assert_eq!(
        pair.client.conn.protocol_version(),
        Some(ProtocolVersion::TLSv1_3)
    );
    pair.exchange();
}

/// A default client still reaches servers with none of CNSA: at
/// once where the server has P-384, the group of the second share,
/// and after one retry where it has only another group. A server
/// with X25519MLKEM768 and no ML-KEM-1024 is one of those, and the
/// group it settles on is still that post-quantum one, though it has
/// P-384 too and holds a share for it.
#[test]
fn defaults_reach_servers_without_cnsa() {
    use HandshakeKind::{Full, FullWithHelloRetryRequest as Retried};
    use provider::cipher_suite as cs;
    use provider::kx_group as kx;
    let defaults = Arc::new(provider::DEFAULT_PROVIDER);
    let aes128 = tls13(cs::TLS13_AES_128_GCM_SHA256);
    let chacha = tls13(cs::TLS13_CHACHA20_POLY1305_SHA256);
    let cases: [(_, &[&'static dyn SupportedKxGroup], _, _); 8] = [
        (aes128, &[kx::X25519MLKEM768], "X25519MLKEM768", Retried),
        (
            aes128,
            &[kx::SECP384R1, kx::X25519MLKEM768],
            "X25519MLKEM768",
            Retried,
        ),
        (
            chacha,
            &[kx::SECP384R1MLKEM1024],
            "secp384r1MLKEM1024",
            Retried,
        ),
        (aes128, &[kx::SECP384R1], "secp384r1", Full),
        (aes128, &[kx::SECP521R1], "secp521r1", Retried),
        (chacha, &[kx::X25519], "X25519", Retried),
        // TLS 1.2 has no retry: the server picks from the list.
        (
            tls12(cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
            &[kx::SECP256R1],
            "secp256r1",
            Full,
        ),
        (
            tls12(cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256),
            &[kx::X25519],
            "X25519",
            Full,
        ),
    ];
    for (suite, groups, name, kind) in cases {
        let server = limited(&[suite], groups);
        let server = Arc::new(server_config(&server, "rsa-2048", false));
        // A client new to the server: one that has met it sends the
        // share it chose last time.
        let client = Arc::new(client_config(&defaults, "rsa-2048", false));
        let mut pair = Pair::connect(&client, &server);
        assert_eq!(
            settled(&pair),
            (name.into(), format!("{:?}", suite.suite()), kind)
        );
        pair.exchange();
    }
}

/// The fields of a `ClientHello` that say what is preferred.
struct Hello {
    suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    /// From the first flight of a client: one record, one message.
    fn parse(flight: &[u8]) -> Self {
        let u16_at = |b: &[u8], i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        assert_eq!(flight[0], 22, "a handshake record");
        let record = &flight[5..5 + u16_at(flight, 3) as usize];
        assert_eq!(record[0], 1, "a ClientHello");
        // Past the message header, the version and the random.
        let mut rest = &record[4 + 2 + 32..];
        rest = &rest[1 + rest[0] as usize..];
        let n = u16_at(rest, 0) as usize;
        let suites = rest[2..2 + n].chunks(2).map(|c| u16_at(c, 0)).collect();
        rest = &rest[2 + n..];
        rest = &rest[1 + rest[0] as usize..];
        let n = u16_at(rest, 0) as usize;
        let mut rest = &rest[2..2 + n];
        let mut extensions = Vec::new();
        while !rest.is_empty() {
            let n = u16_at(rest, 2) as usize;
            extensions.push((u16_at(rest, 0), rest[4..4 + n].to_vec()));
            rest = &rest[4 + n..];
        }
        Hello { suites, extensions }
    }

    fn extension(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, body)| &body[..])
    }

    /// A list of 16-bit values behind a 16-bit length.
    fn list(&self, kind: u16) -> Vec<u16> {
        let body = self.extension(kind).unwrap();
        body[2..]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    }

    /// The groups of the key shares, in order, with each share's
    /// length.
    fn key_shares(&self) -> Vec<(u16, usize)> {
        let body = self.extension(51).unwrap();
        let mut rest = &body[2..];
        let mut shares = Vec::new();
        while !rest.is_empty() {
            let n = u16::from_be_bytes([rest[2], rest[3]]) as usize;
            shares.push((u16::from_be_bytes([rest[0], rest[1]]), n));
            rest = &rest[4 + n..];
        }
        shares
    }
}

const SUPPORTED_GROUPS: u16 = 10;
const SIGNATURE_ALGORITHMS: u16 = 13;
const EARLY_DATA: u16 = 42;
const PSK_KEY_EXCHANGE_MODES: u16 = 45;
const TLS13_AES_256_GCM_SHA384: u16 = 0x1302;
const MLKEM1024: u16 = 0x0202;
const TLS13_AES_128_GCM_SHA256: u16 = 0x1301;
const SECP384R1: u16 = 0x0018;
const ML_DSA_87: u16 = 0x0906;

fn hello(provider: CryptoProvider) -> Hello {
    let provider = Arc::new(provider);
    let client = Arc::new(client_config(&provider, "ml-dsa-87", false));
    let server = Arc::new(server_config(&provider, "ml-dsa-87", false));
    Hello::parse(&Pair::start(&client, &server).client.output)
}

/// What draft-becker-cnsa2-tls-profile asks of a `ClientHello`, read
/// off the wire: AES-256-GCM-SHA384 the first suite (section 7.1),
/// ML-KEM-1024 the first group and the first key share (7.2),
/// ML-DSA-87 the first signature scheme (8.1), no early data (12),
/// and resumption with a fresh key exchange only (10).
#[test]
fn client_hello_puts_cnsa2_first() {
    for provider in [
        provider::DEFAULT_PROVIDER,
        provider::CNSA_PROVIDER,
        provider::CNSA2_PROVIDER,
    ] {
        let hello = hello(provider);
        assert_eq!(hello.suites[0], TLS13_AES_256_GCM_SHA384);
        assert_eq!(hello.list(SUPPORTED_GROUPS)[0], MLKEM1024);
        assert_eq!(hello.key_shares()[0], (MLKEM1024, 1568));
        assert_eq!(hello.list(SIGNATURE_ALGORITHMS)[0], ML_DSA_87);
        assert!(hello.extension(EARLY_DATA).is_none());
        // One mode, psk_dhe_ke.
        assert_eq!(hello.extension(PSK_KEY_EXCHANGE_MODES), Some(&[1, 1][..]));
    }
}

/// A client's key shares are ML-KEM-1024's and P-384's, CNSA 2.0's
/// group and CNSA 1.0's: the first post-quantum group and the first
/// classical one, which is what rustls sends. A client held to CNSA
/// 2.0 has no classical group, and sends the one.
#[test]
fn key_shares_are_ml_kem_1024_and_p384() {
    for provider in [provider::DEFAULT_PROVIDER, provider::CNSA_PROVIDER] {
        assert_eq!(
            hello(provider).key_shares(),
            [(MLKEM1024, 1568), (SECP384R1, 97)]
        );
    }
    assert_eq!(
        hello(provider::CNSA2_PROVIDER).key_shares(),
        [(MLKEM1024, 1568)]
    );
}

/// rustls takes the protection of QUIC's first packets from
/// AES-128-GCM-SHA256 and refuses QUIC to a provider without it.
/// Every provider here lists it, the two held to CNSA included, and
/// passes that check as a client and as a server.
#[test]
fn every_provider_passes_the_quic_check() {
    for provider in [
        provider::DEFAULT_PROVIDER,
        provider::DEFAULT_TLS13_PROVIDER,
        provider::CNSA_PROVIDER,
        provider::CNSA2_PROVIDER,
    ] {
        let provider = Arc::new(provider);
        let client = client_config(&provider, "ml-dsa-87", false);
        let server = server_config(&provider, "ml-dsa-87", false);
        for suite in [client.check_quic(), server.check_quic()] {
            assert_eq!(
                suite.unwrap().inner.common.suite,
                CipherSuite::TLS13_AES_128_GCM_SHA256
            );
        }
    }
}

/// Listing AES-128-GCM does not change what the providers held to
/// CNSA agree on between themselves: AES-256-GCM, whichever is the
/// client, with rustls's own choice of suite and with this crate's.
#[test]
fn cnsa_providers_negotiate_aes_256_gcm() {
    let strict = [provider::CNSA_PROVIDER, provider::CNSA2_PROVIDER];
    for client in &strict {
        for server in &strict {
            for with_selector in [false, true] {
                let client = Arc::new(client.clone());
                let mut server = server_config(
                    &Arc::new(server.clone()),
                    "ml-dsa-87",
                    false,
                );
                if with_selector {
                    server.cipher_suite_selector =
                        &provider::ServerOrderWithoutTls13Aes128Gcm;
                }
                let mut pair = Pair::connect(
                    &Arc::new(client_config(&client, "ml-dsa-87", false)),
                    &Arc::new(server),
                );
                assert_eq!(
                    settled(&pair),
                    (
                        "MLKEM1024".into(),
                        "TLS13_AES_256_GCM_SHA384".into(),
                        HandshakeKind::Full
                    )
                );
                pair.exchange();
            }
        }
    }
}

/// The error that ends a handshake, from whichever side found it.
fn failure(client: ClientConfig, server: ServerConfig) -> rustls::Error {
    let mut pair = Pair::start(&Arc::new(client), &Arc::new(server));
    (0..4)
        .find_map(|_| pair.round().err())
        .expect("the handshake did not fail")
}

/// What listing AES-128-GCM costs a server held to CNSA, and what
/// the crate's selector gives back.
///
/// Left with rustls's choice of suite, which follows the client's
/// order, the server agrees to AES-128-GCM with a client that offers
/// nothing else, and with one that lists it before AES-256-GCM.
/// With `ServerOrderWithoutTls13Aes128Gcm` it refuses the first and
/// takes AES-256-GCM with the second.
#[test]
fn cnsa_server_and_aes_128_gcm() {
    use provider::cipher_suite as cs;
    use provider::kx_group as kx;
    use rustls::error::PeerIncompatible;
    let aes128 = tls13(cs::TLS13_AES_128_GCM_SHA256);
    let aes256 = tls13(cs::TLS13_AES_256_GCM_SHA384);
    let only_128 = limited(&[aes128], &[kx::MLKEM1024]);
    let prefers_128 = limited(&[aes128, aes256], &[kx::MLKEM1024]);
    for strict in [provider::CNSA_PROVIDER, provider::CNSA2_PROVIDER] {
        let strict = Arc::new(strict);
        let server = |with_selector| {
            let mut server = server_config(&strict, "ml-dsa-87", false);
            if with_selector {
                server.cipher_suite_selector =
                    &provider::ServerOrderWithoutTls13Aes128Gcm;
            }
            server
        };
        let client = |provider| client_config(provider, "ml-dsa-87", false);

        // rustls's choice: the client's first.
        for other in [&only_128, &prefers_128] {
            let pair = Pair::connect(
                &Arc::new(client(other)),
                &Arc::new(server(false)),
            );
            assert_eq!(settled(&pair).1, "TLS13_AES_128_GCM_SHA256");
        }

        // The selector's.
        assert_eq!(
            failure(client(&only_128), server(true)),
            PeerIncompatible::NoCipherSuitesInCommon.into()
        );
        let mut pair = Pair::connect(
            &Arc::new(client(&prefers_128)),
            &Arc::new(server(true)),
        );
        assert_eq!(settled(&pair).1, "TLS13_AES_256_GCM_SHA384");
        pair.exchange();
    }
}

/// What listing AES-128-GCM costs a client held to CNSA: it offers
/// the suite, last, and rustls gives a client no say once a server
/// has chosen among what was offered. A server that has only
/// AES-128-GCM, or has both and prefers it, gets it, and the
/// handshake succeeds; the client learns of it from
/// `negotiated_cipher_suite()`.
#[test]
fn cnsa_client_and_aes_128_gcm() {
    use provider::cipher_suite as cs;
    use provider::kx_group as kx;
    let aes128 = tls13(cs::TLS13_AES_128_GCM_SHA256);
    let aes256 = tls13(cs::TLS13_AES_256_GCM_SHA384);
    let only_128 = limited(&[aes128], &[kx::MLKEM1024]);
    let prefers_128 = limited(&[aes128, aes256], &[kx::MLKEM1024]);
    for strict in [provider::CNSA_PROVIDER, provider::CNSA2_PROVIDER] {
        let strict = Arc::new(strict);
        let client = || Arc::new(client_config(&strict, "ml-dsa-87", false));

        let server = server_config(&only_128, "ml-dsa-87", false);
        let mut pair = Pair::connect(&client(), &Arc::new(server));
        assert_eq!(pair.client.conn.negotiated_cipher_suite(), Some(aes128));
        pair.exchange();

        // A server with both follows the client's order unless told
        // to follow its own.
        let server = server_config(&prefers_128, "ml-dsa-87", false);
        let pair = Pair::connect(&client(), &Arc::new(server));
        assert_eq!(pair.client.conn.negotiated_cipher_suite(), Some(aes256));
        let mut server = server_config(&prefers_128, "ml-dsa-87", false);
        server.cipher_suite_selector = &PreferServerOrder;
        let pair = Pair::connect(&client(), &Arc::new(server));
        assert_eq!(pair.client.conn.negotiated_cipher_suite(), Some(aes128));
    }
}

/// The strict providers offer what their profiles name and, last
/// among the TLS 1.3 suites, the AES-128-GCM that QUIC needs; nothing
/// else.
#[test]
fn cnsa_providers_offer_cnsa_and_the_quic_suite() {
    const ECDSA_SECP384R1_SHA384: u16 = 0x0503;
    const RSA_PSS_RSAE_SHA384: u16 = 0x0805;
    const RSA_PKCS1_SHA384: u16 = 0x0501;
    const ECDHE_ECDSA_AES_256_GCM_SHA384: u16 = 0xc02c;
    const ECDHE_RSA_AES_256_GCM_SHA384: u16 = 0xc030;
    // rustls adds the renegotiation signal to a TLS 1.2 offer.
    const EMPTY_RENEGOTIATION_INFO_SCSV: u16 = 0x00ff;

    let hello2 = hello(provider::CNSA2_PROVIDER);
    assert_eq!(
        hello2.suites,
        [TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256]
    );
    assert_eq!(hello2.list(SUPPORTED_GROUPS), [MLKEM1024]);
    assert_eq!(hello2.list(SIGNATURE_ALGORITHMS), [ML_DSA_87]);

    let hello1 = hello(provider::CNSA_PROVIDER);
    assert_eq!(
        hello1.suites,
        [
            TLS13_AES_256_GCM_SHA384,
            TLS13_AES_128_GCM_SHA256,
            ECDHE_ECDSA_AES_256_GCM_SHA384,
            ECDHE_RSA_AES_256_GCM_SHA384,
            EMPTY_RENEGOTIATION_INFO_SCSV,
        ]
    );
    assert_eq!(hello1.list(SUPPORTED_GROUPS), [MLKEM1024, SECP384R1]);
    assert_eq!(
        hello1.list(SIGNATURE_ALGORITHMS),
        [
            ML_DSA_87,
            ECDSA_SECP384R1_SHA384,
            RSA_PSS_RSAE_SHA384,
            RSA_PKCS1_SHA384,
        ]
    );
}

/// The provider held to CNSA 2.0 connects to itself, resumes, and
/// refuses every peer that lacks one part of the profile, as client
/// and as server, but a peer whose suite is AES-128-GCM: that one is
/// `cnsa_server_and_aes_128_gcm`'s and `cnsa_client_and_aes_128_gcm`'s.
#[test]
fn cnsa2_only() {
    use provider::cipher_suite as cs;
    use provider::kx_group as kx;
    let strict = Arc::new(provider::CNSA2_PROVIDER);
    let server = Arc::new(server_config(&strict, "ml-dsa-87", false));
    let client = Arc::new(client_config(&strict, "ml-dsa-87", false));
    let mut pair = Pair::connect(&client, &server);
    assert_eq!(
        settled(&pair),
        (
            "MLKEM1024".into(),
            "TLS13_AES_256_GCM_SHA384".into(),
            HandshakeKind::Full
        )
    );
    pair.exchange();
    let second = Pair::connect(&client, &server);
    assert_eq!(
        second.client.conn.handshake_kind(),
        Some(HandshakeKind::Resumed)
    );

    // A peer with every part but one: the suite, the group, the
    // version.
    let aes256 = tls13(cs::TLS13_AES_256_GCM_SHA384);
    let lacking = [
        limited(
            &[tls13(cs::TLS13_CHACHA20_POLY1305_SHA256)],
            &[kx::MLKEM1024],
        ),
        limited(&[aes256], &[kx::X25519MLKEM768]),
        limited(&[aes256], &[kx::SECP384R1MLKEM1024]),
        limited(&[aes256], &[kx::SECP384R1]),
        limited(
            &[tls12(cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)],
            &[kx::SECP384R1],
        ),
    ];
    for other in &lacking {
        assert!(refused(
            client_config(&strict, "ml-dsa-87", false),
            server_config(other, "ml-dsa-87", false)
        ));
        assert!(refused(
            client_config(other, "ml-dsa-87", false),
            server_config(&strict, "ml-dsa-87", false)
        ));
    }

    // A server whose certificate is anything but ML-DSA-87, and a
    // client that authenticates with one.
    let any = Arc::new(provider::DEFAULT_PROVIDER);
    for dir in KEY_TYPES.iter().filter(|d| **d != "ml-dsa-87") {
        assert!(
            refused(
                client_config(&strict, dir, false),
                server_config(&any, dir, false)
            ),
            "{dir}"
        );
        let verifier = WebPkiClientVerifier::builder(roots(dir), &strict)
            .build()
            .unwrap();
        let server = ServerConfig::builder(strict.clone())
            .with_client_cert_verifier(Arc::new(verifier))
            .with_single_cert(identity("ml-dsa-87"), key("ml-dsa-87"))
            .unwrap();
        let client = ClientConfig::builder(any.clone())
            .with_root_certificates(roots("ml-dsa-87"))
            .with_client_auth_cert(identity(dir), key(dir))
            .unwrap();
        assert!(refused(client, server), "client {dir}");
        // Nor will it load such a key for itself.
        assert!(
            ServerConfig::builder(strict.clone())
                .with_no_client_auth()
                .with_single_cert(identity(dir), key(dir))
                .is_err(),
            "{dir}"
        );
    }
}

/// The provider held to CNSA 2.0 and 1.0 connects with each key
/// either profile allows, over TLS 1.3 and, for CNSA 1.0's keys,
/// TLS 1.2; and refuses what neither allows, AES-128-GCM in TLS 1.3
/// apart.
#[test]
fn cnsa_only() {
    use provider::cipher_suite as cs;
    use provider::kx_group as kx;
    let strict = Arc::new(provider::CNSA_PROVIDER);
    let tls12_only = Arc::new(CryptoProvider {
        tls13_cipher_suites: Vec::new().into(),
        ..provider::CNSA_PROVIDER
    });
    for dir in ["ml-dsa-87", "ecdsa-p384", "rsa-3072"] {
        let server = Arc::new(server_config(&strict, dir, true));
        let client = Arc::new(client_config(&strict, dir, true));
        let mut pair = Pair::connect(&client, &server);
        assert_eq!(
            settled(&pair),
            (
                "MLKEM1024".into(),
                "TLS13_AES_256_GCM_SHA384".into(),
                HandshakeKind::Full
            ),
            "{dir}"
        );
        pair.exchange();
        if tls13_only(dir) {
            continue;
        }
        let server = Arc::new(server_config(&tls12_only, dir, true));
        let client = Arc::new(client_config(&tls12_only, dir, true));
        let mut pair = Pair::connect(&client, &server);
        let (group, suite, _) = settled(&pair);
        assert_eq!(group, "secp384r1", "{dir}");
        assert!(suite.ends_with("_WITH_AES_256_GCM_SHA384"), "{suite}");
        pair.exchange();
    }

    // A CNSA 1.0 peer, with no ML-KEM, is reached over P-384.
    let v1 = limited(&[tls13(cs::TLS13_AES_256_GCM_SHA384)], &[kx::SECP384R1]);
    let pair = Pair::connect(
        &Arc::new(client_config(&strict, "ecdsa-p384", false)),
        &Arc::new(server_config(&v1, "ecdsa-p384", false)),
    );
    assert_eq!(settled(&pair).0, "secp384r1");

    // Certificates neither profile allows. The 4096-bit chain is
    // signed with SHA-512, which CNSA 1.0 does not take.
    let any = Arc::new(provider::DEFAULT_PROVIDER);
    for dir in [
        "ecdsa-p256",
        "ecdsa-p521",
        "ed25519",
        "rsa-2048",
        "rsa-4096",
        "ml-dsa-44",
        "ml-dsa-65",
    ] {
        assert!(
            refused(
                client_config(&strict, dir, false),
                server_config(&any, dir, false)
            ),
            "{dir}"
        );
    }
    // Suites and groups neither allows.
    let aes256 = tls13(cs::TLS13_AES_256_GCM_SHA384);
    for other in [
        limited(
            &[tls13(cs::TLS13_CHACHA20_POLY1305_SHA256)],
            &[kx::SECP384R1],
        ),
        limited(&[aes256], &[kx::X25519MLKEM768]),
        limited(&[aes256], &[kx::SECP384R1MLKEM1024]),
        limited(&[aes256], &[kx::SECP521R1]),
        limited(&[aes256], &[kx::SECP256R1]),
        limited(&[aes256], &[kx::X25519]),
        limited(
            &[tls12(cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)],
            &[kx::SECP384R1],
        ),
        limited(
            &[tls12(cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)],
            &[kx::SECP256R1],
        ),
    ] {
        assert!(refused(
            client_config(&strict, "ecdsa-p384", false),
            server_config(&other, "ecdsa-p384", false)
        ));
        assert!(refused(
            client_config(&other, "ecdsa-p384", false),
            server_config(&strict, "ecdsa-p384", false)
        ));
    }
}

/// A server follows the client's order unless told to follow its
/// own. Told to, it chooses CNSA's suite and group though the client
/// lists them last, as both profiles require of a CNSA server.
#[test]
fn server_order_prefers_cnsa() {
    use provider::cipher_suite as cs;
    use provider::kx_group as kx;
    let backwards = limited(
        &[
            tls13(cs::TLS13_CHACHA20_POLY1305_SHA256),
            tls13(cs::TLS13_AES_128_GCM_SHA256),
            tls13(cs::TLS13_AES_256_GCM_SHA384),
        ],
        &[kx::X25519, kx::SECP384R1, kx::MLKEM1024],
    );
    let client = || Arc::new(client_config(&backwards, "ecdsa-p384", false));
    let defaults = Arc::new(provider::DEFAULT_PROVIDER);

    let server = server_config(&defaults, "ecdsa-p384", false);
    let pair = Pair::connect(&client(), &Arc::new(server));
    assert_eq!(
        settled(&pair),
        (
            "X25519".into(),
            "TLS13_CHACHA20_POLY1305_SHA256".into(),
            HandshakeKind::Full
        )
    );

    let mut server = server_config(&defaults, "ecdsa-p384", false);
    server.kx_selector = &PreferServerOrder;
    server.cipher_suite_selector = &PreferServerOrder;
    let mut pair = Pair::connect(&client(), &Arc::new(server));
    // No retry: this client's shares are for its first classical
    // group and its first post-quantum one, which is ML-KEM-1024.
    assert_eq!(
        settled(&pair),
        (
            "MLKEM1024".into(),
            "TLS13_AES_256_GCM_SHA384".into(),
            HandshakeKind::Full
        )
    );
    pair.exchange();
}

/// Each key form loads, and the client authenticates with each key
/// type, over both versions.
#[test]
fn client_authentication_with_every_key_form() {
    for base in [
        provider::DEFAULT_TLS13_PROVIDER,
        provider::DEFAULT_TLS12_PROVIDER,
    ] {
        let tls12 = base.tls13_cipher_suites.is_empty();
        let provider = Arc::new(base);
        for dir in KEY_TYPES {
            if tls12 && tls13_only(dir) {
                continue;
            }
            for key in keys(dir) {
                let server = Arc::new(server_config(&provider, dir, true));
                let client = ClientConfig::builder(provider.clone())
                    .with_root_certificates(roots(dir))
                    .with_client_auth_cert(identity(dir), key)
                    .unwrap();
                let mut pair = Pair::connect(&Arc::new(client), &server);
                assert!(pair.server.conn.peer_identity().is_some(), "{dir}");
                pair.exchange();
            }
        }
    }
}

/// A second connection resumes from the first's ticket, in both
/// versions.
#[test]
fn resumption_with_tickets() {
    for base in [
        provider::DEFAULT_TLS13_PROVIDER,
        provider::DEFAULT_TLS12_PROVIDER,
    ] {
        let provider = Arc::new(base);
        let server = Arc::new(server_config(&provider, "ecdsa-p384", false));
        // The default client keeps sessions in memory.
        let client = Arc::new(client_config(&provider, "ecdsa-p384", false));
        let first = Pair::connect(&client, &server);
        assert_eq!(
            first.client.conn.handshake_kind(),
            Some(HandshakeKind::Full)
        );
        let mut second = Pair::connect(&client, &server);
        assert_eq!(
            second.client.conn.handshake_kind(),
            Some(HandshakeKind::Resumed)
        );
        second.exchange();
    }
}

/// A certificate under another CA is refused.
#[test]
fn wrong_root_is_refused() {
    let provider = Arc::new(provider::DEFAULT_PROVIDER);
    let server = Arc::new(server_config(&provider, "ecdsa-p256", false));
    let client = Arc::new(client_config(&provider, "ecdsa-p384", false));
    let mut pair = Pair::start(&client, &server);
    let mut failed = false;
    for _ in 0..4 {
        if pair.round().is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed);
}

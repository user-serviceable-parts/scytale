# rustls-scytale

A cryptography provider for [rustls](https://github.com/rustls/rustls)
that uses the [scytale][scytale] library.

This provider is built against rustls 0.24.0-dev.4, the current
development release, and will move to 0.24.0 when that is released.

This crate is not part of the rustls project, nor endorsed by it in any way.

## Why

- **Builds with the Rust compiler alone.** scytale is Rust, with
  its hardware acceleration in `asm!` blocks chosen at run time, so
  this crate builds wherever `rustc` does.
- **Post-quantum by default.** The first key share offered is
  ML-KEM-1024, with P-384 beside it as the backup, and ML-DSA
  certificates are accepted and served.
- **CNSA first.** The defaults prefer what CNSA 2.0 allows, then CNSA
  1.0, and still talk to peers with neither. Two more providers are
  held to CNSA's algorithms, but for one suite that QUIC needs. See
  *Cipher suites and algorithm choice*.
- **Testing.** scytale is tested against the NIST ACVP sample vectors,
  run offline, Project Wycheproof and the CFRG's HPKE vectors. This
  crate then passes rustls's own API test suite and BoGo, BoringSSL's
  TLS conformance runner.

## Using it

```toml
[dependencies]
rustls = "=0.24.0-dev.4"
rustls-scytale = "=0.11.0-dev.4"
```

Hand the provider to a configuration:

```rust,ignore
use std::sync::Arc;

let config = rustls::ClientConfig::builder(Arc::new(
    rustls_scytale::DEFAULT_PROVIDER,
))
.with_root_certificates(roots)
.with_no_client_auth()?;
```

`DEFAULT_TLS13_PROVIDER` and `DEFAULT_TLS12_PROVIDER` are the same
with one protocol version. `examples/client.rs` fetches a page from
a server on the internet, and `examples/server.rs` answers on
localhost.

## What it offers

Which suites, groups and signature schemes, in what order and why,
is the next section's. Beside those:

- **TLS 1.3 and TLS 1.2.** `DEFAULT_TLS13_PROVIDER` and
  `DEFAULT_TLS12_PROVIDER` are the default provider with one version.
- **QUIC:** every TLS 1.3 suite but AES-128-CCM-8 also protects QUIC
  packets and their headers (RFC 9001), so rustls's QUIC support
  runs on this provider. RFC 9001 forbids the 8-byte tag in QUIC.
  rustls protects QUIC's first packets with AES-128-GCM-SHA256's
  parts, as RFC 9001 has it, and refuses QUIC to a provider without
  that suite; every provider here that has TLS 1.3 lists it.
- **Encrypted Client Hello:** HPKE with DHKEM over X25519, P-256,
  P-384 and P-521, each with its own hash, and AES-128-GCM,
  AES-256-GCM and ChaCha20-Poly1305, in `hpke`.
- **Certificate verification:** ECDSA on P-256, P-384 and P-521
  with SHA-256, SHA-384 or SHA-512; Ed25519; RSA PKCS#1 v1.5 and PSS,
  2048 to 8192 bits; ML-DSA.
- **Private keys:** RSA in PKCS#1 or PKCS#8; ECDSA in SEC 1 or
  PKCS#8; Ed25519 and ML-DSA in PKCS#8.
- **Session tickets:** sealed with AES-256-GCM, under a key
  rotated every six hours. These need the `std` feature, which is on
  by default: rustls rotates ticket keys behind a lock it has only
  with the standard library.

## Cipher suites and algorithm choice

### The defaults

`DEFAULT_PROVIDER` offers these, each list in the order shown, most
preferred first.

| TLS 1.3 cipher suites | Standing |
| --- | --- |
| AES-256-GCM-SHA384 | CNSA 2.0 and 1.0 |
| AES-128-GCM-SHA256 | NIST approved |
| ChaCha20-Poly1305-SHA256 | not NIST approved |

| TLS 1.2 cipher suites | Standing |
| --- | --- |
| ECDHE-ECDSA with AES-256-GCM-SHA384 | CNSA 1.0 |
| ECDHE-RSA with AES-256-GCM-SHA384 | CNSA 1.0 |
| ECDHE-ECDSA with AES-128-GCM-SHA256 | NIST approved |
| ECDHE-RSA with AES-128-GCM-SHA256 | NIST approved |
| ECDHE-ECDSA with ChaCha20-Poly1305 | not NIST approved |
| ECDHE-RSA with ChaCha20-Poly1305 | not NIST approved |

| Key exchange groups | Standing |
| --- | --- |
| ML-KEM-1024 | CNSA 2.0; post-quantum |
| SECP384R1MLKEM1024 | post-quantum hybrid |
| X25519MLKEM768 | post-quantum hybrid |
| P-384 | CNSA 1.0 |
| P-521 | NIST approved |
| P-256 | NIST approved |
| X25519 | not NIST approved |

TLS 1.2 has no post-quantum group, so there the order is the last
four.

| Handshake signature schemes | Standing |
| --- | --- |
| ML-DSA-87 | CNSA 2.0 |
| ECDSA on P-384 with SHA-384 | CNSA 1.0 |
| RSA-PSS with SHA-384 | CNSA 1.0, if the key is 3072 or 4096 bits |
| RSA PKCS#1 v1.5 with SHA-384 | the same; TLS 1.2 and certificates only |
| ML-DSA-65, ML-DSA-44 | NIST approved |
| ECDSA on P-521 with SHA-512 | NIST approved |
| ECDSA on P-256 with SHA-256 | NIST approved |
| Ed25519 | NIST approved |
| RSA-PSS with SHA-512, SHA-256 | NIST approved |
| RSA PKCS#1 v1.5 with SHA-512, SHA-256 | NIST approved; TLS 1.2 and certificates only |

This is the order a peer is asked to sign in. This side signs with
the key it was given: an RSA key with PSS before PKCS#1 v1.5 and
SHA-384 before the other hashes. ML-DSA is defined for TLS 1.3 only.

### Why this order

Two documents set it: for CNSA 2.0,
[draft-becker-cnsa2-tls-profile][cnsa2], which covers TLS 1.3 only;
for CNSA 1.0, [RFC 9151][rfc9151], which still governs TLS 1.2. Both
say the same of a client that also talks to others: offer CNSA's
algorithms first, and anything else after them. So each list runs:

1. what CNSA 2.0 allows: AES-256-GCM with SHA-384, ML-KEM-1024,
   ML-DSA-87;
2. what CNSA 1.0 allows: the same suite, P-384, and ECDSA on P-384
   or RSA with SHA-384;
3. what else NIST approves for federal use (SP 800-140C lists it),
   strongest first;
4. the rest, strongest first: ChaCha20-Poly1305 and X25519, which no
   NIST standard for these jobs includes.

**Key exchange has one exception.** Every post-quantum group comes
before every classical one, P-384 included. Traffic recorded today
can be decrypted once a quantum computer exists, so a server that
follows this order and lacks ML-KEM-1024 is steered to a hybrid, not
to a curve. Signatures need no such exception: a signature has only
to hold while the handshake runs. The hybrids count as NIST approved
through their ML-KEM half, which is how SP 800-56C Rev. 2 treats a
secret made of an approved one and another.

**A client sends two key shares: ML-KEM-1024's and P-384's.** That
is CNSA 2.0's group first, and CNSA 1.0's as the backup. They are
the first post-quantum group and the first classical group of the
order above, which is what rustls sends for any provider. A server
with ML-KEM-1024 answers at once, and so does one that has P-384 and
none of the post-quantum groups. A server with neither asks for the
group it wants in a `HelloRetryRequest`, a round trip more. A server
with X25519MLKEM768 and no ML-KEM-1024 is one of those: a rustls
server asks for X25519MLKEM768 even where it has P-384 too, so the
exchange is still post-quantum, and costs the round trip. rustls
remembers a server's answer, and sends that one share on the next
connection.

Which shares go out is the client's setting, and a program that
wants others gives `ClientConfig::kx_selector` a selector of its own.

**Session tickets are sealed with AES-256-GCM**, though no peer can
tell, so that a ticket is under CNSA's cipher whatever the connection
negotiated.

### CNSA only

The default provider prefers CNSA and talks to everyone. Two others
are held to CNSA's algorithms, with the one exception below. Each is
one name, for a client or a server:

```rust,ignore
let config = rustls::ServerConfig::builder(Arc::new(
    rustls_scytale::CNSA2_PROVIDER,
))
.with_no_client_auth()
.with_single_cert(identity, key)?;
```

| | `CNSA2_PROVIDER` | `CNSA_PROVIDER` |
| --- | --- | --- |
| Profile | CNSA 2.0 | CNSA 2.0, then CNSA 1.0 |
| Versions | TLS 1.3 | TLS 1.3, TLS 1.2 |
| TLS 1.3 suites | AES-256-GCM-SHA384; then AES-128-GCM-SHA256, for QUIC | the same |
| TLS 1.2 suites | none | ECDHE-ECDSA and ECDHE-RSA with AES-256-GCM-SHA384 |
| Groups | ML-KEM-1024 | ML-KEM-1024, P-384 |
| Signatures, in the handshake and in certificates | ML-DSA-87 | ML-DSA-87; ECDSA on P-384 with SHA-384; RSA with SHA-384 |
| RSA keys | none | 3072 or 4096 bits exactly, public exponent above 2^16 |
| Keys it will load | ML-DSA-87 | ML-DSA-87, P-384, RSA as above |

A handshake with a peer that lacks the groups, the signature
algorithms or every suite listed fails. A key of another kind is
refused when the configuration is built, not when a peer first asks
for a signature. A client on `CNSA2_PROVIDER` sends the one
ML-KEM-1024 share, and one on `CNSA_PROVIDER` sends P-384's beside
it.

**AES-128-GCM is listed, for QUIC, and neither profile allows it.**
QUIC protects a connection's first packets with AES-128-GCM and
SHA-256, under keys made from a public salt and the connection ID on
the wire (RFC 9001 section 5.2): they keep nothing secret, and every
QUIC implementation must use them. rustls takes those algorithms
from TLS13_AES_128_GCM_SHA256 in the provider's list, and refuses
QUIC to a provider that does not list it. It has no way to list a
suite for that alone, so both CNSA providers list it, last, and a
listed suite is also offered and accepted for a connection's own
traffic, over TCP as over QUIC. This is where these providers are
not CNSA only, and what is and is not enforced is this:

- **Two of these providers agree on AES-256-GCM**, whichever is the
  client, with rustls's own choice of suite and with the selector
  below.
- **A server can refuse AES-128-GCM**, by setting the selector below,
  which never chooses it. A client that offers nothing else then
  fails with `handshake_failure`. Without the selector rustls
  follows the client's order: a client that lists AES-128-GCM before
  AES-256-GCM, or lists it alone, gets it.
- **A client cannot refuse it.** It offers AES-256-GCM first, and
  rustls gives a client no say once a server has chosen among what
  was offered. A server that has only AES-128-GCM, or prefers it,
  gets it, and the handshake succeeds. A client that must not go on
  checks `negotiated_cipher_suite()` when the handshake is done,
  before it sends anything, and closes the connection.

```rust,ignore
use rustls::server::PreferServerOrder;
use rustls_scytale::ServerOrderWithoutTls13Aes128Gcm;

config.kx_selector = &PreferServerOrder;
config.cipher_suite_selector = &ServerOrderWithoutTls13Aes128Gcm;
```

A program that has no use for QUIC and wants the list itself to be
CNSA's makes its own provider, as *What else is possible* shows, with
AES-256-GCM as the only TLS 1.3 suite.

The hybrids are in neither. SECP384R1MLKEM1024 is made of CNSA's
algorithms alone, but neither document names it, and the draft has a
CNSA 2.0 server refuse every group but ML-KEM-1024.

**A CNSA server chooses CNSA.** Both documents have a server take
CNSA's suite and group when a client offers them, wherever in its
list. rustls follows the client's order unless told otherwise, and
that is the server's setting, which no provider can make. A server
on either CNSA provider sets the two selectors above. One on the
default provider that should prefer CNSA, and still talk to clients
with AES-128-GCM alone, sets `PreferServerOrder` for both:

```rust,ignore
use rustls::server::PreferServerOrder;

config.kx_selector = &PreferServerOrder;
config.cipher_suite_selector = &PreferServerOrder;
```

**What is left to the program:**

- a certificate chain under the profile's algorithms, ML-DSA-87
  throughout for CNSA 2.0, issued to the profile's rules
  (draft-jenkins-cnsa2-pkix-profile, RFC 8603);
- checking certificates for revocation, which both documents
  require and a provider cannot do;
- leaving 0-RTT off, as rustls does unless asked: both forbid early
  data. Resumption is always with a fresh key exchange, which is all
  they allow.

### What else is possible

A provider is a struct of lists, and a program builds its own from
the parts:

```rust,ignore
use rustls_scytale::{cipher_suite, kx_group};

let mut provider = rustls_scytale::DEFAULT_PROVIDER;
provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519].into();
```

- **`ALL_TLS13_CIPHER_SUITES`, `ALL_TLS12_CIPHER_SUITES` and
  `ALL_KX_GROUPS`** hold everything with a full-length tag, the
  defaults first and in the same order. Beyond the defaults that is
  the 16-byte-tag CCM suites, SECP256R1MLKEM768 and ML-KEM-768
  alone.
- **`cipher_suite` and `kx_group`** name each suite and group, the
  CCM-8 suites included.
- **`CNSA_TLS13_CIPHER_SUITES`** is the CNSA providers' TLS 1.3
  list, and **`ServerOrderWithoutTls13Aes128Gcm`** the selector a
  server on them sets.
- **`SUPPORTED_SIG_ALGS`, `CNSA_SIG_ALGS` and `CNSA2_SIG_ALGS`** are
  the three sets of signature algorithms, and each verification
  algorithm is exported by name for a set of a program's own.

### AES-CCM

The CCM suites are for the constrained-device profiles that ask for
them, IEEE 2030.5 and RFC 7925 among them; nothing on the open web
negotiates them, so none is a default. A program that needs them
adds them to the provider it builds its configuration from:

```rust,ignore
use rustls_scytale::cipher_suite;

let mut provider = rustls_scytale::DEFAULT_PROVIDER;
provider.tls12_cipher_suites.to_mut().extend([
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM,
    cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
]);
```

- **The 16-byte-tag suites** are as strong as the defaults, and are
  in `ALL_TLS13_CIPHER_SUITES` and `ALL_TLS12_CIPHER_SUITES`:
  AES-128-CCM in TLS 1.3, and ECDHE-ECDSA with AES-256-CCM and
  AES-128-CCM in TLS 1.2.
- **The CCM-8 suites** carry an 8-byte tag, so a forged record
  succeeds with probability 2^-64 a try rather than 2^-128. TLS
  ends the connection at the first failure, which is why the
  profiles accept it. They are in no list: a program gets one only
  by naming it, never by taking a whole list. A server that adds
  one accepts it from any client that asks for it first; a server
  that wants it only as a last resort sets
  `ServerConfig::cipher_suite_selector` to `PreferServerOrder` and
  puts it last.
- **Kernel TLS** cannot take a CCM connection: rustls has no form
  for CCM keys to be handed on in, so extracting them is refused.

## Where it differs

- **ECDSA and Ed25519 signatures are hedged**
  (draft-irtf-cfrg-det-sigs-with-noise-05): the nonce is RFC 6979's
  or RFC 8032's, derived from the key and the message digest, with
  fresh random bytes mixed in. A weak or failed random source cannot
  expose the key, as with the deterministic nonce, and a fault
  injected into one signature cannot be compared with another of the
  same message, which a deterministic nonce allows.
- **ML-DSA-87 is preferred**, so a peer that holds an ML-DSA-87
  certificate beside another is asked for that one; a peer with one
  certificate signs with it whatever the order. ML-DSA is defined
  for TLS 1.3 only, and rustls leaves it out of TLS 1.2.
- **The order of every list is CNSA's first**, where other providers
  put the fastest first: AES-256-GCM before AES-128-GCM, and
  ML-KEM-1024 before X25519MLKEM768.
- **An RSA key must be `rsaEncryption`.** An `id-RSASSA-PSS` key is
  refused: its certificate's parameters would not match the public
  key rustls compares it against. An `rsaEncryption` key signs PSS.
- **Not FIPS validated.** Every `fips()` says so.
- **Randomness** is a CTR_DRBG seeded from the system for each
  request, so no generator state outlives a call to be copied by a
  `fork` or a virtual machine snapshot.

## Which rustls

rustls-scytale's version number is its own and says nothing about
rustls. This table does:

| rustls-scytale | rustls |
| --- | --- |
| 0.10.0-dev.2, 0.10.0-dev.2.1 | 0.24.0-dev.2, pinned exactly |
| 0.10.0-dev.3, 0.11.0-dev.3, 0.11.0-dev.3.1 | 0.24.0-dev.3, pinned exactly |
| 0.11.0-dev.4 | 0.24.0-dev.4, pinned exactly |

While rustls 0.24 is a development release, each rustls-scytale
release pins one rustls development release exactly and carries its
suffix: rustls-scytale 0.10.0-dev.2 is for rustls 0.24.0-dev.2, and
a fix to it would be 0.10.0-dev.2.1. Cargo takes a pre-release only
when it is named, so ask for it with `=`. rustls-scytale 0.10.0
follows rustls 0.24.0. After that, a new rustls minor version arrives
in a new rustls-scytale minor version, and a row here says so.

## How it is tested

- Unit tests against published vectors: RFC 5869 for HKDF, RFC 8439
  for ChaCha20-Poly1305, and RFC 9001 for QUIC. The TLS 1.2 PRF and
  HPKE are scytale's, checked there against the IETF and ACVP sample
  vectors and the CFRG's.
- Full handshakes with this provider on both ends, over certificates
  and keys OpenSSL made (`tests/data/generate`): every suite with
  every key type, every key exchange group, client authentication
  with every key form, resumption.
- The order and the CNSA providers: the `ClientHello` read off the
  wire for what it lists first and which key shares it carries; the
  defaults reaching servers with none of CNSA; each CNSA provider
  refusing, as client and as server, every peer that lacks a group,
  a signature algorithm or a version of its profile; and what
  happens to AES-128-GCM with a CNSA client and a CNSA server, with
  the selector and without.
- [`scripts/test-rustls-downstream`][downstream] in the scytale
  repository runs rustls's own API suite with this crate as the
  provider; rustls's conformance tests for providers, which are
  known answers for each part and each part's output read by
  aws-lc-rs, HPKE included, both ways; and BoGo, Encrypted Client
  Hello included, with no failures. Six BoGo tests that expect ML-DSA
  to be refused unless asked for, as BoringSSL does, are set aside:
  this provider accepts it by default.
- [`scripts/test-openssl-interop`][interop] connects this crate to
  OpenSSL over every suite it has, both ways, and over ML-KEM-1024,
  SECP384R1MLKEM1024 and P-521 where the OpenSSL has them (3.5 and
  later for the first two). BoGo
  cannot reach the CCM suites, since BoringSSL has none; here another
  implementation reads every record this one writes.
- Both scripts run in CI on every push.

## Licence

BSD-2-Clause, as scytale.

[cnsa2]: https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/
[rfc9151]: https://www.rfc-editor.org/info/rfc9151/
[downstream]: https://github.com/user-serviceable-parts/scytale/blob/main/scripts/test-rustls-downstream
[interop]: https://github.com/user-serviceable-parts/scytale/blob/main/scripts/test-openssl-interop
[scytale]: https://github.com/user-serviceable-parts/scytale/tree/main/scytale

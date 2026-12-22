//! The check against the vendored vectors: every suite in full, the
//! large-data groups and every SLH-DSA signature included, and every
//! kernel this processor can run answering the vectors that test it,
//! each exactly once. Each suite is a test of its own, which `cargo
//! test` runs as the library runs its kernel lists: a line for every
//! kernel, run, not run for the features the processor lacks, or not
//! selected by `SCYTALE_KERNELS`.
//!
//! A kernel is reached through the feature profiles the library's
//! types publish: an object built with a context of a profile's set
//! takes the first of its type's profiles that set meets. A vector
//! tests the kernels of one type: a hash suite the hash's, AES-ECB
//! the cipher's, a mode's suite the mode's, an ECDSA group its
//! curve's, the RSA suites RSA's. It is answered under each profile
//! that type publishes, so SHA-2 on x86-64 runs twice, SHA-NI and
//! portable. A kernel that has passed its own vectors is taken as
//! good wherever else it is used: ECDSA is not answered again for
//! each hash kernel, and a suite with no kernel of its own, HMAC or
//! LMS or a KDF, is answered once, under the features detected.
//!
//! The work is cut into units, a case each, or a whole group where
//! its cases share a key the driver generates for it, as RSA and LMS
//! signing do. A unit is answered under each kernel that tests it,
//! and the units of every kernel of the suite go to one pool: one
//! worker per core takes the next, heaviest first, and answers it
//! through its kernel's [`Profile`], so that kernels and suites run
//! side by side and only wait for one another while something is
//! being built under another set; see there.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use scytale::aead::{Ccm, Gcm, GcmSiv, Xpn};
use scytale::cipher::aes::Aes128;
use scytale::cipher::mode::{Cbc, Cfb1, Cfb8, Cfb128, Ctr, Kw, Kwp, Ofb, Xts};
use scytale::features::{self, Dispatcher, Feature, Features};
use scytale::hash::sha1::Sha1;
use scytale::hash::sha2::{Sha256, Sha512};
use scytale::hash::sha3::Sha3_256;
use scytale::kem::ml_kem::ml_kem_768;
use scytale::sig::{ecdsa, rsa};
use serde_json::{Map, Value};

use crate::profile::Profile;
use crate::suite::{SUITES, Suite, compare, fixed_rng, vendored};
use crate::support::Error;

/// A public type the suites are built from: its name, for the
/// report, and its published profiles.
pub type Built = (&'static str, fn() -> &'static [Features]);

/// The public types whose kernels `suite`'s vectors test, and so
/// the ones it is answered again for: empty for a suite with no
/// kernel of its own, which is answered once. Naming a type here
/// costs a run under each of its kernels; missing one leaves a
/// kernel untested.
pub fn kernels_tested(suite: &Suite) -> Result<Vec<Built>, Error> {
    let a = suite.algorithm;
    let types: Vec<Built> = match a {
        "ACVP-AES-ECB" => vec![("Aes128", Aes128::profiles)],
        // CMAC's chaining loops are the CBC kernels' own, chosen by
        // the same rows, and no other suite runs them.
        "ACVP-AES-CBC" | "CMAC-AES" => {
            vec![("Cbc", <Cbc<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-CFB128" => {
            vec![("Cfb128", <Cfb128<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-CFB8" => {
            vec![("Cfb8", <Cfb8<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-CFB1" => {
            vec![("Cfb1", <Cfb1<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-KW" => {
            vec![("Kw", <Kw<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-KWP" => {
            vec![("Kwp", <Kwp<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-OFB" => {
            vec![("Ofb", <Ofb<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-CTR" => {
            vec![("Ctr", <Ctr<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-XTS" => {
            vec![("Xts", <Xts<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-GCM" | "ACVP-AES-GMAC" => {
            vec![("Gcm", <Gcm<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-XPN" => {
            vec![("Xpn", <Xpn<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-GCM-SIV" => {
            vec![("GcmSiv", <GcmSiv<Aes128> as Dispatcher>::profiles)]
        }
        "ACVP-AES-CCM" => {
            vec![("Ccm", <Ccm<Aes128> as Dispatcher>::profiles)]
        }
        "SHA2-224" | "SHA2-256" => vec![("Sha256", Sha256::profiles)],
        "SHA2-384" | "SHA2-512" | "SHA2-512/224" | "SHA2-512/256" => {
            vec![("Sha512", Sha512::profiles)]
        }
        // SHA-1 has no suite of its own; its HMAC stands in.
        "HMAC-SHA-1" => vec![("Sha1", Sha1::profiles)],
        _ if a.starts_with("SHA3-") || a.starts_with("SHAKE-") => {
            vec![("Sha3_256", Sha3_256::profiles)]
        }
        // A group tests its own curve; see `tested`.
        "ECDSA" | "DetECDSA" => vec![
            ("P-256", <ecdsa::p256::PrivateKey as Dispatcher>::profiles),
            ("P-384", <ecdsa::p384::PrivateKey as Dispatcher>::profiles),
            ("P-521", <ecdsa::p521::PrivateKey as Dispatcher>::profiles),
        ],
        "RSA" | "KTS-IFC" => {
            vec![("RSA", <rsa::PrivateKey as Dispatcher>::profiles)]
        }
        // The matrix is read from SHAKE-128 streams run several
        // together or apart, which no hash suite reaches: the rows
        // are every parameter set's alike.
        "ML-KEM" => {
            vec![("ML-KEM", <ml_kem_768::PrivateKey as Dispatcher>::profiles)]
        }
        // Built on kernels the suites above test, with none of their
        // own.
        "ctrDRBG" | "EDDSA" | "ML-DSA" | "KDF" | "hashDRBG" | "hmacDRBG"
        | "PBKDF" | "KDA" | "kdf-components" | "TLS-v1.2" | "SLH-DSA"
        | "LMS" | "XECDH" => vec![],
        _ if a.starts_with("ACVP-AES-")
            || a.starts_with("HMAC-SHA2-")
            || a.starts_with("HMAC-SHA3-")
            || a.starts_with("cSHAKE-")
            || a.starts_with("KMAC-")
            || a.starts_with("TupleHash-") =>
        {
            vec![]
        }
        _ => {
            return Err(Error::new(format!(
                "{}: no types known for {a}",
                suite.directory
            )));
        }
    };
    Ok(types)
}

/// Which of `types`, the suite's from [`kernels_tested`], `group`
/// tests: its curve's for ECDSA, the suite's one type otherwise, and
/// none for a suite without one or a curve the library lacks.
fn tested(types: &[Built], group: &Value) -> Option<usize> {
    match types {
        [] => None,
        [_] => Some(0),
        _ => {
            let curve = group["curve"].as_str()?;
            types.iter().position(|(name, _)| *name == curve)
        }
    }
}

/// One piece of the run: a test group of a suite, or one case of it
/// where the group's cases are minutes apiece.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit {
    pub suite: usize,
    pub group: usize,
    pub case: Option<usize>,
    /// What the unit is expected to cost, in ordinary cases' worth;
    /// see `weight` below. It steers the order the workers take the
    /// units in and the share each falls in, see [`Share`], and
    /// nothing else, so an estimate off by some factor costs time,
    /// never coverage.
    pub weight: u64,
}

/// The expected cost of a unit, in the worth of an ordinary case.
/// A whole group weighs its cases. A large-data case hashes
/// `fullLength` bits, and one of 2^36 measured as some eight
/// thousand ordinary cases, so a case weighs its bits over 2^23. A
/// Monte Carlo case, a hundred steps of a thousand chained calls,
/// weighs [`MCT`]. An SLH-DSA signature, `signing`, is dominated
/// by the WOTS+ public keys of the hypertree, `d` layers of 2^(h/d)
/// leaves each of `len` chains of fifteen hashes, plus the FORS
/// tree, `k` trees of 2^a leaves; ten thousand of those hashes
/// measured as one ordinary case.
///
/// LMS is weighed by [`lms_weight`], where the units are made.
fn weight(
    group: &Value,
    case: Option<&Value>,
    cases: usize,
    signing: bool,
) -> u64 {
    let Some(case) = case else {
        return cases as u64;
    };
    if let Some(bits) = case["largeMsg"]["fullLength"].as_u64() {
        return (bits >> 23).max(1);
    }
    if group["testType"] == "MCT" {
        return MCT;
    }
    if !signing {
        return 1;
    }
    let set = group["parameterSet"].as_str().unwrap_or("");
    // FIPS 205 table 2: h, d, len, k, a, for each security level and
    // speed; len is 2n + 3 at w = 16.
    let (h, d, len, k, a): (u32, u64, u64, u64, u32) =
        match set.get(set.len().saturating_sub(4)..) {
            Some("128s") => (63, 7, 35, 14, 12),
            Some("128f") => (66, 22, 35, 33, 6),
            Some("192s") => (63, 7, 51, 17, 14),
            Some("192f") => (66, 22, 51, 33, 8),
            Some("256s") => (64, 8, 67, 22, 14),
            Some("256f") => (68, 17, 67, 35, 9),
            _ => return 120,
        };
    let hashes = d * (1 << (h / d as u32)) * len * 15 + k * (1 << a);
    (hashes / 10_000).max(1)
}

/// The height of an LMS group's tree and the hashes one of its
/// leaves costs: an LM-OTS public key is `p` chains of `2^w - 1`
/// hashes, `p` from RFC 8554 table 1 and SP 800-208 for the hash
/// width `n` and the Winternitz width `w`. `None` for a group whose
/// names are not of that form.
fn lms_leaf(group: &Value) -> Option<(u32, u64)> {
    let h: u32 = group["lmsMode"]
        .as_str()?
        .rsplit_once("_H")?
        .1
        .parse()
        .ok()?;
    let (ots, w) = group["lmOtsMode"].as_str()?.rsplit_once("_W")?;
    let wide = ots.ends_with("_N32");
    let (p, chain): (u64, u64) = match (w, wide) {
        ("1", true) => (265, 1),
        ("2", true) => (133, 3),
        ("4", true) => (67, 15),
        ("8", true) => (34, 255),
        ("1", false) => (200, 1),
        ("2", false) => (101, 3),
        ("4", false) => (51, 15),
        ("8", false) => (26, 255),
        _ => return None,
    };
    (h < 40).then_some((h, p * chain))
}

/// The expected cost of an LMS unit that computes `leaves(h)` leaves
/// of a tree of height `h`, on the scale of [`weight`]: key
/// generation computes all `2^h`, and a signature about `h/2` more.
fn lms_weight(group: &Value, leaves: impl Fn(u32) -> u64) -> Option<u64> {
    let (h, hashes) = lms_leaf(group)?;
    Some((leaves(h) * hashes / 10_000).max(1))
}

/// What a Monte Carlo case weighs, on the scale of [`weight`]: the
/// AES, SHA-2, SHA-3 and SHAKE ones measured as a hundredth to a
/// three-hundredth of a large-data case of 2^36 bits, under the
/// portable kernels.
const MCT: u64 = 50;

/// Whether the cases of a group of `suite` share a key the driver
/// generates once for the group and answers at the group's level, so
/// that the group must be answered whole: RSA and LMS signing, and
/// revision 1.0 of the RSA decryption primitive, whose generated key
/// serves case after case. Every other driver answers a case from that case
/// alone, or from a key the file gives the group, and where a group
/// has a key of the driver's making, ECDSA's or EdDSA's when the file
/// gives none, it is drawn first from the fixed generator, so every
/// one of the group's units draws the same one.
fn shares_a_key(suite: &Suite) -> bool {
    matches!(
        (suite.algorithm, suite.mode, suite.revision),
        ("RSA" | "LMS", Some("sigGen"), _)
            | ("RSA", Some("decryptionPrimitive"), "1.0")
    )
}

/// Every unit of `doc`, the vendored document of suite `suite` in
/// the registry, in a fixed order: a unit per case, so that a
/// group's cases are answered side by side, except that a group
/// whose cases share a key the driver generates, see
/// `shares_a_key`, is a unit whole.
pub fn units(suite: usize, doc: &Value) -> Vec<Unit> {
    let mut out = Vec::new();
    let Some(groups) = doc["testGroups"].as_array() else {
        return out;
    };
    let s = &SUITES[suite];
    let signing = s.algorithm == "SLH-DSA" && s.mode == Some("sigGen");
    let lms = |mode| s.algorithm == "LMS" && s.mode == Some(mode);
    let whole = shares_a_key(s);
    for (group, g) in groups.iter().enumerate() {
        let cases = g["tests"].as_array().map_or(0, Vec::len);
        if whole || cases == 0 {
            let signed = cases as u64;
            let tree = lms("sigGen")
                .then(|| {
                    lms_weight(g, |h| (1 << h) + signed * u64::from(h / 2 + 2))
                })
                .flatten();
            out.push(Unit {
                suite,
                group,
                case: None,
                weight: tree.unwrap_or_else(|| weight(g, None, cases, signing)),
            });
            continue;
        }
        let tree = lms("keyGen").then(|| lms_weight(g, |h| 1 << h)).flatten();
        for case in 0..cases {
            let weight = tree.unwrap_or_else(|| {
                weight(g, Some(&g["tests"][case]), cases, signing)
            });
            out.push(Unit {
                suite,
                group,
                case: Some(case),
                weight,
            });
        }
    }
    out
}

/// Answers `unit` of `doc` under `profile` with a fresh fixed
/// generator and compares the answer with `doc`; returns the cases
/// compared, or `None` for a group the driver skipped.
pub fn answer_unit(
    suite: &Suite,
    doc: &Value,
    unit: &Unit,
    profile: &Profile,
) -> Result<Option<usize>, Error> {
    // Copied field by field, leaving out what the unit does not hold:
    // a unit is often a single case of thousands, and copying them all
    // for each would cost more than answering it.
    let without = |v: &Value, name: &str| -> Map<String, Value> {
        let mut out = Map::new();
        if let Some(fields) = v.as_object() {
            for (k, v) in fields.iter().filter(|(k, _)| *k != name) {
                out.insert(k.clone(), v.clone());
            }
        }
        out
    };
    let source = &doc["testGroups"][unit.group];
    let mut group = without(source, "tests");
    let tests = match unit.case {
        Some(case) => Value::Array(vec![source["tests"][case].clone()]),
        None => source["tests"].clone(),
    };
    group.insert("tests".into(), tests);
    let mut cut = without(doc, "testGroups");
    cut.insert(
        "testGroups".into(),
        Value::Array(vec![Value::Object(group)]),
    );
    let cut = Value::Object(cut);
    let mut rng = fixed_rng(profile)?;
    let answered = (suite.answer)(&cut, &mut rng, profile)?;
    if answered["testGroups"].as_array().is_some_and(Vec::is_empty) {
        return Ok(None);
    }
    compare(suite, doc, &answered).map(Some)
}

/// The seconds between two lines of progress.
const PROGRESS: u64 = 60;

/// Whether a line of progress is due at `now`, in seconds since the
/// suite began: when [`PROGRESS`] have passed since the last, which
/// `said` holds. One caller of those that ask at once is told yes.
fn progress_due(said: &AtomicU64, now: u64) -> bool {
    let last = said.load(Ordering::Relaxed);
    now >= last + PROGRESS
        && said
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// A kernel's features as its line names them: joined by `+`,
/// without the architecture's prefix; `none` for nothing. The
/// library's kernel tests name theirs the same way.
pub fn short_name(features: Features) -> String {
    if features.is_empty() {
        return "none".into();
    }
    let names: Vec<&str> = features.iter().map(Feature::name).collect();
    names.join("+")
}

/// The kernels the units `all` of `doc` test, each as the profile
/// that selects it and the indices of the units it answers. `types`
/// is the suite's from [`kernels_tested`]. A profile of a type
/// selects that type's row of it, so each unit is answered once
/// under every profile its type publishes; profiles two types share
/// are one kernel, run once for both. The empty set, last in every
/// list, comes last, and takes the groups no type tests too. A suite
/// with no kernel of its own has one, the features detected.
pub fn kernels(
    types: &[Built],
    doc: &Value,
    all: &[Unit],
) -> Vec<(Features, Vec<usize>)> {
    if types.is_empty() {
        return vec![(features::detected(), (0..all.len()).collect())];
    }
    let mut out: Vec<(Features, Vec<usize>)> = Vec::new();
    for (_, profiles) in types {
        for &profile in profiles() {
            if !profile.is_empty() && out.iter().all(|(p, _)| *p != profile) {
                out.push((profile, Vec::new()));
            }
        }
    }
    out.push((Features::new(), Vec::new()));
    for (i, unit) in all.iter().enumerate() {
        let group = &doc["testGroups"][unit.group];
        let published = tested(types, group).map(|t| (types[t].1)());
        for (profile, list) in &mut out {
            let due = match published {
                Some(published) => published.contains(profile),
                None => profile.is_empty(),
            };
            if due {
                list.push(i);
            }
        }
    }
    out.retain(|(_, list)| !list.is_empty());
    out
}

/// What one unit came to under one kernel: the cases compared, `None`
/// for a group the driver skipped, or what went wrong.
type Outcome = Result<Option<usize>, String>;

/// The `k`th of `n` shares of each suite's units, `k` from one, so
/// that a suite too long for one machine can be spread over several,
/// each answering its share. A partial run has no minimum to meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    k: usize,
    n: usize,
}

impl Share {
    /// Fails unless `1 <= k <= n`.
    pub fn try_new(k: usize, n: usize) -> Result<Self, Error> {
        if k == 0 || k > n {
            return Err(Error::new(format!("share {k} of {n}")));
        }
        Ok(Share { k, n })
    }
}

impl std::str::FromStr for Share {
    type Err = Error;

    /// `k/n`, as `1/3`.
    fn from_str(text: &str) -> Result<Self, Error> {
        let bad = || Error::new(format!("{text:?}: not a share, as 1/3"));
        let (k, n) = text.split_once('/').ok_or_else(bad)?;
        let k = k.trim().parse().map_err(|_| bad())?;
        let n = n.trim().parse().map_err(|_| bad())?;
        Share::try_new(k, n)
    }
}

/// Which share, from zero, each unit of `all` falls in when dealt to
/// `n` shares: heaviest first, each to the share lightest so far, the
/// first of those on a tie. The weights are what one machine is
/// expected to spend, so the shares end at about the same time; the
/// deal depends on nothing but the vectors, so every machine deals
/// alike.
fn deal(all: &[Unit], n: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..all.len()).collect();
    // Stable, so units of a weight go in the vectors' order.
    order.sort_by_key(|&u| std::cmp::Reverse(all[u].weight));
    let mut load = vec![0u64; n];
    let mut share = vec![0; all.len()];
    for u in order {
        let lightest = (0..n).min_by_key(|&s| load[s]).unwrap_or(0);
        load[lightest] += all[u].weight;
        share[u] = lightest;
    }
    share
}

/// One unit of `all` to answer under one kernel: their indices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Task {
    kernel: usize,
    unit: usize,
}

/// Answers `tasks`, each a unit of `all` under its kernel's profile
/// in `profiles`, one worker per core taking the next, heaviest
/// first, and returns each task with its outcome. A panicking driver
/// is one task's failure, not the end of the run. `name` heads the
/// lines of progress.
fn answer_all(
    name: &str,
    suite: &Suite,
    doc: &Value,
    all: &[Unit],
    profiles: &[Profile],
    tasks: &[Task],
) -> Vec<(Task, Outcome)> {
    let mut order = tasks.to_vec();
    // Stable, so units of a weight go in kernel order.
    order.sort_by_key(|t| std::cmp::Reverse(all[t.unit].weight));
    // WebAssembly has no threads: spawning one aborts the run.
    let workers = if cfg!(target_family = "wasm") {
        1
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    };
    let next = AtomicUsize::new(0);
    let outcomes = Mutex::new(Vec::with_capacity(order.len()));
    // The table is printed when the suite is done, which under
    // emulation is a long silence; a line a minute says how far it
    // has got.
    let total: u64 = order.iter().map(|t| all[t.unit].weight).sum();
    let began = Instant::now();
    let said = AtomicU64::new(0);
    let finished = AtomicUsize::new(0);
    let weighed = AtomicU64::new(0);
    let work = || {
        while let Some(&task) = order.get(next.fetch_add(1, Ordering::Relaxed))
        {
            let unit = &all[task.unit];
            let profile = &profiles[task.kernel];
            let outcome = match catch_unwind(AssertUnwindSafe(|| {
                answer_unit(suite, doc, unit, profile)
            })) {
                Ok(Ok(count)) => Ok(count),
                Ok(Err(e)) => Err(e.message),
                Err(panic) => Err(panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| {
                        panic.downcast_ref::<&str>().map(|s| s.to_string())
                    })
                    .unwrap_or_else(|| "panicked".into())),
            };
            let outcome = outcome.map_err(|e| {
                let group = &doc["testGroups"][unit.group];
                let case = unit.case.map_or(String::new(), |c| {
                    format!(" tcId {}", group["tests"][c]["tcId"])
                });
                format!("unit tgId {}{case}: {e}", group["tgId"])
            });
            outcomes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((task, outcome));
            let units = finished.fetch_add(1, Ordering::Relaxed) + 1;
            let weight =
                weighed.fetch_add(unit.weight, Ordering::Relaxed) + unit.weight;
            let now = began.elapsed().as_secs();
            if progress_due(&said, now) {
                println!(
                    "  {name}: {units} of {} units, weight {weight} of \
                     {total}, after {now} s",
                    order.len()
                );
            }
        }
    };
    if workers == 1 {
        work();
    } else {
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(work);
            }
        });
    }
    outcomes.into_inner().unwrap_or_else(|e| e.into_inner())
}

/// Checks the suite whose vendored directory is `directory` under
/// each of its kernels, as the test `name`, and prints the cases
/// compared and a line for every kernel: run, not run with the
/// features it lacks, not selected, or failed, with what went wrong
/// on stderr.
/// Fails if any kernel's run fails, and on a suite that answers fewer
/// cases than its minimum when every unit was answered.
///
/// `selected` names the kernels to run, as the lines spell them, and
/// `None` runs every one. `default` is the set a suite with no kernel
/// of its own builds under, and `None` the set detected: such a suite
/// tests no kernel, so which ones its objects take is free to choose,
/// and under an emulator the choice is time. QEMU runs the RISC-V
/// vector instructions through helpers, and SHA-256 on the vector
/// kernel measured nearly twice as slow there as on the scalar one.
/// `share` answers only that share of the units, and `None` all of
/// them.
///
/// The kernels run at once, each unit building through its kernel's
/// [`Profile`], so suites may be checked from several threads at
/// once too.
pub fn check(
    name: &str,
    directory: &str,
    selected: Option<&[String]>,
    default: Option<Features>,
    share: Option<Share>,
) -> Result<(), Error> {
    let s = SUITES
        .iter()
        .position(|s| s.directory == directory)
        .ok_or_else(|| Error::new(format!("{directory}: not registered")))?;
    let suite = &SUITES[s];
    let doc = vendored(suite);
    let types = kernels_tested(suite)?;
    let all = units(s, &doc);
    let dealt = share.map(|share| (share, deal(&all, share.n)));
    let mine = |unit: usize| {
        dealt
            .as_ref()
            .is_none_or(|(share, of)| of[unit] + 1 == share.k)
    };
    let hardware = features::detected();
    let kernels = kernels(&types, &doc, &all);
    // Each kernel's name, and its profile if it is to run or else
    // why not; the processor's refusals are found here, once.
    let mut names = Vec::with_capacity(kernels.len());
    let mut profiles = Vec::with_capacity(kernels.len());
    let mut states = Vec::with_capacity(kernels.len());
    let mut tasks = Vec::new();
    for (k, (profile, list)) in kernels.iter().enumerate() {
        // A suite with no kernel of its own runs once, on whatever
        // the processor dispatches to; its name says that, rather
        // than spelling out a set that differs from machine to
        // machine.
        let kernel = if types.is_empty() {
            format!("{name}/default")
        } else {
            format!("{name}/{}", short_name(*profile))
        };
        let missing = profile.without(Feature::Isolated) - hardware;
        let built = if selected.is_some_and(|s| !s.contains(&kernel)) {
            Err("not selected".to_string())
        } else if types.is_empty() {
            Ok(match default {
                Some(set) => Profile::try_new(set).map_err(|e| {
                    Error::new(format!("the default set {set}: {e}"))
                })?,
                None => Profile::default(),
            })
        } else {
            Profile::try_new(*profile)
                .map_err(|_| format!("not run: needs {}", short_name(missing)))
        };
        match built {
            Ok(profile) => {
                tasks.extend(
                    list.iter()
                        .filter(|&&unit| mine(unit))
                        .map(|&unit| Task { kernel: k, unit }),
                );
                profiles.push(profile);
                states.push(None);
            }
            Err(state) => {
                // Holds the kernel's place; no task names it.
                profiles.push(Profile::default());
                states.push(Some(state));
            }
        }
        names.push(kernel);
    }
    let mut outcomes = answer_all(name, suite, &doc, &all, &profiles, &tasks);
    // In kernel order, so that a unit's cases are counted as the
    // first kernel to answer it found them, whatever order the
    // workers finished in.
    outcomes.sort_by_key(|(t, _)| (t.kernel, t.unit));
    // Each unit's cases, the first time any kernel answers it.
    let mut answered: Vec<Option<usize>> = vec![None; all.len()];
    let mut errors: Vec<Vec<String>> = vec![Vec::new(); kernels.len()];
    for (task, outcome) in outcomes {
        match outcome {
            Ok(count) => {
                answered[task.unit].get_or_insert(count.unwrap_or(0));
            }
            Err(e) => errors[task.kernel].push(e),
        }
    }
    let mut lines = Vec::new();
    let mut failed = Vec::new();
    for ((kernel, state), mut errors) in names.iter().zip(states).zip(errors) {
        let state = state.unwrap_or_else(|| {
            if errors.is_empty() {
                return "run".into();
            }
            errors.sort();
            for e in errors.drain(..) {
                eprintln!("{kernel}: {directory}: {e}");
            }
            failed.push(kernel.clone());
            "FAILED".into()
        });
        lines.push(format!("  {kernel:<40} {state}"));
    }
    let cases: usize = answered.iter().flatten().sum();
    println!("{name}: {directory}, {cases} cases\n{}", lines.join("\n"));
    if !failed.is_empty() {
        return Err(Error::new(format!("failed: {}", failed.join(" "))));
    }
    // The minimum is a whole suite's, so only a run that answered
    // every unit can hold the suite to it.
    if answered.iter().all(Option::is_some) && cases < suite.minimum {
        return Err(Error::new(format!(
            "{directory}: only {cases} cases, expected at least {}",
            suite.minimum
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::candidates;
    use serde_json::json;
    use std::collections::HashSet;

    #[test]
    fn every_tested_type_is_walked() {
        let candidates = candidates();
        for suite in SUITES {
            let types = kernels_tested(suite)
                .unwrap_or_else(|e| panic!("{}: {e}", suite.directory));
            for (_, profiles) in types {
                for p in profiles() {
                    // The walk is built from the same hand list of
                    // types, so a profile it does not reach is a type
                    // the list lacks.
                    assert!(
                        candidates.contains(p),
                        "{}: profile {p} is not walked",
                        suite.directory
                    );
                }
            }
        }
    }

    #[test]
    fn short_names_join_the_features() {
        assert_eq!(short_name(Features::new()), "none");
        assert_eq!(short_name(Features::of(&[Feature::Isolated])), "isolated");
    }

    /// The registry index of the suite of `algorithm` and `mode`.
    fn suite_of(algorithm: &str, mode: Option<&str>) -> usize {
        SUITES
            .iter()
            .position(|s| s.algorithm == algorithm && s.mode == mode)
            .expect("registered")
    }

    #[test]
    fn a_group_tests_its_curve_and_other_suites_their_one_type() {
        let types = |a, m| kernels_tested(&SUITES[suite_of(a, m)]).unwrap();
        let curves = types("ECDSA", Some("sigGen"));
        let on = |curve: &str| tested(&curves, &json!({"curve": curve}));
        assert_eq!(on("P-256"), Some(0));
        assert_eq!(on("P-384"), Some(1));
        assert_eq!(on("P-521"), Some(2));
        assert_eq!(on("P-224"), None);
        assert_eq!(tested(&curves, &json!({})), None);
        assert_eq!(tested(&types("SHA2-256", None), &json!({})), Some(0));
        assert_eq!(tested(&types("LMS", Some("keyGen")), &json!({})), None);
    }

    #[test]
    fn each_unit_is_answered_once_per_kernel_it_tests() {
        let ecdsa = suite_of("ECDSA", Some("sigGen"));
        let group = |curve: &str| json!({"curve": curve, "tests": [{}]});
        let doc = json!({"testGroups": [
            group("P-256"), group("P-384"), group("P-224"), group("P-521"),
        ]});
        let types = kernels_tested(&SUITES[ecdsa]).unwrap();
        let all = units(ecdsa, &doc);
        assert_eq!(all.len(), 4);
        let got = kernels(&types, &doc, &all);
        assert_eq!(got.last().map(|(p, _)| *p), Some(Features::new()));
        let mut seen = HashSet::new();
        for (profile, _) in &got {
            assert!(seen.insert(*profile), "{profile} twice");
        }
        for (i, unit) in all.iter().enumerate() {
            let group = &doc["testGroups"][unit.group];
            let under: Vec<Features> = got
                .iter()
                .filter(|(_, list)| list.contains(&i))
                .map(|(p, _)| *p)
                .collect();
            // Every profile its curve publishes, once each; a curve
            // the library lacks is answered once, portably.
            match tested(&types, group) {
                Some(t) => assert_eq!(under, (types[t].1)(), "{unit:?}"),
                None => assert_eq!(under, [Features::new()], "{unit:?}"),
            }
        }

        let lms = suite_of("LMS", Some("sigVer"));
        let doc = json!({"testGroups": [{"tests": [{}]}, {"tests": [{}]}]});
        let all = units(lms, &doc);
        let types = kernels_tested(&SUITES[lms]).unwrap();
        assert_eq!(
            kernels(&types, &doc, &all),
            [(features::detected(), vec![0, 1])]
        );
    }

    #[test]
    fn lms_units_weigh_their_trees() {
        let set = |lms: &str, ots: &str, cases: usize| {
            json!({
                "lmsMode": lms,
                "lmOtsMode": ots,
                "tests": vec![json!({}); cases],
            })
        };
        let small = set("LMS_SHA256_M24_H10", "LMOTS_SHA256_N24_W2", 10);
        assert_eq!(lms_leaf(&small), Some((10, 303)));
        let tall = set("LMS_SHAKE_M32_H15", "LMOTS_SHAKE_N32_W8", 3);
        assert_eq!(lms_leaf(&tall), Some((15, 34 * 255)));
        assert_eq!(lms_leaf(&json!({"lmsMode": "LMS_SHA256_M24"})), None);

        let doc = json!({"testGroups": [small.clone()]});
        let of = |mode| units(suite_of("LMS", Some(mode)), &doc);
        // A tree of 1024 leaves of 303 hashes, a case each.
        let tree = of("keyGen");
        assert_eq!(tree.len(), 10);
        assert!(tree.iter().all(|u| u.case.is_some() && u.weight == 31));
        // The group whole: its tree and ten signatures of 7 leaves.
        let whole = of("sigGen");
        assert_eq!(whole.len(), 1);
        assert_eq!((whole[0].case, whole[0].weight), (None, 33));
        // Verifying is ordinary cases, one each.
        let verified = of("sigVer");
        assert_eq!(verified.len(), 10);
        assert!(verified.iter().all(|u| u.case.is_some() && u.weight == 1));
    }

    #[test]
    fn progress_is_due_once_an_interval() {
        let said = AtomicU64::new(0);
        assert!(!progress_due(&said, 0));
        assert!(!progress_due(&said, PROGRESS - 1));
        assert!(progress_due(&said, PROGRESS));
        assert!(!progress_due(&said, PROGRESS + 1));
        assert!(!progress_due(&said, 2 * PROGRESS - 1));
        assert!(progress_due(&said, 2 * PROGRESS + 5));
        assert!(!progress_due(&said, 3 * PROGRESS + 4));
    }

    #[test]
    fn units_are_cases_weighed_by_their_kind() {
        // The first suite in the registry stands for any ordinary
        // one.
        let doc = json!({"testGroups": [
            {"tgId": 1, "testType": "AFT", "tests": [{"tcId": 1}, {"tcId": 2}]},
            {"tgId": 2, "testType": "MCT", "tests": [{"tcId": 3}]},
            {"tgId": 3, "testType": "LDT", "tests": [
                {"tcId": 4, "largeMsg": {"fullLength": 1u64 << 23}},
                {"tcId": 5, "largeMsg": {"fullLength": 1u64 << 24}}]},
            {"tgId": 4, "testType": "AFT", "tests": []},
        ]});
        let got = units(0, &doc);
        let unit = |group, case, weight| Unit {
            suite: 0,
            group,
            case,
            weight,
        };
        assert_eq!(
            got,
            [
                unit(0, Some(0), 1),
                unit(0, Some(1), 1),
                unit(1, Some(0), MCT),
                unit(2, Some(0), 1),
                unit(2, Some(1), 2),
                unit(3, None, 0),
            ]
        );
    }

    #[test]
    fn a_group_sharing_a_generated_key_is_one_unit() {
        let doc = json!({"testGroups": [
            {"tgId": 1, "testType": "GDT", "tests": [{"tcId": 1}, {"tcId": 2}]},
        ]});
        let rsa = units(suite_of("RSA", Some("sigGen")), &doc);
        assert_eq!(rsa.len(), 1);
        assert_eq!((rsa[0].case, rsa[0].weight), (None, 2));
        let primitive = |directory: &str| {
            let suite = SUITES
                .iter()
                .position(|s| s.directory == directory)
                .expect("registered");
            units(suite, &doc).len()
        };
        assert_eq!(primitive("RSA-decryptionPrimitive-1.0"), 1);
        // The later revision names a key with each case.
        assert_eq!(primitive("RSA-DecryptionPrimitive-Sp800-56Br2"), 2);
        // The file gives ECDSA's key, or else every unit draws the same
        // one first, so its cases are split.
        assert_eq!(units(suite_of("ECDSA", Some("sigGen")), &doc).len(), 2);
        assert_eq!(units(suite_of("RSA", Some("sigVer")), &doc).len(), 2);
    }

    #[test]
    fn weights_follow_length_and_parameter_set() {
        let ldt = json!({"largeMsg": {"fullLength": 1u64 << 36}});
        assert_eq!(weight(&json!({}), Some(&ldt), 4, false), 1 << 13);
        let set = |name| json!({"parameterSet": name});
        let w = |name| weight(&set(name), Some(&json!({})), 7, true);
        assert!(w("SLH-DSA-SHA2-128s") > 10 * w("SLH-DSA-SHA2-128f"));
        assert!(w("SLH-DSA-SHAKE-192s") > w("SLH-DSA-SHAKE-128s"));
        // 7 * 512 * 35 * 15 + 14 * 4096 hashes.
        assert_eq!(w("SLH-DSA-SHA2-128s"), 193);
        // Only a signature climbs the hypertree.
        let verify =
            weight(&set("SLH-DSA-SHA2-128s"), Some(&json!({})), 7, false);
        assert_eq!(verify, 1);
        let mct = json!({"testType": "MCT"});
        assert_eq!(weight(&mct, Some(&json!({})), 1, false), MCT);
        assert_eq!(weight(&json!({}), None, 914, false), 914);
    }

    #[test]
    fn units_split_slh_dsa_signing_by_case() {
        let signing = SUITES
            .iter()
            .position(|s| s.algorithm == "SLH-DSA" && s.mode == Some("sigGen"))
            .expect("registered");
        let doc = json!({"testGroups": [
            {"tgId": 1, "testType": "AFT", "tests": [{"tcId": 1}, {"tcId": 2}]},
        ]});
        let got = units(signing, &doc);
        assert_eq!(got.len(), 2);
        assert!(got.iter().all(|u| u.suite == signing && u.case.is_some()));
    }

    #[test]
    fn shares_parse_as_k_of_n() {
        assert_eq!("2/3".parse::<Share>().ok(), Share::try_new(2, 3).ok());
        assert_eq!(" 1 / 1 ".parse::<Share>().ok(), Share::try_new(1, 1).ok());
        for bad in ["", "3", "0/3", "4/3", "1/0", "a/3", "1/3/5"] {
            assert!(bad.parse::<Share>().is_err(), "{bad:?}");
        }
    }

    /// Units of `weights`, a case each of one group.
    fn weighed(weights: &[u64]) -> Vec<Unit> {
        weights
            .iter()
            .enumerate()
            .map(|(case, &weight)| Unit {
                suite: 0,
                group: 0,
                case: Some(case),
                weight,
            })
            .collect()
    }

    #[test]
    fn a_deal_puts_every_unit_in_one_share() {
        let all = weighed(&[5, 1, 9, 3, 3, 7, 2, 8, 1, 4]);
        for n in 1..=4 {
            let of = deal(&all, n);
            assert_eq!(of.len(), all.len());
            assert!(of.iter().all(|&s| s < n));
            // Each unit is in exactly one share, so the shares
            // together answer each exactly once.
            let counted: usize =
                (0..n).map(|s| of.iter().filter(|&&o| o == s).count()).sum();
            assert_eq!(counted, all.len());
        }
    }

    #[test]
    fn a_deal_balances_the_weights() {
        // Eight heavy trees and many light ones, as LMS key
        // generation has.
        let mut weights = vec![11_306; 8];
        weights.extend([2_506; 3]);
        weights.extend([3_293; 3]);
        weights.extend([50; 50]);
        let all = weighed(&weights);
        let n = 3;
        let of = deal(&all, n);
        let load: Vec<u64> = (0..n)
            .map(|s| {
                (0..all.len())
                    .filter(|&u| of[u] == s)
                    .map(|u| all[u].weight)
                    .sum()
            })
            .collect();
        let heaviest = weights.iter().copied().max().unwrap_or(0);
        let (most, least) = (load.iter().max(), load.iter().min());
        assert!(most.zip(least).is_some_and(|(m, l)| m - l <= heaviest));
    }

    #[test]
    fn a_deal_depends_only_on_the_weights() {
        let all = weighed(&[4, 4, 4, 1, 1]);
        assert_eq!(deal(&all, 2), deal(&all, 2));
        // Heaviest first, ties in order, each to the lightest share.
        assert_eq!(deal(&all, 2), vec![0, 1, 0, 1, 1]);
    }
}

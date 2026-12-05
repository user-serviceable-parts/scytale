//! The measuring: what is measured, how a figure is made of samples,
//! the table and the JSON document, and the comparison of two of
//! those. `BENCHMARKING.md` at the top of the repository says how to
//! run it and how to read what it prints; this says how it works.
//!
//! A primitive that runs over a buffer is reported at six sizes, from
//! one block to sixteen kilobytes. One whose cost is the call rather
//! than the data, which is every key operation, both key derivations
//! and the two format-preserving modes, is reported as operations a
//! second and the time one takes.
//!
//! Every figure comes in two units read around the same work: cycles,
//! from the kernel's counter through `perf_event_open` where there is
//! one, and CPU time on this thread. A figure is the median of
//! thirty-one samples, not a mean over one long run, since an
//! interrupt, a migration, or a neighbour on the other thread of the
//! core only ever slows a sample and never speeds one; the spread of
//! the middle half is kept with it. Within a section the cells are
//! sampled in rounds, one sample of every cell and then the next, so
//! that a clock drifting over the minutes lands on every row of the
//! section alike instead of on whichever rows came last.
//!
//! Everything is built from the public types, and what chooses the
//! code under them is the context each is built with, as it is for
//! any caller. The throughput rows are measured once per feature
//! profile the types publish (see [`scytale::features`]), each a
//! context their values are built with; what a value builds as it
//! runs follows it. The first is the set the
//! processor reports; the same set with `isolated` follows, then each
//! published profile, then `none`. A row is measured under a later
//! profile only when that profile moves it onto code no earlier one
//! measured, so nothing is measured twice and every combination a
//! caller can reach is measured once. The operations are measured
//! under the reported set alone.
//!
//! That is the order of measuring, and not of reading. The rows are
//! kept and the report is written at the end, an algorithm at a
//! time: by group, by name, and under a name every kernel it was
//! measured on, each named by the features that select it.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::ops::{Deref, DerefMut};
use std::process::ExitCode;
use std::ptr::NonNull;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cpu_time::ThreadTime;
use serde_json::{Value, json};

use scytale::Key;
use scytale::aead::{
    Aead, Aegis128L, Aegis128X2, Aegis128X4, Aegis256, Aegis256X2, Aegis256X4,
    Ccm, ChaCha20Poly1305, Gcm, GcmSiv, XChaCha20Poly1305, Xpn,
};
use scytale::cipher::aes::{Aes128, Aes256};
use scytale::cipher::chacha20;
use scytale::cipher::mode::{Cbc, Cfb1, Cfb8, Cfb128, Ctr, Kw, Kwp, Ofb, Xts};
use scytale::cipher::mode::{Ff1, Ff3_1};
use scytale::cipher::{BlockCipher, aes};

use scytale::Context;
use scytale::Error;
use scytale::Random;
use scytale::features::{self, Dispatcher, Feature, Features};
use scytale::hash::blake2::{Blake2b256, Blake2b512};
use scytale::hash::sha1::Sha1;
use scytale::hash::sha3::TupleHash128;
use scytale::hash::{Hash, Xof, XofReader};
use scytale::hash::{sha2, sha3};
use scytale::kdf::{argon2, hkdf, one_step, pbkdf2, sp800_108, tls12, x963};
use scytale::kex::{ecdh, x448, x25519};
use scytale::mac::Mac;
use scytale::mac::cmac::Cmac;
use scytale::mac::hmac::Hmac;
use scytale::mac::kmac::Kmac128;
use scytale::mac::poly1305::Poly1305;
use scytale::pke::hpke;
use scytale::pke::rsa as oaep;
use scytale::random::{CtrDrbg, Entropy, HashDrbg, HmacDrbg};
use scytale::sig::{ecdsa, ed448, ed25519, rsa};

/// Buffer sizes reported, the ones `openssl speed` uses.
const SIZES: [usize; 6] = [16, 64, 256, 1024, 8192, 16384];

/// CPU time spent on each cell unless `--seconds` says otherwise.
const DEFAULT_BUDGET: Duration = Duration::from_millis(1000);

/// How long a calibration batch should last. Long enough that the two
/// clock reads around it are lost in the noise, short enough that
/// finding the batch size costs little.
const CALIBRATION: Duration = Duration::from_millis(10);

/// Ceiling on the calibrated batch, so that an operation too quick to
/// reach [`CALIBRATION`] cannot spin the search forever.
const MAX_BATCH: u64 = 1 << 32;

/// Samples a cell is measured in. Odd, so the median is one of them.
const SAMPLES: usize = 31;

/// Spread of the middle half of a cell's samples, as a fraction of the
/// median, past which the cell is marked noisy.
const NOISY: f64 = 0.05;

/// Alignment of every buffer measured: a page, so that where a buffer
/// falls in a cache line and a page is the same on every run.
const PAGE: usize = 4096;

/// One operation, ready to run over a buffer.
///
/// Boxed and called through the vtable, which costs a couple of
/// nanoseconds an iteration. That is invisible at the larger sizes
/// and a few percent at sixteen bytes, and it falls on every row
/// alike, so rows stay comparable with each other.
type Operation<'a> = Box<dyn FnMut(&mut [u8]) + 'a>;

/// A named operation.
type Task<'a> = (&'static str, Operation<'a>);

/// Does what the command line asks: measures, or compares two saved
/// documents, or checks the harness.
///
/// With no arguments at all it checks the harness and measures
/// nothing. That is how cargo runs a bench target for `cargo test
/// --benches` or `--all-targets`, where a sweep of minutes is not
/// what was asked for; `cargo bench` always passes `--bench`.
pub fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let as_a_test = arguments.is_empty();
    match run(arguments.into_iter(), as_a_test) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("speed: {message}");
            ExitCode::FAILURE
        }
    }
}

/// [`main`], with its failures as what went wrong.
fn run(
    arguments: impl Iterator<Item = String>,
    as_a_test: bool,
) -> Result<(), String> {
    let Some(mut options) = Options::parse(arguments)? else {
        // `--help`, which has printed itself.
        return Ok(());
    };
    options.self_test |= as_a_test;
    if options.self_test {
        return self_test()
            .then_some(())
            .ok_or_else(|| String::from("the self-test failed"));
    }
    // Comparing measures nothing, so the profile does not matter.
    if let Some((old, new)) = &options.compare {
        let comparison = compare_files(old, new)?;
        print!("{}", comparison.text);
        return match comparison.worse {
            0 => Ok(()),
            worse => Err(format!("{worse} figures are worse beyond the noise")),
        };
    }
    // A build with debug assertions left on is not the profile
    // `cargo bench` uses, so any figure it produced would describe
    // unoptimised code rather than the code that ships.
    if cfg!(debug_assertions) {
        println!(
            "speed: this build has debug assertions on, so any figure\n\
             would describe unoptimised code. Checking the harness\n\
             instead; `cargo bench -p scytale` measures."
        );
        return self_test()
            .then_some(())
            .ok_or_else(|| String::from("the self-test failed"));
    }
    let started = unix_seconds();
    let mut run = Run::new(options);
    let ran = report(&mut run);
    let finished = unix_seconds();
    if let Some(path) = &run.options.json {
        let document = document(&run, started, finished);
        write_json(path, &document).map_err(|e| format!("{path}: {e}"))?;
    }
    // Nothing ran. With filters that is a request for rows which do
    // not exist, which `report` has just explained; there is nothing
    // to measure and nothing wrong. With no filters it means the
    // harness itself measured nothing, which is a fault.
    if !ran && run.options.filters.is_empty() {
        return Err(String::from("no filters, and still nothing measured"));
    }
    Ok(())
}

/// Seconds since the Unix epoch, for the document's timestamps.
fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Writes the document, pretty-printed.
fn write_json(path: &str, document: &Value) -> Result<(), String> {
    let text =
        serde_json::to_string_pretty(document).map_err(|e| e.to_string())?;
    fs::write(path, text + "\n").map_err(|e| e.to_string())
}

/// What the command line asked for.
#[derive(Clone)]
struct Options {
    /// CPU time to spend on each cell.
    budget: Duration,
    /// Words that a row's name must all contain to be run.
    filters: Vec<String>,
    /// Check the harness itself instead of benchmarking.
    self_test: bool,
    /// Where to write the figures as JSON, if anywhere.
    json: Option<String>,
    /// Two documents to compare instead of measuring.
    compare: Option<(String, String)>,
}

impl Options {
    /// Parses arguments, or returns `None` when the work is done
    /// already, as it is for `--help`.
    fn parse(
        args: impl Iterator<Item = String>,
    ) -> Result<Option<Self>, String> {
        let mut options = Options {
            budget: DEFAULT_BUDGET,
            filters: Vec::new(),
            self_test: false,
            json: None,
            compare: None,
        };
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--help" | "-h" => {
                    print!("{USAGE}");
                    return Ok(None);
                }
                "--self-test" => options.self_test = true,
                "--seconds" => {
                    let value = args
                        .next()
                        .ok_or("--seconds wants a number of seconds")?;
                    let seconds: f64 = value
                        .parse()
                        .map_err(|_| format!("not a number: {value}"))?;
                    if !(seconds.is_finite() && seconds > 0.0) {
                        return Err(format!("not a duration: {value}"));
                    }
                    options.budget = Duration::from_secs_f64(seconds);
                }
                "--json" => {
                    let path = args.next().ok_or("--json wants a path")?;
                    options.json = Some(path);
                }
                "--compare" => {
                    let wants = "--compare wants two JSON paths";
                    let old = args.next().ok_or(wants)?;
                    let new = args.next().ok_or(wants)?;
                    options.compare = Some((old, new));
                }
                // Cargo appends this when it runs a bench target,
                // saying only that this is a benchmark run, which is
                // what the target does anyway.
                "--bench" => {}
                // Cargo appends this one instead when a bench
                // target is reached through `cargo test`.
                "--test" => options.self_test = true,
                other if other.starts_with('-') => {
                    return Err(format!("unknown option: {other}"));
                }
                other => options.filters.push(other.to_ascii_lowercase()),
            }
        }
        Ok(Some(options))
    }

    /// Whether a row belongs in this run. Every filter word must
    /// appear somewhere in what `describes` it: its group, its name,
    /// the kernel it runs, and `default` where that is the kernel the
    /// library picks here. So `gcm none` narrows to the GCM rows of
    /// the portable code. A word may offer alternatives separated by
    /// commas, so `ctr,ecb-enc` keeps rows matching either.
    ///
    /// The two go together: a comparison between rows only means
    /// anything when they were measured in the same run, since the
    /// clock and which core the thread lands on both move between
    /// runs, and a conjunction alone cannot ask for two rows.
    fn wants(&self, describes: &str) -> bool {
        self.filters.iter().all(|filter| {
            filter.split(',').any(|word| describes.contains(word))
        })
    }
}

const USAGE: &str = "\
usage: cargo bench -p scytale -- [options] [filter...]

  --seconds N   CPU time to spend on each measurement (default 1)
  --json PATH   also write every figure, with its spread, as JSON
  --compare OLD NEW
                compare two such documents instead of measuring;
                fails when a figure is worse beyond the noise
  --self-test   check the harness instead of benchmarking
  --help        this text

A filter is a bare word; a row runs when its group, its name and the
features that select its kernel together contain every filter given.
Commas inside a word offer alternatives, so `none ctr,ecb-enc` keeps
both of those rows, measured in the one run and so comparable. The
word `default` picks the kernel the library chooses on this machine.
";

/// One run: what was asked for, the clocks, and every row measured
/// so far, kept for the JSON document.
struct Run {
    options: Options,
    clock: Clock,
    rows: Vec<Row>,
}

impl Run {
    fn new(options: Options) -> Self {
        Run {
            options,
            clock: Clock::open(),
            rows: Vec::new(),
        }
    }
}

/// Measures every section the filters allow, and says whether any
/// row ran.
fn report(run: &mut Run) -> bool {
    // One pass of every family per feature profile, the context its
    // values are built under. The first is the set the processor
    // reports, which is what a caller gets; each later one measures
    // only the rows it moves onto other code.
    let mut ran = false;
    let mut seen = Vec::new();
    for (index, profile) in profiles().into_iter().enumerate() {
        // `profiles` kept only the sets a context allows.
        let Ok(ctx) = Context::try_new(profile) else {
            continue;
        };
        let mut under = Under {
            profile,
            ctx,
            index,
            name: profile.to_string(),
            seen: &mut seen,
        };
        ran |= aes_section(&mut under, run);
        ran |= hash_section(&mut under, run);
        ran |= chacha_section(&mut under, run);
        ran |= sha3_section(&mut under, run);
        ran |= blake2_section(&mut under, run);
        ran |= other_section(&mut under, run);
    }

    ran |= kdf_ops(run);
    ran |= kex_ops(run);
    ran |= sig_ops(run);
    ran |= pq_sig_ops(run);
    ran |= kem_ops(run);
    ran |= pke_ops(run);
    ran |= fpe_ops(run);

    if ran {
        // Measured a profile at a time; read an algorithm at a time.
        run.rows.sort_by(Row::in_order);
        print!("{}", report_text(run));
    } else {
        explain(&run.options.filters);
    }
    ran
}

/// The groups of the report, in the order they are printed: the
/// library's own modules, each named for what its contents are for.
const GROUPS: [&str; 10] = [
    "aead", "cipher", "hash", "kdf", "kem", "kex", "mac", "pke", "random",
    "sig",
];

/// Which group a row is printed under, or `None` for a name nothing
/// here knows. This is the one place a row is classified.
fn group(row: &str) -> Option<&'static str> {
    // A list names a row, or the algorithm several rows are the
    // operations of.
    let listed = |rows: &[&str]| {
        rows.iter().any(|name| {
            row.strip_prefix(name)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
        })
    };
    let group = if listed(&KDF_JOBS) {
        "kdf"
    } else if listed(&KEX_JOBS) {
        "kex"
    } else if listed(&SIG_JOBS) || listed(&PQ_SIG_JOBS) {
        "sig"
    } else if listed(&KEM_JOBS) {
        "kem"
    } else if listed(&PKE_JOBS) {
        "pke"
    } else if listed(&FPE_JOBS) {
        // Modes of a block cipher, though they work on digits.
        "cipher"
    } else if row.contains("drbg") {
        "random"
    } else if row.starts_with("aegis-")
        || row.contains("poly1305-")
        || ["-gcm-", "-xpn-", "-ccm-"]
            .iter()
            .any(|mode| row.contains(mode))
    {
        "aead"
    } else if row.ends_with("gmac")
        || row.ends_with("cmac")
        || row.starts_with("hmac-")
        || row.starts_with("kmac")
        || row == "poly1305"
    {
        "mac"
    } else if row.starts_with("sha")
        || row.starts_with("blake2b")
        || row.starts_with("tuplehash")
    {
        "hash"
    } else if row.starts_with("aes-") || row.starts_with("chacha20") {
        "cipher"
    } else {
        return None;
    };
    Some(group)
}

/// What a row's name ends with when it names one operation of
/// several an algorithm has, and where that operation comes among
/// them: the order they are done in, so that encryption is read
/// before decryption and a key is made before it signs.
const OPERATIONS: [(&str, usize); 16] = [
    ("-keygen", 0),
    ("-public-key", 1),
    ("-encapsulate", 2),
    ("-decapsulate", 4),
    ("-enc", 2),
    ("-encrypt", 2),
    ("-seal", 2),
    ("-wrap", 2),
    ("-sign", 2),
    ("-agree", 2),
    ("-sign-hedged", 3),
    ("-dec", 4),
    ("-decrypt", 4),
    ("-open", 4),
    ("-unwrap", 4),
    ("-verify", 4),
];

/// A row's name as the algorithm and the place of its operation.
fn operation(row: &str) -> (&str, usize) {
    OPERATIONS
        .iter()
        .find_map(|(suffix, place)| {
            row.strip_suffix(suffix)
                .map(|algorithm| (algorithm, *place))
        })
        .unwrap_or((row, 0))
}

/// Alphabetical order, but with a run of digits read as the number
/// it is, so that `ml-kem-512` comes before `ml-kem-1024` and `sha-1`
/// before `sha-256`.
fn natural(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        let digits =
            |s: &[u8]| s.iter().take_while(|c| c.is_ascii_digit()).count();
        match (a.first(), b.first()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let (m, n) = (digits(a), digits(b));
                if m > 0 && n > 0 {
                    // Neither run is long enough to overflow: a row
                    // name has a handful of digits at most.
                    let number = |s: &[u8]| {
                        s.iter().fold(0u64, |v, c| {
                            v.saturating_mul(10)
                                .saturating_add(u64::from(c - b'0'))
                        })
                    };
                    match number(&a[..m]).cmp(&number(&b[..n])) {
                        Ordering::Equal => {
                            a = &a[m..];
                            b = &b[n..];
                        }
                        other => return other,
                    }
                } else if x == y {
                    a = &a[1..];
                    b = &b[1..];
                } else {
                    return x.cmp(y);
                }
            }
        }
    }
}

/// Where what `row` runs under the profile numbered `index` comes
/// among the row's kernels: the one the reported set picks first,
/// whatever it is, and the rest as the library prefers them. That
/// preference is the published order of the types that decide the
/// row, the last of them counting most, since that is the
/// construction itself and the ones before it are what it is built
/// on.
fn standing(row: &str, profile: Features, index: usize) -> Vec<usize> {
    let mut place = vec![usize::from(index != 0)];
    place.extend(choice(row, profile).into_iter().rev());
    place
}

/// The least set of features that selects what `row` runs under
/// `profile`: what each type deciding the row asks for, together.
/// This is what names a kernel, since the kernels themselves have no
/// public names. Empty for a row with nothing to choose.
fn kernel(row: &str, profile: Features) -> String {
    let chosen: Vec<Features> = deciders(row)
        .iter()
        .filter_map(|profiles| {
            profiles().iter().find(|p| p.is_subset(profile)).copied()
        })
        .collect();
    if chosen.is_empty() {
        return String::new();
    }
    let needs = chosen
        .into_iter()
        .fold(Features::new(), |all, one| all.union(one));
    let text = needs.to_string();
    // The architecture is the same for every row and is said once,
    // at the top.
    match text.split_once('/') {
        Some((_, features)) => features.to_string(),
        None => text,
    }
}

/// How a row is described to the filters; see [`Options::wants`].
fn describe(row: &str, kernel: &str, default: bool) -> String {
    let group = group(row).unwrap_or_default();
    let default = if default { " default" } else { "" };
    format!("{group} {row} {kernel}{default}")
}

/// Every row name the harness knows, for saying what a filter could
/// have meant.
///
/// The lists are per family and live beside the code that measures
/// each, so this gathers them rather than being a second copy to keep
/// in step.
fn every_row_name() -> impl Iterator<Item = &'static str> {
    ALGORITHMS
        .iter()
        .chain(HASHES.iter())
        .chain(SHA3.iter())
        .chain(BLAKE2.iter())
        .chain(CHACHA.iter())
        .chain(OTHER.iter())
        .chain(KDF_JOBS.iter())
        .chain(KEX_JOBS.iter())
        .chain(SIG_JOBS.iter())
        .chain(PQ_SIG_JOBS.iter())
        .chain(KEM_JOBS.iter())
        .chain(PKE_JOBS.iter())
        .chain(FPE_JOBS.iter())
        .copied()
}

/// Says what a filter that selected nothing could have meant.
///
/// Nearly always one word is spelt right but asks for a row that does
/// not exist, or two words are each fine and have no row in common --
/// `ctr aes-256`, where counter mode has only a 128-bit row. Showing
/// each word beside the rows it does match makes both visible.
fn explain(filters: &[String]) {
    eprintln!("speed: no row matches every filter word.");
    for filter in filters {
        let matched: Vec<&str> = every_row_name()
            .filter(|name| filter.split(',').any(|word| name.contains(word)))
            .collect();
        if matched.is_empty() {
            eprintln!(
                "  {filter:<16} no row name holds this; \
                 a group or a feature, perhaps?"
            );
        } else {
            eprintln!("  {filter:<16} {}", matched.join(" "));
        }
    }
    eprintln!(
        "A row runs when its group, its name and its kernel \
         together hold\nevery word given. Commas inside a word offer \
         alternatives; see --help."
    );
}

/// A dispatching type's published profiles, best first.
type Profiles = fn() -> &'static [Features];

/// Every dispatching type a throughput row is built on.
const TYPES: &[Profiles] = &[
    <Aes128 as Dispatcher>::profiles,
    <Aes256 as Dispatcher>::profiles,
    <Cbc<Aes128> as Dispatcher>::profiles,
    <Cfb128<Aes128> as Dispatcher>::profiles,
    <Ofb<Aes128> as Dispatcher>::profiles,
    <Cfb8<Aes128> as Dispatcher>::profiles,
    <Cfb1<Aes128> as Dispatcher>::profiles,
    <Kw<Aes128> as Dispatcher>::profiles,
    <Ctr<Aes128> as Dispatcher>::profiles,
    <Ctr<Aes256> as Dispatcher>::profiles,
    <Xts<Aes128> as Dispatcher>::profiles,
    <Gcm<Aes128> as Dispatcher>::profiles,
    <Gcm<Aes256> as Dispatcher>::profiles,
    GcmSiv::<Aes128>::profiles,
    <Ccm<Aes128> as Dispatcher>::profiles,
    <Xpn<Aes128> as Dispatcher>::profiles,
    <Sha1 as Dispatcher>::profiles,
    <sha2::Sha256 as Dispatcher>::profiles,
    <sha2::Sha512 as Dispatcher>::profiles,
    <sha3::Sha3_256 as Dispatcher>::profiles,
    <chacha20::ChaCha20 as Dispatcher>::profiles,
    <Poly1305 as Dispatcher>::profiles,
    <ChaCha20Poly1305 as Dispatcher>::profiles,
    <XChaCha20Poly1305 as Dispatcher>::profiles,
    <Aegis128L as Dispatcher>::profiles,
    <Aegis256 as Dispatcher>::profiles,
    <Aegis128X2 as Dispatcher>::profiles,
    <Aegis128X4 as Dispatcher>::profiles,
    <Aegis256X2 as Dispatcher>::profiles,
    <Aegis256X4 as Dispatcher>::profiles,
];

const AES128: &[Profiles] = &[<Aes128 as Dispatcher>::profiles];
const AES256: &[Profiles] = &[<Aes256 as Dispatcher>::profiles];
const SHA256: &[Profiles] = &[<sha2::Sha256 as Dispatcher>::profiles];
const SHA512: &[Profiles] = &[<sha2::Sha512 as Dispatcher>::profiles];
const SHA3_256: &[Profiles] = &[<sha3::Sha3_256 as Dispatcher>::profiles];

/// The dispatching types whose choices decide what code runs `row`.
/// A row on none, BLAKE2b's, is measured once.
fn deciders(row: &str) -> &'static [Profiles] {
    match row {
        "aes-128-cbc-enc" | "aes-128-cbc-dec" => &[
            <Aes128 as Dispatcher>::profiles,
            <Cbc<Aes128> as Dispatcher>::profiles,
        ],
        "aes-128-cfb128-enc" | "aes-128-cfb128-dec" => &[
            <Aes128 as Dispatcher>::profiles,
            <Cfb128<Aes128> as Dispatcher>::profiles,
        ],
        "aes-128-cfb8-enc" | "aes-128-cfb8-dec" => &[
            <Aes128 as Dispatcher>::profiles,
            <Cfb8<Aes128> as Dispatcher>::profiles,
        ],
        "aes-128-cfb1-enc" | "aes-128-cfb1-dec" => &[
            <Aes128 as Dispatcher>::profiles,
            <Cfb1<Aes128> as Dispatcher>::profiles,
        ],
        "aes-128-ofb" => &[
            <Aes128 as Dispatcher>::profiles,
            <Ofb<Aes128> as Dispatcher>::profiles,
        ],
        "aes-128-kw-wrap" | "aes-128-kw-unwrap" => &[
            <Aes128 as Dispatcher>::profiles,
            <Kw<Aes128> as Dispatcher>::profiles,
        ],
        "aes-128-kwp-wrap" | "aes-128-kwp-unwrap" => &[
            <Aes128 as Dispatcher>::profiles,
            <Kwp<Aes128> as Dispatcher>::profiles,
        ],
        "aes-128-ctr" => &[
            <Aes128 as Dispatcher>::profiles,
            <Ctr<Aes128> as Dispatcher>::profiles,
        ],
        "aes-256-ctr" | "ctr-drbg" => &[
            <Aes256 as Dispatcher>::profiles,
            <Ctr<Aes256> as Dispatcher>::profiles,
        ],
        "aes-128-gmac" | "aes-128-gcm-enc" | "aes-128-gcm-dec" => &[
            <Aes128 as Dispatcher>::profiles,
            <Gcm<Aes128> as Dispatcher>::profiles,
        ],
        "aes-256-gcm-enc" | "aes-256-gcm-dec" => &[
            <Aes256 as Dispatcher>::profiles,
            <Gcm<Aes256> as Dispatcher>::profiles,
        ],
        "aes-128-gcm-siv-enc" | "aes-128-gcm-siv-dec" => {
            &[<Aes128 as Dispatcher>::profiles, GcmSiv::<Aes128>::profiles]
        }
        "aes-128-xpn-enc" | "aes-128-xpn-dec" => &[
            <Aes128 as Dispatcher>::profiles,
            <Xpn<Aes128> as Dispatcher>::profiles,
        ],
        "aes-128-ccm-enc" | "aes-128-ccm-dec" => &[
            <Aes128 as Dispatcher>::profiles,
            <Ccm<Aes128> as Dispatcher>::profiles,
        ],
        "aes-128-xts-enc" | "aes-128-xts-dec" => &[
            <Aes128 as Dispatcher>::profiles,
            <Xts<Aes128> as Dispatcher>::profiles,
        ],
        "aes-256-ecb-enc" | "aes-256-ecb-dec" => AES256,
        _ if row.starts_with("aes-128-") => AES128,
        "sha-256" | "hmac-sha-256" | "hash-drbg-sha-256"
        | "hmac-drbg-sha-256" => SHA256,
        "sha-512" | "hmac-sha-512" => SHA512,
        // One permutation under every SHA-3 function, KMAC and
        // TupleHash included.
        "sha3-256" | "sha3-512" | "shake128" | "shake256" | "kmac128"
        | "tuplehash128" => SHA3_256,
        "sha-1" => &[<Sha1 as Dispatcher>::profiles],
        "chacha20" => &[<chacha20::ChaCha20 as Dispatcher>::profiles],
        "poly1305" => &[<Poly1305 as Dispatcher>::profiles],
        "chacha20-poly1305-enc" | "chacha20-poly1305-dec" => {
            &[<ChaCha20Poly1305 as Dispatcher>::profiles]
        }
        "xchacha20-poly1305-enc" | "xchacha20-poly1305-dec" => {
            &[<XChaCha20Poly1305 as Dispatcher>::profiles]
        }
        "aegis-128l-enc" | "aegis-128l-dec" => {
            &[<Aegis128L as Dispatcher>::profiles]
        }
        "aegis-256-enc" | "aegis-256-dec" => {
            &[<Aegis256 as Dispatcher>::profiles]
        }
        "aegis-128x2-enc" | "aegis-128x2-dec" => {
            &[<Aegis128X2 as Dispatcher>::profiles]
        }
        "aegis-128x4-enc" | "aegis-128x4-dec" => {
            &[<Aegis128X4 as Dispatcher>::profiles]
        }
        "aegis-256x2-enc" | "aegis-256x2-dec" => {
            &[<Aegis256X2 as Dispatcher>::profiles]
        }
        "aegis-256x4-enc" | "aegis-256x4-dec" => {
            &[<Aegis256X4 as Dispatcher>::profiles]
        }
        _ => &[],
    }
}

/// What `row` runs under `profile`: for each type deciding it, the
/// index of the first published profile the set meets, which is how
/// the library chooses.
fn choice(row: &str, profile: Features) -> Vec<usize> {
    deciders(row)
        .iter()
        .map(|profiles| {
            profiles()
                .iter()
                .position(|p| p.is_subset(profile))
                .unwrap_or(usize::MAX)
        })
        .collect()
}

/// The profiles the throughput rows are measured under, in order: the
/// set the processor reports, the same with the caches declared
/// private, every profile the types publish, and the empty set. Those
/// this processor cannot run are left out.
fn profiles() -> Vec<Features> {
    let detected = features::detected();
    let mut out = vec![detected, detected.with(Feature::Isolated)];
    for list in TYPES {
        for &profile in list() {
            if !out.contains(&profile) {
                out.push(profile);
            }
        }
    }
    // Every list ends in the empty set; it goes last.
    out.retain(|p| !p.is_empty());
    out.push(Features::new());
    out.retain(|&p| Context::try_new(p).is_ok());
    out
}

/// One profile's sections: the context their values are built under,
/// the name they are printed under, and every row measured so far
/// with what it ran, so that no code is measured twice.
struct Under<'a> {
    profile: Features,
    /// The profile as a context, which every value here is built in.
    ctx: Context,
    /// Where the profile comes among those measured; the first is
    /// the set the processor reports.
    index: usize,
    name: String,
    seen: &'a mut Vec<(&'static str, Vec<usize>)>,
}

impl Under<'_> {
    /// Of `rows`, those the filters want here that run code not
    /// measured yet.
    fn wanted(
        &self,
        options: &Options,
        rows: &[&'static str],
    ) -> Vec<&'static str> {
        rows.iter()
            .copied()
            .filter(|row| {
                let kernel = kernel(row, self.profile);
                options.wants(&describe(row, &kernel, self.index == 0))
            })
            .filter(|row| {
                !self.seen.contains(&(*row, choice(row, self.profile)))
            })
            .collect()
    }

    /// Builds with this profile's context.
    fn build<T>(&self, f: impl FnOnce(Context) -> T) -> Option<T> {
        Some(f(self.ctx))
    }

    /// Measures `tasks` under this name and records what they ran.
    /// What the values build as they run, the AES a CTR_DRBG keys per
    /// request or GMAC's GHASH, follows the context they were built
    /// under.
    fn measure(&mut self, run: &mut Run, tasks: &mut [Task<'_>]) -> bool {
        if tasks.is_empty() {
            return false;
        }
        for (row, _) in tasks.iter() {
            self.seen.push((row, choice(row, self.profile)));
        }
        eprintln!("speed: measuring {} rows under {}", tasks.len(), self.name);
        throughput_table(run, self.profile, self.index, tasks);
        true
    }
}

/// Measures the AES rows, returning whether it ran anything.
fn aes_section(under: &mut Under<'_>, run: &mut Run) -> bool {
    let wanted = under.wanted(&run.options, &ALGORITHMS);
    if wanted.is_empty() {
        return false;
    }
    let mut keys = match under.build(Keys::<Aes128, Aes256>::try_new) {
        Some(Ok(keys)) => keys,
        Some(Err(e)) => {
            eprintln!("speed: {}: {e}", under.name);
            return false;
        }
        None => return false,
    };
    let mut tasks = keys.tasks();
    tasks.retain(|(row, _)| wanted.contains(row));
    under.measure(run, &mut tasks)
}

/// The hash rows: each family, and HMAC over it.
const HASHES: [&str; 4] =
    ["sha-256", "sha-512", "hmac-sha-256", "hmac-sha-512"];

/// Measures SHA-256 and SHA-512 and HMAC over each, returning
/// whether it ran anything.
fn hash_section(under: &mut Under<'_>, run: &mut Run) -> bool {
    let wanted = under.wanted(&run.options, &HASHES);
    if wanted.is_empty() {
        return false;
    }
    let Some((mut sha256, mut sha512, mut hmac256, mut hmac512)) =
        under.build(|ctx| {
            let sha256 = sha2::Sha256::new(ctx);
            let sha512 = sha2::Sha512::new(ctx);
            let hmac256 = Hmac::<sha2::Sha256>::new(ctx, &KEY128);
            let hmac512 = Hmac::<sha2::Sha512>::new(ctx, &KEY128);
            (sha256, sha512, hmac256, hmac512)
        })
    else {
        return false;
    };
    let mut tasks: Vec<Task<'_>> = vec![
        (
            "sha-256",
            Box::new(|d: &mut [u8]| {
                sha256.reset();
                sha256.update(d);
                black_box(sha256.finalize());
            }) as Operation<'_>,
        ),
        (
            "sha-512",
            Box::new(|d: &mut [u8]| {
                sha512.reset();
                sha512.update(d);
                black_box(sha512.finalize());
            }),
        ),
        (
            "hmac-sha-256",
            Box::new(|d: &mut [u8]| {
                Mac::reset(&mut hmac256);
                Mac::update(&mut hmac256, d);
                black_box(Mac::finalize(&mut hmac256));
            }),
        ),
        (
            "hmac-sha-512",
            Box::new(|d: &mut [u8]| {
                Mac::reset(&mut hmac512);
                Mac::update(&mut hmac512, d);
                black_box(Mac::finalize(&mut hmac512));
            }),
        ),
    ];
    tasks.retain(|(name, _)| wanted.contains(name));
    under.measure(run, &mut tasks)
}

/// The SHA-3 rows: two digests and one extendable-output function,
/// the last squeezing 32 bytes.
/// The ChaCha20 row. What is built on it dispatches inside itself,
/// so those rows are in [`OTHER`] instead.
const CHACHA: [&str; 1] = ["chacha20"];

/// Measures ChaCha20, returning whether it ran anything.
fn chacha_section(under: &mut Under<'_>, run: &mut Run) -> bool {
    let wanted = under.wanted(&run.options, &CHACHA);
    if wanted.is_empty() {
        return false;
    }
    let Some(cipher) =
        under.build(|ctx| chacha20::ChaCha20::new(ctx, &Key::from(KEY256)))
    else {
        return false;
    };
    let mut tasks: Vec<Task<'_>> = vec![(
        "chacha20",
        Box::new(|d: &mut [u8]| {
            let _ = cipher.encrypt(&NONCE, 1, d);
        }) as Operation<'_>,
    )];
    tasks.retain(|(name, _)| wanted.contains(name));
    under.measure(run, &mut tasks)
}

const SHA3: [&str; 4] = ["sha3-256", "sha3-512", "shake128", "shake256"];

/// The BLAKE2b rows: one implementation, so measured once.
const BLAKE2: [&str; 2] = ["blake2b-256", "blake2b-512"];

/// Measures BLAKE2b, returning whether it ran anything.
fn blake2_section(under: &mut Under<'_>, run: &mut Run) -> bool {
    let wanted = under.wanted(&run.options, &BLAKE2);
    if wanted.is_empty() {
        return false;
    }
    let (mut b256, mut b512) =
        (Blake2b256::new(under.ctx), Blake2b512::new(under.ctx));
    let mut tasks: Vec<Task<'_>> = vec![
        (
            "blake2b-256",
            Box::new(|d: &mut [u8]| {
                b256.reset();
                b256.update(d);
                black_box(b256.finalize());
            }) as Operation<'_>,
        ),
        (
            "blake2b-512",
            Box::new(|d: &mut [u8]| {
                b512.reset();
                b512.update(d);
                black_box(b512.finalize());
            }),
        ),
    ];
    tasks.retain(|(name, _)| wanted.contains(name));
    under.measure(run, &mut tasks)
}

/// Measures SHA-3 and SHAKE, returning whether it ran anything.
fn sha3_section(under: &mut Under<'_>, run: &mut Run) -> bool {
    let wanted = under.wanted(&run.options, &SHA3);
    if wanted.is_empty() {
        return false;
    }
    let Some((mut d256, mut d512, mut x128, mut x256)) = under.build(|ctx| {
        (
            sha3::Sha3_256::new(ctx),
            sha3::Sha3_512::new(ctx),
            sha3::Shake128::new(ctx),
            sha3::Shake256::new(ctx),
        )
    }) else {
        return false;
    };
    let mut tasks: Vec<Task<'_>> = vec![
        (
            "sha3-256",
            Box::new(|d: &mut [u8]| {
                d256.reset();
                d256.update(d);
                black_box(d256.finalize());
            }) as Operation<'_>,
        ),
        (
            "sha3-512",
            Box::new(|d: &mut [u8]| {
                d512.reset();
                d512.update(d);
                black_box(d512.finalize());
            }),
        ),
        (
            "shake128",
            Box::new(|d: &mut [u8]| {
                x128.reset();
                x128.update(d);
                let mut out = [0u8; 32];
                x128.finalize_xof().squeeze(&mut out);
                black_box(out);
            }),
        ),
        (
            "shake256",
            Box::new(|d: &mut [u8]| {
                x256.reset();
                x256.update(d);
                let mut out = [0u8; 32];
                x256.finalize_xof().squeeze(&mut out);
                black_box(out);
            }),
        ),
    ];
    tasks.retain(|(name, _)| wanted.contains(name));
    under.measure(run, &mut tasks)
}

/// The rows that belong to no family above.
const OTHER: [&str; 23] = [
    "sha-1",
    "ctr-drbg",
    "hash-drbg-sha-256",
    "hmac-drbg-sha-256",
    "poly1305",
    "kmac128",
    "tuplehash128",
    "chacha20-poly1305-enc",
    "chacha20-poly1305-dec",
    "xchacha20-poly1305-enc",
    "xchacha20-poly1305-dec",
    "aegis-128l-enc",
    "aegis-128l-dec",
    "aegis-256-enc",
    "aegis-256-dec",
    "aegis-128x2-enc",
    "aegis-128x2-dec",
    "aegis-128x4-enc",
    "aegis-128x4-dec",
    "aegis-256x2-enc",
    "aegis-256x2-dec",
    "aegis-256x4-enc",
    "aegis-256x4-dec",
];

/// Measures them, returning whether it ran anything.
fn other_section(under: &mut Under<'_>, run: &mut Run) -> bool {
    let wanted = under.wanted(&run.options, &OTHER);
    if wanted.is_empty() {
        return false;
    }
    // The generators are seeded rather than drawn, so a run repeats
    // and no entropy source is needed for a measurement.
    let Some((generators, macs, lanes)) = under.build(|ctx| {
        let generators = (
            CtrDrbg::try_new_seeded(ctx, &[0x5au8; 64], NoEntropy),
            HashDrbg::<sha2::Sha256, _>::try_new_seeded(
                ctx,
                &[0x5au8; 64],
                NoEntropy,
            ),
            HmacDrbg::<sha2::Sha256, _>::try_new_seeded(
                ctx,
                &[0x5au8; 64],
                NoEntropy,
            ),
        );
        let macs = (
            Sha1::new(ctx),
            Poly1305::new(ctx, &Key::from(KEY256)),
            ChaCha20Poly1305::new(ctx, &Key::from(KEY256)),
            XChaCha20Poly1305::new(ctx, &Key::from(KEY256)),
            Kmac128::new(ctx, &KEY256, b""),
            TupleHash128::new(ctx, b""),
            Aegis128L::new(ctx, &Key::from(KEY128)),
            Aegis256::new(ctx, &Key::from(KEY256)),
        );
        // Built here with the rest, under the profile: a value keeps
        // the kernel it was built with, so one built outside would
        // be the reported set's under every profile.
        let lanes = (
            Aegis128X2::new(ctx, &Key::from(KEY128)),
            Aegis128X4::new(ctx, &Key::from(KEY128)),
            Aegis256X2::new(ctx, &Key::from(KEY256)),
            Aegis256X4::new(ctx, &Key::from(KEY256)),
        );
        (generators, macs, lanes)
    }) else {
        return false;
    };
    let (Ok(mut rng), Ok(mut hash_rng), Ok(mut hmac_rng)) = generators else {
        return false;
    };
    let (mut sha1, mut mac, aead, xaead, mut kmac, mut tuple, aegis, aegis256) =
        macs;
    let mut tuple_out = [0u8; 32];
    let mut tags = [[0u8; 16]; 8];
    let (enc_tag, rest) = tags.split_at_mut(1);
    let (dec_tag, rest) = rest.split_at_mut(1);
    let (xenc_tag, rest) = rest.split_at_mut(1);
    let (xdec_tag, rest) = rest.split_at_mut(1);
    let (aegis_enc_tag, rest) = rest.split_at_mut(1);
    let (aegis_dec_tag, rest) = rest.split_at_mut(1);
    let (aegis256_enc_tag, aegis256_dec_tag) = rest.split_at_mut(1);
    let (x2, x4, y2, y4) = lanes;
    let mut tasks: Vec<Task<'_>> = vec![
        (
            "sha-1",
            Box::new(|d: &mut [u8]| {
                sha1.reset();
                sha1.update(d);
                black_box(sha1.finalize());
            }) as Operation<'_>,
        ),
        (
            "ctr-drbg",
            Box::new(|d: &mut [u8]| {
                let _ = rng.fill(d);
            }),
        ),
        (
            "hash-drbg-sha-256",
            Box::new(|d: &mut [u8]| {
                let _ = hash_rng.fill(d);
            }),
        ),
        (
            "hmac-drbg-sha-256",
            Box::new(|d: &mut [u8]| {
                let _ = hmac_rng.fill(d);
            }),
        ),
        (
            "poly1305",
            Box::new(|d: &mut [u8]| {
                mac.reset();
                mac.update(d);
                black_box(mac.finalize());
            }),
        ),
        (
            "kmac128",
            Box::new(|d: &mut [u8]| {
                kmac.update(d);
                black_box(Mac::finalize(&mut kmac));
            }),
        ),
        // The buffer as one string, as a message is one for the
        // other hashes.
        (
            "tuplehash128",
            Box::new(|d: &mut [u8]| {
                tuple.push(d);
                tuple.finalize_to(&mut tuple_out);
                black_box(&tuple_out);
            }),
        ),
        (
            "chacha20-poly1305-enc",
            Box::new(|d: &mut [u8]| {
                let _ = aead.encrypt(&NONCE, &[], d, &mut enc_tag[0]);
            }),
        ),
        // The tag never matches after the first round, which costs a
        // comparison and changes nothing else; the streaming form
        // keeps the wipe on a bad tag out of the measurement.
        (
            "chacha20-poly1305-dec",
            Box::new(|d: &mut [u8]| {
                let Ok(mut state) = aead.decryptor(&NONCE) else {
                    return;
                };
                let _ = state.update(d);
                let _ = state.verify(&dec_tag[0]);
            }),
        ),
        (
            "xchacha20-poly1305-enc",
            Box::new(|d: &mut [u8]| {
                let _ = xaead.encrypt(&XNONCE, &[], d, &mut xenc_tag[0]);
            }),
        ),
        (
            "xchacha20-poly1305-dec",
            Box::new(|d: &mut [u8]| {
                let Ok(mut state) = xaead.decryptor(&XNONCE) else {
                    return;
                };
                let _ = state.update(d);
                let _ = state.verify(&xdec_tag[0]);
            }),
        ),
        (
            "aegis-128l-enc",
            Box::new(|d: &mut [u8]| {
                let _ =
                    aegis.encrypt(&[0x24; 16], &[], d, &mut aegis_enc_tag[0]);
            }),
        ),
        (
            "aegis-128l-dec",
            Box::new(|d: &mut [u8]| {
                let mut state = aegis.decryptor(&[0x24; 16]);
                let _ = state.update(d);
                let _ = state.verify(&aegis_dec_tag[0]);
            }),
        ),
        (
            "aegis-256-enc",
            Box::new(|d: &mut [u8]| {
                let _ = aegis256.encrypt(
                    &[0x24; 32],
                    &[],
                    d,
                    &mut aegis256_enc_tag[0],
                );
            }),
        ),
        (
            "aegis-256-dec",
            Box::new(|d: &mut [u8]| {
                let mut state = aegis256.decryptor(&[0x24; 32]);
                let _ = state.update(d);
                let _ = state.verify(&aegis256_dec_tag[0]);
            }),
        ),
        (
            "aegis-128x2-enc",
            Box::new(|d: &mut [u8]| {
                let mut state = x2.encryptor(&[0x24; 16]);
                let _ = state.update(d);
                black_box(state.finalize());
            }),
        ),
        (
            "aegis-128x2-dec",
            Box::new(|d: &mut [u8]| {
                let mut state = x2.decryptor(&[0x24; 16]);
                let _ = state.update(d);
                let _ = state.verify(&[0; 16]);
            }),
        ),
        (
            "aegis-128x4-enc",
            Box::new(|d: &mut [u8]| {
                let mut state = x4.encryptor(&[0x24; 16]);
                let _ = state.update(d);
                black_box(state.finalize());
            }),
        ),
        (
            "aegis-128x4-dec",
            Box::new(|d: &mut [u8]| {
                let mut state = x4.decryptor(&[0x24; 16]);
                let _ = state.update(d);
                let _ = state.verify(&[0; 16]);
            }),
        ),
        (
            "aegis-256x2-enc",
            Box::new(|d: &mut [u8]| {
                let mut state = y2.encryptor(&[0x24; 32]);
                let _ = state.update(d);
                black_box(state.finalize());
            }),
        ),
        (
            "aegis-256x2-dec",
            Box::new(|d: &mut [u8]| {
                let mut state = y2.decryptor(&[0x24; 32]);
                let _ = state.update(d);
                let _ = state.verify(&[0; 16]);
            }),
        ),
        (
            "aegis-256x4-enc",
            Box::new(|d: &mut [u8]| {
                let mut state = y4.encryptor(&[0x24; 32]);
                let _ = state.update(d);
                black_box(state.finalize());
            }),
        ),
        (
            "aegis-256x4-dec",
            Box::new(|d: &mut [u8]| {
                let mut state = y4.decryptor(&[0x24; 32]);
                let _ = state.update(d);
                let _ = state.verify(&[0; 16]);
            }),
        ),
    ];
    tasks.retain(|(name, _)| wanted.contains(name));
    under.measure(run, &mut tasks)
}

// Operations whose cost is the call rather than a rate over a
// buffer: everything with a key pair, the two password and key
// derivations, and the format-preserving modes, which work on a
// string of symbols rather than on bytes.

/// One such operation.
type Once<'a> = Box<dyn FnMut() + 'a>;

/// A named one.
type Job<'a> = (&'static str, Once<'a>);

/// The message every signature row signs. Short, because what these
/// rows measure is the key operation and not the hash in front of
/// it.
const MESSAGE: &[u8] = b"scytale benchmark message";

/// PBKDF2 is meant to be slow, and its cost is the iteration count;
/// this is the round number nearest what a login path would use.
const ITERATIONS: u32 = 100_000;

/// The digits a format-preserving row encrypts: a card number's
/// worth, which is what the modes are for.
const DIGITS: usize = 16;

/// FF3-1's tweak is exactly seven bytes.
const FF3_TWEAK: [u8; 7] = [0x3c; 7];

/// A generator seeded rather than drawn, so that every key below is
/// the same one on every run.
fn seeded() -> Result<CtrDrbg<NoEntropy>, Error> {
    CtrDrbg::try_new_seeded(Context::default(), &[0x5au8; 64], NoEntropy)
}

/// An entropy source with nothing to give, for a generator that is
/// seeded once and never again: a measurement has to repeat, and
/// drawing from the system would be measuring the system.
#[derive(Clone, Copy, Debug, Default)]
struct NoEntropy;

impl Entropy for NoEntropy {
    fn fill(&mut self, _out: &mut [u8]) -> Result<(), Error> {
        Err(Error::ReseedRequired)
    }
}

/// Measures one group of operations, returning whether it ran any.
/// The jobs are built by the caller, which has already made the keys
/// they close over. Sampled in rounds across the group, as
/// [`throughput_table`] does.
fn ops_section(run: &mut Run, title: &str, jobs: Vec<Job<'_>>) -> bool {
    // Measured under the set the processor reports alone, which is
    // the kernel the library picks.
    let mut jobs: Vec<Job<'_>> = jobs
        .into_iter()
        .filter(|(name, _)| run.options.wants(&describe(name, "", true)))
        .collect();
    if jobs.is_empty() {
        return false;
    }
    eprintln!("speed: measuring {} operations of {title}", jobs.len());

    let budget = sample_budget(run.options.budget);
    let clock = &run.clock;
    let mut samples: Vec<Samples> = jobs
        .iter_mut()
        .map(|(_, call)| {
            Samples::calibrated(1.0, budget, &mut |batch| {
                time_calls(clock, batch, call)
            })
        })
        .collect();
    for _ in 0..SAMPLES {
        for ((_, call), samples) in jobs.iter_mut().zip(&mut samples) {
            samples.take(&mut |batch| time_calls(clock, batch, call));
        }
    }
    for ((name, _), samples) in jobs.iter().zip(samples) {
        run.rows.push(Row {
            group: group(name).unwrap_or_default(),
            name,
            kernel: String::new(),
            place: vec![0],
            kind: Kind::Ops,
            cells: vec![(None, samples.cell())],
        });
    }
    true
}

/// Whether any of `names` is wanted, so that a group can be skipped
/// before its keys are made.
fn any_wanted(names: &[&str], options: &Options) -> bool {
    names
        .iter()
        .any(|name| options.wants(&describe(name, "", true)))
}

/// One row: the name, how many of the operation run in a second, how
/// long one takes, and the cycles it costs.
fn ops_line(name: &str, cell: Option<&Cell>) -> String {
    let mut line = format!("  {name:28}");
    let Some(cell) = cell else {
        let _ = write!(line, "{:>12}{:>10}{:>14}", "-", "-", "-");
        return line;
    };
    let rate = cell.rate;
    let _ = write!(
        line,
        "{:>11.1}{}{:>10}",
        rate.median,
        mark(rate.noisy()),
        per_call(1.0 / rate.median)
    );
    match cell.cycles {
        Some(cycles) => {
            let _ =
                write!(line, "{:>13.0}{}", cycles.median, mark(cycles.noisy()));
        }
        None => {
            let _ = write!(line, "{:>13} ", "-");
        }
    }
    line
}

/// Runs `batch` calls and reads the clocks around them.
fn time_calls(
    clock: &Clock,
    batch: u64,
    call: &mut Once<'_>,
) -> Option<Reading> {
    let start = clock.read()?;
    for _ in 0..batch {
        call();
    }
    Some(clock.read()?.since(start))
}

/// A duration in the unit that shows it best.
fn per_call(seconds: f64) -> String {
    if seconds >= 1.0 {
        format!("{seconds:.2} s")
    } else if seconds >= 1e-3 {
        format!("{:.2} ms", seconds * 1e3)
    } else {
        format!("{:.2} us", seconds * 1e6)
    }
}

const KDF_JOBS: [&str; 10] = [
    "argon2id-64mib",
    "hkdf-sha-256",
    "hkdf-sha-512",
    "pbkdf2-sha-256",
    "pbkdf2-sha-512",
    "tls12-prf-sha-256",
    "sp800-108-hmac-sha-256",
    "kdf-kmac128",
    "one-step-sha-256",
    "x963-sha-256",
];

/// Key derivation: one derivation of a 32-byte key, which is what a
/// caller asks for. HKDF's cost is two hashes of a short input;
/// PBKDF2's is its iteration count, and nothing else. Argon2id runs at
/// RFC 9106's second recommended setting, 64 MiB and three passes, one
/// lane. The TLS 1.2 PRF is measured making a master secret, 48 bytes
/// from two randoms.
fn kdf_ops(run: &mut Run) -> bool {
    if !any_wanted(&KDF_JOBS, &run.options) {
        return false;
    }
    let params = argon2::Params {
        passes: 3,
        memory_kib: 64 * 1024,
        lanes: 1,
    };
    let mut work = vec![argon2::Block::ZERO; params.memory_kib as usize];
    let jobs: Vec<Job<'_>> = vec![
        (
            "argon2id-64mib",
            Box::new(move || {
                let mut out = [0u8; 32];
                let _ = argon2::argon2id(
                    &KEY128,
                    &KEY128,
                    &[],
                    &[],
                    params,
                    &mut work,
                    &mut out,
                );
                black_box(out);
            }) as Once<'_>,
        ),
        (
            "hkdf-sha-256",
            Box::new(|| {
                let mut out = [0u8; 32];
                let _ = hkdf::derive::<sha2::Sha256>(
                    Context::default(),
                    &KEY128,
                    &KEY256,
                    &[],
                    &mut out,
                );
                black_box(out);
            }),
        ),
        (
            "hkdf-sha-512",
            Box::new(|| {
                let mut out = [0u8; 32];
                let _ = hkdf::derive::<sha2::Sha512>(
                    Context::default(),
                    &KEY128,
                    &KEY256,
                    &[],
                    &mut out,
                );
                black_box(out);
            }),
        ),
        (
            "pbkdf2-sha-256",
            Box::new(|| {
                let mut out = [0u8; 32];
                let _ = pbkdf2::pbkdf2::<sha2::Sha256>(
                    Context::default(),
                    &KEY128,
                    &KEY128,
                    ITERATIONS,
                    &mut out,
                );
                black_box(out);
            }),
        ),
        (
            "pbkdf2-sha-512",
            Box::new(|| {
                let mut out = [0u8; 32];
                let _ = pbkdf2::pbkdf2::<sha2::Sha512>(
                    Context::default(),
                    &KEY128,
                    &KEY128,
                    ITERATIONS,
                    &mut out,
                );
                black_box(out);
            }),
        ),
        (
            "tls12-prf-sha-256",
            Box::new(|| {
                let mut out = [0u8; 48];
                tls12::prf::<sha2::Sha256>(
                    Context::default(),
                    &KEY256,
                    b"master secret",
                    &[&KEY256, &KEY256],
                    &mut out,
                );
                black_box(out);
            }),
        ),
        (
            "sp800-108-hmac-sha-256",
            Box::new(|| {
                let mut out = [0u8; 32];
                let mut prf =
                    Hmac::<sha2::Sha256>::new(Context::default(), &KEY256);
                let _ = sp800_108::counter(
                    &mut prf,
                    32,
                    0,
                    &[b"label", &[0], &KEY128, &[0, 0, 1, 0]],
                    &mut out,
                );
                black_box(out);
            }),
        ),
        (
            "kdf-kmac128",
            Box::new(|| {
                let mut out = [0u8; 32];
                sp800_108::kmac128(
                    Context::default(),
                    &KEY256,
                    b"label",
                    &KEY128,
                    &mut out,
                );
                black_box(out);
            }),
        ),
        (
            "one-step-sha-256",
            Box::new(|| {
                let mut out = [0u8; 32];
                let _ = one_step::hash::<sha2::Sha256>(
                    Context::default(),
                    &KEY256,
                    &[&KEY128, &[0, 0, 1, 0]],
                    &mut out,
                );
                black_box(out);
            }),
        ),
        (
            "x963-sha-256",
            Box::new(|| {
                let mut out = [0u8; 32];
                let _ = x963::derive::<sha2::Sha256>(
                    Context::default(),
                    &KEY256,
                    &[&KEY128],
                    &mut out,
                );
                black_box(out);
            }),
        ),
    ];
    ops_section(run, "kdf", jobs)
}

const KEX_JOBS: [&str; 10] = [
    "x25519-keygen",
    "x25519-agree",
    "x448-keygen",
    "x448-agree",
    "ecdh-p256-keygen",
    "ecdh-p256-agree",
    "ecdh-p384-keygen",
    "ecdh-p384-agree",
    "ecdh-p521-keygen",
    "ecdh-p521-agree",
];

/// Key agreement: deriving a public key from a secret, and the
/// shared secret from a peer's.
fn kex_ops(run: &mut Run) -> bool {
    if !any_wanted(&KEX_JOBS, &run.options) {
        return false;
    }
    // A generator each, since two rows draw at once and one
    // borrow of each is all a closure can hold.
    let (Ok(mut build), Ok(mut rng256), Ok(mut rng384), Ok(mut rng521)) =
        (seeded(), seeded(), seeded(), seeded())
    else {
        return false;
    };
    let secret = KEY256;
    let peer = x25519::public_key(&secret);
    let secret448 = [0x42u8; x448::KEY_SIZE];
    let peer448 = x448::public_key(&[0x24u8; x448::KEY_SIZE]);
    let (Ok(p256), Ok(p256_peer), Ok(p384), Ok(p384_peer)) = (
        ecdh::p256::PrivateKey::generate(Context::default(), &mut build),
        ecdh::p256::PrivateKey::generate(Context::default(), &mut build),
        ecdh::p384::PrivateKey::generate(Context::default(), &mut build),
        ecdh::p384::PrivateKey::generate(Context::default(), &mut build),
    ) else {
        return false;
    };
    let (Ok(p521), Ok(p521_peer)) = (
        ecdh::p521::PrivateKey::generate(Context::default(), &mut build),
        ecdh::p521::PrivateKey::generate(Context::default(), &mut build),
    ) else {
        return false;
    };
    let p256_public = p256_peer.public_key();
    let p384_public = p384_peer.public_key();
    let p521_public = p521_peer.public_key();
    let jobs: Vec<Job<'_>> = vec![
        (
            "x25519-keygen",
            Box::new(|| {
                black_box(x25519::public_key(&secret));
            }) as Once<'_>,
        ),
        (
            "x25519-agree",
            Box::new(|| {
                black_box(x25519::shared_secret(&secret, &peer)).ok();
            }),
        ),
        (
            "x448-keygen",
            Box::new(|| {
                black_box(x448::public_key(&secret448));
            }),
        ),
        (
            "x448-agree",
            Box::new(|| {
                black_box(x448::shared_secret(&secret448, &peer448)).ok();
            }),
        ),
        (
            "ecdh-p256-keygen",
            Box::new(|| {
                black_box(ecdh::p256::PrivateKey::generate(
                    Context::default(),
                    &mut rng256,
                ))
                .ok();
            }),
        ),
        (
            "ecdh-p256-agree",
            Box::new(|| {
                black_box(p256.shared_secret(p256_public));
            }),
        ),
        (
            "ecdh-p384-keygen",
            Box::new(|| {
                black_box(ecdh::p384::PrivateKey::generate(
                    Context::default(),
                    &mut rng384,
                ))
                .ok();
            }),
        ),
        (
            "ecdh-p384-agree",
            Box::new(|| {
                black_box(p384.shared_secret(p384_public));
            }),
        ),
        (
            "ecdh-p521-keygen",
            Box::new(|| {
                black_box(ecdh::p521::PrivateKey::generate(
                    Context::default(),
                    &mut rng521,
                ))
                .ok();
            }),
        ),
        (
            "ecdh-p521-agree",
            Box::new(|| {
                black_box(p521.shared_secret(p521_public));
            }),
        ),
    ];
    ops_section(run, "kex", jobs)
}

const SIG_JOBS: [&str; 29] = [
    "ed25519-keygen",
    "ed25519-sign",
    "ed25519-sign-hedged",
    "ed25519-verify",
    "ed448-keygen",
    "ed448-sign",
    "ed448-sign-hedged",
    "ed448-verify",
    "ecdsa-p256-keygen",
    "ecdsa-p256-sign",
    "ecdsa-p256-sign-hedged",
    "ecdsa-p256-verify",
    "ecdsa-p384-keygen",
    "ecdsa-p384-sign",
    "ecdsa-p384-sign-hedged",
    "ecdsa-p384-verify",
    "ecdsa-p521-keygen",
    "ecdsa-p521-sign",
    "ecdsa-p521-sign-hedged",
    "ecdsa-p521-verify",
    "rsa-2048-pkcs1-sign",
    "rsa-2048-pss-sign",
    "rsa-2048-pss-verify",
    "rsa-3072-pkcs1-sign",
    "rsa-3072-pss-sign",
    "rsa-3072-pss-verify",
    "rsa-4096-pkcs1-sign",
    "rsa-4096-pss-sign",
    "rsa-4096-pss-verify",
];

/// The signature schemes with a classical hardness assumption.
/// Signing dominates for RSA and verification for the curves, which
/// is the whole shape of the choice between them. The plain `sign`
/// rows are the deterministic form; the `hedged` rows add the draw
/// from the generator that `sign` makes, which is what a caller pays.
fn sig_ops(run: &mut Run) -> bool {
    if !any_wanted(&SIG_JOBS, &run.options) {
        return false;
    }
    let (Ok(mut build), Ok(mut rng256), Ok(mut rng384), Ok(mut rng521)) =
        (seeded(), seeded(), seeded(), seeded())
    else {
        return false;
    };
    let (Ok(mut hedge25519), Ok(mut hedge256)) = (seeded(), seeded()) else {
        return false;
    };
    let (Ok(mut hedge384), Ok(mut hedge521)) = (seeded(), seeded()) else {
        return false;
    };
    let ed_secret = KEY256;
    let ed_key =
        ed25519::PrivateKey::new(Context::default(), &Key::from(ed_secret));
    let ed_public = ed_key.public_key().bytes();
    let ed_signature = ed_key.sign_deterministic(MESSAGE);
    let Ok(mut hedge448) = seeded() else {
        return false;
    };
    let ed448_secret = [0x42u8; ed448::KEY_SIZE];
    let ed448_key =
        ed448::PrivateKey::new(Context::default(), &Key::from(ed448_secret));
    let ed448_public = ed448_key.public_key().bytes();
    let Ok(ed448_signature) = ed448_key.sign_deterministic(b"", MESSAGE) else {
        return false;
    };
    let (Ok(p256), Ok(p384), Ok(p521)) = (
        ecdsa::p256::PrivateKey::generate(Context::default(), &mut build),
        ecdsa::p384::PrivateKey::generate(Context::default(), &mut build),
        ecdsa::p521::PrivateKey::generate(Context::default(), &mut build),
    ) else {
        return false;
    };
    let (Ok(sig256), Ok(sig384), Ok(sig521)) = (
        p256.sign_deterministic::<sha2::Sha256>(MESSAGE),
        p384.sign_deterministic::<sha2::Sha384>(MESSAGE),
        p521.sign_deterministic::<sha2::Sha512>(MESSAGE),
    ) else {
        return false;
    };
    // Generated only when one of their rows is wanted: a 4096-bit key
    // takes seconds to find.
    let mut rsa_keys = Vec::new();
    for bits in [2048, 3072, 4096] {
        if !SIG_JOBS.iter().any(|name| {
            name.starts_with(&format!("rsa-{bits}-"))
                && run.options.wants(&describe(name, "", true))
        }) {
            continue;
        }
        let Ok(key) =
            rsa::PrivateKey::generate(Context::default(), &mut build, bits)
        else {
            return false;
        };
        let Ok(signature) =
            key.sign_pss_with_salt::<sha2::Sha256>(MESSAGE, &KEY256)
        else {
            return false;
        };
        rsa_keys.push((bits, key, signature));
    }
    let mut jobs: Vec<Job<'_>> = vec![
        (
            "ed25519-keygen",
            Box::new(|| {
                black_box(ed25519::public_key(Context::default(), &ed_secret));
            }) as Once<'_>,
        ),
        (
            "ed25519-sign",
            Box::new(|| {
                black_box(ed_key.sign_deterministic(MESSAGE));
            }),
        ),
        (
            "ed25519-sign-hedged",
            Box::new(|| {
                black_box(ed_key.sign(&mut hedge25519, MESSAGE)).ok();
            }),
        ),
        (
            "ed25519-verify",
            Box::new(|| {
                black_box(ed25519::verify(
                    Context::default(),
                    &ed_public,
                    MESSAGE,
                    &ed_signature,
                ))
                .ok();
            }),
        ),
        (
            "ed448-keygen",
            Box::new(|| {
                black_box(ed448::public_key(Context::default(), &ed448_secret));
            }),
        ),
        (
            "ed448-sign",
            Box::new(|| {
                black_box(ed448_key.sign_deterministic(b"", MESSAGE)).ok();
            }),
        ),
        (
            "ed448-sign-hedged",
            Box::new(|| {
                black_box(ed448_key.sign(&mut hedge448, b"", MESSAGE)).ok();
            }),
        ),
        (
            "ed448-verify",
            Box::new(|| {
                black_box(ed448::verify(
                    Context::default(),
                    &ed448_public,
                    b"",
                    MESSAGE,
                    &ed448_signature,
                ))
                .ok();
            }),
        ),
        (
            "ecdsa-p256-keygen",
            Box::new(|| {
                black_box(ecdsa::p256::PrivateKey::generate(
                    Context::default(),
                    &mut rng256,
                ))
                .ok();
            }),
        ),
        (
            "ecdsa-p256-sign",
            Box::new(|| {
                black_box(p256.sign_deterministic::<sha2::Sha256>(MESSAGE))
                    .ok();
            }),
        ),
        (
            "ecdsa-p256-sign-hedged",
            Box::new(|| {
                black_box(p256.sign::<sha2::Sha256, _>(&mut hedge256, MESSAGE))
                    .ok();
            }),
        ),
        (
            "ecdsa-p256-verify",
            Box::new(|| {
                black_box(
                    p256.public_key().verify::<sha2::Sha256>(MESSAGE, &sig256),
                )
                .ok();
            }),
        ),
        (
            "ecdsa-p384-keygen",
            Box::new(|| {
                black_box(ecdsa::p384::PrivateKey::generate(
                    Context::default(),
                    &mut rng384,
                ))
                .ok();
            }),
        ),
        (
            "ecdsa-p384-sign",
            Box::new(|| {
                black_box(p384.sign_deterministic::<sha2::Sha384>(MESSAGE))
                    .ok();
            }),
        ),
        (
            "ecdsa-p384-sign-hedged",
            Box::new(|| {
                black_box(p384.sign::<sha2::Sha384, _>(&mut hedge384, MESSAGE))
                    .ok();
            }),
        ),
        (
            "ecdsa-p384-verify",
            Box::new(|| {
                black_box(
                    p384.public_key().verify::<sha2::Sha384>(MESSAGE, &sig384),
                )
                .ok();
            }),
        ),
        (
            "ecdsa-p521-keygen",
            Box::new(|| {
                black_box(ecdsa::p521::PrivateKey::generate(
                    Context::default(),
                    &mut rng521,
                ))
                .ok();
            }),
        ),
        (
            "ecdsa-p521-sign",
            Box::new(|| {
                black_box(p521.sign_deterministic::<sha2::Sha512>(MESSAGE))
                    .ok();
            }),
        ),
        (
            "ecdsa-p521-sign-hedged",
            Box::new(|| {
                black_box(p521.sign::<sha2::Sha512, _>(&mut hedge521, MESSAGE))
                    .ok();
            }),
        ),
        (
            "ecdsa-p521-verify",
            Box::new(|| {
                black_box(
                    p521.public_key().verify::<sha2::Sha512>(MESSAGE, &sig521),
                )
                .ok();
            }),
        ),
    ];
    for (bits, key, signature) in &rsa_keys {
        jobs.extend(rsa_rows(*bits, key, signature.as_ref()));
    }
    ops_section(run, "sig", jobs)
}

/// The three RSA rows at one width, under the names `SIG_JOBS` gives
/// them, which list them in this order.
fn rsa_rows<'a>(
    bits: usize,
    key: &'a rsa::PrivateKey,
    signature: &'a [u8],
) -> Vec<Job<'a>> {
    let prefix = format!("rsa-{bits}-");
    let names: Vec<&'static str> = SIG_JOBS
        .iter()
        .copied()
        .filter(|name| name.starts_with(&prefix))
        .collect();
    let [pkcs1, pss, verify] = names[..] else {
        return Vec::new();
    };
    vec![
        (
            pkcs1,
            Box::new(move || {
                black_box(key.sign_pkcs1::<sha2::Sha256>(MESSAGE)).ok();
            }) as Once<'_>,
        ),
        (
            pss,
            Box::new(move || {
                black_box(
                    key.sign_pss_with_salt::<sha2::Sha256>(MESSAGE, &KEY256),
                )
                .ok();
            }),
        ),
        (
            verify,
            Box::new(move || {
                black_box(
                    key.public_key().verify_pss_with_salt_len::<sha2::Sha256>(
                        MESSAGE,
                        signature,
                        KEY256.len(),
                    ),
                )
                .ok();
            }),
        ),
    ]
}

/// A post-quantum signing key and one signature from it, bound in
/// the caller's scope so that the rows below can share them. Keys
/// are bound before the job list, since the closures borrow them.
macro_rules! pq_sig_key {
    ($key:ident, $signature:ident, $build:expr, $private:ty) => {
        let Ok($key) = <$private>::generate(Context::default(), $build) else {
            return false;
        };
        let Ok($signature) = $key.sign_deterministic(&[], MESSAGE) else {
            return false;
        };
    };
}

/// The three rows for one parameter set.
macro_rules! pq_sig_rows {
    ($jobs:expr, $key:ident, $signature:ident, $rng:expr, $private:ty,
     $name:literal) => {
        $jobs.push((
            concat!($name, "-keygen"),
            Box::new(|| {
                black_box(<$private>::generate(Context::default(), $rng)).ok();
            }) as Once<'_>,
        ));
        $jobs.push((
            concat!($name, "-sign"),
            Box::new(|| {
                black_box($key.sign_deterministic(&[], MESSAGE)).ok();
            }),
        ));
        $jobs.push((
            concat!($name, "-verify"),
            Box::new(|| {
                black_box($key.public_key().verify(&[], MESSAGE, &$signature))
                    .ok();
            }),
        ));
    };
}

const PQ_SIG_JOBS: [&str; 9] = [
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-128f",
    "slh-dsa-shake-128s",
    "slh-dsa-shake-128f",
    "hss-sha256-h10-w8",
    "hss-sha256-h5-h5-w8",
];

/// One HSS key shape under measurement: the key, its encoding, and a
/// signature to verify. Every signature spends a leaf, and the
/// sampler makes more calls than a tree holds, so the signing key is
/// put back from its encoding when it runs out: the same leaves
/// again, which only a benchmark may do, at the cost of a copy of a
/// few kilobytes once a tree.
struct HssBench<const L: usize> {
    sets: [(scytale::sig::lms::Lms, scytale::sig::lms::Lmots); L],
    der: Vec<u8>,
    signer: scytale::sig::lms::hss::PrivateKey<L>,
    public: scytale::sig::lms::hss::PublicKey,
    signature: Vec<u8>,
}

impl<const L: usize> HssBench<L> {
    fn new<R: Random>(
        rng: &mut R,
        sets: [(scytale::sig::lms::Lms, scytale::sig::lms::Lmots); L],
    ) -> Option<Self> {
        use scytale::sig::lms::hss::{PrivateKey, der_max};
        let key =
            PrivateKey::<L>::generate(Context::default(), rng, &sets).ok()?;
        let mut der = vec![0u8; der_max(L)];
        let n = key.der_bytes(&mut der).ok()?;
        der.truncate(n);
        let mut signer =
            PrivateKey::<L>::try_from_der(Context::default(), &der).ok()?;
        let mut signature = vec![0u8; signer.signature_len()];
        signer.sign(rng, MESSAGE, &mut signature).ok()?;
        Some(HssBench {
            sets,
            der,
            signer,
            public: key.public_key(),
            signature,
        })
    }

    /// The keygen, sign and verify rows, named as given.
    fn rows<'a, R: Random>(
        &'a mut self,
        jobs: &mut Vec<Job<'a>>,
        keygen_rng: &'a mut R,
        sign_rng: &'a mut R,
        names: [&'static str; 3],
    ) {
        use scytale::sig::lms::hss::PrivateKey;
        let HssBench {
            sets,
            der,
            signer,
            public,
            signature,
        } = self;
        let [keygen, sign, verify] = names;
        jobs.push((
            keygen,
            Box::new(|| {
                black_box(PrivateKey::<L>::generate(
                    Context::default(),
                    keygen_rng,
                    sets,
                ))
                .ok();
            }) as Once<'_>,
        ));
        jobs.push((
            sign,
            Box::new(|| {
                let mut out = [0u8; scytale::sig::lms::hss::signature_max(2)];
                if signer.remaining() == 0
                    && let Ok(fresh) =
                        PrivateKey::<L>::try_from_der(Context::default(), der)
                {
                    *signer = fresh;
                }
                black_box(signer.sign(sign_rng, MESSAGE, &mut out)).ok();
            }),
        ));
        jobs.push((
            verify,
            Box::new(|| {
                black_box(public.verify(MESSAGE, signature)).ok();
            }),
        ));
    }
}

/// The post-quantum signature schemes. Signing is measured in its
/// deterministic form, which is the same work as the hedged one
/// without a draw from the generator in the middle of it. SLH-DSA
/// has twelve parameter sets; the four here are the small and the
/// fast end of the 128-bit ones over each hash, SHA-2 and SHAKE, and
/// the rest fall between the pattern they show. HSS is shown as the
/// firmware-signing tree, H10 with W8, and as two H5 trees stacked,
/// whose signing cost includes a fresh lower tree every 32
/// signatures.
fn pq_sig_ops(run: &mut Run) -> bool {
    use scytale::sig::lms::{Lmots, Lms};
    if !PQ_SIG_JOBS
        .iter()
        .any(|name| any_wanted(&[name], &run.options))
    {
        return false;
    }
    let (Ok(mut build), Ok(mut r1), Ok(mut r2), Ok(mut r3)) =
        (seeded(), seeded(), seeded(), seeded())
    else {
        return false;
    };
    let (Ok(mut r4), Ok(mut r5), Ok(mut r6), Ok(mut r7)) =
        (seeded(), seeded(), seeded(), seeded())
    else {
        return false;
    };
    let (Ok(mut r8), Ok(mut r9), Ok(mut r10), Ok(mut r11)) =
        (seeded(), seeded(), seeded(), seeded())
    else {
        return false;
    };
    let h10 = [(Lms::Sha256M32H10, Lmots::Sha256N32W8)];
    let Some(mut hss_h10) = HssBench::<1>::new(&mut build, h10) else {
        return false;
    };
    let h5_h5 = [(Lms::Sha256M32H5, Lmots::Sha256N32W8); 2];
    let Some(mut hss_h5_h5) = HssBench::<2>::new(&mut build, h5_h5) else {
        return false;
    };
    pq_sig_key!(
        mldsa44,
        mldsa44_sig,
        &mut build,
        scytale::sig::ml_dsa::ml_dsa_44::PrivateKey
    );
    pq_sig_key!(
        mldsa65,
        mldsa65_sig,
        &mut build,
        scytale::sig::ml_dsa::ml_dsa_65::PrivateKey
    );
    pq_sig_key!(
        mldsa87,
        mldsa87_sig,
        &mut build,
        scytale::sig::ml_dsa::ml_dsa_87::PrivateKey
    );
    pq_sig_key!(
        slh128s,
        slh128s_sig,
        &mut build,
        scytale::sig::slh_dsa::sha2_128s::PrivateKey
    );
    pq_sig_key!(
        slh128f,
        slh128f_sig,
        &mut build,
        scytale::sig::slh_dsa::sha2_128f::PrivateKey
    );
    pq_sig_key!(
        shake128s,
        shake128s_sig,
        &mut build,
        scytale::sig::slh_dsa::shake_128s::PrivateKey
    );
    pq_sig_key!(
        shake128f,
        shake128f_sig,
        &mut build,
        scytale::sig::slh_dsa::shake_128f::PrivateKey
    );
    let mut jobs: Vec<Job<'_>> = Vec::new();
    pq_sig_rows!(
        jobs,
        mldsa44,
        mldsa44_sig,
        &mut r1,
        scytale::sig::ml_dsa::ml_dsa_44::PrivateKey,
        "ml-dsa-44"
    );
    pq_sig_rows!(
        jobs,
        mldsa65,
        mldsa65_sig,
        &mut r2,
        scytale::sig::ml_dsa::ml_dsa_65::PrivateKey,
        "ml-dsa-65"
    );
    pq_sig_rows!(
        jobs,
        mldsa87,
        mldsa87_sig,
        &mut r3,
        scytale::sig::ml_dsa::ml_dsa_87::PrivateKey,
        "ml-dsa-87"
    );
    pq_sig_rows!(
        jobs,
        slh128s,
        slh128s_sig,
        &mut r4,
        scytale::sig::slh_dsa::sha2_128s::PrivateKey,
        "slh-dsa-sha2-128s"
    );
    pq_sig_rows!(
        jobs,
        slh128f,
        slh128f_sig,
        &mut r5,
        scytale::sig::slh_dsa::sha2_128f::PrivateKey,
        "slh-dsa-sha2-128f"
    );
    pq_sig_rows!(
        jobs,
        shake128s,
        shake128s_sig,
        &mut r6,
        scytale::sig::slh_dsa::shake_128s::PrivateKey,
        "slh-dsa-shake-128s"
    );
    pq_sig_rows!(
        jobs,
        shake128f,
        shake128f_sig,
        &mut r7,
        scytale::sig::slh_dsa::shake_128f::PrivateKey,
        "slh-dsa-shake-128f"
    );
    hss_h10.rows(
        &mut jobs,
        &mut r8,
        &mut r9,
        [
            "hss-sha256-h10-w8-keygen",
            "hss-sha256-h10-w8-sign",
            "hss-sha256-h10-w8-verify",
        ],
    );
    hss_h5_h5.rows(
        &mut jobs,
        &mut r10,
        &mut r11,
        [
            "hss-sha256-h5-h5-w8-keygen",
            "hss-sha256-h5-h5-w8-sign",
            "hss-sha256-h5-h5-w8-verify",
        ],
    );
    ops_section(run, "sig-pq", jobs)
}

/// An ML-KEM key and one ciphertext under it, likewise.
macro_rules! kem_key {
    ($key:ident, $ciphertext:ident, $build:expr, $private:ty) => {
        let Ok($key) = <$private>::generate(Context::default(), $build) else {
            return false;
        };
        let Ok(($ciphertext, _)) = $key.public_key().encapsulate($build) else {
            return false;
        };
    };
}

/// The four rows for one parameter set.
macro_rules! kem_rows {
    ($jobs:expr, $key:ident, $ciphertext:ident, $keygen:expr, $encap:expr,
     $private:ty, $public:ty, $name:literal) => {
        $jobs.push((
            concat!($name, "-keygen"),
            Box::new(|| {
                black_box(<$private>::generate(Context::default(), $keygen))
                    .ok();
            }) as Once<'_>,
        ));
        // A key keeps its matrix and its hash from the moment it is
        // made, so the encapsulation row below pays for neither. This
        // is where a peer's key pays for them: what a side that
        // encapsulates once to each key it is sent spends on top.
        let bytes = $key.public_key().bytes();
        $jobs.push((
            concat!($name, "-public-key"),
            Box::new(move || {
                black_box(<$public>::try_new(Context::default(), &bytes)).ok();
            }),
        ));
        $jobs.push((
            concat!($name, "-encapsulate"),
            Box::new(|| {
                black_box($key.public_key().encapsulate($encap)).ok();
            }),
        ));
        $jobs.push((
            concat!($name, "-decapsulate"),
            Box::new(|| {
                black_box($key.decapsulate(&$ciphertext));
            }),
        ));
    };
}

const KEM_JOBS: [&str; 3] = ["ml-kem-512", "ml-kem-768", "ml-kem-1024"];

/// Key encapsulation, the three parameter sets.
fn kem_ops(run: &mut Run) -> bool {
    if !KEM_JOBS
        .iter()
        .any(|name| any_wanted(&[name], &run.options))
    {
        return false;
    }
    let (Ok(mut build), Ok(mut k1), Ok(mut e1), Ok(mut k2)) =
        (seeded(), seeded(), seeded(), seeded())
    else {
        return false;
    };
    let (Ok(mut e2), Ok(mut k3), Ok(mut e3)) = (seeded(), seeded(), seeded())
    else {
        return false;
    };
    kem_key!(
        kem512,
        kem512_ct,
        &mut build,
        scytale::kem::ml_kem::ml_kem_512::PrivateKey
    );
    kem_key!(
        kem768,
        kem768_ct,
        &mut build,
        scytale::kem::ml_kem::ml_kem_768::PrivateKey
    );
    kem_key!(
        kem1024,
        kem1024_ct,
        &mut build,
        scytale::kem::ml_kem::ml_kem_1024::PrivateKey
    );
    let mut jobs: Vec<Job<'_>> = Vec::new();
    kem_rows!(
        jobs,
        kem512,
        kem512_ct,
        &mut k1,
        &mut e1,
        scytale::kem::ml_kem::ml_kem_512::PrivateKey,
        scytale::kem::ml_kem::ml_kem_512::PublicKey,
        "ml-kem-512"
    );
    kem_rows!(
        jobs,
        kem768,
        kem768_ct,
        &mut k2,
        &mut e2,
        scytale::kem::ml_kem::ml_kem_768::PrivateKey,
        scytale::kem::ml_kem::ml_kem_768::PublicKey,
        "ml-kem-768"
    );
    kem_rows!(
        jobs,
        kem1024,
        kem1024_ct,
        &mut k3,
        &mut e3,
        scytale::kem::ml_kem::ml_kem_1024::PrivateKey,
        scytale::kem::ml_kem::ml_kem_1024::PublicKey,
        "ml-kem-1024"
    );
    ops_section(run, "kem", jobs)
}

const PKE_JOBS: [&str; 4] = [
    "rsa-2048-oaep-encrypt",
    "rsa-2048-oaep-decrypt",
    "hpke-x25519-seal",
    "hpke-x25519-open",
];

/// The HPKE suite measured: X25519, HKDF-SHA256 and AES-128-GCM.
type HpkeContext = hpke::Context<sha2::Sha256, Gcm<aes::Aes128>>;

/// Public-key encryption. The encryption key is a different type
/// from the signing one, since a key does one job. An HPKE row is a
/// whole single-shot message: setting up the context, which is the
/// key agreement and the schedule, then one short message through it.
fn pke_ops(run: &mut Run) -> bool {
    if !any_wanted(&PKE_JOBS, &run.options) {
        return false;
    }
    let (Ok(mut build), Ok(mut rng), Ok(mut ephemeral)) =
        (seeded(), seeded(), seeded())
    else {
        return false;
    };
    let Ok(key) =
        oaep::PrivateKey::generate(Context::default(), &mut build, 2048)
    else {
        return false;
    };
    let Ok(recipient) =
        hpke::x25519::PrivateKey::generate(Context::default(), &mut build)
    else {
        return false;
    };
    let recipient_public = *recipient.public_key();
    let Ok((enc, mut context)) = recipient_public
        .sender::<sha2::Sha256, Gcm<aes::Aes128>, _>(&mut build, b"bench")
    else {
        return false;
    };
    let mut sealed = MESSAGE.to_vec();
    let mut sealed_tag = [0u8; hpke::TAG_SIZE];
    if context.encrypt(&[], &mut sealed, &mut sealed_tag).is_err() {
        return false;
    }
    let Ok(ciphertext) = key.public_key().encrypt_oaep::<sha2::Sha256, _>(
        &mut build,
        &[],
        MESSAGE,
    ) else {
        return false;
    };
    let jobs: Vec<Job<'_>> = vec![
        (
            "rsa-2048-oaep-encrypt",
            Box::new(|| {
                black_box(key.public_key().encrypt_oaep::<sha2::Sha256, _>(
                    &mut rng,
                    &[],
                    MESSAGE,
                ))
                .ok();
            }) as Once<'_>,
        ),
        (
            "rsa-2048-oaep-decrypt",
            Box::new(|| {
                let mut out = [0u8; 256];
                black_box(key.decrypt_oaep::<sha2::Sha256>(
                    &[],
                    ciphertext.as_ref(),
                    &mut out,
                ))
                .ok();
            }),
        ),
        (
            "hpke-x25519-seal",
            Box::new(|| {
                let sent: Result<(_, HpkeContext), _> =
                    recipient_public.sender(&mut ephemeral, b"bench");
                let Ok((enc, mut context)) = sent else {
                    return;
                };
                let mut data = [0u8; MESSAGE.len()];
                data.copy_from_slice(MESSAGE);
                let mut tag = [0u8; hpke::TAG_SIZE];
                context.encrypt(&[], &mut data, &mut tag).ok();
                black_box((enc, data, tag));
            }),
        ),
        (
            "hpke-x25519-open",
            Box::new(|| {
                let opened: Result<HpkeContext, _> =
                    recipient.recipient(&enc, b"bench");
                let Ok(mut context) = opened else {
                    return;
                };
                let mut data = [0u8; MESSAGE.len()];
                data.copy_from_slice(&sealed);
                context.decrypt(&[], &mut data, &sealed_tag).ok();
                black_box(data);
            }),
        ),
    ];
    ops_section(run, "pke", jobs)
}

const FPE_JOBS: [&str; 2] = ["ff1-radix10", "ff3-1-radix10"];

/// The format-preserving modes, which work on a string of symbols
/// rather than on bytes: sixteen decimal digits, a card number's
/// worth, which is what they exist for.
fn fpe_ops(run: &mut Run) -> bool {
    if !any_wanted(&FPE_JOBS, &run.options) {
        return false;
    }
    let (Ok(ff1), Ok(ff3)) = (
        Ff1::<Aes128>::try_new(Context::default(), &Key::from(KEY128), 10),
        Ff3_1::<Aes128>::try_new(Context::default(), &Key::from(KEY128), 10),
    ) else {
        return false;
    };
    let mut digits = [0u16; DIGITS];
    for (i, d) in digits.iter_mut().enumerate() {
        *d = (i % 10) as u16;
    }
    let mut ff1_digits = digits;
    let mut ff3_digits = digits;
    let jobs: Vec<Job<'_>> = vec![
        (
            "ff1-radix10",
            Box::new(move || {
                let _ = ff1.encrypt(&[], &mut ff1_digits);
                black_box(&ff1_digits);
            }) as Once<'_>,
        ),
        (
            "ff3-1-radix10",
            Box::new(move || {
                let _ = ff3.encrypt(&FF3_TWEAK, &mut ff3_digits);
                black_box(&ff3_digits);
            }),
        ),
    ];
    ops_section(run, "fpe", jobs)
}

/// The rows, in the order they are printed. Kept beside the tasks
/// they name so that a filter can be applied before any key is
/// expanded.
const ALGORITHMS: [&str; 33] = [
    "aes-128-ecb-enc",
    "aes-128-ecb-dec",
    "aes-256-ecb-enc",
    "aes-256-ecb-dec",
    "aes-128-cbc-enc",
    "aes-128-cbc-dec",
    "aes-128-cfb1-enc",
    "aes-128-cfb1-dec",
    "aes-128-cfb8-enc",
    "aes-128-cfb8-dec",
    "aes-128-cfb128-enc",
    "aes-128-cfb128-dec",
    "aes-128-ofb",
    "aes-128-ctr",
    "aes-256-ctr",
    "aes-128-gmac",
    "aes-128-gcm-enc",
    "aes-128-gcm-dec",
    "aes-256-gcm-enc",
    "aes-256-gcm-dec",
    "aes-128-gcm-siv-enc",
    "aes-128-gcm-siv-dec",
    "aes-128-xpn-enc",
    "aes-128-xpn-dec",
    "aes-128-ccm-enc",
    "aes-128-ccm-dec",
    "aes-128-xts-enc",
    "aes-128-xts-dec",
    "aes-128-kw-wrap",
    "aes-128-kw-unwrap",
    "aes-128-kwp-wrap",
    "aes-128-kwp-unwrap",
    "aes-128-cmac",
];

/// Everything the AES rows are built from, held together
/// so that the borrows in [`Keys::tasks`] all have one owner.
struct Keys<
    A: BlockCipher<Block = [u8; 16], Key = Key<[u8; 16]>>,
    B: BlockCipher<Block = [u8; 16], Key = Key<[u8; 32]>>,
> {
    ecb128: A,
    ecb256: B,
    cbc: Cbc<A>,
    cfb1: Cfb1<A>,
    cfb8: Cfb8<A>,
    cfb128: Cfb128<A>,
    ofb: Ofb<A>,
    ctr: Ctr<A>,
    ctr256: Ctr<B>,
    gcm128: Gcm<A>,
    gcm256: Gcm<B>,
    siv: GcmSiv<A>,
    xpn: Xpn<A>,
    ccm: Ccm<A>,
    xts: Xts<A>,
    kw: Kw<A>,
    kwp: Kwp<A>,
    cmac: Cmac<A>,
    /// Room for a wrapped key, one buffer for each of the two rows
    /// that writes one: the largest input and the eight bytes of
    /// check value that go on the end of it.
    wrapped: [Vec<u8>; 2],
    /// Something to unwrap, one buffer for each of the two rows that
    /// reads one. It is not a wrapped key, which costs nothing: the
    /// six passes are made before the check value is looked at, so a
    /// refusal is the whole of the work.
    to_unwrap: [Vec<u8>; 2],
    /// A tag buffer for each row that writes one; separate buffers so
    /// the rows borrow disjointly.
    tags: [[u8; 16]; 6],
}

/// Key material. Fixed rather than drawn, so that a run repeats.
const KEY128: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0xcc, 0xdd, 0xee, 0xff,
];
const KEY256: [u8; 32] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0xcc, 0xdd, 0xee, 0xff, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
    0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
];
/// XTS takes two keys, and they must differ.
const KEY_XTS_DATA: [u8; 16] = KEY128;
const KEY_XTS_TWEAK: [u8; 16] = [0x99; 16];
const NONCE: [u8; 12] = [0xa5; 12];
const XNONCE: [u8; 24] = [0xa5; 24];
/// XPN builds its nonce from a salt and a frame number, both of
/// them the width of a short GCM nonce.
const SALT: [u8; 12] = [0x11; 12];
const IV: [u8; 16] = [0x5a; 16];
const TWEAK: [u8; 16] = [0x3c; 16];
/// The tag a decryption is checked against. It will not match after
/// the first iteration, which costs a comparison and changes nothing
/// else: the keystream and the hash are the same work either way, and
/// going through the streaming type rather than `Gcm::decrypt` keeps
/// the wipe on a bad tag out of the measurement.
const CHECKED_TAG: [u8; 16] = [0; 16];

impl<A, B> Keys<A, B>
where
    A: BlockCipher<Block = [u8; 16], Key = Key<[u8; 16]>>,
    B: BlockCipher<Block = [u8; 16], Key = Key<[u8; 32]>>,
{
    /// The keys, each mode built with `new`, as a caller builds it,
    /// so that it takes the kernel `ctx` allows.
    fn try_new(ctx: Context) -> Result<Self, Error> {
        let k128 = Key::from(KEY128);
        let k256 = Key::from(KEY256);
        Ok(Keys {
            ecb128: A::new(ctx, &k128),
            ecb256: B::new(ctx, &k256),
            cbc: Cbc::new(ctx, &k128),
            cfb1: Cfb1::new(ctx, &k128),
            cfb8: Cfb8::new(ctx, &k128),
            cfb128: Cfb128::new(ctx, &k128),
            ofb: Ofb::new(ctx, &k128),
            ctr: Ctr::new(ctx, &k128),
            ctr256: Ctr::new(ctx, &k256),
            gcm128: Gcm::new(ctx, &k128),
            gcm256: Gcm::new(ctx, &k256),
            siv: GcmSiv::new(ctx, &k128),
            xpn: Xpn::new(ctx, &k128),
            ccm: Ccm::new(ctx, &k128),
            xts: Xts::try_new(
                ctx,
                &Key::from(KEY_XTS_DATA),
                &Key::from(KEY_XTS_TWEAK),
            )?,
            kw: Kw::new(ctx, &k128),
            kwp: Kwp::new(ctx, &k128),
            cmac: Cmac::new(ctx, &k128),
            wrapped: [
                vec![0u8; SIZES[SIZES.len() - 1] + 8],
                vec![0u8; SIZES[SIZES.len() - 1] + 8],
            ],
            to_unwrap: [
                vec![0x5au8; SIZES[SIZES.len() - 1] + 8],
                vec![0x5au8; SIZES[SIZES.len() - 1] + 8],
            ],
            tags: [[0u8; 16]; 6],
        })
    }

    /// One closure per row. Results are discarded: every call here is
    /// given arguments it accepts, and a mode that started failing
    /// would show as an impossible rate rather than pass unnoticed.
    fn tasks(&mut self) -> Vec<Task<'_>> {
        let Keys {
            ecb128,
            ecb256,
            cbc,
            cfb1,
            cfb8,
            cfb128,
            ofb,
            ctr,
            ctr256,
            gcm128,
            gcm256,
            siv,
            xpn,
            ccm,
            xts,
            kw,
            kwp,
            cmac,
            wrapped,
            to_unwrap,
            tags,
        } = self;
        // Split so that each row that writes a tag borrows its own.
        let (gmac_tag, tags) = tags.split_first_mut().expect("six tags");
        let (gcm_tag, tags) = tags.split_first_mut().expect("five tags");
        let (gcm256_tag, tags) = tags.split_first_mut().expect("four tags");
        let (siv_tag, tags) = tags.split_first_mut().expect("three tags");
        let (xpn_tag, tags) = tags.split_first_mut().expect("two tags");
        let (ccm_tag, _) = tags.split_first_mut().expect("one tag");
        let (kw_out, wrapped) = wrapped.split_first_mut().expect("two buffers");
        let (kwp_out, _) = wrapped.split_first_mut().expect("one buffer");
        let [kw_in, kwp_in] = to_unwrap;
        let mut tasks: Vec<Task<'_>> = Vec::new();
        tasks.push((
            "aes-128-ecb-enc",
            Box::new(|d: &mut [u8]| {
                ecb128.encrypt(blocks_of(d));
            }) as Operation<'_>,
        ));
        tasks.push((
            "aes-128-ecb-dec",
            Box::new(|d: &mut [u8]| {
                ecb128.decrypt(blocks_of(d));
            }),
        ));
        tasks.push((
            "aes-256-ecb-enc",
            Box::new(|d: &mut [u8]| {
                ecb256.encrypt(blocks_of(d));
            }),
        ));
        tasks.push((
            "aes-256-ecb-dec",
            Box::new(|d: &mut [u8]| {
                ecb256.decrypt(blocks_of(d));
            }),
        ));
        {
            tasks.push((
                "aes-128-cbc-enc",
                Box::new(|d: &mut [u8]| {
                    let _ = cbc.encrypt(&IV, d);
                }),
            ));
            tasks.push((
                "aes-128-cbc-dec",
                Box::new(|d: &mut [u8]| {
                    let _ = cbc.decrypt(&IV, d);
                }),
            ));
        }
        // A bit at a time, which is what the mode is for and
        // why it is the slowest row here.
        tasks.push((
            "aes-128-cfb1-enc",
            Box::new(|d: &mut [u8]| {
                let bits = d.len() * 8;
                let _ = cfb1.encrypt(&IV, d, bits);
            }),
        ));
        tasks.push((
            "aes-128-cfb1-dec",
            Box::new(|d: &mut [u8]| {
                let bits = d.len() * 8;
                let _ = cfb1.decrypt(&IV, d, bits);
            }),
        ));
        tasks.push((
            "aes-128-cfb8-enc",
            Box::new(|d: &mut [u8]| {
                cfb8.encrypt(&IV, d);
            }),
        ));
        tasks.push((
            "aes-128-cfb8-dec",
            Box::new(|d: &mut [u8]| {
                cfb8.decrypt(&IV, d);
            }),
        ));
        tasks.push((
            "aes-128-cfb128-enc",
            Box::new(|d: &mut [u8]| {
                let _ = cfb128.encrypt(&IV, d);
            }),
        ));
        tasks.push((
            "aes-128-cfb128-dec",
            Box::new(|d: &mut [u8]| {
                let _ = cfb128.decrypt(&IV, d);
            }),
        ));
        tasks.push((
            "aes-128-ofb",
            Box::new(|d: &mut [u8]| {
                ofb.encrypt(&IV, d);
            }),
        ));
        {
            tasks.push((
                "aes-128-ctr",
                Box::new(|d: &mut [u8]| {
                    ctr.encrypt(&IV, d);
                }),
            ));
        }
        {
            tasks.push((
                "aes-256-ctr",
                Box::new(|d: &mut [u8]| {
                    ctr256.encrypt(&IV, d);
                }),
            ));
        }
        {
            // The buffer is the additional data and the message is
            // empty, which is GHASH and nothing else.
            tasks.push((
                "aes-128-gmac",
                Box::new(|d: &mut [u8]| {
                    let _ = gcm128.encrypt(&NONCE, d, &mut [], gmac_tag);
                }),
            ));
            tasks.push((
                "aes-128-gcm-enc",
                Box::new(|d: &mut [u8]| {
                    let _ = gcm128.encrypt(&NONCE, &[], d, gcm_tag);
                }),
            ));
            tasks.push((
                "aes-128-gcm-dec",
                Box::new(|d: &mut [u8]| {
                    let Ok(mut state) = gcm128.decryptor(&NONCE) else {
                        return;
                    };
                    let _ = state.update(d);
                    let _ = state.verify(&CHECKED_TAG);
                }),
            ));
        }
        {
            tasks.push((
                "aes-256-gcm-enc",
                Box::new(|d: &mut [u8]| {
                    let _ = gcm256.encrypt(&NONCE, &[], d, gcm256_tag);
                }),
            ));
            tasks.push((
                "aes-256-gcm-dec",
                Box::new(|d: &mut [u8]| {
                    let Ok(mut state) = gcm256.decryptor(&NONCE) else {
                        return;
                    };
                    let _ = state.update(d);
                    let _ = state.verify(&CHECKED_TAG);
                }),
            ));
        }
        // The three below have no form that takes a message in
        // pieces, so their decryption is the one call, and the tag
        // it is given never matches. All three do the whole of the
        // work before they look at the tag, so the figure is the
        // decryption, with the wipe of the refused buffer on top:
        // one more pass that writes and reads nothing.
        {
            tasks.push((
                "aes-128-gcm-siv-enc",
                Box::new(|d: &mut [u8]| {
                    let _ = siv.encrypt(&NONCE, &[], d, siv_tag);
                }),
            ));
            tasks.push((
                "aes-128-gcm-siv-dec",
                Box::new(|d: &mut [u8]| {
                    let _ = siv.decrypt(&NONCE, &[], d, &CHECKED_TAG);
                }),
            ));
        }
        {
            tasks.push((
                "aes-128-xpn-enc",
                Box::new(|d: &mut [u8]| {
                    let _ = xpn.encrypt(&SALT, &NONCE, &[], d, xpn_tag);
                }),
            ));
            tasks.push((
                "aes-128-xpn-dec",
                Box::new(|d: &mut [u8]| {
                    let _ = xpn.decrypt(&SALT, &NONCE, &[], d, &CHECKED_TAG);
                }),
            ));
        }
        {
            tasks.push((
                "aes-128-ccm-enc",
                Box::new(|d: &mut [u8]| {
                    let _ = ccm.encrypt(&NONCE, &[], d, ccm_tag);
                }),
            ));
            tasks.push((
                "aes-128-ccm-dec",
                Box::new(|d: &mut [u8]| {
                    let _ = ccm.decrypt(&NONCE, &[], d, &CHECKED_TAG);
                }),
            ));
        }
        {
            tasks.push((
                "aes-128-xts-enc",
                Box::new(|d: &mut [u8]| {
                    let _ = xts.encrypt(&TWEAK, d);
                }),
            ));
            tasks.push((
                "aes-128-xts-dec",
                Box::new(|d: &mut [u8]| {
                    let _ = xts.decrypt(&TWEAK, d);
                }),
            ));
        }
        // Wrapping writes eight bytes more than it reads, so
        // these two write into a buffer of their own.
        tasks.push((
            "aes-128-kw-wrap",
            Box::new(|d: &mut [u8]| {
                let _ = kw.wrap(d, &mut kw_out[..d.len() + 8]);
            }),
        ));
        tasks.push((
            "aes-128-kw-unwrap",
            Box::new(|d: &mut [u8]| {
                let _ = kw.unwrap(&kw_in[..d.len() + 8], d);
            }),
        ));
        tasks.push((
            "aes-128-kwp-wrap",
            Box::new(|d: &mut [u8]| {
                let _ = kwp.wrap(d, &mut kwp_out[..d.len() + 8]);
            }),
        ));
        tasks.push((
            "aes-128-kwp-unwrap",
            Box::new(|d: &mut [u8]| {
                let _ = kwp.unwrap(&kwp_in[..d.len() + 8], d);
            }),
        ));
        tasks.push((
            "aes-128-cmac",
            Box::new(|d: &mut [u8]| {
                cmac.update(d);
                black_box(cmac.finalize());
            }),
        ));
        tasks
    }
}

/// The whole blocks of `data`. Every size the benchmark uses is a
/// multiple of the block, so nothing is ever left over.
fn blocks_of(data: &mut [u8]) -> &mut [[u8; 16]] {
    let (blocks, rest) = data.as_chunks_mut::<16>();
    debug_assert!(rest.is_empty());
    blocks
}

/// The column headings, the buffer sizes, after `label` columns of
/// label. Each sits over the digits below it, which leave their last
/// column to the noise mark.
fn heading() -> String {
    let mut line = format!("{:24}", "");
    for size in SIZES {
        let _ = write!(line, "{size:>8} ");
    }
    line
}

/// Measures every task of one section at every size and keeps the
/// rows, each under the kernel `profile` gives it.
///
/// The cells are calibrated first, then sampled in rounds: one sample
/// of every cell, then another, until each has [`SAMPLES`]. A row
/// measured whole before the next would carry whatever the clock was
/// doing during its own second; spread across the section, the drift
/// lands on every row alike.
fn throughput_table(
    run: &mut Run,
    profile: Features,
    index: usize,
    tasks: &mut [Task<'_>],
) {
    let budget = sample_budget(run.options.budget);
    let clock = &run.clock;
    let mut grid: Vec<Vec<Option<Measured>>> = tasks
        .iter_mut()
        .map(|(_, operation)| {
            SIZES
                .iter()
                .map(|&size| {
                    Measured::calibrated(clock, size, budget, operation)
                })
                .collect()
        })
        .collect();
    for _ in 0..SAMPLES {
        for ((_, operation), cells) in tasks.iter_mut().zip(&mut grid) {
            for measured in cells.iter_mut().flatten() {
                measured.take(clock, operation);
            }
        }
    }
    for ((name, _), cells) in tasks.iter().zip(grid) {
        let cells: Vec<(Option<usize>, Option<Cell>)> = SIZES
            .iter()
            .zip(cells)
            .map(|(&size, measured)| {
                (Some(size), measured.and_then(|m| m.samples.cell()))
            })
            .collect();
        run.rows.push(Row {
            group: group(name).unwrap_or_default(),
            name,
            kernel: kernel(name, profile),
            place: standing(name, profile, index),
            kind: Kind::Throughput,
            cells,
        });
    }
}

/// One cell under measurement: its buffer and the samples so far.
struct Measured {
    buffer: Buffer,
    samples: Samples,
}

impl Measured {
    /// A cell with its batch found, or `None` where there is no
    /// memory for the buffer.
    fn calibrated(
        clock: &Clock,
        size: usize,
        budget: Duration,
        operation: &mut Operation<'_>,
    ) -> Option<Self> {
        let mut buffer = Buffer::try_new(size)?;
        let samples = Samples::calibrated(size as f64, budget, &mut |batch| {
            time_batch(clock, batch, &mut buffer, operation)
        });
        Some(Measured { buffer, samples })
    }

    /// Takes one sample.
    fn take(&mut self, clock: &Clock, operation: &mut Operation<'_>) {
        let Measured { buffer, samples } = self;
        samples.take(&mut |batch| time_batch(clock, batch, buffer, operation));
    }
}

/// The lines of one row under `label`: cycles a byte where the
/// counter is open, and megabytes a second beneath, under the same
/// columns.
fn throughput_lines(
    label: &str,
    cells: &[(Option<usize>, Option<Cell>)],
) -> String {
    let mut text = String::new();
    let cycles: Vec<Option<Summary>> = cells
        .iter()
        .map(|(_, cell)| cell.as_ref().and_then(|cell| cell.cycles))
        .collect();
    let mut label = format!("  {label:20}");
    if cycles.iter().any(Option::is_some) {
        let _ = write!(text, "{label}{:>4}", "cpb");
        for summary in &cycles {
            figure(&mut text, summary.as_ref(), |s| s.median, 2);
        }
        text.push('\n');
        label = format!("  {:20}", "");
    }
    let _ = write!(text, "{label}{:>4}", "MB/s");
    for (_, cell) in cells {
        let rate = cell.as_ref().map(|cell| &cell.rate);
        figure(&mut text, rate, |s| s.median / 1e6, 1);
    }
    text.push('\n');
    text
}

/// One figure of a row, or a dash where the clock refused, which is
/// the same answer at every size, so it is said once per cell rather
/// than by giving up the row.
fn figure(
    text: &mut String,
    summary: Option<&Summary>,
    value: impl Fn(&Summary) -> f64,
    decimals: usize,
) {
    match summary {
        Some(summary) => {
            let _ = write!(
                text,
                "{:>8.*}{}",
                decimals,
                value(summary),
                mark(summary.noisy())
            );
        }
        None => {
            let _ = write!(text, "{:>8} ", "-");
        }
    }
}

/// The noise mark, or the space that holds its column.
fn mark(noisy: bool) -> char {
    if noisy { '*' } else { ' ' }
}

/// Runs `batch` iterations over `buffer` and reads the clocks around
/// them, so their own cost is divided by the batch.
fn time_batch(
    clock: &Clock,
    batch: u64,
    buffer: &mut [u8],
    operation: &mut Operation<'_>,
) -> Option<Reading> {
    let start = clock.read()?;
    for _ in 0..batch {
        // Hides the buffer from the optimiser going in and its
        // contents coming out. Without this a mode whose result is
        // discarded is dead code, and with the release profile's
        // link-time optimisation it would be removed.
        operation(black_box(buffer));
        black_box(&buffer);
    }
    Some(clock.read()?.since(start))
}

/// CPU time one sample runs for: the cell's budget shared among the
/// samples, and never less than a calibration batch, so that a quick
/// sweep still divides the clock's cost by enough work.
fn sample_budget(budget: Duration) -> Duration {
    (budget / SAMPLES as u32).max(CALIBRATION)
}

/// Chooses how many iterations to time at once: the smallest power of
/// two whose run reaches `target`.
///
/// Separated from the clock so it can be checked against a made-up
/// one. An operation too quick to reach the target within
/// [`MAX_BATCH`] stops there rather than doubling forever.
fn calibrate(target: Duration, mut once: impl FnMut(u64) -> Duration) -> u64 {
    let mut batch: u64 = 1;
    while batch < MAX_BATCH {
        if once(batch) >= target {
            break;
        }
        batch *= 2;
    }
    batch
}

/// A cell's samples, gathered one round at a time.
///
/// The batch is chosen first, by doubling until a batch lasts
/// [`CALIBRATION`], which also serves as the warm-up: by the time the
/// first sample starts the buffer is resident and the processor has
/// settled. Each sample then runs batches until it has used its
/// budget and becomes one figure: the units a second it saw, and the
/// cycles a unit where the counter is open.
struct Samples {
    batch: u64,
    /// Units of work an iteration does: the bytes, or one operation.
    units: f64,
    budget: Duration,
    rates: Vec<f64>,
    cycles: Vec<f64>,
    hertz: Vec<f64>,
    /// Whether a clock refused or stood still, which spoils the cell.
    failed: bool,
}

impl Samples {
    fn calibrated(
        units: f64,
        budget: Duration,
        run: &mut dyn FnMut(u64) -> Option<Reading>,
    ) -> Self {
        let batch = calibrate(CALIBRATION, |batch| {
            run(batch).map_or(Duration::from_secs(1), |reading| reading.time)
        });
        Samples {
            batch,
            units,
            budget,
            rates: Vec::with_capacity(SAMPLES),
            cycles: Vec::with_capacity(SAMPLES),
            hertz: Vec::with_capacity(SAMPLES),
            failed: false,
        }
    }

    /// Takes one sample.
    fn take(&mut self, run: &mut dyn FnMut(u64) -> Option<Reading>) {
        if self.failed {
            return;
        }
        let mut iterations: u64 = 0;
        let mut elapsed = Reading {
            time: Duration::ZERO,
            cycles: Some(0),
        };
        while elapsed.time < self.budget {
            // A batch that took no time at all is a clock too coarse
            // to see the work; waiting for it to add up would never
            // end.
            let Some(reading) = run(self.batch).filter(|r| !r.time.is_zero())
            else {
                self.failed = true;
                return;
            };
            elapsed = elapsed.plus(reading);
            iterations = iterations.saturating_add(self.batch);
        }
        let units = iterations as f64 * self.units;
        let seconds = elapsed.time.as_secs_f64();
        self.rates.push(units / seconds);
        if let Some(cycles) = elapsed.cycles {
            self.cycles.push(cycles as f64 / units);
            self.hertz.push(cycles as f64 / seconds);
        }
    }

    /// What the samples say, or `None` where a clock refused or
    /// nothing was sampled.
    fn cell(&self) -> Option<Cell> {
        if self.failed {
            return None;
        }
        let rate = summarize(&self.rates).filter(|rate| rate.median > 0.0)?;
        Some(Cell {
            rate,
            cycles: summarize(&self.cycles),
            ghz: summarize(&self.hertz).map(|hertz| hertz.median / 1e9),
        })
    }
}

/// One measured figure: units a second, cycles a unit where the
/// counter is open, and the clock rate the two together imply.
struct Cell {
    rate: Summary,
    cycles: Option<Summary>,
    ghz: Option<f64>,
}

/// What a set of samples says: the middle one, the extremes, and how
/// far apart the middle half sit as a fraction of the median.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Summary {
    median: f64,
    min: f64,
    max: f64,
    spread: f64,
    samples: usize,
}

impl Summary {
    /// Whether the middle half of the samples disagree by more than
    /// [`NOISY`]. An interrupt or a neighbour on the other thread of
    /// the core only ever slows a sample, so the median holds while
    /// the spread says how often it happened.
    fn noisy(&self) -> bool {
        self.spread > NOISY
    }
}

/// Summarises samples, or `None` where there are none. The quartiles
/// are the samples a quarter and three quarters of the way up, which
/// for [`SAMPLES`] of them is exact enough.
fn summarize(values: &[f64]) -> Option<Summary> {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let median = median(&sorted)?;
    let (low, high) = (sorted[sorted.len() / 4], sorted[sorted.len() * 3 / 4]);
    let spread = if median > 0.0 {
        (high - low) / median
    } else {
        0.0
    };
    Some(Summary {
        median,
        min: sorted[0],
        max: sorted[sorted.len() - 1],
        spread,
        samples: sorted.len(),
    })
}

/// The middle of sorted values: the middle one, or the mean of the
/// middle two.
fn median(sorted: &[f64]) -> Option<f64> {
    let n = sorted.len();
    match n {
        0 => None,
        _ if n % 2 == 1 => Some(sorted[n / 2]),
        _ => Some((sorted[n / 2 - 1] + sorted[n / 2]) / 2.0),
    }
}

/// Both clocks read at one moment: the thread's CPU time, and the
/// cycles its core has run where the counter is open.
#[derive(Clone, Copy, Debug)]
struct Reading {
    time: Duration,
    cycles: Option<u64>,
}

impl Reading {
    /// This reading less an earlier one.
    fn since(self, start: Reading) -> Reading {
        Reading {
            time: self.time.saturating_sub(start.time),
            cycles: match (self.cycles, start.cycles) {
                (Some(now), Some(then)) => Some(now.saturating_sub(then)),
                _ => None,
            },
        }
    }

    /// This reading and another, added.
    fn plus(self, other: Reading) -> Reading {
        Reading {
            time: self.time + other.time,
            cycles: match (self.cycles, other.cycles) {
                (Some(a), Some(b)) => Some(a.saturating_add(b)),
                _ => None,
            },
        }
    }
}

/// The clocks: thread CPU time always, and the processor's cycle
/// counter where it could be opened.
///
/// Cycles a byte barely move with the clock rate, so they are the
/// figure that repeats between runs, between cores of different
/// speeds, and as a laptop warms up. Time a byte is what a caller
/// feels. Reading both around the same batch also says what rate the
/// core was running at, which is where drift shows itself.
struct Clock {
    cycles: Option<cycles::Counter>,
    /// Why there is no counter, for the header.
    unavailable: Option<String>,
}

impl Clock {
    fn open() -> Self {
        match cycles::Counter::try_open() {
            Ok(counter) => Clock {
                cycles: Some(counter),
                unavailable: None,
            },
            Err(reason) => Clock {
                cycles: None,
                unavailable: Some(reason),
            },
        }
    }

    /// Reads both clocks, or `None` where one refused.
    fn read(&self) -> Option<Reading> {
        let time = ThreadTime::try_now().ok()?.as_duration();
        let cycles = match &self.cycles {
            Some(counter) => Some(counter.read()?),
            None => None,
        };
        Some(Reading { time, cycles })
    }
}

/// The cycle counter: `PERF_COUNT_HW_CPU_CYCLES` for this thread
/// alone, user mode only, through `perf_event_open`. It follows the
/// thread from core to core and stops while the thread is off the
/// processor, so it counts the work and not the waiting.
///
/// A hybrid processor has a PMU per kind of core, and an event opened
/// without naming one counts on the first kind alone: a thread on an
/// efficiency core reads zero. So one event is opened per core PMU
/// the kernel lists, each told which PMU it is for, and the count is
/// their sum.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod cycles {
    use std::fs;
    use std::io;
    use std::string::{String, ToString};
    use std::vec::Vec;

    /// The first 64 bytes of the kernel's `perf_event_attr`, which is
    /// `PERF_ATTR_SIZE_VER0` and the layout every kernel accepts when
    /// `size` says so. The fields after it configure sampling, which
    /// a plain counter does not do.
    #[repr(C)]
    struct Attr {
        kind: u32,
        size: u32,
        config: u64,
        sample_period: u64,
        sample_type: u64,
        read_format: u64,
        flags: u64,
        wakeup_events: u32,
        bp_type: u32,
        config1: u64,
    }

    const PERF_TYPE_HARDWARE: u32 = 0;
    const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
    /// Where a hardware event's `config` names the PMU it is for.
    const PERF_PMU_TYPE_SHIFT: u32 = 32;
    /// `exclude_kernel` and `exclude_hv`: bits 5 and 6 of the flags.
    const EXCLUDE_KERNEL_AND_HV: u64 = (1 << 5) | (1 << 6);
    const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 1 << 3;

    pub struct Counter {
        fds: Vec<libc::c_int>,
    }

    impl Counter {
        /// Opens the counter, or says why the kernel would not.
        /// `perf_event_paranoid` above 2 refuses an unprivileged
        /// process, and a virtual machine usually has no counter to
        /// give.
        pub fn try_open() -> Result<Self, String> {
            let mut pmus = core_pmus();
            // A kernel too old to list its PMUs has one, unnamed.
            if pmus.is_empty() {
                pmus.push(0);
            }
            let fds =
                pmus.into_iter().map(open).collect::<Result<Vec<_>, _>>()?;
            Ok(Counter { fds })
        }

        /// The count so far: the sum over the PMUs.
        pub fn read(&self) -> Option<u64> {
            let mut total: u64 = 0;
            for &fd in &self.fds {
                let mut count: u64 = 0;
                // SAFETY: the buffer is the eight bytes a counter's
                // read delivers.
                let got = unsafe {
                    libc::read(fd, (&raw mut count).cast(), size_of::<u64>())
                };
                if got != size_of::<u64>() as isize {
                    return None;
                }
                total = total.saturating_add(count);
            }
            Some(total)
        }
    }

    impl Drop for Counter {
        fn drop(&mut self) {
            for &fd in &self.fds {
                // SAFETY: the descriptor is ours and closed once.
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }

    /// The types of the PMUs that count on cores, which are the
    /// event sources with a `cpus` file: `cpu` on most machines,
    /// `cpu_core` and `cpu_atom` on a hybrid one, and one per cluster
    /// on an asymmetric Arm.
    fn core_pmus() -> Vec<u64> {
        let Ok(devices) = fs::read_dir("/sys/bus/event_source/devices") else {
            return Vec::new();
        };
        let mut types: Vec<u64> = devices
            .flatten()
            .filter(|device| device.path().join("cpus").is_file())
            .filter_map(|device| {
                let text =
                    fs::read_to_string(device.path().join("type")).ok()?;
                text.trim().parse().ok()
            })
            .collect();
        types.sort_unstable();
        types
    }

    /// Opens the cycle event on one PMU, or on the kernel's default
    /// where `pmu` is zero.
    fn open(pmu: u64) -> Result<libc::c_int, String> {
        const _: () = assert!(size_of::<Attr>() == 64);
        let attr = Attr {
            kind: PERF_TYPE_HARDWARE,
            size: 64,
            config: (pmu << PERF_PMU_TYPE_SHIFT) | PERF_COUNT_HW_CPU_CYCLES,
            sample_period: 0,
            sample_type: 0,
            read_format: 0,
            flags: EXCLUDE_KERNEL_AND_HV,
            wakeup_events: 0,
            bp_type: 0,
            config1: 0,
        };
        // SAFETY: the attributes outlive the call and the kernel
        // reads the `size` bytes it is told about. Process 0 is
        // the calling thread, CPU -1 is any, and there is no
        // group.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                &raw const attr,
                0 as libc::pid_t,
                -1 as libc::c_int,
                -1 as libc::c_int,
                PERF_FLAG_FD_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        Ok(fd as libc::c_int)
    }
}

/// No other operating system has a counter this harness knows how to
/// ask for; the thread clock alone is read there.
#[cfg(not(target_os = "linux"))]
mod cycles {
    use std::string::String;

    pub struct Counter;

    impl Counter {
        pub fn try_open() -> Result<Self, String> {
            Err(String::from("no cycle counter on this operating system"))
        }

        pub fn read(&self) -> Option<u64> {
            None
        }
    }
}

/// A page-aligned buffer, filled so that it is not all zeros.
///
/// Nothing measured here is data-dependent; the pattern only keeps the
/// pages real and the contents recognisable in a debugger. The
/// alignment is so that where a buffer falls in a cache line and a
/// page is the same on every run, rather than whatever the allocator
/// had to hand.
struct Buffer {
    ptr: NonNull<u8>,
    size: usize,
    layout: Layout,
}

#[allow(unsafe_code)]
impl Buffer {
    /// A buffer of `size` bytes, or `None` where there is no memory.
    fn try_new(size: usize) -> Option<Self> {
        let layout = Layout::from_size_align(size.max(1), PAGE).ok()?;
        // SAFETY: the layout has a nonzero size.
        let ptr = NonNull::new(unsafe { alloc_zeroed(layout) })?;
        let mut buffer = Buffer { ptr, size, layout };
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        Some(buffer)
    }
}

#[allow(unsafe_code)]
impl Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: `size` bytes were allocated at `ptr` and zeroed.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.size) }
    }
}

#[allow(unsafe_code)]
impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as for `deref`, and this is the only reference.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.size) }
    }
}

#[allow(unsafe_code)]
impl Drop for Buffer {
    fn drop(&mut self) {
        // SAFETY: allocated with this layout, and freed only here.
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) }
    }
}

/// Which figures a row has: rates over a buffer at each size, or the
/// cost of a call.
#[derive(Clone, Copy)]
enum Kind {
    Throughput,
    Ops,
}

/// One row as measured, kept for the document. A throughput row has a
/// cell per size; an operation row has one cell and no size.
struct Row {
    /// The group of the report it is printed under.
    group: &'static str,
    name: &'static str,
    /// The least set of features that selects the code measured, or
    /// empty where there was nothing to choose; see [`kernel`].
    kernel: String,
    /// Where this kernel comes among those measured for the row; see
    /// [`standing`]. The least is the one the library picks on this
    /// machine.
    place: Vec<usize>,
    kind: Kind,
    cells: Vec<(Option<usize>, Option<Cell>)>,
}

impl Row {
    /// The order of the report: by group; in a group the throughput
    /// rows and then the operations; among those by algorithm, as
    /// the alphabet has them; under an algorithm its operations in
    /// the order they are done; and under a row its kernels as the
    /// library prefers them.
    fn in_order(&self, other: &Row) -> Ordering {
        let key = |row: &Row| {
            let group = GROUPS.iter().position(|g| *g == row.group);
            let ops = matches!(row.kind, Kind::Ops);
            (group.unwrap_or(GROUPS.len()), ops)
        };
        let (algorithm, done) = operation(self.name);
        let (their_algorithm, their_done) = operation(other.name);
        key(self)
            .cmp(&key(other))
            .then_with(|| natural(algorithm, their_algorithm))
            .then(done.cmp(&their_done))
            .then_with(|| natural(self.name, other.name))
            .then(self.place.cmp(&other.place))
    }
}

/// The report: every row measured, in [`Row::in_order`], which the
/// rows are in already.
///
/// A row measured under one kernel is its name and its figures. One
/// measured under several is its name and then each kernel beneath
/// it, named by the features that select it, the one the library
/// picks on this machine first.
fn report_text(run: &Run) -> String {
    let mut text = String::new();
    let _ = writeln!(
        text,
        "Throughput by buffer size in bytes: cycles a byte (cpb) and \
         megabytes a\nsecond (10^6, MB/s); operations as how many run in \
         a second, the time one\ntakes and the cycles it costs. Each \
         figure is the median of {} samples, each\nover {:.3} seconds of \
         CPU time on this thread; `*` marks a figure whose middle\nhalf \
         of samples spread more than {:.0}% of the median.",
        SAMPLES,
        sample_budget(run.options.budget).as_secs_f64(),
        NOISY * 100.0
    );
    let _ = writeln!(
        text,
        "Where an algorithm has more than one kernel on this processor \
         ({}), each is\nlisted under it by the features that select it, \
         the one the library picks here\nfirst and `none`, the portable \
         code, last.",
        env::consts::ARCH
    );
    if let Some(reason) = &run.clock.unavailable {
        let _ = writeln!(
            text,
            "The cycle counter could not be opened, so only the rates \
             are shown:\n{reason}."
        );
    }

    let mut rows = run.rows.iter().peekable();
    let mut heading = None;
    while let Some(row) = rows.next() {
        let ops = matches!(row.kind, Kind::Ops);
        if heading != Some((row.group, ops)) {
            if heading.map(|(group, _)| group) != Some(row.group) {
                let _ = writeln!(text, "\n{}", row.group);
            }
            heading = Some((row.group, ops));
            if ops {
                let _ = writeln!(
                    text,
                    "{:30}{:>12}{:>10}{:>14}",
                    "", "ops/s", "each", "cycles"
                );
            } else {
                let _ = writeln!(text, "{}", self::heading());
            }
        }
        if ops {
            let cell = row.cells.first().and_then(|(_, cell)| cell.as_ref());
            let _ = writeln!(text, "{}", ops_line(row.name, cell));
            continue;
        }
        // The rest of this row's kernels follow it.
        let mut kernels = vec![row];
        while let Some(next) = rows.next_if(|next| next.name == row.name) {
            kernels.push(next);
        }
        // One kernel, and it is the one a caller gets or the only
        // one there is: nothing to tell apart, so nothing is named.
        // A filter that leaves some other kernel alone still has it
        // named, or the figure would pass for the default's.
        if let [only] = kernels[..]
            && (only.kernel.is_empty() || only.place.first() == Some(&0))
        {
            text.push_str(&throughput_lines(only.name, &only.cells));
            continue;
        }
        let _ = writeln!(text, "  {}", row.name);
        for kernel in kernels {
            let _ = writeln!(text, "    {}", kernel.kernel);
            text.push_str(&throughput_lines("", &kernel.cells));
        }
    }
    text
}

/// The run as a JSON document.
///
/// Schema 2, which says of each row its group and its kernel where
/// schema 1 said the section it was printed in: `started` and
/// `finished` are Unix seconds; `clock` says
/// whether the cycle figures exist; `samples` and `sample_seconds`
/// say what each figure is the median of; `commit` is present when
/// `SCYTALE_BENCH_COMMIT` was set; `environment` has whatever the
/// machine would say about itself. Each row's cells carry a summary
/// per figure, with the median, extremes, spread and the noise mark,
/// or `failed` where the clock refused.
fn document(run: &Run, started: u64, finished: u64) -> Value {
    let rows: Vec<Value> = run.rows.iter().map(row_json).collect();
    let mut document = json!({
        "schema": SCHEMA,
        "started": started,
        "finished": finished,
        "clock": if run.clock.cycles.is_some() {
            "cycles"
        } else {
            "thread-time"
        },
        "budget_seconds": run.options.budget.as_secs_f64(),
        "sample_seconds": sample_budget(run.options.budget).as_secs_f64(),
        "samples": SAMPLES,
        "environment": environment(),
        "rows": rows,
    });
    if let Ok(commit) = env::var("SCYTALE_BENCH_COMMIT") {
        document["commit"] = Value::String(commit);
    }
    document
}

/// The schema of the document; see [`document`].
const SCHEMA: u64 = 2;

/// One row of the document.
fn row_json(row: &Row) -> Value {
    let (kind, per_unit, per_second) = match row.kind {
        Kind::Throughput => {
            ("throughput", "cycles_per_byte", "bytes_per_second")
        }
        Kind::Ops => ("ops", "cycles_per_op", "ops_per_second"),
    };
    let cells: Vec<Value> = row
        .cells
        .iter()
        .map(|(size, cell)| {
            let mut object = serde_json::Map::new();
            if let Some(size) = size {
                object.insert("size".into(), json!(size));
            }
            match cell {
                Some(cell) => {
                    if let Some(cycles) = &cell.cycles {
                        object.insert(per_unit.into(), summary_json(cycles));
                    }
                    object.insert(per_second.into(), summary_json(&cell.rate));
                    if let Some(ghz) = cell.ghz {
                        object.insert("ghz".into(), json!(ghz));
                    }
                }
                None => {
                    object.insert("failed".into(), json!(true));
                }
            }
            Value::Object(object)
        })
        .collect();
    json!({
        "group": row.group,
        "name": row.name,
        "kernel": row.kernel,
        "default": row.place.first() == Some(&0),
        "kind": kind,
        "cells": cells,
    })
}

/// One figure of the document.
fn summary_json(summary: &Summary) -> Value {
    json!({
        "median": summary.median,
        "min": summary.min,
        "max": summary.max,
        "spread": summary.spread,
        "samples": summary.samples,
        "noisy": summary.noisy(),
    })
}

/// What the machine says about itself, each field present only where
/// it could be read. The governor is the first CPU's this thread may
/// run on, which is the pinned one when `scripts/bench` pinned it.
fn environment() -> Value {
    let mut environment = serde_json::Map::new();
    environment.insert("arch".into(), json!(env::consts::ARCH));
    if let Some(processor) = processor() {
        environment.insert("processor".into(), json!(processor));
    }
    #[cfg(target_os = "linux")]
    {
        let cpus = affinity();
        let first = cpus.first().copied().unwrap_or(0);
        if !cpus.is_empty() {
            environment.insert("cpus".into(), json!(cpus));
        }
        let governor = format!(
            "/sys/devices/system/cpu/cpu{first}/cpufreq/scaling_governor"
        );
        if let Some(governor) = read_trimmed(&governor) {
            environment.insert("governor".into(), json!(governor));
        }
        let no_turbo = "/sys/devices/system/cpu/intel_pstate/no_turbo";
        if let Some(no_turbo) = read_number(no_turbo) {
            environment.insert("no_turbo".into(), json!(no_turbo));
        }
        let paranoid = "/proc/sys/kernel/perf_event_paranoid";
        if let Some(paranoid) = read_number(paranoid) {
            environment.insert("perf_event_paranoid".into(), json!(paranoid));
        }
    }
    Value::Object(environment)
}

/// The processor's name from `/proc/cpuinfo`, under whichever key
/// this architecture's kernel files it. `None` where there is no such
/// file or no such line.
fn processor() -> Option<String> {
    let text = fs::read_to_string("/proc/cpuinfo").ok()?;
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        ["model name", "uarch", "Model", "Hardware"]
            .contains(&key.trim())
            .then(|| value.trim().to_string())
    })
}

/// A file's contents without surrounding space, or `None` where it
/// cannot be read or says nothing.
#[cfg(target_os = "linux")]
fn read_trimmed(path: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// A file holding one number.
#[cfg(target_os = "linux")]
fn read_number(path: &str) -> Option<i64> {
    read_trimmed(path)?.parse().ok()
}

/// The CPUs this thread may run on, in order; empty where the kernel
/// would not say.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn affinity() -> Vec<usize> {
    // SAFETY: a zeroed set is a valid empty one, and the call writes
    // within the size it is given.
    let mut set: libc::cpu_set_t = unsafe { core::mem::zeroed() };
    let got = unsafe {
        libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &raw mut set)
    };
    if got != 0 {
        return Vec::new();
    }
    (0..libc::CPU_SETSIZE as usize)
        // SAFETY: the set was filled by the call above.
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
        .collect()
}

/// What two documents said about the cells they share.
struct Comparison {
    text: String,
    better: usize,
    worse: usize,
    within: usize,
    unmatched: usize,
}

/// Reads two documents and compares them.
fn compare_files(old: &str, new: &str) -> Result<Comparison, String> {
    let read = |path: &str| -> Result<Value, String> {
        let text =
            fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))
    };
    let (old_document, new_document) = (read(old)?, read(new)?);
    for (path, document) in [(old, &old_document), (new, &new_document)] {
        if document["schema"] != SCHEMA {
            return Err(format!(
                "{path}: schema {} and not {SCHEMA}; it was written \
                 before the rows carried their group and kernel, and \
                 has to be measured again to be compared",
                document["schema"]
            ));
        }
    }
    Ok(compare(&old_document, &new_document))
}

/// One figure of a cell, as a document has it, in the unit compared.
struct Figure {
    unit: &'static str,
    median: f64,
    spread: f64,
    lower_is_better: bool,
}

impl Figure {
    /// The cycle figure where both documents counted cycles, since
    /// that is the one that survives a change of clock rate between
    /// the two runs; the rate otherwise.
    fn of(cell: &Value, kind: &str, cycles: bool) -> Option<Figure> {
        let (key, unit, scale, lower_is_better) = match (kind, cycles) {
            ("throughput", true) => ("cycles_per_byte", "cpb", 1.0, true),
            ("throughput", false) => ("bytes_per_second", "MB/s", 1e-6, false),
            ("ops", true) => ("cycles_per_op", "cyc/op", 1.0, true),
            ("ops", false) => ("ops_per_second", "ops/s", 1.0, false),
            _ => return None,
        };
        let summary = cell.get(key)?;
        Some(Figure {
            unit,
            median: summary["median"].as_f64()? * scale,
            spread: summary["spread"].as_f64()?,
            lower_is_better,
        })
    }
}

/// Compares every cell of `new` with the same cell of `old`: same
/// row, kernel and size. A change counts only when it is larger than
/// the two spreads together, so a figure that moved within its own
/// noise is reported as such and not as a change.
fn compare(old: &Value, new: &Value) -> Comparison {
    let cycles = old["clock"] == "cycles" && new["clock"] == "cycles";
    let empty = Vec::new();
    let rows = |document: &Value| -> Vec<Value> {
        document["rows"].as_array().unwrap_or(&empty).clone()
    };
    let mut before: BTreeMap<(String, String, Option<u64>), Figure> =
        BTreeMap::new();
    for row in rows(old) {
        let kind = row["kind"].as_str().unwrap_or_default();
        for cell in row["cells"].as_array().unwrap_or(&empty) {
            if let Some(figure) = Figure::of(cell, kind, cycles) {
                before.insert(place(&row, cell), figure);
            }
        }
    }

    let mut comparison = Comparison {
        text: format!(
            "Comparing {}: old, new, and the change; `+` is better and \
             `-` worse\nby more than both spreads together.\n",
            if cycles { "cycles" } else { "rates" }
        ),
        better: 0,
        worse: 0,
        within: 0,
        unmatched: 0,
    };
    let mut group = String::new();
    for row in rows(new) {
        let kind = row["kind"].as_str().unwrap_or_default();
        if row["group"] != group {
            group = row["group"].as_str().unwrap_or_default().to_string();
            let _ = writeln!(comparison.text, "\n{group}");
        }
        let (name, kernel, _) = place(&row, &Value::Null);
        let _ = writeln!(comparison.text, "  {name}");
        if !kernel.is_empty() {
            let _ = writeln!(comparison.text, "    {kernel}");
        }
        for cell in row["cells"].as_array().unwrap_or(&empty) {
            let (_, _, size) = place(&row, cell);
            let size = size.map_or(String::new(), |size| size.to_string());
            let _ = write!(comparison.text, "{size:>30}");
            let pair = Figure::of(cell, kind, cycles)
                .and_then(|now| Some((before.get(&place(&row, cell))?, now)));
            let Some((then, now)) = pair else {
                comparison.unmatched += 1;
                let _ = writeln!(comparison.text, "{:>7}{:>11}", "", "-");
                continue;
            };
            let change = (now.median - then.median) / then.median;
            let mark = if change.abs() <= then.spread + now.spread {
                comparison.within += 1;
                ' '
            } else if (change < 0.0) == now.lower_is_better {
                comparison.better += 1;
                '+'
            } else {
                comparison.worse += 1;
                '-'
            };
            let _ = writeln!(
                comparison.text,
                "{:>7}{:>11}{:>11}{:>+8.1}% {mark}",
                now.unit,
                short(then.median),
                short(now.median),
                change * 100.0
            );
        }
    }
    let _ = writeln!(
        comparison.text,
        "\n{} better, {} worse, {} within the noise, {} unmatched.",
        comparison.better,
        comparison.worse,
        comparison.within,
        comparison.unmatched
    );
    comparison
}

/// Where a cell sits: its row, kernel and size.
fn place(row: &Value, cell: &Value) -> (String, String, Option<u64>) {
    (
        row["name"].as_str().unwrap_or_default().to_string(),
        row["kernel"].as_str().unwrap_or_default().to_string(),
        cell["size"].as_u64(),
    )
}

/// A figure with the digits that matter at its size.
fn short(value: f64) -> String {
    if value >= 1000.0 {
        format!("{value:.0}")
    } else if value >= 10.0 {
        format!("{value:.1}")
    } else {
        format!("{value:.3}")
    }
}

/// Checks the parts of the harness that have an answer to be right
/// about, and says whether it holds.
fn self_test() -> bool {
    let mut failures = Vec::new();
    let mut check = |name: &str, ok: bool| {
        if !ok {
            failures.push(name.to_string());
        }
    };

    // A fast operation calibrates upwards until a batch is long
    // enough, and a slow one stays at a single iteration.
    let fast = calibrate(Duration::from_millis(10), |batch| {
        Duration::from_nanos(batch)
    });
    check("calibrate reaches the target", fast >= 10_000_000);
    check("calibrate stops at the target", fast <= 20_000_000);
    let slow =
        calibrate(Duration::from_millis(10), |_| Duration::from_millis(50));
    check("calibrate leaves a slow operation alone", slow == 1);
    // One that never gets there stops rather than doubling forever.
    let never = calibrate(Duration::from_secs(1), |_| Duration::ZERO);
    check("calibrate gives up", never == MAX_BATCH);

    // Summaries: the middle sample, and how far the middle half sit.
    check(
        "median of an odd count",
        median(&[1.0, 2.0, 3.0]) == Some(2.0),
    );
    check(
        "median of an even count",
        median(&[1.0, 2.0, 3.0, 4.0]) == Some(2.5),
    );
    check("median of nothing", median(&[]).is_none());
    check("summary of nothing", summarize(&[]).is_none());
    let flat = summarize(&[5.0; SAMPLES]).expect("a flat summary");
    check(
        "a flat set has no spread",
        flat.spread == 0.0 && !flat.noisy(),
    );
    // One to thirty-one, scrambled: the median is 16 and the
    // quartiles 8 and 24, so the spread is the whole median.
    let scrambled: Vec<f64> =
        (1..=31).map(|i| ((i * 7) % 31 + 1) as f64).collect();
    let wide = summarize(&scrambled).expect("a wide summary");
    check(
        "summary sorts first",
        wide.min == 1.0 && wide.max == 31.0 && wide.median == 16.0,
    );
    check(
        "spread is the middle half over the median",
        wide.spread == 1.0,
    );
    check("that much spread is noisy", wide.noisy());
    check("summary counts its samples", wide.samples == SAMPLES);

    // The cell's budget is shared among the samples, down to a floor.
    check(
        "sample budget shares the cell's",
        sample_budget(Duration::from_secs(31)) == Duration::from_secs(1),
    );
    check(
        "sample budget has a floor",
        sample_budget(Duration::from_millis(31)) == CALIBRATION,
    );

    // Samples against a made-up clock: a microsecond and three cycles
    // an iteration, sixteen bytes each.
    let mut fake = |batch: u64| {
        Some(Reading {
            time: Duration::from_micros(batch),
            cycles: Some(batch * 3),
        })
    };
    let mut samples =
        Samples::calibrated(16.0, Duration::from_millis(1), &mut fake);
    for _ in 0..SAMPLES {
        samples.take(&mut fake);
    }
    let cell = samples.cell().expect("a cell");
    check(
        "rate is units a second",
        (cell.rate.median - 16e6).abs() < 1.0,
    );
    check(
        "cycles are a unit's share",
        cell.cycles
            .is_some_and(|c| (c.median - 3.0 / 16.0).abs() < 1e-12),
    );
    check(
        "the clock rate follows",
        cell.ghz.is_some_and(|ghz| (ghz - 3e-3).abs() < 1e-12),
    );
    check("a steady clock is not noisy", !cell.rate.noisy());
    // A clock without a counter gives rates alone.
    let mut plain = |batch: u64| {
        Some(Reading {
            time: Duration::from_micros(batch),
            cycles: None,
        })
    };
    let mut samples = Samples::calibrated(1.0, CALIBRATION, &mut plain);
    samples.take(&mut plain);
    check(
        "no counter, no cycles",
        samples
            .cell()
            .is_some_and(|c| c.cycles.is_none() && c.ghz.is_none()),
    );
    // A clock that refuses, or stands still, spoils the cell and
    // nothing else.
    let mut refuse = |_| None;
    let mut samples = Samples::calibrated(1.0, CALIBRATION, &mut refuse);
    samples.take(&mut refuse);
    check("a refusing clock gives no cell", samples.cell().is_none());
    let mut stopped = |_| {
        Some(Reading {
            time: Duration::ZERO,
            cycles: Some(0),
        })
    };
    let mut samples = Samples::calibrated(1.0, CALIBRATION, &mut stopped);
    samples.take(&mut stopped);
    check("a stopped clock gives no cell", samples.cell().is_none());

    // Readings subtract and add, and lose the count when one side
    // has none.
    let later = Reading {
        time: Duration::from_secs(3),
        cycles: Some(30),
    };
    let earlier = Reading {
        time: Duration::from_secs(1),
        cycles: Some(10),
    };
    let since = later.since(earlier);
    check(
        "readings subtract",
        since.time == Duration::from_secs(2) && since.cycles == Some(20),
    );
    let sum = since.plus(Reading {
        time: Duration::from_secs(1),
        cycles: None,
    });
    check(
        "readings add",
        sum.time == Duration::from_secs(3) && sum.cycles.is_none(),
    );

    // Buffers are page-aligned, the asked size, and not blank.
    let buffer = Buffer::try_new(16384).expect("a buffer");
    check(
        "buffer is page-aligned",
        (buffer.as_ptr() as usize).is_multiple_of(PAGE),
    );
    check("buffer is the asked size", buffer.len() == 16384);
    check("buffer is not blank", buffer.iter().any(|&byte| byte != 0));
    check(
        "an empty buffer is allowed",
        Buffer::try_new(0).is_some_and(|b| b.is_empty()),
    );

    // The clocks run, and the counter counts when it is open.
    let clock = Clock::open();
    match (clock.read(), {
        let mut spin = 0u64;
        for i in 0..1_000_000u64 {
            spin = black_box(spin.wrapping_add(i));
        }
        black_box(spin);
        clock.read()
    }) {
        (Some(start), Some(end)) => {
            let reading = end.since(start);
            check("thread time advances", !reading.time.is_zero());
            if clock.cycles.is_some() {
                check("cycles advance", reading.cycles.is_some_and(|c| c > 0));
            }
        }
        _ => check("the clocks read", false),
    }

    // The document round-trips through text, and says what each
    // figure was.
    let row = Row {
        group: "aead",
        name: "aes-128-gcm-siv-enc",
        kernel: "aes+pclmulqdq".to_string(),
        place: vec![0],
        kind: Kind::Throughput,
        cells: vec![
            (
                Some(16),
                Some(Cell {
                    rate: flat,
                    cycles: Some(wide),
                    ghz: Some(4.8),
                }),
            ),
            (Some(64), None),
        ],
    };
    let mut run = Run::new(
        Options::parse(core::iter::empty())
            .ok()
            .flatten()
            .expect("no options parse"),
    );
    run.rows.push(row);
    let text = serde_json::to_string(&document(&run, 1, 2))
        .expect("a document serialises");
    let parsed: Value = serde_json::from_str(&text).expect("and parses");
    check("document has its schema", parsed["schema"] == SCHEMA);
    check(
        "document says where the row belongs",
        parsed["rows"][0]["group"] == "aead"
            && parsed["rows"][0]["kernel"] == "aes+pclmulqdq"
            && parsed["rows"][0]["default"] == true,
    );
    check(
        "document has its times",
        parsed["started"] == 1 && parsed["finished"] == 2,
    );
    check(
        "document knows its clock",
        parsed["clock"]
            == if run.clock.cycles.is_some() {
                "cycles"
            } else {
                "thread-time"
            },
    );
    check(
        "document names the architecture",
        parsed["environment"]["arch"] == env::consts::ARCH,
    );
    let cells = &parsed["rows"][0]["cells"];
    check(
        "document names the row",
        parsed["rows"][0]["name"] == "aes-128-gcm-siv-enc",
    );
    check("document has the size", cells[0]["size"] == 16);
    check(
        "document has the rate",
        cells[0]["bytes_per_second"]["median"] == 5.0,
    );
    check(
        "document has the cycles",
        cells[0]["cycles_per_byte"]["spread"] == 1.0,
    );
    check(
        "document marks the noise",
        cells[0]["cycles_per_byte"]["noisy"] == true,
    );
    check("document has the clock rate", cells[0]["ghz"] == 4.8);
    check("document marks a failed cell", cells[1]["failed"] == true);
    check(
        "document has no cycles for a failed cell",
        cells[1].get("cycles_per_byte").is_none(),
    );

    // The lines fit 80 columns, with the mark on.
    let lines = throughput_lines("aes-128-gcm-siv-enc", &run.rows[0].cells);
    check("a row is two lines", lines.lines().count() == 2);
    check(
        "the lines fit 80 columns",
        lines.lines().all(|line| line.len() <= 80),
    );
    check("the lines carry the mark", lines.contains('*'));
    let ops = ops_line(
        "sp800-108-hmac-sha-256",
        Some(&Cell {
            rate: wide,
            cycles: Some(wide),
            ghz: None,
        }),
    );
    check("an operation line fits 80 columns", ops.len() <= 80);
    check("an operation line carries the mark", ops.contains('*'));
    check(
        "a failed operation line fits",
        ops_line("x", None).len() <= 80,
    );

    check(
        "--json wants a path",
        Options::parse(["--json"].into_iter().map(String::from)).is_err(),
    );
    check(
        "--json takes a path",
        Options::parse(["--json", "out.json"].into_iter().map(String::from))
            .ok()
            .flatten()
            .is_some_and(|o| o.json.as_deref() == Some("out.json")),
    );

    // Filters are conjunctive and case-insensitive.
    let options =
        Options::parse(["GCM", "aesni"].into_iter().map(String::from))
            .ok()
            .flatten()
            .expect("filters parse");
    check(
        "both filters match",
        options.wants("aead aes-128-gcm-enc aesni"),
    );
    check(
        "one filter is not enough",
        !options.wants("aead aes-128-gcm-enc vaes"),
    );
    check(
        "a filter must appear",
        !options.wants("cipher aes-128-ctr aesni"),
    );

    // Commas inside a word offer alternatives, so that two rows can
    // be asked for and compared within one run.
    let options =
        Options::parse(["aesni", "ctr,ecb-enc"].into_iter().map(String::from))
            .ok()
            .flatten()
            .expect("filters parse");
    check(
        "the first alternative matches",
        options.wants("cipher aes-128-ctr aesni"),
    );
    check(
        "the second alternative matches",
        options.wants("cipher aes-128-ecb-enc aesni"),
    );
    check(
        "neither alternative matches",
        !options.wants("cipher aes-128-ofb aesni"),
    );
    check(
        "the other words still have to match",
        !options.wants("cipher aes-128-ctr vaes"),
    );

    // A row is described to the filters by its group, its name, its
    // kernel and whether that is the one the library picks.
    let options =
        Options::parse(["aead", "default"].into_iter().map(String::from))
            .ok()
            .flatten()
            .expect("filters parse");
    check(
        "the group and the default kernel can be asked for",
        options.wants(&describe("aes-128-gcm-enc", "aes", true)),
    );
    check(
        "another kernel is not the default",
        !options.wants(&describe("aes-128-gcm-enc", "none", false)),
    );
    check(
        "another group is not asked for",
        !options.wants(&describe("aes-128-ctr", "aes", true)),
    );

    // Every row has a group, and the ones that could be taken for
    // another's are in their own.
    check(
        "every row has a group",
        every_row_name()
            .all(|row| group(row).is_some_and(|g| GROUPS.contains(&g))),
    );
    for (row, expected) in [
        ("aes-128-gcm-enc", "aead"),
        ("chacha20-poly1305-dec", "aead"),
        ("aes-128-gmac", "mac"),
        ("poly1305", "mac"),
        ("hmac-drbg-sha-256", "random"),
        ("sp800-108-hmac-sha-256", "kdf"),
        ("ff1-radix10", "cipher"),
        ("aes-128-kw-wrap", "cipher"),
        ("chacha20", "cipher"),
        ("tuplehash128", "hash"),
        ("ml-kem-768-encapsulate", "kem"),
        ("ml-dsa-44-sign", "sig"),
        ("hss-sha256-h10-w8-verify", "sig"),
        ("ecdsa-p256-sign-hedged", "sig"),
        ("hpke-x25519-open", "pke"),
        ("x25519-agree", "kex"),
    ] {
        check(row, group(row) == Some(expected));
    }
    check("no group for a row nobody has", group("rot13").is_none());

    // The order of the report.
    check(
        "an operation is taken off the name",
        operation("aes-128-gcm-enc") == ("aes-128-gcm", 2)
            && operation("aes-128-kw-unwrap") == ("aes-128-kw", 4)
            && operation("ed25519-sign-hedged") == ("ed25519", 3)
            && operation("ml-kem-768-public-key") == ("ml-kem-768", 1)
            && operation("aes-128-ofb") == ("aes-128-ofb", 0),
    );
    check(
        "digits are read as numbers",
        natural("ml-kem-512", "ml-kem-1024") == Ordering::Less
            && natural("sha-1", "sha-256") == Ordering::Less
            && natural("aegis-128x2", "aegis-128l") == Ordering::Greater
            && natural("aes-128-gcm", "aes-128-gcm-siv") == Ordering::Less
            && natural("x25519", "x25519") == Ordering::Equal,
    );
    let named = |name, place, kind| Row {
        group: group(name).unwrap_or_default(),
        name,
        kernel: if place == 0 { "aes" } else { "none" }.to_string(),
        place: vec![place],
        kind,
        cells: vec![(Some(16), None)],
    };
    let mut ordered = vec![
        named("sha-256", 0, Kind::Throughput),
        named("ff1-radix10", 0, Kind::Ops),
        named("aes-128-gcm-dec", 1, Kind::Throughput),
        named("aes-256-gcm-enc", 0, Kind::Throughput),
        named("aes-128-gcm-dec", 0, Kind::Throughput),
        named("aes-128-ctr", 0, Kind::Throughput),
        named("aes-128-gcm-enc", 0, Kind::Throughput),
    ];
    ordered.sort_by(Row::in_order);
    check(
        "rows are in the order of the report",
        ordered.iter().map(|row| (row.name, row.place[0])).eq([
            ("aes-128-gcm-enc", 0),
            ("aes-128-gcm-dec", 0),
            ("aes-128-gcm-dec", 1),
            ("aes-256-gcm-enc", 0),
            ("aes-128-ctr", 0),
            ("ff1-radix10", 0),
            ("sha-256", 0),
        ]),
    );
    let mut laid_out = Run::new(options.clone());
    laid_out.rows = ordered;
    let text = report_text(&laid_out);
    let at = |needle: &str| text.find(needle);
    check(
        "the report names each group once, in order",
        at("\naead\n") < at("\ncipher\n")
            && at("\ncipher\n") < at("\nhash\n")
            && text.matches("\ncipher\n").count() == 1,
    );
    check(
        "a row with two kernels lists them beneath it",
        text.contains("  aes-128-gcm-dec\n    aes\n")
            && at("    aes\n") < at("    none\n"),
    );
    let mut alone = Run::new(options.clone());
    alone.rows = vec![named("aes-128-gcm-enc", 1, Kind::Throughput)];
    check(
        "a kernel that is not the default is named even when alone",
        report_text(&alone).contains("  aes-128-gcm-enc\n    none\n"),
    );
    check(
        "a row with one kernel is its name and its figures",
        text.contains("  aes-128-gcm-enc ") && !text.contains("aes-128-ctr\n"),
    );
    check(
        "the report fits 80 columns",
        text.lines().all(|line| line.len() <= 80),
    );

    // A row's kernels: the reported set's first, then by the types
    // that decide the row, the construction before what it is on.
    let reported = features::detected();
    check(
        "the reported set's kernel comes first",
        standing("aes-128-gcm-enc", reported, 0)
            < standing("aes-128-gcm-enc", reported, 1),
    );
    check(
        "the portable code comes last",
        standing("aes-128-gcm-enc", Features::new(), 9)
            >= standing("aes-128-gcm-enc", reported, 1),
    );

    // A kernel is named by the features that select it.
    check(
        "a row with nothing to choose has no kernel to name",
        kernel("blake2b-256", features::detected()).is_empty(),
    );
    check(
        "the portable code is `none`",
        kernel("aes-128-ecb-enc", Features::new()) == "none",
    );
    check(
        "the architecture is left off a kernel's name",
        !kernel("aes-128-gcm-enc", features::detected()).contains('/'),
    );

    check(
        "--seconds is rejected when it is not a duration",
        Options::parse(["--seconds", "-1"].into_iter().map(String::from))
            .is_err(),
    );

    // The profile walk: the reported set first, so that the first
    // section is what a caller gets, the empty set last, and each
    // profile once.
    let walk = profiles();
    check(
        "the reported set is measured first",
        walk.first() == Some(&features::detected()),
    );
    check(
        "the empty set is measured last",
        walk.last() == Some(&Features::new()),
    );
    check(
        "no profile is measured twice",
        walk.iter().enumerate().all(|(i, p)| !walk[..i].contains(p)),
    );
    // Every throughput row runs under the reported set, and a row
    // whose choice that set already made is not measured again.
    let defaults = Options::parse(std::iter::empty())
        .ok()
        .flatten()
        .expect("no options");
    let rows: Vec<&'static str> = ALGORITHMS
        .iter()
        .chain(HASHES.iter())
        .chain(SHA3.iter())
        .chain(BLAKE2.iter())
        .chain(CHACHA.iter())
        .chain(OTHER.iter())
        .copied()
        .collect();
    let mut seen = Vec::new();
    let under = Under {
        profile: walk[0],
        ctx: Context::default(),
        index: 0,
        name: walk[0].to_string(),
        seen: &mut seen,
    };
    check(
        "every row runs under the reported set",
        under.wanted(&defaults, &rows) == rows,
    );
    for row in &rows {
        under.seen.push((row, choice(row, walk[0])));
    }
    check(
        "nothing runs twice under the reported set",
        under.wanted(&defaults, &rows).is_empty(),
    );
    check(
        "every row but BLAKE2b's has a type deciding it",
        rows.iter()
            .all(|row| row.starts_with("blake2b") != !deciders(row).is_empty()),
    );

    // Every named row is built, or a filter would silently drop it.
    let mut keys =
        Keys::<Aes128, Aes256>::try_new(Context::default()).expect("AES keys");
    let mut built = keys.tasks();
    check(
        "every algorithm has a task",
        built.len() == ALGORITHMS.len(),
    );
    check(
        "the tasks are the algorithms, in order",
        built.iter().map(|(name, _)| *name).eq(ALGORITHMS),
    );

    // What a new row decrypts is what the row beside it encrypted,
    // for the rows whose decryption does not turn on a tag.
    for (seal, open) in [
        ("aes-256-ecb-enc", "aes-256-ecb-dec"),
        ("aes-128-cfb1-enc", "aes-128-cfb1-dec"),
        ("aes-128-cfb8-enc", "aes-128-cfb8-dec"),
        ("aes-128-cfb128-enc", "aes-128-cfb128-dec"),
        ("aes-256-gcm-enc", "aes-256-gcm-dec"),
    ] {
        let message: [u8; 64] = core::array::from_fn(|i| i as u8);
        let mut data = message;
        for row in [seal, open] {
            if let Some((_, task)) =
                built.iter_mut().find(|(name, _)| *name == row)
            {
                task(&mut data);
            }
        }
        check(open, data == message);
    }
    drop(built);

    // The layout has to hold: the checks above are worthless if the
    // table is unreadable.
    check("the heading fits 80 columns", heading().len() <= 80);

    // Comparing two documents: a change counts only past both
    // spreads, and its direction depends on the unit.
    let summary = |median: f64, spread: f64| Summary {
        median,
        min: median,
        max: median,
        spread,
        samples: SAMPLES,
    };
    let cell = |median: f64, spread: f64| {
        Some(Cell {
            rate: summary(1e9 / median, spread),
            cycles: Some(summary(median, spread)),
            ghz: Some(1.0),
        })
    };
    let rows = |cells: Vec<(Option<usize>, Option<Cell>)>| {
        vec![Row {
            group: "aead",
            name: "aes-128-gcm-enc",
            kernel: "aes+pclmulqdq".to_string(),
            place: vec![0],
            kind: Kind::Throughput,
            cells,
        }]
    };
    let mut old = Run::new(options.clone());
    old.rows = rows(vec![
        (Some(16), cell(10.0, 0.01)),
        (Some(64), cell(10.0, 0.01)),
        (Some(256), cell(10.0, 0.01)),
    ]);
    let mut new = Run::new(options);
    new.rows = rows(vec![
        (Some(16), cell(20.0, 0.01)),
        (Some(64), cell(5.0, 0.01)),
        (Some(256), cell(10.1, 0.01)),
        (Some(1024), cell(10.0, 0.01)),
    ]);
    let (old, new) = (document(&old, 1, 2), document(&new, 3, 4));
    let compared = compare(&old, &new);
    check(
        "compare counts each way",
        (
            compared.better,
            compared.worse,
            compared.within,
            compared.unmatched,
        ) == (1, 1, 1, 1),
    );
    check(
        "compare marks the worse cell",
        compared
            .text
            .lines()
            .any(|l| l.contains("16") && l.ends_with('-')),
    );
    check(
        "compare marks the better cell",
        compared
            .text
            .lines()
            .any(|l| l.contains("64") && l.ends_with('+')),
    );
    check(
        "compare fits 80 columns",
        compared.text.lines().all(|line| line.len() <= 80),
    );
    // Rates are compared where either run lacked the counter, and
    // there more is better.
    let mut plain = old.clone();
    plain["clock"] = json!("thread-time");
    let compared = compare(&plain, &new);
    check(
        "compare falls back to rates",
        compared.text.contains("MB/s") && compared.better == 1,
    );
    check("short keeps the digits that matter", short(0.61) == "0.610");
    check("short drops them at scale", short(12345.6) == "12346");
    check(
        "--compare wants two paths",
        Options::parse(["--compare", "a"].into_iter().map(String::from))
            .is_err(),
    );
    check(
        "--compare takes two paths",
        Options::parse(["--compare", "a", "b"].into_iter().map(String::from))
            .ok()
            .flatten()
            .is_some_and(|o| {
                o.compare == Some(("a".to_string(), "b".to_string()))
            }),
    );

    if failures.is_empty() {
        println!("speed: self-test passed");
        return true;
    }
    for failure in &failures {
        eprintln!("speed: FAILED: {failure}");
    }
    false
}

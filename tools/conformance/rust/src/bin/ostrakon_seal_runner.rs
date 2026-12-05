// SPDX-License-Identifier: Apache-2.0

//! Rust conformance runner for OstrakonSeal KAT vectors.
//! Usage: ostrakon_seal_runner <vectors.json>
//!        ostrakon_seal_runner --v2-seal <cases.json>   (cross-port matrix)

#[path = "../seal_v2.rs"]
mod v2;

use std::env;
use std::fs;
use std::process::ExitCode;

use ostrakon_seal::{
    decrypt, encrypt, generate_keypair_from_seed, peek_header, validate_min_timestamp,
    Error, SUITE_MLKEM1024_AESGCM,
};
use ostrakon_seal::{key_id, peek_ad, PublicKey, KEY_ID_HINT_BYTES};
use serde::Deserialize;
use serde_json::Value;

/// Outcome of one record: pass, fail-with-detail, or skip-with-reason.
enum Outcome {
    Pass,
    Fail(String),
    Skip(&'static str),
    /// Report only (TSEAL-00063): `ENC <name> <env1> <env2>`; the harness
    /// judge (tools/conformance/seal_encrypt_judge.py) decides.
    Enc(String),
}

/// Map the Rust error taxonomy to the vector schema's error_kind enum
/// (TESS-00007 / TP-022). The harness asserts this per should-fail record so
/// the normative BAD_KEY-vs-auth-class distinction is mechanically enforced.
fn error_kind(e: &Error) -> &'static str {
    match e {
        Error::UnknownVariant(_) => "UNKNOWN_VARIANT",
        Error::UnknownSuite(_) => "UNKNOWN_SUITE",
        Error::InvalidLength(_) => "INVALID_LEN",
        Error::BadKey(_) => "BAD_KEY",
        Error::DecryptFailed => "DECRYPT_FAILED",
        Error::Internal(_) => "<unmapped Internal>",
        // decrypt_with only (TSEAL-00059); the runner never calls it.
        Error::CustodyFailed(_) => "<unmapped CustodyFailed>",
        // Sender context only (TSEAL-00087); the runner passes ts explicitly.
        Error::ClockRange { .. } => "<unmapped ClockRange>",
    }
}

/// Assert the record's error_kind against the observed error (no-op when the
/// vector carries no error_kind).
fn check_error_kind(r: &Record, e: &Error) -> Outcome {
    match &r.error_kind {
        None => Outcome::Pass,
        Some(want) => {
            let got = error_kind(e);
            if got == want {
                Outcome::Pass
            } else {
                Outcome::Fail(format!("error_kind got={} want={}", got, want))
            }
        }
    }
}

#[derive(Deserialize, Debug)]
struct Record {
    name: String,
    op: String,
    #[serde(default)]
    suite: Option<u8>,
    #[serde(default)]
    private_key_seed_hex: Option<String>,
    #[serde(default)]
    private_key_hex: Option<String>,
    #[serde(default)]
    public_key_hex: Option<String>,
    #[serde(default)]
    expected_public_key_hex: Option<String>,
    #[serde(default)]
    expected_key_id_hex: Option<String>,
    #[serde(default)]
    key_id_hint_hex: Option<String>,
    #[serde(default)]
    pkcs8_prefix_hex: Option<String>,
    #[serde(default)]
    pkcs8_hex: Option<String>,
    #[serde(default)]
    envelope_hex: Option<String>,
    #[serde(default)]
    header_hex: Option<String>,
    #[serde(default)]
    expected_ad_hex: Option<String>,
    #[serde(default)]
    expected_plaintext_hex: Option<String>,
    #[serde(default)]
    expected_commit_hex: Option<String>,
    #[serde(default)]
    k_commit_hex: Option<String>,
    #[serde(default)]
    kem_ct_hex: Option<String>,
    #[serde(default)]
    ad_hex: Option<String>,
    #[serde(default)]
    aead_ct_hex: Option<String>,
    #[serde(default)]
    min_ms: Option<u64>,
    #[serde(default)]
    plaintext_hex: Option<String>,
    #[serde(default)]
    timestamp_ms: Option<u64>,
    #[serde(default)]
    counter: Option<u16>,
    #[serde(default)]
    public_key_suite: Option<u8>,
    #[serde(default)]
    error_kind: Option<String>,
    #[serde(default)]
    expected: Option<Value>,
}

fn unhex(s: &Option<String>) -> Vec<u8> {
    match s {
        Some(h) if !h.is_empty() => hex::decode(h).unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn run_decrypt(r: &Record, should_fail: bool) -> Outcome {
    let seed = unhex(&r.private_key_seed_hex);
    // 64 bytes = ML-KEM-1024 seed (suites 0x01/0x02); 96 bytes = hybrid seed
    // (ML-KEM seed || X25519 scalar) for suite 0x06.
    if seed.len() != 64 && seed.len() != 96 {
        return Outcome::Fail("bad private_key_seed_hex length".to_string());
    }
    let suite = r.suite.unwrap_or(SUITE_MLKEM1024_AESGCM);
    let (priv_k, _) = match generate_keypair_from_seed(&seed, suite) {
        Ok(t) => t,
        Err(_) => return Outcome::Fail("keygen from seed failed".to_string()),
    };
    let env = unhex(&r.envelope_hex);
    let ad = unhex(&r.expected_ad_hex);
    let result = decrypt(&env, &priv_k, &ad);
    if should_fail {
        return match result {
            Ok(_) => Outcome::Fail("expected failure, got success".to_string()),
            Err(e) => check_error_kind(r, &e),
        };
    }
    match result {
        Ok(pt) if pt == unhex(&r.expected_plaintext_hex) => Outcome::Pass,
        Ok(_) => Outcome::Fail("plaintext mismatch".to_string()),
        Err(e) => Outcome::Fail(format!("decrypt error: {}", e)),
    }
}

fn run_peek_header(r: &Record) -> bool {
    let hdr = unhex(&r.header_hex);
    if hdr.len() < 16 {
        return false;
    }
    let mut padded = vec![0u8; 16 + 1700];
    padded[..16].copy_from_slice(&hdr[..16]);
    let h = match peek_header(&padded) {
        Ok(h) => h,
        Err(_) => return false,
    };
    let exp = match &r.expected {
        Some(Value::Object(m)) => m,
        _ => return false,
    };
    let check = |k: &str, got: u64| -> bool {
        exp.get(k).and_then(|v| v.as_u64()).map(|w| w == got).unwrap_or(false)
    };
    check("timestamp_ms", h.timestamp_ms)
        && check("variant", h.variant as u64)
        && check("suite", h.suite as u64)
        && check("counter", h.counter as u64)
        && check("kem_ct_len", h.kem_ct_len as u64)
        && check("ad_len", h.ad_len as u64)
}

fn run_peek_header_should_fail(r: &Record) -> Outcome {
    let env = unhex(&r.envelope_hex);
    match peek_header(&env) {
        Ok(_) => Outcome::Fail("peek succeeded, expected failure".to_string()),
        Err(e) => check_error_kind(r, &e),
    }
}

fn run_utc_commit(r: &Record) -> bool {
    use hmac::{Hmac, Mac};
    use sha3::Sha3_256;
    type HmacSha3_256 = Hmac<Sha3_256>;

    let k = unhex(&r.k_commit_hex);
    let hdr = unhex(&r.header_hex);
    let kem_ct = unhex(&r.kem_ct_hex);
    let ad = unhex(&r.ad_hex);
    let aead_ct = unhex(&r.aead_ct_hex);
    let want = unhex(&r.expected_commit_hex);

    let mut mac = <HmacSha3_256 as hmac::digest::KeyInit>::new_from_slice(&k)
        .expect("HMAC key");
    hmac::Mac::update(&mut mac, &hdr);
    hmac::Mac::update(&mut mac, &kem_ct);
    hmac::Mac::update(&mut mac, &ad);
    hmac::Mac::update(&mut mac, &aead_ct);
    let got = mac.finalize().into_bytes().to_vec();
    got == want
}

fn run_validate_min_timestamp(r: &Record) -> bool {
    let env = unhex(&r.envelope_hex);
    let got = validate_min_timestamp(&env, r.min_ms.unwrap_or(0));
    let want = r.expected.as_ref().and_then(|v| v.as_bool()).unwrap_or(false);
    got == want
}

fn bool_outcome(ok: bool, what: &str) -> Outcome {
    if ok {
        Outcome::Pass
    } else {
        Outcome::Fail(what.to_string())
    }
}

// --- Key interchange ops (TSEAL-00056) -------------------------------------
//
// The seed (64 B, or 96 B hybrid) is the only private-key interchange form;
// generate_keypair_from_seed is this port's private-key import entry.

fn suite_of(r: &Record) -> u8 {
    r.suite.unwrap_or(SUITE_MLKEM1024_AESGCM)
}

fn run_keypair_from_seed(r: &Record) -> Outcome {
    match generate_keypair_from_seed(&unhex(&r.private_key_seed_hex), suite_of(r)) {
        Ok((_, pk)) if pk.to_bytes() == unhex(&r.expected_public_key_hex) => Outcome::Pass,
        Ok(_) => Outcome::Fail("public key mismatch".to_string()),
        Err(e) => Outcome::Fail(format!("keypair from seed: {}", e)),
    }
}

/// An expanded-only private key handed to the import entry must be BadKey.
fn run_private_key_import_should_fail(r: &Record) -> Outcome {
    let key = unhex(&r.private_key_hex);
    if key.is_empty() {
        return Outcome::Fail("missing private_key_hex".to_string());
    }
    match generate_keypair_from_seed(&key, suite_of(r)) {
        Ok(_) => Outcome::Fail("expanded key accepted by the seed entry".to_string()),
        Err(e) => check_error_kind(r, &e),
    }
}

/// A seed presented with a public key that is not its own must be refused.
fn run_keypair_import_should_fail(r: &Record) -> Outcome {
    match generate_keypair_from_seed(&unhex(&r.private_key_seed_hex), suite_of(r)) {
        Ok((_, pk)) => {
            if pk.to_bytes() == unhex(&r.public_key_hex) {
                Outcome::Fail("mismatched public key accepted".to_string())
            } else {
                check_error_kind(r, &Error::BadKey("public key does not belong to the seed"))
            }
        }
        Err(e) => check_error_kind(r, &e),
    }
}

/// Seed-only PKCS#8 = 22-byte DER prefix || 64-byte seed (documentation
/// vector; no PKCS#8 API).
fn run_pkcs8_seed_only(r: &Record) -> Outcome {
    let seed = unhex(&r.private_key_seed_hex);
    let prefix = unhex(&r.pkcs8_prefix_hex);
    let der = unhex(&r.pkcs8_hex);
    let mut joined = prefix.clone();
    joined.extend_from_slice(&seed);
    if prefix.len() != 22 || der.len() != 86 || der != joined {
        return Outcome::Fail("pkcs8 != 22-byte prefix || seed".to_string());
    }
    match generate_keypair_from_seed(&der[prefix.len()..], suite_of(r)) {
        Ok((_, pk)) if pk.to_bytes() == unhex(&r.expected_public_key_hex) => Outcome::Pass,
        Ok(_) => Outcome::Fail("public key mismatch".to_string()),
        Err(e) => Outcome::Fail(format!("keypair from pkcs8 seed: {}", e)),
    }
}

// --- Key identifier ops (TSEAL-00058) ---------------------------------------

fn key_id_of(r: &Record) -> Result<Vec<u8>, Error> {
    let pk = PublicKey::from_bytes(&unhex(&r.public_key_hex), suite_of(r))?;
    Ok(key_id(&pk)?.to_vec())
}

fn run_key_id(r: &Record) -> Outcome {
    match key_id_of(r) {
        Ok(kid) if kid == unhex(&r.expected_key_id_hex) => Outcome::Pass,
        Ok(_) => Outcome::Fail("key id mismatch".to_string()),
        Err(e) => Outcome::Fail(format!("key id: {}", e)),
    }
}

fn run_key_id_should_fail(r: &Record) -> Outcome {
    match key_id_of(r) {
        Ok(_) => Outcome::Fail("expected failure, got a key id".to_string()),
        Err(e) => check_error_kind(r, &e),
    }
}

/// The routing recipe end to end: key id, hint = key id[..8], peek_ad starts
/// with the hint, then decrypt with the seed.
fn run_key_id_route(r: &Record) -> Outcome {
    let kid = match key_id_of(r) {
        Ok(k) => k,
        Err(e) => return Outcome::Fail(format!("key id: {}", e)),
    };
    if kid != unhex(&r.expected_key_id_hex) {
        return Outcome::Fail("key id mismatch".to_string());
    }
    let hint = unhex(&r.key_id_hint_hex);
    if hint.len() != KEY_ID_HINT_BYTES || kid[..KEY_ID_HINT_BYTES] != hint[..] {
        return Outcome::Fail("hint != key_id[..8]".to_string());
    }
    match peek_ad(&unhex(&r.envelope_hex)) {
        Ok(ad) if ad == unhex(&r.expected_ad_hex) && ad.starts_with(&hint) => run_decrypt(r, false),
        Ok(_) => Outcome::Fail("peek_ad does not start with the hint".to_string()),
        Err(e) => Outcome::Fail(format!("peek ad: {}", e)),
    }
}

// --- Encrypt direction (TSEAL-00063) ---------------------------------------
//
// For an `encrypt` record the runner encrypts the inputs twice through the
// public `encrypt` (fresh OS randomness each time) and only reports both
// envelopes; seal_encrypt_judge.py decides with the Python reference.

fn seal_once(r: &Record, pk: &PublicKey) -> Result<Vec<u8>, Error> {
    encrypt(
        &unhex(&r.plaintext_hex), pk, suite_of(r), &unhex(&r.ad_hex),
        Some(r.timestamp_ms.unwrap_or(0)), r.counter.unwrap_or(0),
    )
}

fn run_encrypt(r: &Record) -> Outcome {
    let pk = match PublicKey::from_bytes(&unhex(&r.public_key_hex), suite_of(r)) {
        Ok(pk) => pk,
        Err(e) => return Outcome::Fail(format!("public key: {}", e)),
    };
    let mut envs = Vec::with_capacity(2);
    for _ in 0..2 {
        match seal_once(r, &pk) {
            Ok(env) => envs.push(hex::encode(env)),
            Err(e) => return Outcome::Fail(format!("encrypt: {}", e)),
        }
    }
    Outcome::Enc(envs.join(" "))
}

/// The public key is imported under public_key_suite, then sealed under suite.
fn run_encrypt_should_fail(r: &Record) -> Outcome {
    let key_suite = r.public_key_suite.unwrap_or(suite_of(r));
    let res = PublicKey::from_bytes(&unhex(&r.public_key_hex), key_suite)
        .and_then(|pk| seal_once(r, &pk));
    match res {
        Ok(_) => Outcome::Fail("expected failure, got an envelope".to_string()),
        Err(e) => check_error_kind(r, &e),
    }
}

fn dispatch(r: &Record) -> Outcome {
    match r.op.as_str() {
        "decrypt" => run_decrypt(r, false),
        "decrypt_should_fail" => {
            if r.private_key_seed_hex.is_none() {
                // truncation cases — peek alone exposes the failure
                let env = unhex(&r.envelope_hex);
                match peek_header(&env) {
                    Ok(_) => Outcome::Fail("peek succeeded, expected failure".to_string()),
                    Err(e) => check_error_kind(r, &e),
                }
            } else {
                run_decrypt(r, true)
            }
        }
        "peek_header" => bool_outcome(run_peek_header(r), "peek_header mismatch"),
        "peek_header_should_fail" => run_peek_header_should_fail(r),
        "utc_commit" => bool_outcome(run_utc_commit(r), "commit mismatch"),
        "validate_min_timestamp" => {
            if r.envelope_hex.is_some() {
                bool_outcome(run_validate_min_timestamp(r), "min_timestamp mismatch")
            } else {
                Outcome::Skip("OstrakonID-shape validate_min_timestamp")
            }
        }
        "keypair_from_seed" => run_keypair_from_seed(r),
        "private_key_import_should_fail" => run_private_key_import_should_fail(r),
        "keypair_import_should_fail" => run_keypair_import_should_fail(r),
        "pkcs8_seed_only" => run_pkcs8_seed_only(r),
        "key_id" => run_key_id(r),
        "key_id_should_fail" => run_key_id_should_fail(r),
        "key_id_route" => run_key_id_route(r),
        "encrypt" => run_encrypt(r),
        "encrypt_should_fail" => run_encrypt_should_fail(r),
        _ => Outcome::Skip("unsupported op"),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let seal_matrix = args.len() == 3 && args[1] == "--v2-seal";
    if args.len() != 2 && !seal_matrix {
        eprintln!("usage: ostrakon_seal_runner <vectors.json> | --v2-seal <cases.json>");
        return ExitCode::from(2);
    }
    let raw = match fs::read_to_string(&args[args.len() - 1]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("read: {}", e);
            return ExitCode::from(2);
        }
    };
    // OstrakonSeal v2 DRAFT files (vectors-v2-draft/) and the sealing side of
    // the cross-port matrix (TSEAL-00073); see src/seal_v2.rs.
    let generic: Vec<Value> = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("parse: {}", e);
            return ExitCode::from(2);
        }
    };
    if seal_matrix || v2::is_v2(&generic) {
        let fails = if seal_matrix { v2::seal_matrix(&generic) } else { v2::run_file(generic) };
        return if fails > 0 { ExitCode::from(1) } else { ExitCode::SUCCESS };
    }
    let recs: Vec<Record> = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("parse: {}", e);
            return ExitCode::from(2);
        }
    };
    let mut fails = 0;
    for r in &recs {
        // 'doc' pseudo-records are documentation, not executable tests. Emit an
        // explicit SKIP line so the harness can reconcile record counts (TP-021).
        if r.name == "doc" {
            println!("SKIP {} (doc pseudo-record)", r.name);
            continue;
        }
        match dispatch(r) {
            Outcome::Pass => println!("PASS {}", r.name),
            Outcome::Fail(detail) => {
                println!("FAIL {} {}", r.name, detail);
                fails += 1;
            }
            Outcome::Skip(reason) => println!("SKIP {} ({})", r.name, reason),
            Outcome::Enc(envs) => println!("ENC {} {}", r.name, envs),
        }
    }
    if fails > 0 { ExitCode::from(1) } else { ExitCode::SUCCESS }
}

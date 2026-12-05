// SPDX-License-Identifier: Apache-2.0

//! Tests for `decrypt_with`, the decapsulator interface (TSEAL-00059,
//! remediation T6.5). The shim test runs every frozen decrypt-class KAT record
//! through a decapsulate-only ML-KEM-1024 key.

use ml_kem::{
    MlKem1024,
    array::Array,
    kem::{Decapsulate, FromSeed},
};
use ostrakon_seal::{
    decrypt_with, encrypt, generate_keypair, Decapsulator, Error,
    MLKEM1024_CT_BYTES, SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
    SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA,
};
use std::cell::Cell;
use std::fs;

const KAT_DIR: &str = "../conformance/vectors";

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

/// An ML-KEM-1024 key reachable only through `Decapsulator`.
struct Shim {
    dk: Option<ml_kem::kem::DecapsulationKey<MlKem1024>>,
    calls: Cell<usize>,
}

impl Shim {
    fn from_seed(seed: &[u8]) -> Self {
        let arr = Array::<u8, _>::try_from(&seed[..64]).expect("seed");
        let (dk, _) = MlKem1024::from_seed(&arr);
        Shim { dk: Some(dk), calls: Cell::new(0) }
    }
    fn keyless() -> Self {
        Shim { dk: None, calls: Cell::new(0) }
    }
}

impl Decapsulator for Shim {
    fn decapsulate(&self, kem_ct: &[u8]) -> Result<Vec<u8>, BoxErr> {
        self.calls.set(self.calls.get() + 1);
        let dk = self.dk.as_ref().ok_or("keyless record reached the decapsulator")?;
        let ct = Array::<u8, _>::try_from(kem_ct).map_err(|_| "ct size")?;
        Ok(dk.decapsulate(&ct).to_vec())
    }
}

fn unhex(v: &serde_json::Value, key: &str) -> Vec<u8> {
    v.get(key).and_then(|s| s.as_str()).map(|s| hex::decode(s).expect("hex")).unwrap_or_default()
}

fn kind(e: &Error) -> &'static str {
    match e {
        Error::UnknownVariant(_) => "UNKNOWN_VARIANT",
        Error::UnknownSuite(_) => "UNKNOWN_SUITE",
        Error::InvalidLength(_) => "INVALID_LEN",
        Error::BadKey(_) => "BAD_KEY",
        Error::DecryptFailed => "DECRYPT_FAILED",
        Error::CustodyFailed(_) => "CUSTODY_FAILED",
        Error::Internal(_) => "INTERNAL",
        Error::ClockRange { .. } => "CLOCK_RANGE",
    }
}

#[test]
fn every_frozen_decrypt_vector_through_decapsulator() {
    let mut files: Vec<_> = fs::read_dir(KAT_DIR).expect("vectors").map(|e| e.unwrap().path()).collect();
    files.sort();
    let mut n = 0;
    for f in files {
        if f.extension().and_then(|e| e.to_str()) != Some("json") { continue; }
        let recs: Vec<serde_json::Value> = serde_json::from_str(&fs::read_to_string(&f).unwrap()).unwrap();
        for r in recs {
            let op = r["op"].as_str().unwrap_or("");
            if op != "decrypt" && op != "decrypt_should_fail" { continue; }
            n += 1;
            let label = format!("{}:{}", f.file_name().unwrap().to_string_lossy(), r["name"]);
            let suite = r.get("suite").and_then(|s| s.as_u64()).unwrap_or(SUITE_MLKEM1024_AESGCM as u64) as u8;
            let env = unhex(&r, "envelope_hex");
            let ad = unhex(&r, "expected_ad_hex");
            let seed = unhex(&r, "private_key_seed_hex");
            let shim = if seed.is_empty() { Shim::keyless() } else { Shim::from_seed(&seed) };
            let res = decrypt_with(&env, &shim, suite, &ad);
            if suite == SUITE_HYBRID_X25519_MLKEM1024_AESGCM {
                assert!(matches!(res, Err(Error::BadKey(_))), "{label}: {res:?}");
                assert_eq!(shim.calls.get(), 0, "{label}");
            } else if op == "decrypt" {
                let pt = res.unwrap_or_else(|e| panic!("{label}: {e}"));
                assert_eq!(pt, unhex(&r, "expected_plaintext_hex"), "{label}");
                assert_eq!(shim.calls.get(), 1, "{label}");
            } else {
                let want = r.get("error_kind").and_then(|s| s.as_str()).unwrap_or("DECRYPT_FAILED");
                let err = res.expect_err(&label);
                assert_eq!(kind(&err), want, "{label}: {err}");
                if want != "DECRYPT_FAILED" {
                    assert_eq!(shim.calls.get(), 0, "{label}: structural reject reached the decapsulator");
                }
            }
        }
    }
    assert!(n >= 39, "only {n} decrypt-class records"); // at TSEAL-00059 (append-only)
}

#[test]
fn roundtrip_both_suites() {
    for suite in [SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA] {
        let (priv_key, pub_key) = generate_keypair(suite).unwrap();
        let ad = b"ostrakon-id-like-ad-0123456789abcdefghijk";
        let env = encrypt(b"custody", &pub_key, suite, ad, None, 0).unwrap();
        let shim = Shim::from_seed(priv_key.seed());
        assert_eq!(decrypt_with(&env, &shim, suite, ad).unwrap(), b"custody");
        assert!(matches!(decrypt_with(&env, &shim, suite, b"other"), Err(Error::DecryptFailed)));
        assert_eq!(shim.calls.get(), 2);
    }
}

#[test]
fn custody_failure_is_its_own_class() {
    let (_, pub_key) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let env = encrypt(b"x", &pub_key, SUITE_MLKEM1024_AESGCM, b"", None, 0).unwrap();
    let down = |_: &[u8]| -> Result<Vec<u8>, BoxErr> { Err("kms unreachable".into()) };
    match decrypt_with(&env, &down, SUITE_MLKEM1024_AESGCM, b"") {
        Err(Error::CustodyFailed(e)) => assert_eq!(e.to_string(), "kms unreachable"),
        other => panic!("want CustodyFailed, got {other:?}"),
    }
    for n in [0usize, 31, 33] {
        let wrong = move |_: &[u8]| -> Result<Vec<u8>, BoxErr> { Ok(vec![0u8; n]) };
        assert!(matches!(decrypt_with(&env, &wrong, SUITE_MLKEM1024_AESGCM, b""), Err(Error::CustodyFailed(_))));
    }
}

#[test]
fn wrong_key_is_auth_class() {
    let (_, pub_key) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let (other, _) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let env = encrypt(b"x", &pub_key, SUITE_MLKEM1024_AESGCM, b"", None, 0).unwrap();
    let shim = Shim::from_seed(other.seed());
    assert!(matches!(decrypt_with(&env, &shim, SUITE_MLKEM1024_AESGCM, b""), Err(Error::DecryptFailed)));
}

#[test]
fn suite_checks_precede_custody() {
    let (priv_key, pub_key) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let env = encrypt(b"x", &pub_key, SUITE_MLKEM1024_AESGCM, b"", None, 0).unwrap();
    let shim = Shim::from_seed(priv_key.seed());
    assert!(matches!(decrypt_with(&env, &shim, SUITE_MLKEM1024_CHACHA, b""), Err(Error::BadKey(_))));
    assert!(matches!(decrypt_with(&env, &shim, SUITE_HYBRID_X25519_MLKEM1024_AESGCM, b""), Err(Error::BadKey(_))));
    assert!(matches!(decrypt_with(&env, &shim, 0x03, b""), Err(Error::UnknownSuite(0x03))));
    assert!(matches!(decrypt_with(&env[..MLKEM1024_CT_BYTES], &shim, SUITE_MLKEM1024_AESGCM, b""), Err(Error::InvalidLength(_))));
    assert_eq!(shim.calls.get(), 0);
}

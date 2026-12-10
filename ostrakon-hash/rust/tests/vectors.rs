// SPDX-License-Identifier: Apache-2.0

//! Frozen conformance vectors, checked by the Rust unit suite (THASH-00012, T7.11).
//!
//! Loads every `*.json` file under `ostrakon-hash/conformance/vectors/` (the
//! directory is scanned, so a newly appended file is picked up without editing
//! this test) and checks every record against the Rust implementation. Any
//! unknown op, unknown `input_kind`, unknown `expected_error` class or missing
//! field fails the test, so a vector the suite does not understand can never
//! pass silently. Unlike the harness runner, invalid-input records also check
//! the error class (`UnknownVariant` vs `InvalidEncoding`).
//!
//! File names and op names keep the pre-rename `tessera_hash_*` spelling on
//! purpose: the vectors are frozen.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ostrakon_hash::*;
use serde_json::Value;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../conformance/vectors")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex {s:?}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|_| panic!("bad hex {s:?}")))
        .collect()
}

fn tohex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn field<'a>(r: &'a Value, key: &str) -> &'a Value {
    r.get(key)
        .unwrap_or_else(|| panic!("record {} lacks field {key:?}", r["name"]))
}

fn s<'a>(r: &'a Value, key: &str) -> &'a str {
    field(r, key)
        .as_str()
        .unwrap_or_else(|| panic!("record {} field {key:?} is not a string", r["name"]))
}

fn wire(r: &Value, key: &str) -> OstrakonHash {
    let bytes = unhex(s(r, key));
    assert_eq!(bytes.len(), OSTRAKON_HASH_SIZE_BYTES, "{}", r["name"]);
    let mut a = [0u8; OSTRAKON_HASH_SIZE_BYTES];
    a.copy_from_slice(&bytes);
    OstrakonHash(a)
}

/// Error class names used by the vectors (the Python reference's exception
/// classes). Python has no length-specific class: a wrong-length binary input
/// raises `InvalidEncoding`, so Rust's `InvalidLength` maps to it.
fn error_class(e: &OstrakonHashError) -> &'static str {
    match e {
        OstrakonHashError::InvalidLength { .. } | OstrakonHashError::InvalidEncoding(_) => {
            "InvalidEncoding"
        }
        OstrakonHashError::UnknownVariant(_) => "UnknownVariant",
        OstrakonHashError::ClockRange { .. } => "ClockRangeError",
        OstrakonHashError::Range { .. } => "ValueError",
    }
}

fn check_hash_only(r: &Value) {
    let tail = hash_only(&unhex(s(r, "input_hex")));
    assert_eq!(tohex(&tail), s(r, "expected_tail_hex"));
}

fn check_decode(r: &Value) {
    let raw = unhex(s(r, "input_hex"));
    let h = OstrakonHash::from_bytes(&raw).expect("decode");
    let e = field(r, "expected");
    assert_eq!(h.variant() as u64, e["variant"].as_u64().unwrap());
    assert_eq!(h.timestamp_ms(), e["timestamp_ms"].as_i64().unwrap());
    assert_eq!(h.counter() as u64, e["counter"].as_u64().unwrap());
    assert_eq!(tohex(h.tail()), e["tail_hex"].as_str().unwrap());
    assert_eq!(h.as_bytes().as_slice(), raw.as_slice());
}

fn check_encode_b64(r: &Value) {
    let h = wire(r, "input_hex");
    let got = h.to_base64url();
    assert_eq!(got, s(r, "expected_str"));
    assert_eq!(got.len(), OSTRAKON_HASH_ENCODED_LEN_B64);
    assert_eq!(OstrakonHash::from_base64url(&got).unwrap(), h);
}

fn check_decode_b64(r: &Value) {
    let h = OstrakonHash::from_base64url(s(r, "input_str")).expect("decode_b64");
    assert_eq!(tohex(h.as_bytes()), s(r, "expected_hex"));
}

fn check_encode_crockford(r: &Value) {
    let h = wire(r, "input_hex");
    let got = h.to_crockford();
    assert_eq!(got, s(r, "expected_str"));
    assert_eq!(got.len(), OSTRAKON_HASH_ENCODED_LEN_B32);
    assert_eq!(OstrakonHash::from_crockford(&got).unwrap(), h);
}

fn check_decode_crockford(r: &Value) {
    let h = OstrakonHash::from_crockford(s(r, "input_str")).expect("decode_crockford");
    assert_eq!(tohex(h.as_bytes()), s(r, "expected_hex"));
}

fn check_validate_invalid(r: &Value) {
    let want = s(r, "expected_error");
    assert!(
        matches!(want, "InvalidEncoding" | "UnknownVariant"),
        "unknown expected_error {want:?}"
    );
    let res = match s(r, "input_kind") {
        "binary_hex" => OstrakonHash::from_bytes(&unhex(s(r, "input_hex"))),
        "b64" => OstrakonHash::from_base64url(s(r, "input_str")),
        "crockford" => OstrakonHash::from_crockford(s(r, "input_str")),
        other => panic!("unknown input_kind {other:?}"),
    };
    match res {
        Ok(h) => panic!("expected {want}, decoded {}", tohex(h.as_bytes())),
        Err(e) => assert_eq!(error_class(&e), want, "got {e:?}"),
    }
}

fn check_verify(r: &Value) {
    let h = wire(r, "input_hex");
    let want = field(r, "expected").as_bool().expect("expected bool");
    assert_eq!(h.verify(&unhex(s(r, "content_hex"))), want);
}

fn check_record(r: &Value) {
    let op = s(r, "op");
    // A documentation record carries only name/op/doc; it is checked for shape only.
    if r.get("doc").is_some() {
        let keys: Vec<&str> = r.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys.len(), 3, "doc record with extra fields: {keys:?}");
    }
    match op {
        "tessera_hash_hash_only" => {}
        "tessera_hash_decode" => {}
        "tessera_hash_encode_b64" => {}
        "tessera_hash_decode_b64" => {}
        "tessera_hash_encode_crockford" => {}
        "tessera_hash_decode_crockford" => {}
        "tessera_hash_validate_invalid" => {}
        "tessera_hash_verify" => {}
        other => panic!("unknown op {other:?}"),
    }
    if r.get("doc").is_some() {
        return;
    }
    match op {
        "tessera_hash_hash_only" => check_hash_only(r),
        "tessera_hash_decode" => check_decode(r),
        "tessera_hash_encode_b64" => check_encode_b64(r),
        "tessera_hash_decode_b64" => check_decode_b64(r),
        "tessera_hash_encode_crockford" => check_encode_crockford(r),
        "tessera_hash_decode_crockford" => check_decode_crockford(r),
        "tessera_hash_validate_invalid" => check_validate_invalid(r),
        "tessera_hash_verify" => check_verify(r),
        _ => unreachable!(),
    }
}

#[test]
fn every_frozen_vector_file_passes() {
    let mut files: Vec<PathBuf> = std::fs::read_dir(vectors_dir())
        .expect("vectors dir")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no vector files found");

    let mut checked: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for path in &files {
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let text = std::fs::read_to_string(path).unwrap();
        let doc: Value = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("{stem}: invalid JSON: {e}"));
        let records = doc
            .as_array()
            .unwrap_or_else(|| panic!("{stem}: top level is not an array"));
        assert!(!records.is_empty(), "{stem}: no records");
        let mut n = 0;
        for r in records {
            let name = r["name"].as_str().unwrap_or("<unnamed>").to_owned();
            let res = std::panic::catch_unwind(|| check_record(r));
            if res.is_err() {
                failures.push(format!("{stem}/{name}"));
            } else if r.get("doc").is_none() {
                n += 1;
            }
        }
        assert!(n > 0, "{stem}: no checkable records");
        checked.insert(stem, n);
    }
    assert!(failures.is_empty(), "failing vector records: {failures:#?}");

    // Every op the suite knows is backed by at least one shipped file.
    for stem in [
        "tessera_hash_decode",
        "tessera_hash_decode_b64",
        "tessera_hash_decode_crockford",
        "tessera_hash_encode_b64",
        "tessera_hash_encode_crockford",
        "tessera_hash_hash_only",
        "tessera_hash_invalid",
        "tessera_hash_verify",
    ] {
        assert!(checked.contains_key(stem), "missing vector file {stem}.json");
    }
}

#[test]
fn unknown_op_is_rejected() {
    let r: Value = serde_json::from_str(r#"{"name":"x","op":"tessera_hash_frobnicate"}"#).unwrap();
    assert!(std::panic::catch_unwind(|| check_record(&r)).is_err());
    let r: Value = serde_json::from_str(
        r#"{"name":"x","op":"tessera_hash_validate_invalid","input_kind":"base58","input_str":"","expected_error":"InvalidEncoding"}"#,
    )
    .unwrap();
    assert!(std::panic::catch_unwind(|| check_record(&r)).is_err());
}

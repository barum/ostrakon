// SPDX-License-Identifier: Apache-2.0

//! Frozen conformance vectors, checked by the Rust unit suite (TID-00028, T7.11).
//!
//! Loads every `*.json` file under `ostrakon-id/conformance/vectors/` (the
//! directory is scanned, so a newly appended file is picked up without editing
//! this test) and checks every record against the Rust implementation. Any
//! unknown op, unknown `input_kind`, unknown `expected_error` or
//! `expects_error` class, or missing field fails the test, so a vector the
//! suite does not understand can never pass silently. Unlike the harness
//! runner, invalid-input records also check the error class (`UnknownVariant`
//! vs `InvalidEncoding`), decode records re-encode, and encode records decode
//! back to the input bytes.
//!
//! HLC records drive the process-wide test clock override
//! (`set_now_ms_for_testing`); every test in this binary that touches it holds
//! `CLOCK`, so parallel test threads cannot skew one another.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use ostrakon_id::*;
use serde_json::Value;

static CLOCK: Mutex<()> = Mutex::new(());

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

fn int(v: &Value, key: &str) -> i64 {
    v.get(key)
        .and_then(Value::as_i64)
        .unwrap_or_else(|| panic!("missing integer field {key:?} in {v}"))
}

/// Raw 41 bytes, no variant validation (encoders and the min-timestamp helper
/// take any 41-byte value, as in the harness runner).
fn wire(r: &Value, key: &str) -> OstrakonId {
    let bytes = unhex(s(r, key));
    assert_eq!(bytes.len(), SIZE_BYTES, "{}", r["name"]);
    let mut a = [0u8; SIZE_BYTES];
    a.copy_from_slice(&bytes);
    OstrakonId(a)
}

/// Error class names used by the vectors (the Python reference's exception
/// classes). Python has no length-specific class: a wrong-length binary input
/// raises `InvalidEncoding`, so Rust's `InvalidLength` maps to it.
fn error_class(e: &Error) -> &'static str {
    match e {
        Error::InvalidLength { .. } | Error::InvalidEncoding(_) => "InvalidEncoding",
        Error::UnknownVariant(_) => "UnknownVariant",
        Error::HlcDrift { .. } => "HLC_DRIFT",
        Error::ClockRange { .. } => "ClockRangeError",
        Error::Rng(_) => "Rng",
    }
}

fn check_decode(r: &Value) {
    let raw = unhex(s(r, "input_hex"));
    let id = OstrakonId::from_bytes(&raw).expect("decode");
    let e = field(r, "expected");
    assert_eq!(i64::from(id.variant()), int(e, "variant"));
    assert_eq!(id.timestamp_ms(), int(e, "timestamp_ms"));
    assert_eq!(i64::from(id.counter()), int(e, "counter"));
    assert_eq!(tohex(id.random()), e["random_hex"].as_str().expect("random_hex"));
    assert_eq!(id.as_bytes().as_slice(), raw.as_slice());
}

fn check_encode_b64(r: &Value) {
    let id = wire(r, "input_hex");
    let got = id.to_base64url();
    assert_eq!(got, s(r, "expected_str"));
    assert_eq!(got.len(), ENCODED_LEN_B64);
    assert_eq!(OstrakonId::from_base64url(&got).unwrap(), id);
}

fn check_decode_b64(r: &Value) {
    let id = OstrakonId::from_base64url(s(r, "input_str")).expect("decode_b64");
    assert_eq!(tohex(id.as_bytes()), s(r, "expected_hex"));
    // Base64URL without padding has one spelling per value.
    assert_eq!(id.to_base64url(), s(r, "input_str"));
}

fn check_encode_crockford(r: &Value) {
    let id = wire(r, "input_hex");
    let got = id.to_crockford();
    assert_eq!(got, s(r, "expected_str"));
    assert_eq!(got.len(), ENCODED_LEN_B32);
    assert_eq!(OstrakonId::from_crockford(&got).unwrap(), id);
}

fn check_decode_crockford(r: &Value) {
    let id = OstrakonId::from_crockford(s(r, "input_str")).expect("decode_crockford");
    assert_eq!(tohex(id.as_bytes()), s(r, "expected_hex"));
    // Crockford decode folds case and confusables; re-encoding gives the
    // canonical spelling, which must decode to the same bytes.
    let canon = id.to_crockford();
    assert_eq!(OstrakonId::from_crockford(&canon).unwrap(), id);
}

fn check_validate_invalid(r: &Value) {
    let want = s(r, "expected_error");
    assert!(
        matches!(want, "InvalidEncoding" | "UnknownVariant"),
        "unknown expected_error {want:?}"
    );
    let res = match s(r, "input_kind") {
        "binary_hex" => OstrakonId::from_bytes(&unhex(s(r, "input_hex"))),
        "b64" => OstrakonId::from_base64url(s(r, "input_str")),
        "crockford" => OstrakonId::from_crockford(s(r, "input_str")),
        other => panic!("unknown input_kind {other:?}"),
    };
    match res {
        Ok(id) => panic!("expected {want}, decoded {}", tohex(id.as_bytes())),
        Err(e) => assert_eq!(error_class(&e), want, "got {e:?}"),
    }
}

fn check_validate_min_timestamp(r: &Value) {
    let id = wire(r, "input_hex");
    let want = field(r, "expected").as_bool().expect("expected bool");
    assert_eq!(id.validate_min_timestamp(), want);
}

fn hlc_peer(l_msg: i64, c_msg: i64) -> OstrakonId {
    let c = u16::try_from(c_msg).expect("c_msg out of range");
    let mut peer = [0u8; SIZE_BYTES];
    peer[..6].copy_from_slice(&l_msg.to_be_bytes()[2..]);
    peer[6] = VARIANT_HLC;
    peer[7..9].copy_from_slice(&c.to_be_bytes());
    OstrakonId(peer)
}

/// One HLC step from a forced state at a pinned physical time. Shared by
/// hlc_overflow.json, hlc_drift.json and hlc_merge.json.
fn check_hlc(r: &Value) {
    let start = field(r, "start");
    let l_old = int(start, "l_old");
    let c_old = u16::try_from(int(start, "c_old")).expect("c_old out of range");
    let pt = field(r, "physical_time_ms").as_i64().expect("physical_time_ms");
    assert!(pt >= 0, "physical_time_ms must be non-negative");
    let observe = field(r, "observe");
    let peer = if observe.is_null() {
        None
    } else {
        Some(hlc_peer(int(observe, "l_msg"), int(observe, "c_msg")))
    };
    let has_expected = r.get("expected").is_some();
    let has_error = r.get("expects_error").is_some();
    assert!(has_expected != has_error, "record needs exactly one of expected / expects_error");

    let mut g = HlcGenerator::new();
    g.set_state_for_testing(l_old, c_old);
    let result = {
        // Recover from a poisoned lock: a failing record must not cascade.
        let _clock = CLOCK.lock().unwrap_or_else(|p| p.into_inner());
        set_now_ms_for_testing(pt);
        let res = g.new_id(peer.as_ref());
        set_now_ms_for_testing(-1);
        res
    };

    if has_error {
        let want = s(r, "expects_error");
        assert_eq!(want, "HLC_DRIFT", "unknown expects_error {want:?}");
        match result {
            Ok(id) => panic!("expected HLC_DRIFT, generated {}", tohex(id.as_bytes())),
            Err(e) => assert_eq!(error_class(&e), want, "got {e:?}"),
        }
        // A rejected observation leaves the state untouched: the next local
        // tick behaves as if the peer had never been seen.
        let mut fresh = HlcGenerator::new();
        fresh.set_state_for_testing(l_old, c_old);
        let _clock = CLOCK.lock().unwrap_or_else(|p| p.into_inner());
        set_now_ms_for_testing(pt);
        let a = g.new_id(None).expect("tick after drift");
        let b = fresh.new_id(None).expect("reference tick");
        set_now_ms_for_testing(-1);
        assert_eq!((a.timestamp_ms(), a.counter()), (b.timestamp_ms(), b.counter()));
        return;
    }

    let id = result.unwrap_or_else(|e| panic!("new_id: {e:?}"));
    let e = field(r, "expected");
    assert_eq!(id.variant(), VARIANT_HLC, "HLC output must carry variant 0x02");
    assert_eq!(
        (id.timestamp_ms(), i64::from(id.counter())),
        (int(e, "l_new"), int(e, "c_new"))
    );
}

const OPS: &[&str] = &[
    "decode",
    "encode_b64",
    "decode_b64",
    "encode_crockford",
    "decode_crockford",
    "validate_invalid",
    "validate_min_timestamp",
    "hlc_overflow",
];

fn check_record(r: &Value) {
    let op = s(r, "op");
    assert!(OPS.contains(&op), "unknown op {op:?}");
    // A documentation record carries only name/op/doc; it is checked for shape only.
    if r.get("doc").is_some() {
        let keys: Vec<&str> = r.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys.len(), 3, "doc record with extra fields: {keys:?}");
        return;
    }
    match op {
        "decode" => check_decode(r),
        "encode_b64" => check_encode_b64(r),
        "decode_b64" => check_decode_b64(r),
        "encode_crockford" => check_encode_crockford(r),
        "decode_crockford" => check_decode_crockford(r),
        "validate_invalid" => check_validate_invalid(r),
        "validate_min_timestamp" => check_validate_min_timestamp(r),
        "hlc_overflow" => check_hlc(r),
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
        let doc: Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{stem}: invalid JSON: {e}"));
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
        "decode",
        "decode_b64url",
        "decode_crockford",
        "encode_b64url",
        "encode_crockford",
        "hlc_drift",
        "hlc_merge",
        "hlc_overflow",
        "invalid",
        "min_timestamp",
    ] {
        assert!(checked.contains_key(stem), "missing vector file {stem}.json");
    }
}

#[test]
fn unknown_op_or_class_is_rejected() {
    let bad = [
        r#"{"name":"x","op":"frobnicate"}"#,
        r#"{"name":"x","op":"validate_invalid","input_kind":"base58","input_str":"","expected_error":"InvalidEncoding"}"#,
        r#"{"name":"x","op":"validate_invalid","input_kind":"b64","input_str":"","expected_error":"Whatever"}"#,
        r#"{"name":"x","op":"decode","input_hex":"00"}"#,
        r#"{"name":"x","op":"hlc_overflow","doc":"d","extra":1}"#,
        r#"{"name":"x","op":"hlc_overflow","start":{"l_old":0,"c_old":0},"physical_time_ms":1,"observe":null,"expects_error":"CLAMP"}"#,
        r#"{"name":"x","op":"hlc_overflow","start":{"l_old":0,"c_old":0},"physical_time_ms":1,"observe":null}"#,
    ];
    for text in bad {
        let r: Value = serde_json::from_str(text).unwrap();
        assert!(std::panic::catch_unwind(|| check_record(&r)).is_err(), "accepted {text}");
    }
}

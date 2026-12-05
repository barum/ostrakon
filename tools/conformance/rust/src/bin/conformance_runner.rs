// SPDX-License-Identifier: Apache-2.0

//! Rust conformance runner. Usage: conformance_runner <vectors.json>
//!
//! Report-only (TESS-00061, remediation T7.1): for every OstrakonID /
//! OstrakonHash record the runner hands the input to the library and prints
//! what came back, one line per record:
//!
//! ```text
//! <name> ok <value>...         the library returned
//! <name> err <CLASS> [detail]  the library refused (closed enum, judge.py)
//! <name> unsupported <why>     the runner cannot execute the record
//! ```
//!
//! It never compares against the vector: `tools/conformance/judge.py` owns the
//! expected values, the error classes and the verdict. Exit status is 0 once
//! the file is read and parsed, 2 on a usage, read or JSON error.

use std::env;
use std::fs;
use std::process::ExitCode;

use ostrakon_hash::{self, OSTRAKON_HASH_SIZE_BYTES, OstrakonHash, OstrakonHashError};
use ostrakon_id::{HlcGenerator, OstrakonId, SIZE_BYTES, VARIANT_HLC, set_now_ms_for_testing};
use serde_json::{Map, Value};

type Record = Map<String, Value>;

/// Why a record produced no `ok` line: a library error (mapped to the closed
/// enum) or a problem with the vector record itself (`HARNESS`, outside the
/// enum, so the judge FAILs the record).
enum Refusal {
    Id(ostrakon_id::Error),
    Hash(OstrakonHashError),
    Harness(String),
}

impl From<ostrakon_id::Error> for Refusal {
    fn from(e: ostrakon_id::Error) -> Self {
        Refusal::Id(e)
    }
}

impl From<OstrakonHashError> for Refusal {
    fn from(e: OstrakonHashError) -> Self {
        Refusal::Hash(e)
    }
}

/// Map a refusal to the closed OstrakonID/OstrakonHash enum (judge.py). A
/// port's separate "invalid length" error is an encoding error in the Python
/// reference's taxonomy.
fn error_class(r: &Refusal) -> String {
    use ostrakon_id::Error as E;
    match r {
        Refusal::Id(E::InvalidLength { .. } | E::InvalidEncoding(_)) => "INVALID_ENCODING".into(),
        Refusal::Id(E::UnknownVariant(_)) => "UNKNOWN_VARIANT".into(),
        Refusal::Id(E::HlcDrift { .. }) => "HLC_DRIFT".into(),
        Refusal::Id(e) => format!("UNMAPPED {e:?}"),
        Refusal::Hash(
            OstrakonHashError::InvalidLength { .. } | OstrakonHashError::InvalidEncoding(_),
        ) => "INVALID_ENCODING".into(),
        Refusal::Hash(OstrakonHashError::UnknownVariant(_)) => "UNKNOWN_VARIANT".into(),
        Refusal::Hash(e) => format!("UNMAPPED {e:?}"),
        Refusal::Harness(m) => format!("HARNESS {m}"),
    }
}

type Report = Result<String, Refusal>;

fn harness(msg: String) -> Refusal {
    Refusal::Harness(msg)
}

fn field<'a>(r: &'a Record, key: &str) -> Result<&'a Value, Refusal> {
    r.get(key).ok_or_else(|| harness(format!("no {key}")))
}

fn str_field<'a>(r: &'a Record, key: &str) -> Result<&'a str, Refusal> {
    field(r, key)?
        .as_str()
        .ok_or_else(|| harness(format!("{key} is not a string")))
}

fn hex_field(r: &Record, key: &str) -> Result<Vec<u8>, Refusal> {
    hex::decode(str_field(r, key)?).map_err(|e| harness(format!("bad {key}: {e}")))
}

fn int_in(v: &Value, key: &str) -> Result<i64, Refusal> {
    v.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| harness(format!("no integer {key}")))
}

fn fixed<const N: usize>(b: &[u8]) -> Result<[u8; N], Refusal> {
    // The encoders take a fixed-size array; refuse instead of padding.
    b.try_into()
        .map_err(|_| harness(format!("input is {} bytes, the encoder takes {N}", b.len())))
}

fn ok_bool(b: bool) -> String {
    if b {
        "ok true".into()
    } else {
        "ok false".into()
    }
}

fn report_decode(r: &Record) -> Report {
    let p = OstrakonId::from_bytes(&hex_field(r, "input_hex")?)?;
    Ok(format!(
        "ok {} {} {} {}",
        p.variant(),
        p.timestamp_ms(),
        p.counter(),
        hex::encode(p.random())
    ))
}

fn report_encode_id(r: &Record, crockford: bool) -> Report {
    let p = OstrakonId(fixed::<SIZE_BYTES>(&hex_field(r, "input_hex")?)?);
    Ok(format!(
        "ok {}",
        if crockford {
            p.to_crockford()
        } else {
            p.to_base64url()
        }
    ))
}

fn report_decode_id_text(r: &Record, crockford: bool) -> Report {
    let s = str_field(r, "input_str")?;
    let p = if crockford {
        OstrakonId::from_crockford(s)?
    } else {
        OstrakonId::from_base64url(s)?
    };
    Ok(format!("ok {}", hex::encode(p.as_bytes())))
}

/// Hand a reject record to the one entry point its input_kind names; a text
/// decoder is never chained into from_bytes (harness-core-7).
fn report_validate_invalid(r: &Record) -> Report {
    match str_field(r, "input_kind")? {
        "binary_hex" => OstrakonId::from_bytes(&hex_field(r, "input_hex")?)
            .map(|_| "ok accepted".into())
            .map_err(Into::into),
        "b64" | "crockford" => report_decode_id_text(r, str_field(r, "input_kind")? == "crockford"),
        other => Err(harness(format!("unknown input_kind {other:?}"))),
    }
}

fn report_validate_min_timestamp(r: &Record) -> Report {
    let p = OstrakonId(fixed::<SIZE_BYTES>(&hex_field(r, "input_hex")?)?);
    Ok(ok_bool(p.validate_min_timestamp()))
}

/// Drive an HLC generator through one (state, clock, observation) step and
/// report the generated ID; the judge checks variant 0x02, l and c, or the
/// HLC_DRIFT refusal.
fn report_hlc(r: &Record) -> Report {
    let start = field(r, "start")?;
    let l_old = int_in(start, "l_old")?;
    let c_old = int_in(start, "c_old")? as u16;
    let pt = field(r, "physical_time_ms")?
        .as_i64()
        .ok_or_else(|| harness("physical_time_ms is not an integer".into()))?;
    let observe = field(r, "observe")?;
    let peer = if observe.is_null() {
        None
    } else {
        let l_msg = int_in(observe, "l_msg")?;
        let c_msg = int_in(observe, "c_msg")? as u16;
        let mut peer = [0u8; SIZE_BYTES];
        peer[..6].copy_from_slice(&l_msg.to_be_bytes()[2..]);
        peer[6] = VARIANT_HLC;
        peer[7..9].copy_from_slice(&c_msg.to_be_bytes());
        Some(OstrakonId(peer))
    };

    let mut g = HlcGenerator::new();
    g.set_state_for_testing(l_old, c_old);
    set_now_ms_for_testing(pt);
    let result = g.new_id(peer.as_ref());
    set_now_ms_for_testing(-1);
    Ok(format!("ok {}", hex::encode(result?.as_bytes())))
}

fn report_hash_only(r: &Record) -> Report {
    Ok(format!(
        "ok {}",
        hex::encode(ostrakon_hash::hash_only(&hex_field(r, "input_hex")?))
    ))
}

fn report_hash_decode(r: &Record) -> Report {
    let p = OstrakonHash::from_bytes(&hex_field(r, "input_hex")?)?;
    Ok(format!(
        "ok {} {} {} {}",
        p.variant(),
        p.timestamp_ms(),
        p.counter(),
        hex::encode(p.tail())
    ))
}

fn report_hash_encode(r: &Record, crockford: bool) -> Report {
    let p = OstrakonHash(fixed::<OSTRAKON_HASH_SIZE_BYTES>(&hex_field(
        r,
        "input_hex",
    )?)?);
    Ok(format!(
        "ok {}",
        if crockford {
            p.to_crockford()
        } else {
            p.to_base64url()
        }
    ))
}

fn report_hash_decode_text(r: &Record, crockford: bool) -> Report {
    let s = str_field(r, "input_str")?;
    let p = if crockford {
        OstrakonHash::from_crockford(s)?
    } else {
        OstrakonHash::from_base64url(s)?
    };
    Ok(format!("ok {}", hex::encode(p.as_bytes())))
}

fn report_hash_validate_invalid(r: &Record) -> Report {
    match str_field(r, "input_kind")? {
        "binary_hex" => OstrakonHash::from_bytes(&hex_field(r, "input_hex")?)
            .map(|_| "ok accepted".into())
            .map_err(Into::into),
        "b64" | "crockford" => {
            report_hash_decode_text(r, str_field(r, "input_kind")? == "crockford")
        }
        other => Err(harness(format!("unknown input_kind {other:?}"))),
    }
}

fn report_hash_verify(r: &Record) -> Report {
    // verify() is a method on the 73-byte value; it checks the variant itself.
    let p = OstrakonHash(fixed::<OSTRAKON_HASH_SIZE_BYTES>(&hex_field(
        r,
        "input_hex",
    )?)?);
    Ok(ok_bool(p.verify(&hex_field(r, "content_hex")?)))
}

fn report(r: &Record) -> String {
    let name = r.get("name").and_then(Value::as_str).unwrap_or("?");
    if name == "doc" {
        return "unsupported doc pseudo-record".into();
    }
    let Some(op) = r.get("op").and_then(Value::as_str) else {
        return "unsupported no op field".into();
    };
    let result = match op {
        "decode" => report_decode(r),
        "encode_b64" => report_encode_id(r, false),
        "decode_b64" => report_decode_id_text(r, false),
        "encode_crockford" => report_encode_id(r, true),
        "decode_crockford" => report_decode_id_text(r, true),
        "validate_invalid" => report_validate_invalid(r),
        "hlc_overflow" => report_hlc(r),
        "validate_min_timestamp" => report_validate_min_timestamp(r),
        "tessera_hash_hash_only" => report_hash_only(r),
        "tessera_hash_decode" => report_hash_decode(r),
        "tessera_hash_encode_b64" => report_hash_encode(r, false),
        "tessera_hash_decode_b64" => report_hash_decode_text(r, false),
        "tessera_hash_encode_crockford" => report_hash_encode(r, true),
        "tessera_hash_decode_crockford" => report_hash_decode_text(r, true),
        "tessera_hash_validate_invalid" => report_hash_validate_invalid(r),
        "tessera_hash_verify" => report_hash_verify(r),
        other => return format!("unsupported unknown op {other:?}"),
    };
    match result {
        Ok(line) => line,
        Err(e) => format!("err {}", error_class(&e).replace('\n', " ")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: conformance_runner <vectors.json>");
        return ExitCode::from(2);
    }
    let data = match fs::read_to_string(&args[1]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let records: Vec<Record> = match serde_json::from_str(&data) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    for r in &records {
        let name = r
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
            .unwrap_or("?");
        println!("{name} {}", report(r));
    }
    ExitCode::from(0)
}

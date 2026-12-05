// SPDX-License-Identifier: Apache-2.0

//! OstrakonMark conformance runner for the Rust port (TMARK-00015, remediation T4.8).
//!
//! Usage: ostrakon_mark_runner ostrakon-mark/conformance/vectors/<file>.json
//!
//! Reports only (judge protocol, TESS-00061): one `<name> ok <values>`, `<name> err <CODE>` or
//! `<name> unsupported <why>` line per record. run.sh pipes the output through
//! `judge.py mark-records`, which owns the expected values and the closed SPEC §10 enum; the value
//! format per op and the shared context (asset key derived from the sibling context.json, the
//! invalid.json defaults MS40 / MODE 0x01 / epoch 1) are specified in
//! tools/conformance/mark_judge.py. The runner hands every input to the library and reports what
//! came back; it never compares against the vector.
//!
//! Inputs the Rust API cannot represent (a segment of 2^64 for the `u64` segment type, a variant
//! of -1 for the `u8` variant type) are reported `unsupported`; expected.json allow-lists them by
//! name, so a new unrepresentable record turns the harness red.

use std::path::Path;

use ostrakon_mark::{
    AssetKey, Ff1, Mark, MarkError, Profile, PrpMode, Record, asset_tag, context,
    false_match_fraction, false_match_probability, from_text, kmac, mark_for_record, subkey,
    to_text,
};
use serde_json::Value;

/// Why a record produced no `ok`: a SPEC §10 code from the library, an input this port cannot
/// represent, or a malformed vector.
enum Outcome {
    Err(MarkError),
    Unsupported(String),
    Harness(String),
}

impl From<MarkError> for Outcome {
    fn from(e: MarkError) -> Self {
        Outcome::Err(e)
    }
}

type R<T> = Result<T, Outcome>;

fn harness<T>(what: impl Into<String>) -> R<T> {
    Err(Outcome::Harness(what.into()))
}

fn field<'a>(r: &'a Value, k: &str) -> R<&'a Value> {
    match r.get(k) {
        Some(v) => Ok(v),
        None => harness(format!("vector record has no {k}")),
    }
}

fn s<'a>(r: &'a Value, k: &str) -> R<&'a str> {
    match field(r, k)?.as_str() {
        Some(t) => Ok(t),
        None => harness(format!("{k} is not a string")),
    }
}

fn hexv(r: &Value, k: &str) -> R<Vec<u8>> {
    hex::decode(s(r, k)?).or_else(|_| harness(format!("{k} is not hex")))
}

/// A JSON number or a decimal string. A value outside `u64` (2^64, -1) is unrepresentable.
fn u64v(v: &Value, what: &str) -> R<u64> {
    match v {
        Value::Number(n) => match n.as_u64() {
            Some(x) => Ok(x),
            None => Err(Outcome::Unsupported(format!("{what} {n} is outside u64"))),
        },
        Value::String(t) => match t.parse::<u64>() {
            Ok(x) => Ok(x),
            Err(_) if t.parse::<i128>().is_ok() || t.chars().all(|c| c.is_ascii_digit()) => {
                Err(Outcome::Unsupported(format!("{what} {t} is outside u64")))
            }
            Err(_) => harness(format!("{what} {t:?} is not a decimal integer")),
        },
        _ => harness(format!("{what} is not an integer")),
    }
}

fn num(r: &Value, k: &str) -> R<u64> {
    u64v(field(r, k)?, k)
}

fn small<T: TryFrom<u64>>(r: &Value, k: &str, default: Option<u64>) -> R<T> {
    let v = match (r.get(k), default) {
        (Some(v), _) => u64v(v, k)?,
        (None, Some(d)) => d,
        (None, None) => return harness(format!("vector record has no {k}")),
    };
    T::try_from(v).or_else(|_| {
        Err(Outcome::Unsupported(format!(
            "{k} {v} does not fit the API type"
        )))
    })
}

fn digits(t: &str) -> R<Vec<u32>> {
    t.chars()
        .map(|c| {
            c.to_digit(36)
                .map_or_else(|| harness(format!("numeral {c:?}")), Ok)
        })
        .collect()
}

fn undigits(d: &[u32]) -> String {
    d.iter()
        .map(|v| char::from_digit(*v, 36).unwrap_or('?'))
        .collect()
}

fn b(x: bool) -> String {
    if x { "true" } else { "false" }.to_string()
}

fn f64hex(x: f64) -> String {
    format!("{:016x}", x.to_bits())
}

struct Ctx {
    key: AssetKey,
    tenant: Vec<u8>,
    asset_id: Vec<u8>,
    asset_hash: Vec<u8>,
}

fn load_ctx(vector: &Path) -> Result<Ctx, String> {
    let p = vector.with_file_name("context.json");
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    let recs: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let a = recs
        .as_array()
        .and_then(|a| a.iter().find(|r| r["name"] == "asset_key"))
        .ok_or("context.json has no asset_key record")?;
    let g = |k: &str| -> Result<Vec<u8>, String> {
        hex::decode(a[k].as_str().ok_or(format!("context {k}"))?).map_err(|e| e.to_string())
    };
    let tenant = a["tenant"]
        .as_str()
        .ok_or("context tenant")?
        .as_bytes()
        .to_vec();
    let (master, asset_id, asset_hash) = (
        g("master_key_hex")?,
        g("asset_id_hex")?,
        g("asset_hash_hex")?,
    );
    let key = AssetKey::derive(&master, &tenant, &asset_id, &asset_hash)
        .map_err(|e| format!("derive_asset_key: {}", e.code()))?;
    Ok(Ctx {
        key,
        tenant,
        asset_id,
        asset_hash,
    })
}

/// `AssetKey` holds exactly 32 bytes; `mark_for_record` takes one.
fn asset_key(key: &[u8]) -> R<AssetKey> {
    match <[u8; 32]>::try_from(key) {
        Ok(k) => Ok(AssetKey::from_bytes(k)),
        Err(_) => Err(Outcome::Unsupported("asset key is not 32 bytes".into())),
    }
}

fn run(r: &Value, c: &Ctx) -> R<Vec<String>> {
    let op = s(r, "op")?;
    let key: Vec<u8> = match r.get("asset_key_hex") {
        Some(_) => hexv(r, "asset_key_hex")?,
        None => c.key.as_bytes().to_vec(),
    };
    let mark = || -> R<Mark> {
        let p: u8 = small(r, "profile", Some(0x06))?;
        let m: u8 = small(r, "mode", Some(0x01))?;
        let e: u16 = small(r, "epoch", Some(1))?;
        Ok(Mark::from_key_bytes(&key, p, m, e)?)
    };
    let ff1 = || -> R<Ff1> {
        let k: [u8; 32] = match hexv(r, "key_hex")?.try_into() {
            Ok(k) => k,
            Err(_) => return Err(Outcome::Unsupported("FF1 key is not 32 bytes".into())),
        };
        Ok(Ff1::new(&k, small(r, "radix", None)?)?)
    };
    Ok(match op {
        "derive_asset_key" => {
            let tenant = match r.get("tenant") {
                Some(_) => s(r, "tenant")?.as_bytes().to_vec(),
                None => c.tenant.clone(),
            };
            let aid = if r.get("asset_id_hex").is_some() {
                hexv(r, "asset_id_hex")?
            } else {
                c.asset_id.clone()
            };
            let ah = if r.get("asset_hash_hex").is_some() {
                hexv(r, "asset_hash_hex")?
            } else {
                c.asset_hash.clone()
            };
            let k = AssetKey::derive(&hexv(r, "master_key_hex")?, &tenant, &aid, &ah)?;
            vec![hex::encode(k.as_bytes()), hex::encode(asset_tag(&aid))]
        }
        "subkeys" => {
            let p = Profile::from_id(small(r, "profile", None)?)?;
            let m = PrpMode::from_id(small(r, "mode", None)?)?;
            let cx = context(p, m, small(r, "epoch", None)?);
            let mut out = vec![hex::encode(cx)];
            for label in ["prp", "ff1", "pattern", "bind"] {
                out.push(hex::encode(&subkey(&key, label.as_bytes(), &cx)[..]));
            }
            out
        }
        "kmac256" => vec![hex::encode(kmac::kmac256(
            &hexv(r, "key_hex")?,
            &hexv(r, "data_hex")?,
            small(r, "out_len", None)?,
            s(r, "custom")?.as_bytes(),
        ))],
        "allocate" => {
            let m = mark()?;
            let (p, md, ep) = (m.profile(), m.mode(), m.epoch());
            let idx = num(r, "index")?;
            let code = m.allocate(idx)?;
            let rec = Record::new(&c.asset_id, p, md, ep, code)?;
            let raw = rec.to_bytes();
            let d = Record::from_bytes(&raw)?;
            let (b64, b32) = (rec.to_base64url(), rec.to_crockford());
            let text = to_text(p, md, ep, code)?;
            let (tp, tm, te, tc) = from_text(&text)?;
            let sid = hexv(r, "session_id_hex")?;
            let tag = m.binding(code, &sid)?;
            let mut bad = tag;
            bad[tag.len() - 1] ^= 1;
            let k_for = asset_key(&key)?;
            let (m2, code2) = mark_for_record(&raw, |e| (e == ep).then_some(&k_for))?;
            vec![
                code.to_string(),
                m.index_of(code)?.to_string(),
                hex::encode(raw),
                format!(
                    "{}:{}:{}:{}:{}",
                    hex::encode(d.asset_tag()),
                    d.profile().id(),
                    d.mode().id(),
                    d.epoch(),
                    d.code()
                ),
                b64.clone(),
                b32.clone(),
                hex::encode(Record::from_base64url(&b64)?.to_bytes()),
                hex::encode(Record::from_crockford(&b32)?.to_bytes()),
                text,
                format!("{}:{}:{}:{}", tp.id(), tm.id(), te, tc),
                hex::encode(tag),
                b(m.verify_binding(code, &sid, &tag)?),
                b(m.verify_binding(code, &sid, &bad)?),
                format!("{}:{}", code2, m2.index_of(code2)?),
            ]
        }
        "pattern" => {
            let m = mark()?;
            let (code, start, count) = (num(r, "code")?, num(r, "start")?, num(r, "count")?);
            let bits: String = m
                .pattern(code, start, count)?
                .iter()
                .map(|x| char::from(b'0' + x))
                .collect();
            let mut each = String::new();
            for i in 0..count {
                each.push(char::from(b'0' + m.pattern_bit(code, start + i)?));
            }
            vec![bits, each]
        }
        "score" => {
            let mut obs = Vec::new();
            let Some(list) = field(r, "observations")?.as_array() else {
                return harness("observations is not a list");
            };
            for o in list {
                let seg = u64v(&o[0], "segment")?;
                let v = u64v(&o[1], "variant")?;
                let v = u8::try_from(v)
                    .or_else(|_| Err(Outcome::Unsupported(format!("variant {v} outside u8"))))?;
                obs.push((seg, v));
            }
            let Some(cl) = field(r, "candidates")?.as_array() else {
                return harness("candidates is not a list");
            };
            let cands = cl
                .iter()
                .map(|x| u64v(x, "candidate"))
                .collect::<R<Vec<u64>>>()?;
            let n_total = num(r, "n_total")?;
            let mut out = Vec::new();
            for sc in mark()?.score(&obs, &cands, n_total)? {
                let f = false_match_fraction(n_total, sc.l_cov, sc.agreements)?;
                out.push(format!(
                    "{}:{}:{}:{}/{}:{}:{}",
                    sc.code,
                    sc.agreements,
                    sc.l_cov,
                    f.numerator(),
                    f.denominator(),
                    b(sc.accusable),
                    f64hex(sc.bound)
                ));
            }
            out
        }
        "false_match_probability" => {
            let (n, l, j) = (num(r, "n_total")?, num(r, "l_cov")?, num(r, "agreements")?);
            let p = false_match_probability(n, l, j)?;
            let f = false_match_fraction(n, l, j)?;
            vec![
                format!("{}/{}", f.numerator(), f.denominator()),
                b(f.is_accusable()),
                f64hex(p),
            ]
        }
        "ff1_encrypt" | "ff1_decrypt" => {
            let f = ff1()?;
            let tweak = hexv(r, "tweak_hex")?;
            let input = if r.get("plaintext").is_some() {
                s(r, "plaintext")?
            } else {
                s(r, "input")?
            };
            let x = digits(input)?;
            if op == "ff1_decrypt" {
                vec![undigits(&f.decrypt(&tweak, &x)?)]
            } else {
                let ct = f.encrypt(&tweak, &x)?;
                vec![undigits(&ct), undigits(&f.decrypt(&tweak, &ct)?)]
            }
        }
        "from_text" => {
            let (p, m, e, code) = from_text(s(r, "input")?)?;
            vec![
                format!("{}:{}:{}:{}", p.id(), m.id(), e, code),
                to_text(p, m, e, code)?,
            ]
        }
        "record_from_crockford" => {
            let rec = Record::from_crockford(s(r, "input")?)?;
            vec![hex::encode(rec.to_bytes()), rec.to_crockford()]
        }
        "record_from_base64url" => vec![hex::encode(
            Record::from_base64url(s(r, "input")?)?.to_bytes(),
        )],
        "decode_record" => vec![hex::encode(
            Record::from_bytes(&hexv(r, "input_hex")?)?.to_bytes(),
        )],
        "mark_for_record" => {
            let Some(held) = field(r, "held_epochs")?.as_array() else {
                return harness("held_epochs is not a list");
            };
            let held = held
                .iter()
                .map(|e| u64v(e, "epoch"))
                .collect::<R<Vec<u64>>>()?;
            let k = asset_key(&key)?;
            let (_, code) = mark_for_record(&hexv(r, "input_hex")?, |e| {
                held.contains(&u64::from(e)).then_some(&k)
            })?;
            vec![code.to_string()]
        }
        "mark_new" => {
            mark()?;
            vec!["created".into()]
        }
        "index_of" => vec![mark()?.index_of(num(r, "code")?)?.to_string()],
        "pattern_bit" => {
            let (code, seg) = (num(r, "code")?, num(r, "segment")?);
            vec![mark()?.pattern_bit(code, seg)?.to_string()]
        }
        "binding" => {
            let code = num(r, "code")?;
            vec![hex::encode(
                mark()?.binding(code, &hexv(r, "session_id_hex")?)?,
            )]
        }
        other => return Err(Outcome::Unsupported(format!("unknown op {other}"))),
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: ostrakon_mark_runner <ostrakon-mark vectors .json>");
        std::process::exit(2);
    }
    let path = Path::new(&args[1]);
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("{}: {e}", path.display());
        std::process::exit(2);
    });
    let recs: Value = serde_json::from_str(&text).unwrap_or_else(|e| {
        eprintln!("{}: {e}", path.display());
        std::process::exit(2);
    });
    let ctx = load_ctx(path).unwrap_or_else(|e| {
        eprintln!("context: {e}");
        std::process::exit(2);
    });
    let Some(recs) = recs.as_array() else {
        eprintln!("{}: not a list of records", path.display());
        std::process::exit(2);
    };
    for r in recs {
        let name = r["name"].as_str().unwrap_or("?");
        match run(r, &ctx) {
            Ok(values) => println!("{name} ok {}", values.join(" ")),
            Err(Outcome::Err(e)) => println!("{name} err {}", e.code()),
            Err(Outcome::Unsupported(why)) => println!("{name} unsupported {why}"),
            Err(Outcome::Harness(why)) => println!("{name} err HARNESS {why}"),
        }
    }
}

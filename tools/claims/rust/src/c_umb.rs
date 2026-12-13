// SPDX-License-Identifier: Apache-2.0

//! Umbrella claims (C-UMB-*): cross-project properties checked with all four Rust ports.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostrakon_hash::{OstrakonHash, OstrakonHashGenerator, hash_only};
use ostrakon_id::{OstrakonId, StandardGenerator};
use ostrakon_mark::{Profile, PrpMode, Record};
use ostrakon_seal as seal;

use crate::c_hash::shake64;
use crate::c_id::{crockford_encode, id_bytes};
use crate::util::*;

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// Which decoders accept a buffer of the right length with byte 6 = v.
fn accepting(v: u8, seal_env: &[u8]) -> Vec<&'static str> {
    let mut acc = Vec::new();
    let id = id_bytes(1_800_000_000_000, v, 1, &[0x33; 32]);
    if OstrakonId::from_bytes(&id).is_ok()
        && OstrakonId::from_base64url(&b64(&id)).is_ok()
        && OstrakonId::from_crockford(&crockford_encode(&id)).is_ok()
    {
        acc.push("id");
    }
    let mut h = [0u8; 73];
    h[..9].copy_from_slice(&id[..9]);
    h[9..].copy_from_slice(&shake64(b"c"));
    if OstrakonHash::from_bytes(&h).is_ok()
        && OstrakonHash::from_base64url(&b64(&h)).is_ok()
        && OstrakonHash::from_crockford(&crockford_encode(&h)).is_ok()
        && OstrakonHash(h).verify(b"c")
    {
        acc.push("hash");
    }
    let mut e = seal_env.to_vec();
    e[6] = v;
    if seal::peek_header(&e).is_ok() && seal::peek_ad(&e).is_ok() && seal::validate(&e) {
        acc.push("seal");
    }
    let mut r = Record::new(b"a", Profile::Ms40, PrpMode::Kmac, 0, 1)
        .unwrap()
        .to_bytes();
    r[6] = v;
    if Record::from_bytes(&r).is_ok() {
        acc.push("mark");
    }
    acc
}

pub fn c_umb_001() -> Outcome {
    let (_, pk) = seal::generate_keypair(1).unwrap();
    let env = seal::encrypt_default(b"x", &pk, 1, b"").unwrap();
    let mut owners: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut c = Checks::new();
    for v in 0..=255u8 {
        let acc = accepting(v, &env);
        c.check(acc.len() <= 1, || format!("0x{v:02x} accepted by {acc:?}"));
        for a in acc {
            owners.entry(a).or_default().push(format!("0x{v:02x}"));
        }
    }
    let want: BTreeMap<&str, Vec<String>> = [
        ("id", vec!["0x01", "0x02"]),
        ("hash", vec!["0x03"]),
        ("seal", vec!["0x04"]),
        ("mark", vec!["0x05"]),
    ]
    .into_iter()
    .map(|(k, v)| (k, v.into_iter().map(String::from).collect()))
    .collect();
    c.check(owners == want, || format!("owners {owners:?}"));
    let registry = read_text("REGISTRY.md");
    c.check(
        registry.contains("| `0x05` | OstrakonMark")
            && registry.contains("| `0x06` | OstrakonSeal"),
        || "REGISTRY.md rows".into(),
    );
    let measured = format!(
        "256 variant bytes through ID/Hash (binary, Base64URL, Crockford, verify), Seal (peek_header, peek_ad, validate), Mark record: accepted {owners:?}; every other byte rejected by every decoder; 0x06 (v2 draft) rejected by all"
    );
    if !c.ok() {
        return out(Verdict::Refuted, measured, "c_umb::c_umb_001", c.summary());
    }
    out(
        Verdict::Partial,
        measured,
        "c_umb::c_umb_001",
        "Every decoder accepts exactly its own bytes per REGISTRY.md. As worded the claim is stale: four projects own variant bytes (not three), 0x05 is OstrakonMark and 0x06 the OstrakonSeal v2 draft, so '0x05-0xFE reserved-future' is wrong. Rewrite: 'Each decoder accepts only the variant bytes REGISTRY.md assigns to it and rejects the other values.'",
    )
}

pub fn c_umb_002() -> Outcome {
    let mut c = Checks::new();
    let (sk, _) = seal::generate_keypair(1).unwrap();
    let mut tried = 0;
    for fill in [0x00u8, 0xFF] {
        for len in [16usize, 41, 73, 1700] {
            let b = vec![fill; len];
            tried += 1;
            c.check(OstrakonId::from_bytes(&b).is_err(), || {
                format!("id {fill:02x}x{len}")
            });
            c.check(OstrakonHash::from_bytes(&b).is_err(), || {
                format!("hash {fill:02x}x{len}")
            });
            c.check(
                seal::peek_header(&b).is_err() && seal::decrypt(&b, &sk, b"").is_err(),
                || format!("seal {fill:02x}x{len}"),
            );
            c.check(Record::from_bytes(&b).is_err(), || {
                format!("mark {fill:02x}x{len}")
            });
            c.check(
                OstrakonId::from_base64url(&b64(&b)).is_err()
                    && OstrakonId::from_crockford(&crockford_encode(&b)).is_err(),
                || "id text".into(),
            );
            c.check(
                OstrakonHash::from_base64url(&b64(&b)).is_err()
                    && OstrakonHash::from_crockford(&crockford_encode(&b)).is_err(),
                || "hash text".into(),
            );
            c.check(
                Record::from_base64url(&b64(&b)).is_err()
                    && Record::from_crockford(&crockford_encode(&b)).is_err(),
                || "mark text".into(),
            );
        }
        // text forms of the right length made of one symbol
        let (z, o) = (
            if fill == 0 { 'A' } else { '_' },
            if fill == 0 { '0' } else { 'Z' },
        );
        c.check(
            OstrakonId::from_base64url(&z.to_string().repeat(55)).is_err()
                && OstrakonId::from_crockford(&o.to_string().repeat(66)).is_err(),
            || "id all-symbol".into(),
        );
        c.check(
            OstrakonHash::from_base64url(&z.to_string().repeat(98)).is_err()
                && OstrakonHash::from_crockford(&o.to_string().repeat(117)).is_err(),
            || "hash all-symbol".into(),
        );
        c.check(
            Record::from_base64url(&z.to_string().repeat(22)).is_err()
                && Record::from_crockford(&o.to_string().repeat(26)).is_err(),
            || "mark all-symbol".into(),
        );
    }
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "all-0x00 and all-0xFF buffers of 16/41/73/1700 bytes ({tried} buffers) and their Base64URL/Crockford forms rejected by every ID, Hash, Seal (peek, decrypt) and Mark decoder"
        ),
        "c_umb::c_umb_002",
        c.summary(),
    )
}

pub fn c_umb_003() -> Outcome {
    let (_, pk) = seal::generate_keypair(2).unwrap();
    let env = seal::encrypt(b"x", &pk, 2, b"", Some(1_800_000_000_000), 0x0102).unwrap();
    let suite_at_7 = env[7];
    let counter_at_8_9 = u16::from_be_bytes([env[8], env[9]]);
    let rec = Record::new(b"asset", Profile::Ms40, PrpMode::Kmac, 0, 1)
        .unwrap()
        .to_bytes();
    let atag = &rec[..6];
    let id = id_bytes(1_800_000_000_000, 1, 0x0102, &[0; 32]);
    let h = ostrakon_hash::hash_at(b"c", 1_800_000_000_000, 0x0102).unwrap();
    let id_hash_same = id[..6] == h.0[..6] && id[7..9] == h.0[7..9];
    let ok = suite_at_7 == 2
        && counter_at_8_9 == 0x0102
        && atag == &ostrakon_mark::asset_tag(b"asset")[..]
        && id_hash_same;
    out(
        if ok {
            Verdict::Refuted
        } else {
            Verdict::Partial
        },
        format!(
            "OstrakonSeal byte 7 = SUITE 0x{suite_at_7:02x}, counter at bytes 8-9 = 0x{counter_at_8_9:04x}; OstrakonMark bytes 0-5 = ATAG {} (not a timestamp); ID and Hash at the same (ts, counter) share bytes 0-5 and 7-8: {id_hash_same}",
            hexe(atag)
        ),
        "c_umb::c_umb_003",
        "As worded the claim is false for OstrakonSeal (offset 7 is the suite, the counter is at 8-9) and OstrakonMark (bytes 0-5 are an asset tag). Rewrite: 'Only the variant byte at offset 6 is shared by every format; OstrakonID and OstrakonHash also share TS(6) and COUNTER(2).'",
    )
}

pub fn c_umb_004() -> Outcome {
    let id_c = ostrakon_id::MIN_TIMESTAMP_MS;
    let hash_c = ostrakon_hash::OSTRAKON_HASH_MIN_TIMESTAMP_MS;
    let seal_src = read_text("ostrakon-seal/rust/src/lib.rs");
    let seal_has_const = seal_src.contains("MIN_TIMESTAMP_MS");
    let mut c = Checks::new();
    for r in records("ostrakon-seal/conformance/vectors/min_timestamp.json") {
        let got = seal::validate_min_timestamp(&hexd(s(&r, "envelope_hex")), num(&r, "min_ms"));
        c.check(Some(got) == r["expected"].as_bool(), || {
            format!("seal min_timestamp {}", s(&r, "name"))
        });
    }
    for r in records("ostrakon-id/conformance/vectors/min_timestamp.json")
        .iter()
        .filter(|r| r.get("input_hex").is_some())
    {
        let got =
            OstrakonId::from_bytes(&hexd(s(r, "input_hex"))).map(|x| x.validate_min_timestamp());
        c.check(got.ok() == r["expected"].as_bool(), || {
            format!("id min_timestamp {}", s(r, "name"))
        });
    }
    let ok = id_c == 1_700_000_000_000 && hash_c == 1_700_000_000_000 && c.ok();
    out(
        if ok && !seal_has_const {
            Verdict::Partial
        } else if ok {
            Verdict::Confirmed
        } else {
            Verdict::Refuted
        },
        format!(
            "Rust: ostrakon_id::MIN_TIMESTAMP_MS = {id_c}, ostrakon_hash::OSTRAKON_HASH_MIN_TIMESTAMP_MS = {hash_c}; ostrakon_seal defines a MIN_TIMESTAMP_MS constant: {seal_has_const} (validate_min_timestamp(env, min_ms) takes the bound from the caller); min_timestamp vectors: {}",
            c.summary()
        ),
        "c_umb::c_umb_004",
        "OstrakonMark has no timestamp (n/a). The Rust OstrakonSeal port has no such constant: the caller passes the bound. Rewrite: 'OstrakonID and OstrakonHash define MIN_TIMESTAMP_MS = 1_700_000_000_000 as a non-normative sanity bound; OstrakonSeal's validate_min_timestamp takes the bound as an argument.'",
    )
}

/// The transitive dependency closure of a package in a Cargo.lock.
fn lock_closure(lock: &str, root: &str) -> BTreeSet<String> {
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for block in lock.split("[[package]]").skip(1) {
        let name = block
            .lines()
            .find_map(|l| l.strip_prefix("name = \""))
            .map(|x| x.trim_end_matches('"').to_string())
            .unwrap_or_default();
        let mut ds = Vec::new();
        if let Some(i) = block.find("dependencies = [") {
            for l in block[i..].lines().skip(1) {
                let l = l.trim();
                if l.starts_with(']') {
                    break;
                }
                ds.push(
                    l.trim_matches(|ch| ch == '"' || ch == ',')
                        .split(' ')
                        .next()
                        .unwrap()
                        .to_string(),
                );
            }
        }
        deps.entry(name).or_default().extend(ds);
    }
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.to_string()];
    while let Some(p) = stack.pop() {
        if seen.insert(p.clone()) {
            stack.extend(deps.get(&p).cloned().unwrap_or_default());
        }
    }
    seen.remove(root);
    seen
}

pub fn c_umb_005() -> Outcome {
    let lock = read_text("Cargo.lock");
    let cl = lock_closure(&lock, "ostrakon-id");
    let toml = read_text("ostrakon-id/rust/Cargo.toml");
    let bad: Vec<&String> = cl
        .iter()
        .filter(|n| {
            n.contains("sha3")
                || n.contains("keccak")
                || n.contains("kem")
                || n.starts_with("ostrakon")
        })
        .collect();
    let ok = bad.is_empty() && !toml.contains("ostrakon-hash") && !toml.contains("sha3");
    out(
        if ok {
            Verdict::Confirmed
        } else {
            Verdict::Refuted
        },
        format!(
            "ostrakon-id (Rust) dependency closure from Cargo.lock: {} crates [{}]; SHAKE/Keccak/ML-KEM/ostrakon crates in it: {bad:?}",
            cl.len(),
            cl.iter().cloned().collect::<Vec<_>>().join(", ")
        ),
        "c_umb::c_umb_005",
        "Read from the workspace Cargo.lock (dev and target-specific dependencies included, so the real closure is no larger).",
    )
}

pub fn c_umb_006() -> Outcome {
    let mut c = Checks::new();
    let mut seen = Vec::new();
    for r in records("ostrakon-seal/conformance/vectors/ad_binding.json") {
        let ad = hexd(s(&r, "expected_ad_hex"));
        if ad.len() == 41 {
            let res = OstrakonId::from_bytes(&ad);
            c.check(
                matches!(res, Err(ostrakon_id::Error::UnknownVariant(_))),
                || format!("{} decoded as an ID", s(&r, "name")),
            );
            seen.push(format!("{} byte6=0x{:02x}", s(&r, "name"), ad[6]));
        }
    }
    seen.sort();
    seen.dedup();
    let distinct: BTreeSet<u8> = records("ostrakon-seal/conformance/vectors/ad_binding.json")
        .iter()
        .map(|r| hexd(s(r, "expected_ad_hex")))
        .filter(|a| a.len() == 41)
        .map(|a| a[6])
        .collect();
    let v = if c.ok() && distinct == BTreeSet::from([6, 7]) {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "41-byte AD values in ad_binding.json carry byte 6 = {distinct:x?}; OstrakonId::from_bytes rejects all as UnknownVariant"
        ),
        "c_umb::c_umb_006",
        c.summary(),
    )
}

pub fn c_umb_007() -> Outcome {
    let mut c = Checks::new();
    let (sk, pk) = seal::generate_keypair(1).unwrap();
    let mut g = StandardGenerator::new();
    let (id1, id2) = (g.new_id().unwrap(), g.new_id().unwrap());
    let env = seal::encrypt_default(b"record 1", &pk, 1, &id1.0).unwrap();
    let r = seal::decrypt(&env, &sk, &id2.0);
    c.check(matches!(r, Err(seal::Error::DecryptFailed)), || {
        format!("re-pointing: {r:?}")
    });
    let pk_only = seal::PublicKey::from_bytes(&pk.to_bytes(), 1).unwrap();
    let minted = seal::encrypt_default(b"attacker content", &pk_only, 1, &id1.0).unwrap();
    let r2 = seal::decrypt(&minted, &sk, &id1.0);
    c.check(pt_is(&r2, &b"attacker content"[..]), || {
        "minting failed".into()
    });
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        "envelope bound to id1 opened with expected AD id2 -> DecryptFailed (the generic auth class); a public-key holder minted a new envelope bound to id1 and the recipient accepted it",
        "c_umb::c_umb_007",
        c.summary(),
    )
}

pub fn c_umb_008() -> Outcome {
    let mut c = Checks::new();
    let (sk, pk) = seal::generate_keypair(1).unwrap();
    let pin = b"4271";
    let e1 = seal::encrypt_default(pin, &pk, 1, &hash_only(pin)).unwrap();
    let e2 = seal::encrypt_default(pin, &pk, 1, &hash_only(pin)).unwrap();
    let ad = seal::peek_ad(&e1).unwrap();
    let rec = (0..10_000u32)
        .map(|n| format!("{n:04}"))
        .find(|cand| hash_only(cand.as_bytes())[..] == ad[..]);
    c.check(rec.as_deref() == Some("4271"), || {
        format!("recovered {rec:?}")
    });
    c.check(seal::peek_ad(&e2).unwrap() == ad, || "not linkable".into());
    // substitution: attacker seals other content with its own hash; receiver takes AD from the envelope
    let other = b"9999";
    let forged = seal::encrypt_default(other, &pk, 1, &hash_only(other)).unwrap();
    let expected_ad = seal::peek_ad(&forged).unwrap();
    let r = seal::decrypt(&forged, &sk, &expected_ad);
    c.check(pt_is(&r, &other[..]), || "substitution rejected".into());
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        format!(
            "PIN recovered from the cleartext AD: {rec:?}; two envelopes of the same PIN carry equal AD (linkable); substituted envelope with its own hash as AD accepted by a receiver that reads the AD with peek_ad"
        ),
        "c_umb::c_umb_008",
        c.summary(),
    )
}

pub fn c_umb_009() -> Outcome {
    let mut c = Checks::new();
    let (sk, pk) = seal::generate_keypair(1).unwrap();
    let content = b"document body".to_vec();
    let pinned = OstrakonHashGenerator::new().new_id(&content).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let env = seal::encrypt_default(&content, &pk, 1, b"").unwrap();
    let pt = seal::decrypt(&env, &sk, b"").unwrap();
    let later = OstrakonHashGenerator::new().new_id(&pt).unwrap();
    c.check(later.0[..9] != pinned.0[..9], || "headers equal".into());
    c.check(
        later.same_content(&pinned) && hash_only(&pt) == *pinned.tail(),
        || "tail comparison failed".into(),
    );
    c.check(pinned.verify(&pt), || "verify false".into());
    let mut t = pt.clone();
    t[0] ^= 1;
    c.check(
        !pinned.verify(&t) && hash_only(&t) != *pinned.tail(),
        || "tamper not detected".into(),
    );
    // form (b): hash the envelope itself
    c.check(hash_only(&env) == shake64(&env), || "envelope hash".into());
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        "decrypted plaintext's tail equals a tail pinned earlier by another generator (different 9-byte header); verify(pinned, pt) true; one flipped byte -> false; hash_only(envelope) == SHAKE-256(envelope, 64)",
        "c_umb::c_umb_009",
        format!(
            "Rust same_content / verify compare the tail with an XOR fold, not ==. {}",
            c.summary()
        ),
    )
}

pub fn c_umb_011() -> Outcome {
    let mut c = Checks::new();
    let b = id_bytes(1_800_000_000_000, 0x03, 1, &[0; 32]);
    c.check(
        matches!(
            OstrakonId::from_bytes(&b),
            Err(ostrakon_id::Error::UnknownVariant(3))
        ),
        || "ID 0x03".into(),
    );
    c.check(
        matches!(
            OstrakonHash::from_bytes(&b),
            Err(ostrakon_hash::OstrakonHashError::InvalidLength { .. })
        ),
        || "Hash 41".into(),
    );
    for n in [40usize, 42] {
        c.check(
            matches!(
                OstrakonId::from_bytes(&vec![1u8; n]),
                Err(ostrakon_id::Error::InvalidLength { .. })
            ),
            || format!("ID {n}"),
        );
    }
    for n in [72usize, 74] {
        c.check(
            matches!(
                OstrakonHash::from_bytes(&vec![3u8; n]),
                Err(ostrakon_hash::OstrakonHashError::InvalidLength { .. })
            ),
            || format!("Hash {n}"),
        );
    }
    let mut h15 = [0u8; 15];
    h15[6] = 4;
    h15[7] = 1;
    c.check(
        matches!(seal::peek_header(&h15), Err(seal::Error::InvalidLength(_))),
        || "Seal 15".into(),
    );
    let v = if c.ok() {
        Verdict::Confirmed
    } else {
        Verdict::Refuted
    };
    out(
        v,
        "41 B with byte 6 = 0x03: ID UnknownVariant, Hash InvalidLength; 40/42 B ID and 72/74 B Hash InvalidLength; 15 B Seal peek_header InvalidLength",
        "c_umb::c_umb_011",
        c.summary(),
    )
}

pub fn c_umb_012() -> Outcome {
    let mut c = Checks::new();
    let mut g = StandardGenerator::new();
    for _ in 0..1000 {
        let id = g.new_id().unwrap();
        c.check(
            OstrakonId::from_base64url(&id.to_base64url()) == Ok(id)
                && OstrakonId::from_crockford(&id.to_crockford()) == Ok(id),
            || "id".into(),
        );
    }
    let hg = OstrakonHashGenerator::new();
    for i in 0..1000u32 {
        let x = i.to_be_bytes();
        let h = hg.new_id(&x).unwrap();
        c.check(
            h.verify(&x) && OstrakonHash::from_bytes(&h.0).is_ok(),
            || "hash".into(),
        );
    }
    for suite in [1u8, 2, 6] {
        let (sk, pk) = seal::generate_keypair(suite).unwrap();
        for i in 0..34u32 {
            let e = seal::encrypt_default(&i.to_be_bytes(), &pk, suite, b"").unwrap();
            c.check(
                pt_is(&seal::decrypt(&e, &sk, b""), &i.to_be_bytes()[..]),
                || "seal".into(),
            );
        }
    }
    let v = if c.ok() {
        Verdict::Partial
    } else {
        Verdict::Refuted
    };
    out(
        v,
        "Rust-produced 1000 IDs, 1000 hashes and 102 envelopes (0x01/0x02/0x06) decode/verify/decrypt in Rust; the Python-produced vectors decode in Rust (C-ID-003, C-HASH-002, C-SEAL-021)",
        "c_umb::c_umb_012",
        format!(
            "A single-language run shows only Rust self-consistency and the Python -> Rust direction; 'byte-identical across all pairs' of the four languages needs the cross-production matrix after the merge. 'Eight languages' in the quote is wider than the plan's four. {}",
            c.summary()
        ),
    )
}

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if p.is_dir() {
                if name != "target" && !name.starts_with('.') {
                    walk(&p, out);
                }
            } else if name.ends_with(".rs") {
                out.push(p);
            }
        }
    }
}

pub fn c_umb_013() -> Outcome {
    let root = repo_root();
    let mut files = Vec::new();
    for d in [
        "ostrakon-id/rust",
        "ostrakon-hash/rust",
        "ostrakon-seal/rust",
        "ostrakon-mark/rust",
        "tools/conformance/rust",
    ] {
        walk(&root.join(d), &mut files);
    }
    let mut libs_ok = Vec::new();
    for p in [
        "ostrakon-id",
        "ostrakon-hash",
        "ostrakon-seal",
        "ostrakon-mark",
    ] {
        let t = read_text(&format!("{p}/rust/src/lib.rs"));
        libs_ok.push((p, t.contains("#![forbid(unsafe_code)]")));
    }
    let mut unsafe_hits = Vec::new();
    let mut roots_without = Vec::new();
    for f in &files {
        let t = std::fs::read_to_string(f).unwrap_or_default();
        for (i, line) in t.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            let code_no_str: String = code.split('"').step_by(2).collect::<Vec<_>>().join(" ");
            if code_no_str
                .split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
                .any(|w| w == "unsafe")
                && !code_no_str.contains("unsafe_code")
            {
                unsafe_hits.push(format!(
                    "{}:{}",
                    f.strip_prefix(&root).unwrap().display(),
                    i + 1
                ));
            }
        }
        let is_root = t.contains("fn main(") || f.file_name().is_some_and(|n| n == "lib.rs");
        if is_root && !t.contains("forbid(unsafe_code)") {
            roots_without.push(f.strip_prefix(&root).unwrap().display().to_string());
        }
    }
    let libs_all = libs_ok.iter().all(|(_, b)| *b);
    let measured = format!(
        "library crate roots with #![forbid(unsafe_code)]: {libs_ok:?}; {} .rs files scanned, `unsafe` keyword occurrences: {}; binary crate roots without the attribute: {}",
        files.len(),
        unsafe_hits.len(),
        roots_without.len()
    );
    if !libs_all || !unsafe_hits.is_empty() {
        return out(
            Verdict::Refuted,
            measured,
            "c_umb::c_umb_013",
            format!("{unsafe_hits:?}"),
        );
    }
    if roots_without.is_empty() {
        out(
            Verdict::Confirmed,
            measured,
            "c_umb::c_umb_013",
            "The workspace builds (this binary links all four crates).",
        )
    } else {
        out(
            Verdict::Partial,
            measured,
            "c_umb::c_umb_013",
            format!(
                "All four library crates forbid unsafe code and no Rust source uses `unsafe`, but the attribute is not 'everywhere': these binary roots lack it: {}. Rewrite: 'Every Rust library crate is #![forbid(unsafe_code)] and no Rust source in the repository contains unsafe code.'",
                roots_without.join(", ")
            ),
        )
    }
}

pub fn c_umb_016() -> Outcome {
    let root = repo_root();
    let res = std::process::Command::new("python3")
        .arg("-B")
        .arg(root.join("tools/invariants/check_csprng_apis.py"))
        .current_dir(&root)
        .output();
    let (status, tail) = match res {
        Ok(o) => (
            o.status.code(),
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .chain(String::from_utf8_lossy(&o.stderr).lines())
                .last()
                .unwrap_or("")
                .to_string(),
        ),
        Err(e) => (None, e.to_string()),
    };
    let id_src = read_text("ostrakon-id/rust/src/lib.rs");
    let seal_src = read_text("ostrakon-seal/rust/src/lib.rs");
    let id_uses_getrandom = id_src.contains("getrandom::fill(&mut rnd)?");
    let seal_uses_getrandom =
        seal_src.contains("getrandom::fill(buf)") && seal_src.contains("EncapsRandomness::from_os");
    let measured = format!(
        "check_csprng_apis.py exit {status:?} ({tail}); source: ID draws via getrandom::fill and propagates the error: {id_uses_getrandom}; Seal draws ML-KEM m and the X25519 ephemeral via getrandom::fill: {seal_uses_getrandom}"
    );
    if status != Some(0) || !id_uses_getrandom || !seal_uses_getrandom {
        return out(Verdict::Refuted, measured, "c_umb::c_umb_016", "");
    }
    out(
        Verdict::Partial,
        measured,
        "c_umb::c_umb_016",
        "The lexical scan passes and the Rust sources route every random byte through getrandom with errors propagated. The dynamic half (route the CSPRNG to a recorder, make it fail, assert no output) cannot run in Rust: neither the ID nor the Seal crate has a CSPRNG seam, by design (TSEAL-00063). Rewrite: state the lexical check and the source-level call path as the evidence.",
    )
}

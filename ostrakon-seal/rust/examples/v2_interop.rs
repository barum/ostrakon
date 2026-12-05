// SPDX-License-Identifier: Apache-2.0

//! Seals the OstrakonSeal v2 DRAFT interop cases with the Rust port and
//! writes them as JSON (TSEAL-00069). The Python reference opens the result:
//! `python/test_ostrakon_seal_v2.py::TestRustInterop` reads the committed
//! `tests/data/v2_interop_rust.json`, and `tests/v2_interop.sh` runs the
//! live round trip. Case list and key derivation mirror
//! `tests/v2_interop.py`, including the epoch section (TSEAL-00082): an
//! epoch key issued here under identity key "I", a signed envelope sealed to
//! the verified bundle and its re-wrap to identity A.
//!
//! cargo run --release --example v2_interop -- OUT.json

use ostrakon_seal::v2::{self, EpochPolicy, Identity, PROFILE_MLKEM1024, SealOptions, SignerKey};

const EPOCH_AD: &[u8] = b"epoch interop ad";
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

fn seed(label: &str, n: usize) -> Vec<u8> {
    let mut h = Sha512::new();
    h.update(b"ostrakon-seal v2 interop ");
    h.update(label.as_bytes());
    h.finalize()[..n].to_vec()
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn record(name: &str, opener: &str, ad: &[u8], msg: &[u8], env: &[u8], trusted: bool, signer: &str) -> Value {
    let mut r = json!({
        "name": name, "opener": opener, "ad": hex(ad), "trusted": trusted, "signer": signer,
        "message_len": msg.len(), "message_sha512": hex(&Sha512::digest(msg)), "envelope": hex(env),
    });
    if msg.len() <= 1000 {
        r["message"] = json!(hex(msg));
    }
    r
}

fn main() {
    let out = std::env::args().nth(1).expect("usage: v2_interop OUT.json");
    let ids: Vec<Identity> = ["A", "B", "C"].iter()
        .map(|x| Identity::from_seed(PROFILE_MLKEM1024, &seed(x, 64)).unwrap())
        .collect();
    let idx = |c: char| (c as u8 - b'A') as usize;
    let signer = SignerKey::from_seed(&seed("S", 32)).unwrap();
    // name, recipients, opener, ad, message, (signer, anonymous, pad), trusted
    type Case<'a> = (&'a str, &'a str, &'a str, &'a [u8], Vec<u8>, (bool, bool, bool), bool);
    let cases: Vec<Case> = vec![
        ("basic", "A", "A", b"interop ad", b"hello, ostrakon-seal v2".to_vec(), (false, false, false), false),
        ("empty", "A", "A", b"", Vec::new(), (false, false, false), false),
        ("multi_recipient", "ABC", "C", b"x", pattern(1000), (false, false, false), false),
        ("anonymous", "AB", "B", b"anon", pattern(100), (false, true, false), false),
        ("padded", "A", "A", b"pad", pattern(1000), (false, false, true), false),
        ("signed", "AB", "B", b"signed", pattern(300), (true, false, false), true),
        ("signed_untrusted", "A", "A", b"", pattern(10), (true, false, false), false),
        ("all_flags", "AB", "A", b"all", pattern(20000), (true, true, true), true),
        ("exact_chunk", "A", "A", b"", pattern(16384), (false, false, false), false),
        ("multi_chunk", "B", "B", b"mc", pattern(2 * 16384 + 5), (false, false, false), false),
    ];
    let mut recs = Vec::new();
    for (name, recips, opener, ad, msg, (signed, anonymous, pad), trusted) in &cases {
        let r: Vec<_> = recips.chars().map(|c| ids[idx(c)].public_key()).collect();
        let opts = SealOptions {
            signer: if *signed { Some(&signer) } else { None },
            anonymous: *anonymous,
            pad: *pad,
            ..Default::default()
        };
        let env = v2::seal(msg, &r, ad, PROFILE_MLKEM1024, &opts).unwrap();
        let status = if *trusted { "verified" } else if *signed { "unverified" } else { "unsigned" };
        recs.push(record(name, opener, ad, msg, &env, *trusted, status));
    }
    let original = v2::seal(&pattern(500), &[ids[0].public_key()], b"rw", PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let rewrapped = v2::rewrap(&original, &[&ids[0]], &[ids[1].public_key(), ids[2].public_key()]).unwrap();
    let mut rec = record("rewrapped", "C", b"rw", &pattern(500), &rewrapped, false, "unsigned");
    rec["original"] = json!(hex(&original));
    recs.push(rec);
    // Epoch section: a fresh epoch seed, signed by identity key "I".
    let identity_key = SignerKey::from_seed(&seed("I", 32)).unwrap();
    // A window around the current time: sealing re-checks it against the
    // system clock (TSEAL-00102), and an example has no test seam.
    let now_unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let (epoch_not_before, epoch_now) = (now_unix - 3_600, now_unix);
    let (epoch, bundle) =
        v2::issue_epoch_key(&identity_key, PROFILE_MLKEM1024, Some(epoch_not_before), None, 1).unwrap();
    let pinned = [identity_key.public_key()];
    let policy = EpochPolicy { now_unix: Some(epoch_now), ..EpochPolicy::new(&pinned) };
    let r = v2::epoch_recipient(&bundle.to_bytes(), PROFILE_MLKEM1024, &policy).unwrap();
    let epoch_env = v2::seal(&pattern(700), &[&r], EPOCH_AD, PROFILE_MLKEM1024,
                             &SealOptions { signer: Some(&signer), ..Default::default() }).unwrap();
    let archived = v2::rewrap(&epoch_env, &[&epoch], &[ids[0].public_key()]).unwrap();
    let doc = json!({
        "doc": "OstrakonSeal v2 DRAFT interop fixture (TSEAL-00069). Not a conformance vector: regenerate with ostrakon-seal/rust/tests/v2_interop.py gen / cargo run --example v2_interop.",
        "sealed_by": "rust",
        "kids": {
            "A": hex(&ids[0].key_id()), "B": hex(&ids[1].key_id()), "C": hex(&ids[2].key_id()),
            "S": hex(&signer.key_id()),
        },
        "cases": recs,
        "epoch": {
            "identity_kid": hex(&identity_key.key_id()), "now": epoch_now,
            "bundle": hex(&bundle.to_bytes()), "epoch_seed": hex(epoch.seed()), "ad": hex(EPOCH_AD),
            "message": hex(&pattern(700)), "envelope": hex(&epoch_env), "archived_to_A": hex(&archived),
        },
    });
    std::fs::write(&out, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    println!("wrote {out}");
}

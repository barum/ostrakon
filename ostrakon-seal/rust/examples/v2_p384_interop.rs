// SPDX-License-Identifier: Apache-2.0

//! Seals the OstrakonSeal v2 DRAFT profile 0x02 (MLKEM1024-P384) interop
//! cases with the Rust port and writes them as JSON (TSEAL-00097). The Go
//! port opens the result: `go/v2/rust_p384_interop_test.go`
//! (`TestRustP384Interop`) reads the committed
//! `tests/data/v2_interop_rust_p384.json`, and `tests/v2_go_interop.sh` runs
//! the live round trip. Schema and case list mirror
//! `TestWriteGoP384Fixture` in that Go file. Besides the labelled keys the
//! fixture carries six fresh random seeds, so every regeneration also
//! cross-checks seed import on new inputs.
//!
//! cargo run --release --example v2_p384_interop -- OUT.json

use ostrakon_seal::v2::{self, HYBRID_SEED_LEN, Identity, PROFILE_MLKEM1024_P384, SealOptions, SignerKey};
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

fn main() {
    let out = std::env::args().nth(1).expect("usage: v2_p384_interop OUT.json");
    let labels = ["H", "H2", "H3", "R0", "R1", "R2", "R3", "R4", "R5"];
    let mut keys = Vec::new();
    let mut ids = std::collections::HashMap::new();
    for l in labels {
        let id = if l.starts_with('R') {
            Identity::generate(PROFILE_MLKEM1024_P384).unwrap()
        } else {
            Identity::from_seed(PROFILE_MLKEM1024_P384, &seed(l, HYBRID_SEED_LEN)).unwrap()
        };
        keys.push(json!({
            "label": l, "seed": hex(id.seed()), "public_key": hex(id.public_key().to_bytes()),
            "kid": hex(&id.key_id()),
        }));
        ids.insert(l, id);
    }
    let signer = SignerKey::from_seed(&seed("S", 32)).unwrap();
    // name, opener, recipients, ad, message, (signed, anonymous, padded)
    type Case<'a> = (&'a str, &'a str, &'a [&'a str], &'a [u8], Vec<u8>, (bool, bool, bool));
    let cases: Vec<Case> = vec![
        ("basic", "H", &["H"], b"interop ad", b"hello, ostrakon-seal v2 p384".to_vec(), (false, false, false)),
        ("empty", "H", &["H"], b"", Vec::new(), (false, false, false)),
        ("multi_recipient", "H3", &["H", "H2", "H3"], b"x", pattern(1000), (false, false, false)),
        ("anonymous", "H2", &["H", "H2"], b"anon", pattern(100), (false, true, false)),
        ("padded", "H", &["H"], b"pad", pattern(1000), (false, false, true)),
        ("signed", "H2", &["H", "H2"], b"signed", pattern(300), (true, false, false)),
        ("multi_chunk", "H2", &["H2"], b"mc", pattern(2 * 16384 + 5), (false, false, false)),
    ];
    let mut recs: Vec<Value> = Vec::new();
    for (name, opener, recips, ad, msg, (signed, anonymous, pad)) in &cases {
        let r: Vec<_> = recips.iter().map(|l| ids[l].public_key()).collect();
        let opts = SealOptions {
            signer: if *signed { Some(&signer) } else { None },
            anonymous: *anonymous,
            pad: *pad,
            length: Some(msg.len() as u64),
            ..Default::default()
        };
        let env = v2::seal(msg, &r, ad, PROFILE_MLKEM1024_P384, &opts).unwrap();
        recs.push(json!({
            "name": name, "recipients": recips, "opener": opener, "ad": hex(ad), "message": hex(msg),
            "signer": if *signed { "verified" } else { "unsigned" }, "anonymous": anonymous, "padded": pad,
            "envelope": hex(&env),
        }));
    }
    let original = v2::seal(&pattern(500), &[ids["H"].public_key()], b"rw", PROFILE_MLKEM1024_P384,
                            &SealOptions::default()).unwrap();
    let rewrapped = v2::rewrap(&original, &[&ids["H"]], &[ids["H2"].public_key(), ids["H3"].public_key()]).unwrap();
    recs.push(json!({
        "name": "rewrapped", "recipients": ["H", "H2", "H3"], "opener": "H3", "ad": hex(b"rw"),
        "message": hex(&pattern(500)), "signer": "unsigned", "anonymous": false, "padded": false,
        "envelope": hex(&rewrapped), "original": hex(&original),
    }));
    let doc = json!({
        "doc": "OstrakonSeal v2 DRAFT profile 0x02 interop fixture, sealed by Rust (TSEAL-00097). Not a conformance vector: regenerate with ostrakon-seal/rust/tests/v2_go_interop.sh --update.",
        "sealed_by": "rust",
        "profile": PROFILE_MLKEM1024_P384,
        "signer_seed": hex(&seed("S", 32)),
        "keys": keys,
        "cases": recs,
    });
    std::fs::write(&out, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    println!("wrote {out}");
}

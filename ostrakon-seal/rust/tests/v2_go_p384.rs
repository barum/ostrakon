// SPDX-License-Identifier: Apache-2.0

//! Profile 0x02 (MLKEM1024-P384) cross-check against the Go port
//! (TSEAL-00097). Go's `crypto/hpke` `MLKEM1024P384()` is the reference for
//! the seed expansion, the P-384 half and the combiner; the Python reference
//! cannot import a profile 0x02 seed, so Go is the byte-for-byte check.
//!
//! Reads the Go-sealed fixture `tests/data/v2_interop_go_p384.json` (or the
//! file named by `OSTRAKON_V2_INTEROP_GO`, set by `tests/v2_go_interop.sh`
//! for a fresh sample written by `TestWriteGoP384Fixture`): imports every
//! seed and requires the public key and kid Go derived from it (labelled and
//! random seeds), parses Go's public keys, and opens every envelope.

use std::collections::HashMap;
use std::path::PathBuf;

use ostrakon_seal::v2::{
    self, Error, Identity, OpenOptions, PROFILE_MLKEM1024_P384, RecipientPublicKey, SignerKey,
    SignerStatus,
};
use serde_json::Value;

fn fixture() -> Value {
    let p = std::env::var_os("OSTRAKON_V2_INTEROP_GO").map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/v2_interop_go_p384.json")
    });
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}

fn unhx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).unwrap()
}

#[test]
fn go_sealed_profile2_envelopes_open_in_rust() {
    let doc = fixture();
    assert_eq!(doc["sealed_by"], "go");
    assert_eq!(doc["profile"].as_u64(), Some(u64::from(PROFILE_MLKEM1024_P384)));
    let mut ids: HashMap<String, Identity> = HashMap::new();
    for k in doc["keys"].as_array().unwrap() {
        let label = k["label"].as_str().unwrap();
        let id = Identity::from_seed(PROFILE_MLKEM1024_P384, &unhx(&k["seed"])).unwrap();
        assert_eq!(id.public_key().to_bytes(), &unhx(&k["public_key"])[..], "{label}: public key from seed");
        assert_eq!(id.key_id().to_vec(), unhx(&k["kid"]), "{label}: kid");
        let pk = RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, &unhx(&k["public_key"])).unwrap();
        assert_eq!(&pk, id.public_key(), "{label}: Go public key parses");
        ids.insert(label.to_owned(), id);
    }
    assert_eq!(ids.len(), 9);
    let signer = SignerKey::from_seed(&unhx(&doc["signer_seed"])).unwrap();
    let trusted = [signer.public_key()];
    let opts = OpenOptions { trusted_signers: &trusted, ..Default::default() };
    let cases = doc["cases"].as_array().unwrap();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let id = &ids[c["opener"].as_str().unwrap()];
        let env = unhx(&c["envelope"]);
        let ad = unhx(&c["ad"]);
        let (msg, res) = v2::open(&env, &[id], &ad, &opts).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(msg, unhx(&c["message"]), "{name}");
        let want = match c["signer"].as_str().unwrap() {
            "unsigned" => SignerStatus::Unsigned,
            "verified" => SignerStatus::Verified(signer.key_id()),
            s => panic!("{name}: signer {s}"),
        };
        assert_eq!(res.signer, want, "{name}");
        assert_eq!(res.recipient_kid, id.key_id(), "{name}");
        let ins = v2::inspect(&env, &[]).unwrap();
        assert_eq!(ins.profile, PROFILE_MLKEM1024_P384);
        assert_eq!(ins.anonymous, c["anonymous"].as_bool().unwrap(), "{name}");
        assert_eq!(ins.padded, c["padded"].as_bool().unwrap(), "{name}");
        if let Some(orig) = c.get("original").and_then(Value::as_str) {
            let first = &ids[c["recipients"][0].as_str().unwrap()];
            let orig = hex::decode(orig).unwrap();
            v2::open(&orig, &[first], &ad, &opts).unwrap();
            let (h_old, h_new) = (v2::inspect(&orig, &[]).unwrap().header_length, ins.header_length);
            assert_eq!(orig[h_old..], env[h_new..], "{name}: rewrap copies the payload byte for byte");
        }
        // A one-bit flip in the P-384 half of the first stanza's enc fails as
        // one class (the tag no longer matches a tagged stanza).
        let mut bad = env.clone();
        bad[16 + 4 + 1_568 + 50] ^= 1;
        let r = v2::open(&bad, &[id], &ad, &opts);
        assert!(matches!(r, Err(Error::DecryptionError | Error::NoMatchingRecipient)), "{name}: {r:?}");
    }
    assert_eq!(cases.len(), 8);
}

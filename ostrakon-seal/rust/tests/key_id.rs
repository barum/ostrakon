// SPDX-License-Identifier: Apache-2.0

//! Key identifier tests (TSEAL-00058). Mirrors TestKeyId in
//! python/test_ostrakon_seal.py and consumes ../conformance/vectors/key_id.json.

use ostrakon_seal::{
    decrypt, encrypt, generate_keypair, key_id, peek_ad, Error, PublicKey,
    KEY_ID_BYTES, KEY_ID_HINT_BYTES, SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA,
};
use serde::Deserialize;
use sha2::{Digest, Sha384};
use std::collections::HashMap;

#[test]
fn key_id_definition() {
    let (_, pk) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let kid = key_id(&pk).unwrap();
    assert_eq!(KEY_ID_BYTES, 48);
    let mut h = Sha384::new();
    h.update(b"ostrakon key id v1");
    h.update([pk.suite()]);
    h.update(pk.to_bytes());
    assert_eq!(kid.as_slice(), h.finalize().as_slice());
}

#[test]
fn key_id_suite_is_bound() {
    let (_, pk) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let other = PublicKey::from_bytes(&pk.to_bytes(), SUITE_MLKEM1024_CHACHA).unwrap();
    assert_ne!(key_id(&pk).unwrap(), key_id(&other).unwrap());
}

#[test]
fn key_id_rejects_unallocated_suite() {
    // Since TSEAL-00092 the suite is read-only, so a key tagged with an
    // unallocated suite cannot be built: the import refuses it.
    let (_, pk) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    assert!(matches!(PublicKey::from_bytes(&pk.to_bytes(), 0x03), Err(Error::UnknownSuite(0x03))));
}

#[test]
fn key_id_routing_recipe() {
    let keys: Vec<_> = (0..3).map(|_| generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap()).collect();
    let mut table = HashMap::new();
    for (i, (_, pk)) in keys.iter().enumerate() {
        table.insert(key_id(pk).unwrap()[..KEY_ID_HINT_BYTES].to_vec(), i);
    }
    assert_eq!(table.len(), 3);
    let kid = key_id(&keys[1].1).unwrap();
    let mut ad = kid[..KEY_ID_HINT_BYTES].to_vec();
    ad.extend_from_slice(b"record-42");
    let pt = b"routed without trial decryption";
    let env = encrypt(pt, &keys[1].1, SUITE_MLKEM1024_AESGCM, &ad, None, 0).unwrap();
    let got = peek_ad(&env).unwrap();
    let idx = table[&got[..KEY_ID_HINT_BYTES]];
    assert_eq!(idx, 1);
    assert_eq!(decrypt(&env, &keys[idx].0, &got).unwrap(), pt);
}

#[derive(Deserialize)]
struct Rec {
    name: String,
    op: String,
    suite: u8,
    public_key_hex: String,
    #[serde(default)]
    expected_key_id_hex: Option<String>,
}

#[test]
fn key_id_kat() {
    let raw = std::fs::read_to_string("../conformance/vectors/key_id.json").unwrap();
    let recs: Vec<Rec> = serde_json::from_str(&raw).unwrap();
    assert_eq!(recs.len(), 5);
    for r in recs {
        let pk = PublicKey::from_bytes(&hex::decode(&r.public_key_hex).unwrap(), r.suite);
        if r.op == "key_id_should_fail" {
            assert!(matches!(pk, Err(Error::UnknownSuite(_))), "{}", r.name);
            continue;
        }
        let kid = key_id(&pk.unwrap()).unwrap();
        assert_eq!(hex::encode(kid), r.expected_key_id_hex.unwrap(), "{}", r.name);
    }
}

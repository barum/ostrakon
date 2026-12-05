// SPDX-License-Identifier: Apache-2.0

//! Byte-exact encrypt KATs (TSEAL-00063, remediation T7.3).
//!
//! `../conformance/vectors/unit/encrypt_kat.json` fixes every encrypt input,
//! including the ML-KEM-1024 encapsulation randomness `m` and, for suite
//! 0x06, the X25519 ephemeral scalar, and pins the whole envelope produced by
//! the Python reference. This module replays it through the private
//! `encrypt_with` seam (`encapsulate_deterministic` underneath). It is
//! compiled only under `cfg(test)`; nothing here is reachable from the public
//! API or from the conformance runner.

use super::*;

const KAT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../conformance/vectors/unit/encrypt_kat.json");

fn unhex(r: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(r[k].as_str().unwrap_or_else(|| panic!("missing {k}"))).expect("hex")
}

fn arr32(v: &[u8]) -> [u8; 32] {
    v.try_into().expect("32 bytes")
}

#[test]
fn encrypt_kat_byte_exact() {
    let recs: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(KAT).expect("encrypt_kat.json")).expect("json");
    assert!(recs.len() >= 6, "only {} encrypt KAT records", recs.len());
    let mut hybrid = 0;
    for r in &recs {
        let name = r["name"].as_str().unwrap();
        assert_eq!(r["op"], "encrypt_kat", "{name}");
        let suite = r["suite"].as_u64().unwrap() as u8;
        let pub_key = PublicKey::from_bytes(&unhex(r, "public_key_hex"), suite).expect(name);
        let mut rnd = EncapsRandomness { m: arr32(&unhex(r, "mlkem_m_hex")), x25519_eph: [0u8; 32] };
        if is_hybrid(suite) {
            hybrid += 1;
            rnd.x25519_eph = arr32(&unhex(r, "x25519_eph_sk_hex"));
        }
        let env = encrypt_with(
            &unhex(r, "plaintext_hex"), &pub_key, suite, &unhex(r, "ad_hex"),
            Some(r["timestamp_ms"].as_u64().unwrap()), r["counter"].as_u64().unwrap() as u16, &rnd,
        ).expect(name);
        assert_eq!(hex::encode(&env), r["expected_envelope_hex"].as_str().unwrap(), "{name}: envelope differs from the Python reference");
    }
    assert!(hybrid > 0, "no hybrid 0x06 encrypt KAT record");
}

#[test]
fn public_encrypt_draws_fresh_kem_randomness() {
    for suite in [SUITE_MLKEM1024_AESGCM, SUITE_HYBRID_X25519_MLKEM1024_AESGCM] {
        let (_, pub_key) = generate_keypair(suite).unwrap();
        let a = encrypt(b"same", &pub_key, suite, b"", Some(1), 0).unwrap();
        let b = encrypt(b"same", &pub_key, suite, b"", Some(1), 0).unwrap();
        let k = HEADER_BYTES..HEADER_BYTES + MLKEM1024_CT_BYTES;
        assert_ne!(a[k.clone()], b[k], "suite 0x{suite:02x}: ML-KEM ciphertext repeated");
    }
}

#[test]
fn hybrid_low_order_x25519_recipient_is_bad_key() {
    let (_, pub_key) = generate_keypair(SUITE_HYBRID_X25519_MLKEM1024_AESGCM).unwrap();
    let pk = pub_key.to_bytes();
    let mut u1 = [0u8; 32];
    u1[0] = 1;
    for x in [[0u8; 32], u1] {
        let mut bad = pk[..MLKEM1024_PK_BYTES].to_vec();
        bad.extend_from_slice(&x);
        // Refused at import since TSEAL-00092 ...
        assert!(matches!(
            PublicKey::from_bytes(&bad, SUITE_HYBRID_X25519_MLKEM1024_AESGCM),
            Err(Error::BadKey(_))
        ));
        // ... and by encrypt for a key that bypassed the import check.
        let p = PublicKey { inner: pub_key.inner.clone(), x_pub: Some(x), suite: SUITE_HYBRID_X25519_MLKEM1024_AESGCM };
        let res = encrypt(b"x", &p, SUITE_HYBRID_X25519_MLKEM1024_AESGCM, b"", Some(1), 0);
        assert!(matches!(res, Err(Error::BadKey(_))), "{x:02x?}: {res:?}");
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Cross-port API and error consistency (TSEAL-00092, remediation T9.7).
//! Mirrors `python/test_ostrakon_seal.py::TestCrossPortConsistency` and
//! `go/consistency_test.go`. Compiled only under `cfg(test)`: two cases need
//! private items (the decode-side cap helper, a key built without its
//! X25519 half).

use super::*;

/// Little-endian encoding of a 256-bit value given as (high u128, low u128).
fn le(hi: u128, lo: u128) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&lo.to_le_bytes());
    out[16..].copy_from_slice(&hi.to_le_bytes());
    out
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// The low-order X25519 encodings of the C reference's list, plus
/// non-canonical forms and forms with the ignored top bit set.
fn low_order_x25519() -> Vec<[u8; 32]> {
    // p = 2^255 - 19 = hi:lo with hi = 2^127 - 1, lo = 2^128 - 19.
    let p_hi = (1u128 << 127) - 1;
    let p_lo = u128::MAX - 18;
    vec![
        [0u8; 32],
        le(0, 1),
        le(p_hi, p_lo - 1),
        le(p_hi, p_lo),
        le(p_hi, p_lo + 1),
        le(1u128 << 127, 0),
        le(1u128 << 127, 1),
        hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    ]
}

#[test]
fn malformed_public_keys_are_bad_key_at_import() {
    for suite in [SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA, SUITE_HYBRID_X25519_MLKEM1024_AESGCM] {
        let (_, pub_key) = generate_keypair(suite).unwrap();
        let pk = pub_key.to_bytes();
        assert!(PublicKey::from_bytes(&pk, suite).is_ok());
        let mut bad = vec![pk[..pk.len() - 1].to_vec(), [&pk[..], &[0u8]].concat(), vec![0xff; pk.len()]];
        if is_hybrid(suite) {
            for u in low_order_x25519() {
                bad.push([&pk[..MLKEM1024_PK_BYTES], &u[..]].concat());
            }
        }
        for (i, b) in bad.iter().enumerate() {
            assert!(
                matches!(PublicKey::from_bytes(b, suite), Err(Error::BadKey(_))),
                "suite 0x{suite:02x} case {i}"
            );
        }
    }
}

#[test]
fn key_suite_is_read_through_the_accessor() {
    let (priv_key, pub_key) = generate_keypair(SUITE_HYBRID_X25519_MLKEM1024_AESGCM).unwrap();
    assert_eq!(pub_key.suite(), SUITE_HYBRID_X25519_MLKEM1024_AESGCM);
    assert_eq!(priv_key.suite(), SUITE_HYBRID_X25519_MLKEM1024_AESGCM);
}

/// A key that does not fit its own suite is `BadKey` before any KEM work.
#[test]
fn hybrid_private_key_without_x25519_is_bad_key() {
    let suite = SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    let (priv_key, pub_key) = generate_keypair(suite).unwrap();
    let env = encrypt(b"x", &pub_key, suite, b"", Some(1), 0).unwrap();
    let (inner, _) = MlKem1024::from_seed(
        &Array::<u8, _>::try_from(&priv_key.seed()[..MLKEM1024_SEED_BYTES]).unwrap(),
    );
    let broken = PrivateKey { inner, seed: Zeroizing::new(priv_key.seed().to_vec()), x_priv: None, suite };
    assert!(matches!(decrypt(&env, &broken, b""), Err(Error::BadKey(_))));
}

/// seal-interop-matrix-11: the private-key suite check precedes the
/// envelope-length check (whitepaper §9 steps 5 and 6).
#[test]
fn double_fault_truncated_and_key_suite_mismatch_is_bad_key() {
    let (_, pub_chacha) = generate_keypair(SUITE_MLKEM1024_CHACHA).unwrap();
    let (priv_aes, _) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let env = encrypt(b"x", &pub_chacha, SUITE_MLKEM1024_CHACHA, b"", Some(1), 0).unwrap();
    for cut in [16, 900, env.len() - 1] {
        assert!(matches!(decrypt(&env[..cut], &priv_aes, b""), Err(Error::BadKey(_))), "cut {cut}");
    }
}

/// RS-7: the decode-side plaintext cap. A real 4 GiB envelope is too large
/// for a unit test; `check_aead_ct_len` is the check `open_envelope` runs.
#[test]
fn decode_side_plaintext_cap() {
    assert!(check_aead_ct_len(MAX_PLAINTEXT).is_ok());
    assert!(matches!(check_aead_ct_len(MAX_PLAINTEXT + 1), Err(Error::InvalidLength(_))));
}

/// TS = 0 is written as given (seal-interop-matrix-7); above 2^48 - 1 is
/// `InvalidLength`.
#[test]
fn explicit_zero_timestamp_is_written() {
    let (_, pub_key) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let env = encrypt(b"x", &pub_key, SUITE_MLKEM1024_AESGCM, b"", Some(0), 3).unwrap();
    let h = peek_header(&env).unwrap();
    assert_eq!((h.timestamp_ms, h.counter), (0, 3));
    for ts in [MAX_TIMESTAMP_MS + 1, u64::MAX] {
        assert!(matches!(
            encrypt(b"x", &pub_key, SUITE_MLKEM1024_AESGCM, b"", Some(ts), 0),
            Err(Error::InvalidLength(_))
        ));
    }
}

/// packaging-api-8: the default path never repeats (TS, CTR).
#[test]
fn encrypt_default_advances_the_sender() {
    let suite = SUITE_MLKEM1024_CHACHA;
    let (_, pub_key) = generate_keypair(suite).unwrap();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..4 {
        let env = encrypt_default(b"x", &pub_key, suite, b"").unwrap();
        let h = peek_header(&env).unwrap();
        assert_eq!(h.suite, suite);
        assert!(seen.insert((h.timestamp_ms, h.counter)), "repeated (TS, CTR)");
    }
    assert!(matches!(
        encrypt_default(b"x", &pub_key, SUITE_MLKEM1024_AESGCM, b""),
        Err(Error::BadKey(_))
    ));
}

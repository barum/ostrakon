// SPDX-License-Identifier: Apache-2.0

//! A hybrid envelope built on purpose over a low-order X25519 ephemeral
//! (TSEAL-00080, review finding RS-1).
//!
//! The sender computes the combiner over the all-zero X25519 secret, so the
//! envelope's nonce, commitment and AEAD tag are all consistent with that
//! secret. Python, Go and C refuse the all-zero X25519 output and report an
//! authentication failure; before TSEAL-00080 this port decrypted it. The
//! frozen vectors only replace the ephemeral of an honest envelope (the
//! combiner then diverges), so they did not catch it. Compiled only under
//! `cfg(test)`: it needs the private key-schedule helpers.

use super::*;

/// Seal `pt` to `pub_key` (suite 0x06) with `eph` as the X25519 ephemeral
/// public value and an all-zero X25519 shared secret in the combiner.
fn seal_with_zero_x25519(pub_key: &PublicKey, eph: [u8; 32], pt: &[u8]) -> Vec<u8> {
    let suite = SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    let m = Array::<u8, _>::try_from(&[7u8; 32][..]).expect("m");
    let (ct, ss) = pub_key.inner.encapsulate_deterministic(&m);
    let ml_kem_ct = ct.to_vec();
    let ss_session = hybrid_combine(&ss.to_vec(), &[0u8; 32], &ml_kem_ct, &eph);
    let mut kem_ct = ml_kem_ct;
    kem_ct.extend_from_slice(&eph);
    let mut header = [0u8; HEADER_BYTES];
    pack_header(&mut header, 1_700_000_000_000, VARIANT_OSTRAKON_SEAL, suite, 0,
                kem_ct.len() as u16, 0);
    let sk = derive_session_keys(&header, &ss_session).expect("kdf");
    let mut aad = header.to_vec();
    aad.extend_from_slice(&kem_ct);
    let blob = aead_encrypt(suite, &sk.k_aead, &sk.nonce, pt, &aad).expect("aead");
    let commit = utc_commit(&sk.k_commit, &header, &kem_ct, &[], &blob[..pt.len()]);
    let mut env = header.to_vec();
    env.extend_from_slice(&kem_ct);
    env.extend_from_slice(&sk.nonce);
    env.extend_from_slice(&blob);
    env.extend_from_slice(&commit);
    env
}

#[test]
fn crafted_low_order_ephemeral_is_decrypt_failed() {
    let (priv_key, pub_key) =
        generate_keypair(SUITE_HYBRID_X25519_MLKEM1024_AESGCM).expect("keygen");
    // RFC 7748 low-order u-coordinates: 0 and 1 (and their non-canonical
    // encodings). Each one yields the all-zero shared secret.
    let mut one = [0u8; 32];
    one[0] = 1;
    for eph in [[0u8; 32], one] {
        let env = seal_with_zero_x25519(&pub_key, eph, b"hi");
        assert!(matches!(decrypt(&env, &priv_key, &[]), Err(Error::DecryptFailed)),
                "low-order ephemeral {:02x?} must be an authentication failure", &eph[..2]);
    }
}

#[test]
fn honest_envelope_still_decrypts() {
    // Control: the new check leaves an honest hybrid envelope alone.
    let suite = SUITE_HYBRID_X25519_MLKEM1024_AESGCM;
    let (priv_key, pub_key) = generate_keypair(suite).expect("keygen");
    let env = encrypt(b"hi", &pub_key, suite, b"ad", None, 0).expect("encrypt");
    assert_eq!(decrypt(&env, &priv_key, b"ad").expect("decrypt"), b"hi");
}

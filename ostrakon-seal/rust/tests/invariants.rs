// SPDX-License-Identifier: Apache-2.0

//! Invariant tests named as killers in tools/invariants/canaries.toml
//! (TESS-00052 / T7.6). Each pins one security invariant precisely enough that
//! the matching canary mutant fails it.

use ostrakon_seal::{
    decrypt, encrypt, generate_keypair, Error, SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
    SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA,
};

/// `encrypt` refuses a recipient key whose suite differs from the requested
/// suite, as `BadKey` (structural, never `DecryptFailed`).
#[test]
fn encrypt_rejects_mismatched_pub_suite() {
    let (_, pub_k) = generate_keypair(SUITE_MLKEM1024_AESGCM).unwrap();
    let r = encrypt(b"x", &pub_k, SUITE_MLKEM1024_CHACHA, &[], None, 0);
    assert!(matches!(r, Err(Error::BadKey(_))), "0x01 key sealed under 0x02 was not BadKey");
    let (_, hpub) = generate_keypair(SUITE_HYBRID_X25519_MLKEM1024_AESGCM).unwrap();
    let r = encrypt(b"x", &hpub, SUITE_MLKEM1024_AESGCM, &[], None, 0);
    assert!(matches!(r, Err(Error::BadKey(_))), "0x06 key sealed under 0x01 was not BadKey");
}

/// Flipping the last commit-tag byte fails with exactly `DecryptFailed` on
/// every suite, pure and hybrid (commitment checked on each decrypt path;
/// single error class for authentication failures).
#[test]
fn commit_flip_is_decrypt_failed() {
    for suite in [SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA, SUITE_HYBRID_X25519_MLKEM1024_AESGCM] {
        let (priv_k, pub_k) = generate_keypair(suite).unwrap();
        let mut env = encrypt(b"commit", &pub_k, suite, b"ad", None, 0).unwrap();
        let last = env.len() - 1;
        env[last] ^= 0x01;
        let r = decrypt(&env, &priv_k, b"ad");
        assert!(matches!(r, Err(Error::DecryptFailed)), "suite 0x{suite:02x}: commit flip was not DecryptFailed");
    }
}

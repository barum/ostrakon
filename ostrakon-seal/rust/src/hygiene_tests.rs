// SPDX-License-Identifier: Apache-2.0

//! Secret hygiene of the v1 port (TSEAL-00085, review findings RS-2 and RS-3).
//!
//! Wiping cannot be observed from safe Rust after a drop, so these tests pin
//! what can be checked: every type that holds v1 key material wipes itself on
//! drop (`ZeroizeOnDrop`), which fails to compile if a `zeroize` feature of
//! `ml-kem`, `x25519-dalek`, `aes-gcm` or `chacha20poly1305` is turned off;
//! and `ct_eq` (from `subtle`) gives the right answers. `cfg(test)`: it
//! needs the private items.

use super::*;

fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>() {}

#[test]
fn key_material_types_wipe_on_drop() {
    // ML-KEM-1024 decapsulation key (`ml-kem` feature `zeroize`).
    wipes_on_drop::<DecapsulationKey1024>();
    // X25519 static secret and shared secret (`x25519-dalek` feature `zeroize`).
    wipes_on_drop::<x25519_dalek::StaticSecret>();
    wipes_on_drop::<x25519_dalek::SharedSecret>();
    // Expanded AEAD key schedules (`aes-gcm` / `chacha20poly1305` feature `zeroize`).
    wipes_on_drop::<Aes256Gcm>();
    wipes_on_drop::<ChaCha20Poly1305>();
    // Seed, X25519 scalar and session secrets held by this crate.
    wipes_on_drop::<Zeroizing<Vec<u8>>>();
    wipes_on_drop::<Zeroizing<[u8; X25519_SK_BYTES]>>();
}

#[test]
fn private_key_round_trips_its_seed() {
    for (suite, len) in [
        (SUITE_MLKEM1024_AESGCM, MLKEM1024_SEED_BYTES),
        (SUITE_MLKEM1024_CHACHA, MLKEM1024_SEED_BYTES),
        (SUITE_HYBRID_X25519_MLKEM1024_AESGCM, HYBRID_SEED_BYTES),
    ] {
        let seed: Vec<u8> = (0..len as u8).collect();
        let (sk, pk) = generate_keypair_from_seed(&seed, suite).expect("keypair");
        assert_eq!(sk.seed(), &seed[..]);
        let env = encrypt(b"hygiene", &pk, suite, b"ad", Some(1), 0).expect("encrypt");
        assert_eq!(decrypt(&env, &sk, b"ad").expect("decrypt"), b"hygiene");
    }
}

#[test]
fn ct_eq_answers() {
    assert!(ct_eq(b"", b""));
    assert!(ct_eq(&[7u8; 32], &[7u8; 32]));
    for i in 0..32 {
        let mut b = [7u8; 32];
        b[i] ^= 0x80;
        assert!(!ct_eq(&[7u8; 32], &b), "difference at byte {i} not seen");
    }
    assert!(!ct_eq(&[7u8; 32], &[7u8; 31]));
    assert!(!ct_eq(b"", b"x"));
}

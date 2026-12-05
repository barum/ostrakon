// SPDX-License-Identifier: Apache-2.0

//! RFC 9180 HPKE, base mode, single-shot, for OstrakonSeal v2 profile 0x01:
//! KEM 0x0042 ML-KEM-1024 (draft-ietf-hpke-pq), KDF 0x0002 HKDF-SHA384,
//! AEAD 0x0002 AES-256-GCM.
//!
//! Written over the crate's pinned primitives (`ml-kem`, `hkdf`, `sha2`,
//! `aes-gcm`) instead of a third-party HPKE crate (remediation task V2.5).
//! Checked against the Wycheproof `hpke_mlkem1024_decrypt` and
//! `hpke_mlkem1024_encap` files (tools/upstream-vectors/), see
//! `wycheproof_tests.rs`.
//!
//! For ML-KEM the HPKE KEM is ML-KEM itself: `enc` is the 1 568-byte ML-KEM
//! ciphertext and the KEM shared secret is the 32-byte ML-KEM shared secret,
//! with no ExtractAndExpand step (draft-ietf-hpke-pq). Only sequence number 0
//! is used (single-shot), so the AEAD nonce is `base_nonce`.

use aes_gcm::{Aes256Gcm, Key as AesKey, aead::{Aead, KeyInit, Nonce as AeadNonce, Payload}};
use hkdf::Hkdf;
use ml_kem::array::Array;
use ml_kem::kem::Decapsulate;
use sha2::Sha384;
use zeroize::Zeroize;

use super::{EncapsulationKey1024, DecapsulationKey1024, Error, fill_random};

pub(super) const KEM_ID: u16 = 0x0042;
pub(super) const KDF_ID: u16 = 0x0002;
pub(super) const AEAD_ID: u16 = 0x0002;
pub(super) const NENC: usize = 1_568;
const NK: usize = 32;
const NN: usize = 12;
pub(super) const NT: usize = 16;

/// `suite_id = "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
fn suite_id() -> [u8; 10] {
    let mut s = [0u8; 10];
    s[..4].copy_from_slice(b"HPKE");
    s[4..6].copy_from_slice(&KEM_ID.to_be_bytes());
    s[6..8].copy_from_slice(&KDF_ID.to_be_bytes());
    s[8..10].copy_from_slice(&AEAD_ID.to_be_bytes());
    s
}

/// `LabeledExtract(salt, label, ikm) = Extract(salt, "HPKE-v1" || suite_id || label || ikm)`.
/// Returns the PRK bytes and an expander keyed with it.
fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> (Vec<u8>, Hkdf<Sha384>) {
    let mut labeled = Vec::with_capacity(7 + 10 + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(&suite_id());
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    // An empty salt is HMAC with an empty key, which equals RFC 5869's
    // HashLen zero bytes (HMAC zero-pads the key to the block size).
    let (prk, hk) = Hkdf::<Sha384>::extract(Some(salt), &labeled);
    labeled.zeroize();
    (prk.to_vec(), hk)
}

/// `LabeledExpand(prk, label, info, L) = Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L)`.
fn labeled_expand(prk: &Hkdf<Sha384>, label: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let mut labeled = Vec::with_capacity(2 + 7 + 10 + label.len() + info.len());
    labeled.extend_from_slice(&(out.len() as u16).to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(&suite_id());
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    prk.expand(&labeled, out).map_err(|_| Error::Internal("HPKE expand"))
}

/// RFC 9180 section 5.1 `KeySchedule` in base mode (no PSK). Returns
/// `(key, base_nonce)`; the exporter secret is not used by OstrakonSeal v2.
fn key_schedule(shared_secret: &[u8], info: &[u8]) -> Result<([u8; NK], [u8; NN]), Error> {
    const MODE_BASE: u8 = 0x00;
    // psk_id_hash and info_hash are LabeledExtract outputs (PRK bytes).
    let (psk_id_hash, _) = labeled_extract(b"", b"psk_id_hash", b"");
    let (info_hash, _) = labeled_extract(b"", b"info_hash", info);
    let mut ctx = Vec::with_capacity(1 + 48 + 48);
    ctx.push(MODE_BASE);
    ctx.extend_from_slice(&psk_id_hash);
    ctx.extend_from_slice(&info_hash);
    // secret = LabeledExtract(shared_secret, "secret", psk = "")
    let (mut secret_prk, secret) = labeled_extract(shared_secret, b"secret", b"");
    secret_prk.zeroize();
    let mut key = [0u8; NK];
    let mut base_nonce = [0u8; NN];
    labeled_expand(&secret, b"key", &ctx, &mut key)?;
    labeled_expand(&secret, b"base_nonce", &ctx, &mut base_nonce)?;
    Ok((key, base_nonce))
}

/// `SealBase(pkR, info, aad, pt)` with fresh encapsulation randomness from
/// the OS CSPRNG. Returns `enc || ct` (`NENC + len(pt) + NT` bytes).
pub(super) fn seal_base(pk: &EncapsulationKey1024, info: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
    let mut m = [0u8; 32];
    fill_random(&mut m)?;
    let out = seal_base_derand(pk, info, aad, pt, &m);
    m.zeroize();
    out
}

/// `SealBase` with caller-supplied ML-KEM encapsulation randomness `m`.
/// Private on purpose (the TSEAL-00063 rule): production code reaches it
/// only through [`seal_base`]; the only other caller is the `cfg(test)`
/// Wycheproof module, which replays `ikmE`.
pub(super) fn seal_base_derand(pk: &EncapsulationKey1024, info: &[u8], aad: &[u8], pt: &[u8], m: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let m_arr = Array::<u8, _>::from(*m);
    let (enc, ss) = pk.encapsulate_deterministic(&m_arr);
    let mut ss_bytes = ss.to_vec();
    let sched = key_schedule(&ss_bytes, info);
    ss_bytes.zeroize();
    let (mut key, base_nonce) = sched?;
    let k = AesKey::<Aes256Gcm>::from(key);
    key.zeroize();
    let n = AeadNonce::<Aes256Gcm>::from(base_nonce);
    let ct = Aes256Gcm::new(&k).encrypt(&n, Payload { msg: pt, aad })
        .map_err(|_| Error::Internal("HPKE AEAD seal"))?;
    let mut out = Vec::with_capacity(NENC + ct.len());
    out.extend_from_slice(&enc);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// `OpenBase(enc, skR, info, aad, ct)`. `None` for every failure (wrong
/// `enc` length, AEAD tag): the caller maps it to its own error class. The
/// KEM step is ML-KEM-1024 `Decaps`, which never fails for a well-formed
/// ciphertext (FIPS 203 implicit rejection).
pub(super) fn open_base(sk: &DecapsulationKey1024, enc: &[u8], info: &[u8], aad: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    if enc.len() != NENC || ct.len() < NT {
        return Ok(None);
    }
    let ct_arr = Array::<u8, _>::try_from(enc).map_err(|_| Error::Internal("enc size"))?;
    let ss = sk.decapsulate(&ct_arr);
    let mut ss_bytes = ss.to_vec();
    let sched = key_schedule(&ss_bytes, info);
    ss_bytes.zeroize();
    let (mut key, base_nonce) = sched?;
    let k = AesKey::<Aes256Gcm>::from(key);
    key.zeroize();
    let n = AeadNonce::<Aes256Gcm>::from(base_nonce);
    Ok(Aes256Gcm::new(&k).decrypt(&n, Payload { msg: ct, aad }).ok())
}

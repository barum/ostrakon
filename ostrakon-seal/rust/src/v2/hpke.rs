// SPDX-License-Identifier: Apache-2.0

//! RFC 9180 HPKE, base mode, single-shot, for both OstrakonSeal v2 profiles,
//! KDF 0x0002 HKDF-SHA384 and AEAD 0x0002 AES-256-GCM:
//!
//! * profile `0x01`: KEM `0x0042` ML-KEM-1024 (draft-ietf-hpke-pq). `enc` is
//!   the 1 568-byte ML-KEM ciphertext and the KEM shared secret is the
//!   32-byte ML-KEM shared secret, with no ExtractAndExpand step.
//! * profile `0x02` (TSEAL-00097): KEM `0x0051` MLKEM1024-P384
//!   (draft-ietf-hpke-pq, the draft-irtf-cfrg-hybrid-kems QSF combiner), as
//!   Go's `crypto/hpke` `MLKEM1024P384()` implements it:
//!   - private key = a 32-byte seed; `SHAKE-256(seed)` is read as the 64-byte
//!     ML-KEM-1024 seed `d || z`, then 48-byte P-384 scalar candidates until
//!     one is in `[1, n-1]` (big-endian);
//!   - public key = `ek_PQ (1 568) || ek_T (97, SEC 1 uncompressed)`;
//!   - `enc = ct_PQ (1 568) || ct_T (97)`, `ct_T` the ephemeral P-384 point;
//!   - `ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`,
//!     `ss_T` the 48-byte x-coordinate of the ECDH result.
//!
//! Written over the crate's pinned primitives (`ml-kem`, `p384`, `sha3`,
//! `hkdf`, `sha2`, `aes-gcm`) instead of a third-party HPKE crate
//! (remediation task V2.5). Profile `0x01` is checked against the Wycheproof
//! `hpke_mlkem1024_*` files, profile `0x02` against the draft-ietf-hpke-pq
//! MLKEM1024-P384 test vector that Go's `crypto/hpke` tests use and against
//! live Go seed import and encapsulation (see `wycheproof_tests.rs` and
//! `tests/v2_go_p384.rs`). Only sequence number 0 is used (single-shot), so
//! the AEAD nonce is `base_nonce`.
//!
//! Issue I2 of the security argument: the peer P-384 point in a profile
//! `0x02` `enc` is validated (uncompressed tag, on the curve, not the
//! identity) before any KEM step, local or custodian; an invalid point makes
//! the candidate fail like a wrong key.

use aes_gcm::{Aes256Gcm, Key as AesKey, aead::{Aead, KeyInit, Nonce as AeadNonce, Payload}};
use hkdf::Hkdf;
use ml_kem::array::Array;
use ml_kem::kem::Decapsulate;
use p384::elliptic_curve::sec1::ToSec1Point;
use sha2::Sha384;
use sha3::{Digest as _, Sha3_256};
use zeroize::{Zeroize, Zeroizing};

use super::{
    EncapsulationKey1024, Error, Identity, IdentityKey, PROFILE_MLKEM1024, PROFILE_MLKEM1024_P384,
    RecipientPublicKey, fill_random,
};

pub(super) const KEM_ID_MLKEM1024: u16 = 0x0042;
pub(super) const KEM_ID_MLKEM1024_P384: u16 = 0x0051;
pub(super) const KDF_ID: u16 = 0x0002;
pub(super) const AEAD_ID: u16 = 0x0002;
/// ML-KEM-1024 ciphertext: `Nenc` of profile `0x01`, `ct_PQ` of profile `0x02`.
pub(super) const NENC: usize = 1_568;
/// SEC 1 uncompressed P-384 point.
pub(super) const P384_POINT_LEN: usize = 97;
/// `Nenc` of profile `0x02`.
pub(super) const NENC_P384: usize = NENC + P384_POINT_LEN;
/// A P-384 scalar / x-coordinate.
pub(super) const P384_SCALAR_LEN: usize = 48;
pub(super) const MLKEM_SS_LEN: usize = 32;
/// draft-ietf-hpke-pq MLKEM1024-P384 seed.
pub(super) const HYBRID_SEED_LEN: usize = 32;
/// The QSF combiner label of KEM 0x0051 (draft-ietf-hpke-pq). A standard
/// label, not an OstrakonSeal one.
const HYBRID_LABEL: &[u8] = b"MLKEM1024-P384";
const NK: usize = 32;
const NN: usize = 12;
pub(super) const NT: usize = 16;

fn kem_id(profile: u8) -> u16 {
    if profile == PROFILE_MLKEM1024_P384 { KEM_ID_MLKEM1024_P384 } else { KEM_ID_MLKEM1024 }
}

/// `suite_id = "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
fn suite_id(kem_id: u16) -> [u8; 10] {
    let mut s = [0u8; 10];
    s[..4].copy_from_slice(b"HPKE");
    s[4..6].copy_from_slice(&kem_id.to_be_bytes());
    s[6..8].copy_from_slice(&KDF_ID.to_be_bytes());
    s[8..10].copy_from_slice(&AEAD_ID.to_be_bytes());
    s
}

/// `LabeledExtract(salt, label, ikm) = Extract(salt, "HPKE-v1" || suite_id || label || ikm)`.
/// Returns the PRK bytes and an expander keyed with it.
fn labeled_extract(sid: &[u8; 10], salt: &[u8], label: &[u8], ikm: &[u8]) -> (Vec<u8>, Hkdf<Sha384>) {
    let mut labeled = Vec::with_capacity(7 + 10 + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(sid);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    // An empty salt is HMAC with an empty key, which equals RFC 5869's
    // HashLen zero bytes (HMAC zero-pads the key to the block size).
    let (prk, hk) = Hkdf::<Sha384>::extract(Some(salt), &labeled);
    labeled.zeroize();
    (prk.to_vec(), hk)
}

/// `LabeledExpand(prk, label, info, L) = Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L)`.
fn labeled_expand(sid: &[u8; 10], prk: &Hkdf<Sha384>, label: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let mut labeled = Vec::with_capacity(2 + 7 + 10 + label.len() + info.len());
    labeled.extend_from_slice(&(out.len() as u16).to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(sid);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    prk.expand(&labeled, out).map_err(|_| Error::Internal("HPKE expand"))
}

/// RFC 9180 section 5.1 `KeySchedule` in base mode (no PSK). Returns
/// `(key, base_nonce)`; the exporter secret is not used by OstrakonSeal v2.
/// `pub(super)` only for the draft-ietf-hpke-pq-05 vector test (TSEAL-00113).
pub(super) fn key_schedule(kem: u16, shared_secret: &[u8], info: &[u8]) -> Result<([u8; NK], [u8; NN]), Error> {
    const MODE_BASE: u8 = 0x00;
    let sid = suite_id(kem);
    // psk_id_hash and info_hash are LabeledExtract outputs (PRK bytes).
    let (psk_id_hash, _) = labeled_extract(&sid, b"", b"psk_id_hash", b"");
    let (info_hash, _) = labeled_extract(&sid, b"", b"info_hash", info);
    let mut ctx = Vec::with_capacity(1 + 48 + 48);
    ctx.push(MODE_BASE);
    ctx.extend_from_slice(&psk_id_hash);
    ctx.extend_from_slice(&info_hash);
    // secret = LabeledExtract(shared_secret, "secret", psk = "")
    let (mut secret_prk, secret) = labeled_extract(&sid, shared_secret, b"secret", b"");
    secret_prk.zeroize();
    let mut key = [0u8; NK];
    let mut base_nonce = [0u8; NN];
    labeled_expand(&sid, &secret, b"key", &ctx, &mut key)?;
    labeled_expand(&sid, &secret, b"base_nonce", &ctx, &mut base_nonce)?;
    Ok((key, base_nonce))
}

// ---------------------------------------------------------------------------
// P-384 half of KEM 0x0051
// ---------------------------------------------------------------------------

/// Parses a peer or recipient P-384 point the way Go's
/// `ecdh.P384().NewPublicKey` does: exactly 97 bytes, SEC 1 uncompressed tag
/// `0x04`, on the curve (the identity has no uncompressed encoding). `None`
/// for anything else (compressed, hybrid-tag, off-curve, wrong length).
pub(super) fn parse_p384_point(b: &[u8]) -> Option<p384::PublicKey> {
    if b.len() != P384_POINT_LEN || b[0] != 0x04 {
        return None;
    }
    p384::PublicKey::from_sec1_bytes(b).ok()
}

/// SEC 1 uncompressed encoding (97 bytes) of a P-384 public key.
pub(super) fn p384_point_bytes(pk: &p384::PublicKey) -> Vec<u8> {
    pk.to_sec1_point(false).as_bytes().to_vec()
}

/// A P-384 private scalar from 48 big-endian bytes, `None` unless it is in
/// `[1, n-1]` (Go's `ecdh.P384().NewPrivateKey` rule).
pub(super) fn p384_scalar(b: &[u8]) -> Option<p384::SecretKey> {
    let fb = p384::FieldBytes::try_from(b).ok()?;
    p384::SecretKey::from_bytes(&fb).ok()
}

/// A fresh P-384 ephemeral from the OS CSPRNG by rejection sampling (the
/// chance that 48 random bytes are not a valid scalar is about 2^-190).
fn p384_ephemeral() -> Result<p384::SecretKey, Error> {
    loop {
        let mut b = Zeroizing::new([0u8; P384_SCALAR_LEN]);
        fill_random(&mut b[..])?;
        if let Some(sk) = p384_scalar(&b[..]) {
            return Ok(sk);
        }
    }
}

/// The 48-byte x-coordinate of `sk * peer`.
fn p384_ecdh(sk: &p384::SecretKey, peer: &p384::PublicKey) -> Zeroizing<Vec<u8>> {
    let shared = sk.diffie_hellman(peer);
    Zeroizing::new(shared.raw_secret_bytes().to_vec())
}

/// draft-ietf-hpke-pq / draft-irtf-cfrg-hybrid-kems QSF combiner of KEM
/// 0x0051: `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`.
pub(super) fn hybrid_combine(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    h.update(ss_pq);
    h.update(ss_t);
    h.update(ct_t);
    h.update(ek_t);
    h.update(HYBRID_LABEL);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    out
}

// ---------------------------------------------------------------------------
// SealBase / OpenBase
// ---------------------------------------------------------------------------

/// `Encap(pkR)` with the ML-KEM randomness `m` and, for profile `0x02`, the
/// ephemeral P-384 scalar. Returns `(enc, shared_secret)`.
fn encap(pk: &RecipientPublicKey, m: &[u8; 32], eph: Option<&p384::SecretKey>) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), Error> {
    let m_arr = Array::<u8, _>::from(*m);
    let (ct_pq, ss_pq) = pk.ek.encapsulate_deterministic(&m_arr);
    let mut ss_pq_bytes = Zeroizing::new([0u8; MLKEM_SS_LEN]);
    ss_pq_bytes.copy_from_slice(&ss_pq);
    match (pk.profile, pk.t.as_ref(), eph) {
        (PROFILE_MLKEM1024, None, None) => Ok((ct_pq.to_vec(), ss_pq_bytes)),
        (PROFILE_MLKEM1024_P384, Some(pk_t), Some(eph)) => {
            let ss_t = p384_ecdh(eph, pk_t);
            let ct_t = p384_point_bytes(&eph.public_key());
            let ek_t = &pk.bytes[NENC..];
            let ss = hybrid_combine(&ss_pq_bytes[..], &ss_t, &ct_t, ek_t);
            let mut enc = Vec::with_capacity(NENC_P384);
            enc.extend_from_slice(&ct_pq);
            enc.extend_from_slice(&ct_t);
            Ok((enc, ss))
        }
        _ => Err(Error::Internal("HPKE encap: key and profile disagree")),
    }
}

fn seal_with(pk: &RecipientPublicKey, m: &[u8; 32], eph: Option<&p384::SecretKey>, info: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
    let (mut enc, ss) = encap(pk, m, eph)?;
    let (mut key, base_nonce) = key_schedule(kem_id(pk.profile), &ss[..], info)?;
    drop(ss);
    let k = AesKey::<Aes256Gcm>::from(key);
    key.zeroize();
    let n = AeadNonce::<Aes256Gcm>::from(base_nonce);
    let ct = Aes256Gcm::new(&k).encrypt(&n, Payload { msg: pt, aad })
        .map_err(|_| Error::Internal("HPKE AEAD seal"))?;
    enc.extend_from_slice(&ct);
    Ok(enc)
}

/// `SealBase(pkR, info, aad, pt)` with fresh encapsulation randomness (and,
/// for profile `0x02`, a fresh P-384 ephemeral) from the OS CSPRNG. Returns
/// `enc || ct` (`Nenc + len(pt) + NT` bytes).
pub(super) fn seal_base(pk: &RecipientPublicKey, info: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
    let mut m = Zeroizing::new([0u8; 32]);
    fill_random(&mut m[..])?;
    let eph = if pk.profile == PROFILE_MLKEM1024_P384 { Some(p384_ephemeral()?) } else { None };
    seal_with(pk, &m, eph.as_ref(), info, aad, pt)
}

/// `SealBase` with caller-supplied encapsulation randomness `ikmE`: the
/// 32-byte ML-KEM `m` for profile `0x01`; `m (32) || P-384 scalar (48)` for
/// profile `0x02` (the split Go's `crypto/hpke` test seam uses for the
/// draft-ietf-hpke-pq vectors). `cfg(test)` only (the TSEAL-00063 rule): no
/// library build, integration test or runner can fix sealing randomness.
#[cfg(test)]
pub(super) fn seal_base_derand(pk: &RecipientPublicKey, info: &[u8], aad: &[u8], pt: &[u8], ikm_e: &[u8]) -> Result<Vec<u8>, Error> {
    let m: [u8; 32] = ikm_e[..32].try_into().map_err(|_| Error::Internal("ikmE"))?;
    let eph = match pk.profile {
        PROFILE_MLKEM1024_P384 => Some(p384_scalar(&ikm_e[32..]).ok_or(Error::Internal("ikmE scalar"))?),
        _ if ikm_e.len() == 32 => None,
        _ => return Err(Error::Internal("ikmE length")),
    };
    seal_with(pk, &m, eph.as_ref(), info, aad, pt)
}

fn custody(what: &str, r: Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>, n: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let out = Zeroizing::new(r.map_err(|e| Error::CustodyFailed(format!("{what} custodian failed: {e}")))?);
    if out.len() != n {
        return Err(Error::CustodyFailed(format!("{what} custodian did not return a {n}-byte shared secret")));
    }
    Ok(out)
}

/// The KEM step of `OpenBase` (`Decap(enc, skR)`). `Ok(None)` for a failed
/// candidate decided from public bytes (wrong `enc` length, invalid P-384
/// point: issue I2, checked before any KEM step); `Err(CustodyFailed)` when
/// a decapsulator identity's custodian fails.
fn decap(id: &Identity, enc: &[u8]) -> Result<Option<Zeroizing<[u8; 32]>>, Error> {
    let p2 = id.profile == PROFILE_MLKEM1024_P384;
    if enc.len() != if p2 { NENC_P384 } else { NENC } {
        return Ok(None);
    }
    let (ct_pq, ct_t) = enc.split_at(NENC);
    let peer = if p2 {
        match parse_p384_point(ct_t) {
            Some(p) => Some(p),
            None => return Ok(None), // I2: before any KEM step
        }
    } else {
        None
    };
    let mut ss_pq = Zeroizing::new([0u8; MLKEM_SS_LEN]);
    let ss_t: Option<Zeroizing<Vec<u8>>> = match &id.key {
        IdentityKey::Local { dk, t } => {
            let ct_arr = Array::<u8, _>::try_from(ct_pq).map_err(|_| Error::Internal("enc size"))?;
            ss_pq.copy_from_slice(&dk.decapsulate(&ct_arr));
            match (t, &peer) {
                (Some(sk), Some(peer)) => Some(p384_ecdh(sk, peer)),
                (None, None) => None,
                _ => return Err(Error::Internal("identity key and profile disagree")),
            }
        }
        IdentityKey::Custodian { pq, t } => {
            let s = custody("ML-KEM-1024", pq.decapsulate(ct_pq), MLKEM_SS_LEN)?;
            ss_pq.copy_from_slice(&s);
            match (t, &peer) {
                (Some(x), Some(_)) => Some(custody("P-384", x.exchange(ct_t), P384_SCALAR_LEN)?),
                (None, None) => None,
                _ => return Err(Error::Internal("identity key and profile disagree")),
            }
        }
    };
    Ok(Some(match ss_t {
        None => ss_pq,
        Some(ss_t) => hybrid_combine(&ss_pq[..], &ss_t, ct_t, &id.public.bytes[NENC..]),
    }))
}

/// `OpenBase(enc, skR, info, aad, ct)`. `Ok(None)` for every failure of the
/// candidate (wrong `enc` length, invalid P-384 point, AEAD tag): the caller
/// maps it to its own error class. `Err(CustodyFailed)` only when a
/// decapsulator identity's custodian fails. The ML-KEM step never fails for
/// a well-formed ciphertext (FIPS 203 implicit rejection).
pub(super) fn open_base(id: &Identity, enc: &[u8], info: &[u8], aad: &[u8], ct: &[u8]) -> Result<Option<Vec<u8>>, Error> {
    if ct.len() < NT {
        return Ok(None);
    }
    let Some(ss) = decap(id, enc)? else { return Ok(None) };
    let (mut key, base_nonce) = key_schedule(kem_id(id.profile), &ss[..], info)?;
    drop(ss);
    let k = AesKey::<Aes256Gcm>::from(key);
    key.zeroize();
    let n = AeadNonce::<Aes256Gcm>::from(base_nonce);
    Ok(Aes256Gcm::new(&k).decrypt(&n, Payload { msg: ct, aad }).ok())
}

/// Builds the profile-`0x02` key pair from a 32-byte seed exactly as Go's
/// `crypto/hpke` `MLKEM1024P384().NewPrivateKey`: `SHAKE-256(seed)` gives the
/// 64-byte ML-KEM-1024 seed, then 48-byte P-384 scalar candidates until one
/// is valid.
pub(super) fn hybrid_from_seed(seed: &[u8; HYBRID_SEED_LEN])
    -> (super::DecapsulationKey1024, EncapsulationKey1024, p384::SecretKey) {
    use sha3::Shake256;
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let mut x = Shake256::default();
    x.update(seed);
    let mut r = x.finalize_xof();
    let mut pq_seed = Zeroizing::new([0u8; 64]);
    r.read(&mut pq_seed[..]);
    let (dk, ek) = <ml_kem::MlKem1024 as ml_kem::kem::FromSeed>::from_seed(&Array::from(*pq_seed));
    let sk = loop {
        let mut st = Zeroizing::new([0u8; P384_SCALAR_LEN]);
        r.read(&mut st[..]);
        if let Some(sk) = p384_scalar(&st[..]) {
            break sk;
        }
    };
    (dk, ek, sk)
}

// SPDX-License-Identifier: Apache-2.0

//! OstrakonSeal v1 — Rust reference implementation.
//!
//! Pure post-quantum encryption envelope: ML-KEM-1024 + AES-256-GCM (or
//! ChaCha20-Poly1305) + a 32-byte UtC commitment tag, with deterministic
//! AEAD nonce derived via HKDF-SHA3-256.
//!
//! Authority order: whitepaper -> python/ostrakon_seal.py -> c/ostrakon_seal.h -> THIS.
//! Cross-language KAT vectors live under ../conformance/vectors/.

#![forbid(unsafe_code)]

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{Aes256Gcm, Key as AesKey, aead::{Aead, KeyInit as AeadKeyInit, Nonce as AeadNonce, Payload}};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use hmac::digest::KeyInit as MacKeyInit;
use ml_kem::{
    MlKem1024,
    kem::{Decapsulate, FromSeed, KeyExport},
};
use ml_kem::array::Array;
use sha3::{Sha3_256, Shake256};
use sha3::digest::{ExtendableOutput, Update as DigestUpdate, XofReader};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type EncapsulationKey1024 = ml_kem::kem::EncapsulationKey<MlKem1024>;
type DecapsulationKey1024 = ml_kem::kem::DecapsulationKey<MlKem1024>;
type HmacSha3_256 = Hmac<Sha3_256>;

// Key identifier helper (TSEAL-00058).
mod key_id;
// Byte-exact encrypt KATs through the private `encrypt_with` seam (TSEAL-00063).
#[cfg(test)]
mod encrypt_kat_tests;
// commitment.json through the private `utc_commit` (TSEAL-00067).
#[cfg(test)]
mod commitment_tests;
// Crafted low-order X25519 ephemeral (TSEAL-00080).
#[cfg(test)]
mod low_order_tests;
// Sender-context never-stall rule (TESS-00054, TSEAL-00087).
#[cfg(test)]
mod sender_tests;
// Secret hygiene: zeroize-on-drop types and `ct_eq` (TSEAL-00085).
#[cfg(test)]
mod hygiene_tests;
// Cross-port API and error consistency (TSEAL-00092).
#[cfg(test)]
mod consistency_tests;
pub use key_id::{KEY_ID_BYTES, KEY_ID_HINT_BYTES, key_id};

/// OstrakonSeal v2 DRAFT (variant 0x06, SPEC-v2.md; TSEAL-00069). Not frozen;
/// do not seal data you need to keep with it. Shipped in this crate as draft
/// (TSEAL-00118): not covered by the crate's semver, and its wire format may
/// change until the V2.12 freeze.
pub mod v2;

// ---------------------------------------------------------------------------
// Constants (must match python/ostrakon_seal.py and c/ostrakon_seal.h byte-for-byte).
// ---------------------------------------------------------------------------

pub const VARIANT_OSTRAKON_SEAL: u8 = 0x04;
pub const SUITE_MLKEM1024_AESGCM: u8 = 0x01;
pub const SUITE_MLKEM1024_CHACHA: u8 = 0x02;
pub const SUITE_HYBRID_X25519_MLKEM1024_AESGCM: u8 = 0x06;
pub const HEADER_BYTES: usize = 16;
pub const MLKEM1024_PK_BYTES: usize = 1568;
pub const MLKEM1024_SK_BYTES: usize = 3168;
pub const MLKEM1024_CT_BYTES: usize = 1568;
pub const MLKEM1024_SS_BYTES: usize = 32;
pub const MLKEM1024_SEED_BYTES: usize = 64;
pub const X25519_PK_BYTES: usize = 32;
pub const X25519_SK_BYTES: usize = 32;
pub const X25519_SS_BYTES: usize = 32;
pub const HYBRID_PK_BYTES: usize = MLKEM1024_PK_BYTES + X25519_PK_BYTES;       // 1600
pub const HYBRID_SK_BYTES: usize = MLKEM1024_SK_BYTES + X25519_SK_BYTES;       // 3200
pub const HYBRID_CT_BYTES: usize = MLKEM1024_CT_BYTES + X25519_PK_BYTES;       // 1600
pub const HYBRID_SEED_BYTES: usize = MLKEM1024_SEED_BYTES + X25519_SK_BYTES;   // 96
pub const AEAD_NONCE_BYTES: usize = 12;
pub const AEAD_TAG_BYTES: usize = 16;
pub const COMMIT_BYTES: usize = 32;
pub const MAX_KEM_CT_LEN: usize = 4096;
pub const MAX_AD_LEN: usize = 65_536;
pub const MAX_PLAINTEXT: u64 = 4 * 1024 * 1024 * 1024;
/// Largest timestamp the 48-bit TS field can carry.
pub const MAX_TIMESTAMP_MS: u64 = (1u64 << 48) - 1;

const SALT_LABEL: &[u8] = b"pqcrypt v1 header";              // frozen v1 wire tag — not a rebrandable name
const INFO_AEAD_KEY: &[u8] = b"pqcrypt v1 aead k";           // frozen v1 wire tag — not a rebrandable name
const INFO_AEAD_NONCE: &[u8] = b"pqcrypt v1 aead n";         // frozen v1 wire tag — not a rebrandable name
const INFO_COMMIT_KEY: &[u8] = b"pqcrypt v1 commit";         // frozen v1 wire tag — not a rebrandable name
const HYBRID_COMBINER_LABEL: &[u8] = b"pqcrypt v1 hybrid combiner"; // frozen v1 wire tag — not a rebrandable name

#[inline]
fn is_hybrid(suite: u8) -> bool { suite == SUITE_HYBRID_X25519_MLKEM1024_AESGCM }

#[inline]
fn kem_ct_size_for(suite: u8) -> usize {
    if is_hybrid(suite) { HYBRID_CT_BYTES } else { MLKEM1024_CT_BYTES }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum Error {
    UnknownVariant(u8),
    UnknownSuite(u8),
    InvalidLength(&'static str),
    /// Single class for every authentication-class failure.
    DecryptFailed,
    BadKey(&'static str),
    Internal(&'static str),
    /// The caller-supplied [`Decapsulator`] failed (TSEAL-00059): it returned
    /// an error or a shared secret that is not 32 bytes. A custody failure
    /// (KMS/HSM unreachable, access denied, PQ-TLS channel refused), distinct
    /// from `DecryptFailed` and `BadKey`; may be retried. Carries the
    /// custodian's error.
    CustodyFailed(Box<dyn std::error::Error + Send + Sync>),
    /// The sender clock reading is outside `[0, 2^48 - 1]` (e.g. a pre-1970
    /// clock), or the sender counter is exhausted at the maximum timestamp
    /// `2^48 - 1` (TESS-00054, TSEAL-00087; Python `ClockRangeError`).
    /// Returned by [`SenderContext::encrypt`] (and [`encrypt`] with
    /// `ts_ms = None`) before any KEM or AEAD work, with sender state
    /// unchanged. Never produced by the decrypt path.
    ClockRange { now_ms: i64 },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnknownVariant(v) => write!(f, "ostrakon_seal: unknown variant byte 0x{:02x}", v),
            Error::UnknownSuite(v)   => write!(f, "ostrakon_seal: unknown suite byte 0x{:02x}", v),
            Error::InvalidLength(s)  => write!(f, "ostrakon_seal: invalid length: {}", s),
            Error::DecryptFailed     => write!(f, "ostrakon_seal: envelope failed authentication"),
            Error::BadKey(s)         => write!(f, "ostrakon_seal: bad key: {}", s),
            Error::Internal(s)       => write!(f, "ostrakon_seal: internal: {}", s),
            Error::CustodyFailed(e)  => write!(f, "ostrakon_seal: decapsulator custody failure: {}", e),
            Error::ClockRange { now_ms } => write!(
                f, "ostrakon_seal: clock reading {} ms outside [0, {}] or counter exhausted at the maximum timestamp",
                now_ms, MAX_TIMESTAMP_MS),
        }
    }
}

impl std::error::Error for Error {}

fn check_suite(suite: u8) -> Result<(), Error> {
    if suite == SUITE_MLKEM1024_AESGCM
        || suite == SUITE_MLKEM1024_CHACHA
        || suite == SUITE_HYBRID_X25519_MLKEM1024_AESGCM
    {
        Ok(())
    } else {
        Err(Error::UnknownSuite(suite))
    }
}

#[inline]
fn aead_is_aesgcm(suite: u8) -> bool {
    suite == SUITE_MLKEM1024_AESGCM || suite == SUITE_HYBRID_X25519_MLKEM1024_AESGCM
}

// ---------------------------------------------------------------------------
// Clock (test override)
// ---------------------------------------------------------------------------

// The override exists only in this crate's unit tests or with the
// `test-hooks` Cargo feature (TESS-00062); a default build reads the wall
// clock and nothing else.
#[cfg(any(test, feature = "test-hooks"))]
static CLOCK_OVERRIDE: Mutex<Option<i64>> = Mutex::new(None);

/// Pin the envelope timestamp source (`None` restores the wall clock).
///
/// Test hook, not part of the production API: compiled only with the
/// `test-hooks` Cargo feature (TESS-00062). Never enable it in production.
#[cfg(any(test, feature = "test-hooks"))]
pub fn set_now_ms_for_testing(value: Option<u64>) {
    *CLOCK_OVERRIDE.lock().unwrap() = value.map(|v| i64::try_from(v).unwrap_or(i64::MAX));
}

/// Pin the clock to a signed reading (negative = before 1970), for the
/// clock-range tests (TSEAL-00087). Same `test-hooks` gate as
/// [`set_now_ms_for_testing`]; never enable it in production.
#[cfg(any(test, feature = "test-hooks"))]
pub fn set_signed_now_ms_for_testing(value: Option<i64>) {
    *CLOCK_OVERRIDE.lock().unwrap() = value;
}

/// Clock reading in signed milliseconds since the Unix epoch. A pre-1970
/// clock is negative (it used to map to 0), so it is refused as
/// [`Error::ClockRange`] instead of silently issuing TS = 0 (TSEAL-00087).
fn now_ms() -> i64 {
    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(v) = *CLOCK_OVERRIDE.lock().unwrap() {
        return v;
    }
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(e) => {
            // Before the epoch: floor to whole negative milliseconds.
            let behind = e.duration();
            let ms = i64::try_from(behind.as_millis()).unwrap_or(i64::MAX);
            if behind.subsec_nanos() % 1_000_000 != 0 { -ms - 1 } else { -ms }
        }
    }
}

/// One clock read, checked against the 48-bit timestamp range.
fn clock_reading() -> Result<u64, Error> {
    let now = now_ms();
    if now < 0 || now as u64 > MAX_TIMESTAMP_MS {
        return Err(Error::ClockRange { now_ms: now });
    }
    Ok(now as u64)
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// A recipient public key. Its suite is fixed at construction and read with
/// [`PublicKey::suite`] (TSEAL-00092, review finding RS-6: a public mutable
/// field let a hybrid key be retagged `0x01`, after which [`key_id`] hashed
/// a suite/key pair no other port can produce).
pub struct PublicKey {
    inner: EncapsulationKey1024,
    /// X25519 public key, present iff `suite == SUITE_HYBRID_*`.
    x_pub: Option<[u8; X25519_PK_BYTES]>,
    suite: u8,
}

/// A recipient private key. Its secret parts are wiped when it is dropped
/// (TSEAL-00085): the seed and the X25519 scalar here, the ML-KEM-1024
/// decapsulation key by `ml-kem`'s `zeroize` feature. Its suite is fixed at
/// construction and read with [`PrivateKey::suite`] (TSEAL-00092).
pub struct PrivateKey {
    inner: DecapsulationKey1024,
    seed: Zeroizing<Vec<u8>>,
    /// X25519 scalar, present iff `suite == SUITE_HYBRID_*`.
    x_priv: Option<Zeroizing<[u8; X25519_SK_BYTES]>>,
    suite: u8,
}

/// A fixed, public X25519 scalar used only to test a recipient key for low
/// order at import. A clamped scalar is a multiple of the cofactor 8 below
/// the prime subgroup order, so the product is the all-zero point exactly
/// when the peer point has low order: the condition [`encrypt`] refuses
/// with a random ephemeral.
const X25519_PROBE_SCALAR: [u8; X25519_SK_BYTES] = [0x40; X25519_SK_BYTES];

/// `BadKey` for an X25519 public key that is a low-order point.
fn check_x25519_recipient(x_pub: &[u8; X25519_PK_BYTES]) -> Result<(), Error> {
    let probe = x25519_dalek::StaticSecret::from(X25519_PROBE_SCALAR);
    let ss = probe.diffie_hellman(&x25519_dalek::PublicKey::from(*x_pub));
    if !ss.was_contributory() {
        return Err(Error::BadKey("x25519 recipient is a low-order point"));
    }
    Ok(())
}

impl PublicKey {
    /// The suite the key was built for.
    pub fn suite(&self) -> u8 { self.suite }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.inner.to_bytes().to_vec();
        if let Some(xp) = self.x_pub { out.extend_from_slice(&xp); }
        out
    }
    /// Import a recipient public key. Import is where the key is judged
    /// (TSEAL-00092, whitepaper §9 "Malformed recipient public keys"; review
    /// finding RS-8): a wrong length, an ML-KEM-1024 encoding that fails the
    /// FIPS 203 modulus check, or (suite 0x06) a low-order X25519 half is
    /// `BadKey` here. [`encrypt`] checks the X25519 half again.
    pub fn from_bytes(bytes: &[u8], suite: u8) -> Result<Self, Error> {
        check_suite(suite)?;
        if is_hybrid(suite) {
            if bytes.len() != HYBRID_PK_BYTES {
                return Err(Error::BadKey("hybrid ek must be 1600 bytes"));
            }
            let arr = Array::<u8, _>::try_from(&bytes[..MLKEM1024_PK_BYTES])
                .map_err(|_| Error::BadKey("ek size"))?;
            let inner = EncapsulationKey1024::new(&arr)
                .map_err(|_| Error::BadKey("ek rebuild"))?;
            let mut xp = [0u8; X25519_PK_BYTES];
            xp.copy_from_slice(&bytes[MLKEM1024_PK_BYTES..]);
            check_x25519_recipient(&xp)?;
            Ok(Self { inner, x_pub: Some(xp), suite })
        } else {
            if bytes.len() != MLKEM1024_PK_BYTES {
                return Err(Error::BadKey("ek must be 1568 bytes"));
            }
            let arr = Array::<u8, _>::try_from(bytes)
                .map_err(|_| Error::BadKey("ek size"))?;
            let inner = EncapsulationKey1024::new(&arr)
                .map_err(|_| Error::BadKey("ek rebuild"))?;
            Ok(Self { inner, x_pub: None, suite })
        }
    }
}

impl PrivateKey {
    /// The suite the key was built for.
    pub fn suite(&self) -> u8 { self.suite }
    /// Returns the seed bytes (64 for non-hybrid, 96 for hybrid).
    pub fn seed(&self) -> &[u8] { &self.seed }
}

/// Generate a fresh keypair via OS CSPRNG.
pub fn generate_keypair(suite: u8) -> Result<(PrivateKey, PublicKey), Error> {
    check_suite(suite)?;
    let seed_len = if is_hybrid(suite) { HYBRID_SEED_BYTES } else { MLKEM1024_SEED_BYTES };
    let mut seed = Zeroizing::new(vec![0u8; seed_len]);
    fill_random(&mut seed)?;
    generate_keypair_from_seed(&seed, suite)
}

fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    // Per umbrella security invariant #1: OS CSPRNG only, no userspace PRNG.
    // `getrandom::fill` routes to getentropy / getrandom(2) / BCryptGenRandom
    // per platform (TSEAL-00041) — no direct /dev/urandom device reads, and
    // failure surfaces an error instead of producing output.
    getrandom::fill(buf).map_err(|_| Error::Internal("CSPRNG"))
}

/// Deterministic keypair from a seed.
///
/// Non-hybrid suites: 64-byte FIPS 203 seed (d || z).
/// Hybrid suite 0x06: 96-byte seed (64-byte ML-KEM seed || 32-byte X25519 scalar).
pub fn generate_keypair_from_seed(seed: &[u8], suite: u8) -> Result<(PrivateKey, PublicKey), Error> {
    check_suite(suite)?;
    if is_hybrid(suite) {
        if seed.len() != HYBRID_SEED_BYTES {
            return Err(Error::BadKey("hybrid seed must be 96 bytes (64 ML-KEM || 32 X25519)"));
        }
        let mlkem_seed = &seed[..MLKEM1024_SEED_BYTES];
        let x_scalar: Zeroizing<[u8; X25519_SK_BYTES]> = Zeroizing::new(
            seed[MLKEM1024_SEED_BYTES..].try_into()
                .map_err(|_| Error::BadKey("x25519 scalar size"))?);
        let mut seed_arr = Array::<u8, _>::try_from(mlkem_seed)
            .map_err(|_| Error::BadKey("ml-kem seed size"))?;
        let (dk, ek) = MlKem1024::from_seed(&seed_arr);
        seed_arr.zeroize();
        // X25519 derives the public key from the scalar (with RFC 7748 clamping
        // applied by x25519_dalek internally on use). StaticSecret wipes
        // itself on drop (`zeroize` feature).
        let x_priv = x25519_dalek::StaticSecret::from(*x_scalar);
        let x_pub_pt = x25519_dalek::PublicKey::from(&x_priv);
        let x_pub_bytes = x_pub_pt.to_bytes();
        Ok((
            PrivateKey { inner: dk, seed: Zeroizing::new(seed.to_vec()), x_priv: Some(x_scalar), suite },
            PublicKey  { inner: ek, x_pub: Some(x_pub_bytes), suite },
        ))
    } else {
        if seed.len() != MLKEM1024_SEED_BYTES {
            return Err(Error::BadKey("seed must be 64 bytes"));
        }
        let mut seed_arr = Array::<u8, _>::try_from(seed)
            .map_err(|_| Error::BadKey("seed size"))?;
        let (dk, ek) = MlKem1024::from_seed(&seed_arr);
        seed_arr.zeroize();
        Ok((
            PrivateKey { inner: dk, seed: Zeroizing::new(seed.to_vec()), x_priv: None, suite },
            PublicKey  { inner: ek, x_pub: None, suite },
        ))
    }
}

// ---------------------------------------------------------------------------
// Hybrid KEM helpers (suite 0x06)
// ---------------------------------------------------------------------------

fn hybrid_combine(ss_mlkem: &[u8], x_ss: &[u8], ml_kem_ct: &[u8], x_eph_pk: &[u8]) -> Zeroizing<Vec<u8>> {
    // The combiner input holds both shared secrets: wiped on drop.
    let mut msg = Zeroizing::new(Vec::with_capacity(
        HYBRID_COMBINER_LABEL.len() + ss_mlkem.len() + x_ss.len()
            + ml_kem_ct.len() + x_eph_pk.len()
    ));
    msg.extend_from_slice(HYBRID_COMBINER_LABEL);
    msg.extend_from_slice(ss_mlkem);
    msg.extend_from_slice(x_ss);
    msg.extend_from_slice(ml_kem_ct);
    msg.extend_from_slice(x_eph_pk);
    Zeroizing::new(shake256(&msg, 32))
}

/// The KEM randomness of one envelope: the ML-KEM-1024 encapsulation
/// randomness `m` (FIPS 203 ML-KEM.Encaps_internal) and the X25519 ephemeral
/// scalar of suite 0x06. Production code only builds it with
/// [`EncapsRandomness::from_os`]. The type and [`encrypt_with`] are private on
/// purpose (TSEAL-00063): the only other source is the `#[cfg(test)]` module
/// that replays the byte-exact KATs in
/// `../conformance/vectors/unit/encrypt_kat.json`. With fixed KEM randomness,
/// timestamp and counter, two plaintexts would share key and nonce, so no
/// public symbol may accept it.
struct EncapsRandomness {
    m: [u8; 32],
    x25519_eph: [u8; X25519_SK_BYTES],
}

impl EncapsRandomness {
    /// Fresh randomness from the OS CSPRNG (umbrella security invariant #1).
    fn from_os(suite: u8) -> Result<Self, Error> {
        let mut r = Self { m: [0u8; 32], x25519_eph: [0u8; X25519_SK_BYTES] };
        fill_random(&mut r.m)?;
        if is_hybrid(suite) {
            fill_random(&mut r.x25519_eph)?;
        }
        Ok(r)
    }
}

impl Drop for EncapsRandomness {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.m.zeroize();
        self.x25519_eph.zeroize();
    }
}

/// Suite-aware KEM Encaps. Returns `(ss_session_32, kem_ct)`. For hybrid,
/// `kem_ct = ml_kem_ct || x25519_ephemeral_pk` (1600 bytes).
fn suite_encaps(suite: u8, recipient_pub: &PublicKey, rnd: &EncapsRandomness) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), Error> {
    // ML-KEM Encaps with the envelope's 32 bytes of encapsulation randomness.
    let mut m_arr = Array::<u8, _>::try_from(&rnd.m[..])
        .map_err(|_| Error::Internal("encaps randomness size"))?;
    let (ct, mut ss) = recipient_pub.inner.encapsulate_deterministic(&m_arr);
    m_arr.zeroize();
    let ml_kem_ct: Vec<u8> = ct.to_vec();
    let ss_mlkem: Zeroizing<Vec<u8>> = Zeroizing::new(ss.to_vec());
    ss.zeroize();
    if ml_kem_ct.len() != MLKEM1024_CT_BYTES || ss_mlkem.len() != MLKEM1024_SS_BYTES {
        return Err(Error::Internal("ML-KEM sizes"));
    }
    if !is_hybrid(suite) {
        return Ok((ss_mlkem, ml_kem_ct));
    }
    let x_recipient = recipient_pub.x_pub
        .ok_or(Error::BadKey("hybrid pub missing X25519 half"))?;
    // Fresh ephemeral X25519 keypair (OS CSPRNG via EncapsRandomness::from_os).
    let eph_priv = x25519_dalek::StaticSecret::from(rnd.x25519_eph);  // wiped on drop
    let eph_pub = x25519_dalek::PublicKey::from(&eph_priv);
    let eph_pub_bytes = eph_pub.to_bytes();
    let x_recipient_pt = x25519_dalek::PublicKey::from(x_recipient);
    let x_ss = eph_priv.diffie_hellman(&x_recipient_pt);
    // A low-order recipient point (all-zero, u=1, ...) yields an all-zero
    // shared secret whatever the ephemeral is: the X25519 half would
    // contribute nothing. BadKey, like an ML-KEM key failing the FIPS 203
    // input check (TSEAL-00063, matches the Python reference).
    if !x_ss.was_contributory() {
        return Err(Error::BadKey("x25519 recipient is a low-order point"));
    }
    let ss_session = hybrid_combine(&ss_mlkem, x_ss.as_bytes(), &ml_kem_ct, &eph_pub_bytes);

    let mut kem_ct = Vec::with_capacity(HYBRID_CT_BYTES);
    kem_ct.extend_from_slice(&ml_kem_ct);
    kem_ct.extend_from_slice(&eph_pub_bytes);
    Ok((ss_session, kem_ct))
}

/// Suite-aware KEM Decaps. Returns the 32-byte session shared secret.
fn suite_decaps(suite: u8, priv_key: &PrivateKey, kem_ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !is_hybrid(suite) {
        let ct_arr = Array::<u8, _>::try_from(kem_ct)
            .map_err(|_| Error::InvalidLength("kem_ct size"))?;
        let mut ss = priv_key.inner.decapsulate(&ct_arr);
        let out = Zeroizing::new(ss.to_vec());
        ss.zeroize();
        return Ok(out);
    }
    if kem_ct.len() != HYBRID_CT_BYTES {
        return Err(Error::InvalidLength("hybrid kem_ct must be 1600 bytes"));
    }
    let ml_kem_ct = &kem_ct[..MLKEM1024_CT_BYTES];
    let x_eph_pk_bytes: [u8; X25519_PK_BYTES] = kem_ct[MLKEM1024_CT_BYTES..]
        .try_into().map_err(|_| Error::InvalidLength("x eph pk size"))?;
    let ct_arr = Array::<u8, _>::try_from(ml_kem_ct)
        .map_err(|_| Error::InvalidLength("ml-kem ct size"))?;
    let mut ss_mlkem = priv_key.inner.decapsulate(&ct_arr);
    let x_scalar = priv_key.x_priv.as_ref()
        .ok_or(Error::BadKey("hybrid priv missing X25519 half"))?;
    let x_priv_pt = x25519_dalek::StaticSecret::from(**x_scalar);  // wiped on drop
    let x_eph_pub_pt = x25519_dalek::PublicKey::from(x_eph_pk_bytes);
    let x_ss = x_priv_pt.diffie_hellman(&x_eph_pub_pt);
    // A low-order ephemeral yields the all-zero X25519 secret whatever our
    // scalar is. Python (`cryptography`), Go (stdlib) and C (OpenSSL)
    // refuse that value, so the envelope is an authentication failure there
    // even when the sender built the combiner over the zero secret on
    // purpose; x25519-dalek computes it, so check it here (TSEAL-00080,
    // review finding RS-1). The branch depends only on the public ephemeral.
    // `open_envelope` folds this into the one verdict.
    if !x_ss.was_contributory() {
        ss_mlkem.zeroize();
        return Err(Error::DecryptFailed);
    }
    let out = hybrid_combine(&ss_mlkem, x_ss.as_bytes(), ml_kem_ct, &x_eph_pk_bytes);
    ss_mlkem.zeroize();
    Ok(out)
}

// ---------------------------------------------------------------------------
// Header pack/unpack
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct DecodedHeader {
    pub timestamp_ms: u64,
    pub variant: u8,
    pub suite: u8,
    pub counter: u16,
    pub kem_ct_len: u16,
    pub ad_len: u32,
}

fn pack_header(out: &mut [u8; HEADER_BYTES], ts_ms: u64, variant: u8, suite: u8,
               counter: u16, kem_ct_len: u16, ad_len: u32) {
    out[0] = (ts_ms >> 40) as u8; out[1] = (ts_ms >> 32) as u8;
    out[2] = (ts_ms >> 24) as u8; out[3] = (ts_ms >> 16) as u8;
    out[4] = (ts_ms >> 8) as u8;  out[5] = ts_ms as u8;
    out[6] = variant; out[7] = suite;
    out[8] = (counter >> 8) as u8; out[9] = counter as u8;
    out[10] = (kem_ct_len >> 8) as u8; out[11] = kem_ct_len as u8;
    out[12] = (ad_len >> 24) as u8; out[13] = (ad_len >> 16) as u8;
    out[14] = (ad_len >> 8) as u8;  out[15] = ad_len as u8;
}

fn unpack_header(input: &[u8]) -> DecodedHeader {
    DecodedHeader {
        timestamp_ms: ((input[0] as u64) << 40) | ((input[1] as u64) << 32)
            | ((input[2] as u64) << 24) | ((input[3] as u64) << 16)
            | ((input[4] as u64) << 8) | input[5] as u64,
        variant: input[6],
        suite:   input[7],
        counter: ((input[8] as u16) << 8) | input[9] as u16,
        kem_ct_len: ((input[10] as u16) << 8) | input[11] as u16,
        ad_len: ((input[12] as u32) << 24) | ((input[13] as u32) << 16)
            | ((input[14] as u32) << 8) | input[15] as u32,
    }
}

pub fn peek_header(env: &[u8]) -> Result<DecodedHeader, Error> {
    if env.len() < HEADER_BYTES {
        return Err(Error::InvalidLength("envelope shorter than header"));
    }
    let h = unpack_header(&env[..HEADER_BYTES]);
    if h.variant != VARIANT_OSTRAKON_SEAL { return Err(Error::UnknownVariant(h.variant)); }
    check_suite(h.suite)?;
    // Pin KEM_CT_LEN to the suite-required KEM-ciphertext size (1568 for the pure
    // ML-KEM-1024 suites 0x01/0x02; 1600 for hybrid 0x06). Accepting any other
    // value would let a fixed-size KEM read run past the envelope buffer in
    // length-unsafe ports (CWE-125, TSEAL-00049). Subsumes the old > MAX bound.
    if (h.kem_ct_len as usize) != kem_ct_size_for(h.suite) { return Err(Error::InvalidLength("kem_ct_len")); }
    if h.ad_len as usize > MAX_AD_LEN { return Err(Error::InvalidLength("ad_len")); }
    Ok(h)
}

/// Returns a copy of the cleartext-on-wire associated-data bytes WITHOUT
/// decrypting — the routing-before-decrypt companion to [`peek_header`]
/// (TSEAL-00047). The canonical use case is the OstrakonID-as-AD pattern:
/// route an envelope by the 41-byte OstrakonID it is bound to, then decrypt.
///
/// WARNING: the returned bytes are UNAUTHENTICATED until [`decrypt`]
/// succeeds — every byte is attacker-controlled. Use them only for
/// routing/lookup; never act on them as trusted data.
///
/// Rejects exactly what [`peek_header`] rejects (unknown variant/suite, bad
/// declared lengths) plus [`Error::InvalidLength`] when the declared AD
/// region extends past the envelope (truncated input).
pub fn peek_ad(env: &[u8]) -> Result<Vec<u8>, Error> {
    let h = peek_header(env)?;
    let start = HEADER_BYTES + h.kem_ct_len as usize;
    let end = start + h.ad_len as usize;
    if env.len() < end {
        return Err(Error::InvalidLength("ad region extends past envelope end"));
    }
    Ok(env[start..end].to_vec())
}

pub fn validate(env: &[u8]) -> bool {
    let h = match peek_header(env) { Ok(h) => h, Err(_) => return false };
    let need = HEADER_BYTES + h.kem_ct_len as usize + h.ad_len as usize
        + AEAD_NONCE_BYTES + AEAD_TAG_BYTES + COMMIT_BYTES;
    env.len() >= need
}

pub fn validate_min_timestamp(env: &[u8], min_ms: u64) -> bool {
    let h = match peek_header(env) { Ok(h) => h, Err(_) => return false };
    h.timestamp_ms >= min_ms
}

pub fn envelope_size(pt_len: usize, ad_len: usize) -> usize {
    envelope_size_for_suite(SUITE_MLKEM1024_AESGCM, pt_len, ad_len)
}

pub fn envelope_size_for_suite(suite: u8, pt_len: usize, ad_len: usize) -> usize {
    HEADER_BYTES + kem_ct_size_for(suite) + ad_len + AEAD_NONCE_BYTES
        + pt_len + AEAD_TAG_BYTES + COMMIT_BYTES
}

// ---------------------------------------------------------------------------
// SHAKE-256, HKDF-SHA3-256, HMAC-SHA3-256
// ---------------------------------------------------------------------------

fn shake256(input: &[u8], len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    DigestUpdate::update(&mut h, input);
    let mut reader = h.finalize_xof();
    let mut out = vec![0u8; len];
    reader.read(&mut out);
    out
}

fn hmac_sha3_256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha3_256 as MacKeyInit>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    Mac::update(&mut mac, msg);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let salt = if salt.is_empty() { &[0u8; 32][..] } else { salt };
    hmac_sha3_256(salt, ikm)
}

fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, Error> {
    let hk = Hkdf::<Sha3_256>::from_prk(prk).map_err(|_| Error::Internal("HKDF prk"))?;
    let mut out = vec![0u8; length];
    hk.expand(info, &mut out).map_err(|_| Error::Internal("HKDF expand"))?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Session keys
// ---------------------------------------------------------------------------

struct SessionKeys { k_aead: Vec<u8>, nonce: Vec<u8>, k_commit: Vec<u8> }

/// The session keys are wiped when they go out of scope (TSEAL-00085).
impl Drop for SessionKeys {
    fn drop(&mut self) {
        self.k_aead.zeroize();
        self.nonce.zeroize();
        self.k_commit.zeroize();
    }
}

fn derive_session_keys(header_bytes: &[u8], ss_mlkem: &[u8]) -> Result<SessionKeys, Error> {
    let mut salt_in = Vec::with_capacity(SALT_LABEL.len() + header_bytes.len());
    salt_in.extend_from_slice(SALT_LABEL);
    salt_in.extend_from_slice(header_bytes);
    let salt = shake256(&salt_in, 32);
    let prk = Zeroizing::new(hkdf_extract(&salt, ss_mlkem));
    Ok(SessionKeys {
        k_aead:   hkdf_expand(prk.as_slice(), INFO_AEAD_KEY, 32)?,
        nonce:    hkdf_expand(prk.as_slice(), INFO_AEAD_NONCE, AEAD_NONCE_BYTES)?,
        k_commit: hkdf_expand(prk.as_slice(), INFO_COMMIT_KEY, 32)?,
    })
}

// ---------------------------------------------------------------------------
// AEAD dispatch
// ---------------------------------------------------------------------------

fn aead_encrypt(suite: u8, key: &[u8], nonce: &[u8], pt: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let payload = Payload { msg: pt, aad };
    if aead_is_aesgcm(suite) {
        let k = AesKey::<Aes256Gcm>::try_from(key).map_err(|_| Error::Internal("AES-GCM key"))?;
        let n = AeadNonce::<Aes256Gcm>::try_from(nonce).map_err(|_| Error::Internal("AES-GCM encrypt"))?;
        Aes256Gcm::new(&k).encrypt(&n, payload)
            .map_err(|_| Error::Internal("AES-GCM encrypt"))
    } else if suite == SUITE_MLKEM1024_CHACHA {
        let n = AeadNonce::<ChaCha20Poly1305>::try_from(nonce).map_err(|_| Error::Internal("ChaCha encrypt"))?;
        ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| Error::Internal("ChaCha key"))?
            .encrypt(&n, payload)
            .map_err(|_| Error::Internal("ChaCha encrypt"))
    } else {
        Err(Error::UnknownSuite(suite))
    }
}

fn aead_decrypt(suite: u8, key: &[u8], nonce: &[u8], ct_with_tag: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let payload = Payload { msg: ct_with_tag, aad };
    if aead_is_aesgcm(suite) {
        let k = AesKey::<Aes256Gcm>::try_from(key).map_err(|_| Error::Internal("AES-GCM key"))?;
        let n = AeadNonce::<Aes256Gcm>::try_from(nonce).map_err(|_| Error::DecryptFailed)?;
        Aes256Gcm::new(&k).decrypt(&n, payload)
            .map_err(|_| Error::DecryptFailed)
    } else if suite == SUITE_MLKEM1024_CHACHA {
        let n = AeadNonce::<ChaCha20Poly1305>::try_from(nonce).map_err(|_| Error::DecryptFailed)?;
        ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| Error::Internal("ChaCha key"))?
            .decrypt(&n, payload)
            .map_err(|_| Error::DecryptFailed)
    } else {
        Err(Error::UnknownSuite(suite))
    }
}

// ---------------------------------------------------------------------------
// UtC commit
// ---------------------------------------------------------------------------

fn utc_commit(k_commit: &[u8], header: &[u8], kem_ct: &[u8], ad: &[u8], aead_ct: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha3_256 as MacKeyInit>::new_from_slice(k_commit).expect("HMAC key");
    Mac::update(&mut mac, header);
    Mac::update(&mut mac, kem_ct);
    Mac::update(&mut mac, ad);
    Mac::update(&mut mac, aead_ct);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

// ---------------------------------------------------------------------------
// Constant-time compare
// ---------------------------------------------------------------------------

/// Constant-time equality from `subtle`, whose optimisation barrier keeps
/// the compiler from turning the comparison into an early exit
/// (TSEAL-00085, review finding RS-3). Unequal lengths return `false` at
/// once: every caller compares buffers whose lengths are public (fixed
/// sizes, or the on-wire `AD_LEN` against the caller's expected AD).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

// ---------------------------------------------------------------------------
// Encrypt
// ---------------------------------------------------------------------------

/// Encrypt with an explicit `(timestamp, counter)`: `ts_ms = Some(t)` writes
/// `t` (0 included; above `2^48 - 1` is `InvalidLength`), `None` reads the
/// wall clock (`ClockRange` when it is outside the 48-bit range). `counter`
/// is written as given. Callers that do not manage the pair themselves
/// should use [`encrypt_default`] or a [`SenderContext`], which never repeat
/// it (TSEAL-00092, packaging-api-8).
pub fn encrypt(pt: &[u8], recipient_pub: &PublicKey, suite: u8, ad: &[u8],
               ts_ms: Option<u64>, counter: u16) -> Result<Vec<u8>, Error> {
    check_suite(suite)?;
    let rnd = EncapsRandomness::from_os(suite)?;
    encrypt_with(pt, recipient_pub, suite, ad, ts_ms, counter, &rnd)
}

/// State of the process-wide sender behind [`encrypt_default`].
static DEFAULT_SENDER: Mutex<(u64, u16)> = Mutex::new((0, 0));

/// Encrypt with `(timestamp, counter)` drawn from one process-wide sender
/// context: the default path of the Python reference's `encrypt()`
/// (TSEAL-00092, packaging-api-8). A clock outside the 48-bit range is
/// [`Error::ClockRange`], before any KEM or AEAD work.
pub fn encrypt_default(pt: &[u8], recipient_pub: &PublicKey, suite: u8, ad: &[u8]) -> Result<Vec<u8>, Error> {
    check_encrypt_inputs(pt, recipient_pub, suite, ad)?;
    let (ts, ctr) = {
        let mut st = DEFAULT_SENDER.lock().unwrap_or_else(|e| e.into_inner());
        let next = sender_step(*st, now_ms())?;
        *st = next;
        next
    };
    encrypt(pt, recipient_pub, suite, ad, Some(ts), ctr)
}

/// The structural encrypt checks in the order of whitepaper §9: suite
/// (`UnknownSuite`), recipient key suite (`BadKey`), AD and plaintext
/// lengths (`InvalidLength`).
fn check_encrypt_inputs(pt: &[u8], recipient_pub: &PublicKey, suite: u8, ad: &[u8]) -> Result<(), Error> {
    check_suite(suite)?;
    if recipient_pub.suite != suite {
        return Err(Error::BadKey("recipient key suite mismatch"));
    }
    if ad.len() > MAX_AD_LEN { return Err(Error::InvalidLength("ad too large")); }
    if pt.len() as u64 > MAX_PLAINTEXT { return Err(Error::InvalidLength("pt too large")); }
    Ok(())
}

/// [`encrypt`] with the KEM randomness made explicit. Private: see
/// [`EncapsRandomness`].
fn encrypt_with(pt: &[u8], recipient_pub: &PublicKey, suite: u8, ad: &[u8],
                ts_ms: Option<u64>, counter: u16, rnd: &EncapsRandomness) -> Result<Vec<u8>, Error> {
    check_encrypt_inputs(pt, recipient_pub, suite, ad)?;
    let ts_ms = match ts_ms { Some(t) => t, None => clock_reading()? };
    if ts_ms >= (1u64 << 48) { return Err(Error::InvalidLength("ts overflow")); }

    let (ss_session, kem_ct) = suite_encaps(suite, recipient_pub, rnd)?;

    let mut header = [0u8; HEADER_BYTES];
    pack_header(&mut header, ts_ms, VARIANT_OSTRAKON_SEAL, suite, counter,
                kem_ct.len() as u16, ad.len() as u32);

    let sk = derive_session_keys(&header, &ss_session)?;

    let mut aad = Vec::with_capacity(HEADER_BYTES + MLKEM1024_CT_BYTES + ad.len());
    aad.extend_from_slice(&header);
    aad.extend_from_slice(&kem_ct);
    aad.extend_from_slice(ad);

    let aead_blob = aead_encrypt(suite, &sk.k_aead, &sk.nonce, pt, &aad)?;
    if aead_blob.len() != pt.len() + AEAD_TAG_BYTES {
        return Err(Error::Internal("AEAD output length"));
    }
    let aead_ct = &aead_blob[..pt.len()];
    let aead_tag = &aead_blob[pt.len()..];

    let commit = utc_commit(&sk.k_commit, &header, &kem_ct, ad, aead_ct);

    let mut out = Vec::with_capacity(envelope_size_for_suite(suite, pt.len(), ad.len()));
    out.extend_from_slice(&header);
    out.extend_from_slice(&kem_ct);
    out.extend_from_slice(ad);
    out.extend_from_slice(&sk.nonce);
    out.extend_from_slice(aead_ct);
    out.extend_from_slice(aead_tag);
    out.extend_from_slice(&commit);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Decrypt
// ---------------------------------------------------------------------------

pub fn decrypt(env: &[u8], priv_key: &PrivateKey, expected_ad: &[u8]) -> Result<Vec<u8>, Error> {
    let h = peek_header(env)?;
    // Whitepaper §9 order: the private-key suite check (step 5) comes before
    // the envelope-length check (step 6, in `open_envelope`), as in Python,
    // Go and C (TSEAL-00092, seal-interop-matrix-11: Rust used to check the
    // length first and answer `InvalidLength` for a truncated envelope
    // opened with the wrong key; frozen record
    // `double_fault_truncated_key_suite_mismatch` in invalid.json).
    if priv_key.suite != h.suite {
        return Err(Error::BadKey("private key suite mismatch"));
    }
    // A key that does not fit its own suite is `BadKey` before any KEM work
    // (TSEAL-00092). Unreachable through the constructors.
    if is_hybrid(h.suite) && priv_key.x_priv.is_none() {
        return Err(Error::BadKey("hybrid private key is missing its X25519 half"));
    }

    // Suite-aware KEM Decaps. For non-hybrid suites the FO transform implicit-
    // rejects bad ML-KEM ct by producing a pseudorandom ss; the AEAD verify
    // catches it. For hybrid 0x06, ml-kem half goes through the same FO path;
    // a low-order X25519 ephemeral (all-zero secret) is an authentication
    // failure, as in Python, Go and C (`suite_decaps`, TSEAL-00080).
    open_envelope(env, &h, |kem_ct| match suite_decaps(h.suite, priv_key, kem_ct) {
        Err(Error::InvalidLength(_)) => Err(Error::DecryptFailed),
        r => r,
    }, expected_ad)
}

/// Decode-side plaintext cap (TSEAL-00092, review finding RS-7, whitepaper §9
/// step 6): an AEAD ciphertext longer than [`MAX_PLAINTEXT`] cannot come from
/// a conforming [`encrypt`]. Structural, before decapsulation; the C
/// reference refuses it too (TSEAL-00051).
fn check_aead_ct_len(n: u64) -> Result<(), Error> {
    if n > MAX_PLAINTEXT {
        return Err(Error::InvalidLength("AEAD ciphertext exceeds the 4 GiB plaintext cap"));
    }
    Ok(())
}

/// Shared body of [`decrypt`] and [`decrypt_with`], after header parsing and
/// the suite/key check. `decaps` returns the 32-byte session secret or an
/// error that is returned unchanged.
fn open_envelope<F>(env: &[u8], h: &DecodedHeader, decaps: F, expected_ad: &[u8]) -> Result<Vec<u8>, Error>
where
    F: FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>, Error>,
{
    let need = HEADER_BYTES + h.kem_ct_len as usize + h.ad_len as usize
        + AEAD_NONCE_BYTES + AEAD_TAG_BYTES + COMMIT_BYTES;
    if env.len() < need { return Err(Error::InvalidLength("truncated")); }
    let aead_ct_len = env.len() - need;
    check_aead_ct_len(aead_ct_len as u64)?;

    let header_bytes = &env[..HEADER_BYTES];
    let mut p = HEADER_BYTES;
    let kem_ct = &env[p..p + h.kem_ct_len as usize]; p += h.kem_ct_len as usize;
    let ad = &env[p..p + h.ad_len as usize]; p += h.ad_len as usize;
    let nonce_wire = &env[p..p + AEAD_NONCE_BYTES]; p += AEAD_NONCE_BYTES;
    let aead_ct = &env[p..p + aead_ct_len]; p += aead_ct_len;
    let aead_tag = &env[p..p + AEAD_TAG_BYTES]; p += AEAD_TAG_BYTES;
    let commit_wire = &env[p..p + COMMIT_BYTES];

    // An authentication-class failure in the KEM step (`DecryptFailed`: a
    // low-order X25519 ephemeral, or a hybrid KEM_CT split that does not fit)
    // does not return early: every check below still runs on a zero secret
    // and the failure feeds the one verdict (whitepaper §9). Any other error
    // (custody failure, `BadKey`) is returned unchanged.
    let (ss_session, ss_ok) = match decaps(kem_ct) {
        Ok(ss) => (ss, true),
        Err(Error::DecryptFailed) => (Zeroizing::new(vec![0u8; MLKEM1024_SS_BYTES]), false),
        Err(e) => return Err(e),
    };

    let sk = derive_session_keys(header_bytes, &ss_session)?;

    let nonce_match = ct_eq(nonce_wire, &sk.nonce);
    // The AD and its length are public (cleartext on the wire); `ct_eq`
    // returns false on a length mismatch.
    let ad_match = ct_eq(ad, expected_ad);

    let expected_commit = utc_commit(&sk.k_commit, header_bytes, kem_ct, ad, aead_ct);
    let commit_match = ct_eq(commit_wire, &expected_commit);

    let mut aad = Vec::with_capacity(HEADER_BYTES + h.kem_ct_len as usize + h.ad_len as usize);
    aad.extend_from_slice(header_bytes);
    aad.extend_from_slice(kem_ct);
    aad.extend_from_slice(ad);

    let mut ct_tag = Vec::with_capacity(aead_ct.len() + AEAD_TAG_BYTES);
    ct_tag.extend_from_slice(aead_ct);
    ct_tag.extend_from_slice(aead_tag);

    // TSEAL-00064 (whitepaper §9, "Constant-time discipline"): the pinned
    // `aes-gcm` / `chacha20poly1305` crates verify the AEAD tag before they
    // decrypt, so a bad AEAD tag skips the keystream pass (the 2026-12-04
    // audit measured a ~4.5 % instruction gap, ~7 % wall-clock, between
    // failing checks). That gap is
    // accepted, not restructured: which check fails is determined by the
    // bytes the sender chose, and the timing depends on no secret. The
    // commitment is computed and compared before the AEAD runs, and the
    // verdict below combines the checks with non-short-circuit `&`.
    let pt_result = aead_decrypt(h.suite, &sk.k_aead, nonce_wire, &ct_tag, &aad);
    let aead_ok = pt_result.is_ok();

    if ss_ok & nonce_match & ad_match & commit_match & aead_ok {
        return pt_result;
    }
    // A plaintext the AEAD released but the verdict refused never leaves this
    // function: wipe it (TSEAL-00085). There is no synthetic-key "timing
    // pad": it is non-normative since TSEAL-00064 and its output was never
    // used (TSEAL-00085, review finding RS-4).
    if let Ok(mut pt) = pt_result {
        pt.zeroize();
    }
    Err(Error::DecryptFailed)
}

/// A decapsulation oracle for [`decrypt_with`] (TSEAL-00059, whitepaper §11):
/// the one custody contract — KEM ciphertext in, 32-byte shared secret out.
/// Implement it over a KMS, an HSM or any ML-KEM-1024 key that runs FIPS 203
/// Decaps with implicit rejection. Closures
/// `Fn(&[u8]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>>` implement it.
pub trait Decapsulator {
    /// Decapsulate a 1568-byte ML-KEM-1024 ciphertext; return the 32-byte
    /// shared secret, or an error for a custody failure.
    fn decapsulate(&self, kem_ct: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>;
}

impl<F> Decapsulator for F
where
    F: Fn(&[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>,
{
    fn decapsulate(&self, kem_ct: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        self(kem_ct)
    }
}

/// Decrypt with a [`Decapsulator`] instead of a private key (TSEAL-00059).
///
/// `suite` is the suite of the custodian's key: 0x01 or 0x02. Hybrid 0x06
/// (whose X25519 half would also need custody) and an envelope whose header
/// suite differs return `BadKey`; an unallocated suite `UnknownSuite`.
/// Errors are exactly [`decrypt`]'s plus `CustodyFailed` when the
/// decapsulator fails or returns anything but 32 bytes. Structural checks run
/// first, so a malformed envelope never reaches the custodian.
pub fn decrypt_with<D: Decapsulator + ?Sized>(env: &[u8], dk: &D, suite: u8, expected_ad: &[u8]) -> Result<Vec<u8>, Error> {
    check_suite(suite)?;
    if is_hybrid(suite) {
        return Err(Error::BadKey("decrypt_with supports suites 0x01/0x02 only"));
    }
    let h = peek_header(env)?;
    if h.suite != suite {
        return Err(Error::BadKey("decapsulator suite mismatch"));
    }
    open_envelope(env, &h, |kem_ct| {
        let ss = Zeroizing::new(dk.decapsulate(kem_ct).map_err(Error::CustodyFailed)?);
        if ss.len() != MLKEM1024_SS_BYTES {
            return Err(Error::CustodyFailed(
                "decapsulator returned a shared secret that is not 32 bytes".into(),
            ));
        }
        Ok(ss)
    }, expected_ad)
}

// ---------------------------------------------------------------------------
// SenderContext
// ---------------------------------------------------------------------------

/// One sender-context step from state `(last_ts, counter)` and one clock
/// reading `now` (TESS-00054). Pure, so the unit tests drive it without the
/// global clock override.
fn sender_step((last_ts, counter): (u64, u16), now: i64) -> Result<(u64, u16), Error> {
    if now < 0 || now as u64 > MAX_TIMESTAMP_MS {
        return Err(Error::ClockRange { now_ms: now });
    }
    let now = now as u64;
    if now > last_ts {
        Ok((now, 0))
    } else if counter == u16::MAX {
        if last_ts >= MAX_TIMESTAMP_MS {
            return Err(Error::ClockRange { now_ms: now as i64 });
        }
        Ok((last_ts + 1, 0))
    } else {
        Ok((last_ts, counter + 1))
    }
}

/// `max(0, last_ts - now)`, saturating.
fn sender_lead(last_ts: u64, now: i64) -> u64 {
    let lead = i128::from(last_ts) - i128::from(now);
    u64::try_from(lead.max(0)).unwrap_or(u64::MAX)
}

pub struct SenderContext {
    pub suite: u8,
    state: Mutex<(u64, u16)>,
}

impl SenderContext {
    pub fn new(suite: u8) -> Result<Self, Error> {
        check_suite(suite)?;
        Ok(Self { suite, state: Mutex::new((0, 0)) })
    }
    /// Never blocks (TESS-00054, whitepaper sec03 "Sender timestamp and
    /// counter"): one clock read; a reading later than `last_ts` becomes the
    /// timestamp with counter 0; otherwise stay on `last_ts` and advance the
    /// counter (a backward clock step never moves TS back); on counter
    /// exhaustion borrow `last_ts + 1`, counter 0, without reading the clock
    /// again. A reading outside `[0, 2^48 - 1]`, or exhaustion at
    /// `2^48 - 1`, is [`Error::ClockRange`] with the state unchanged.
    fn next_ts_ctr(&self) -> Result<(u64, u16), Error> {
        let mut st = self.state.lock().unwrap();
        let next = sender_step(*st, now_ms())?;
        *st = next;
        Ok(next)
    }
    /// Milliseconds by which the last issued timestamp is ahead of the clock
    /// now: `max(0, last_ts - now)`. Non-zero after a backward clock step or
    /// sustained counter exhaustion; callers may alarm on it (TESS-00054).
    pub fn lead_ms(&self) -> u64 {
        let st = self.state.lock().unwrap();
        sender_lead(st.0, now_ms())
    }
    /// Encrypt with the next `(ts, counter)` pair. Returns
    /// [`Error::ClockRange`] before any KEM or AEAD work when the clock is
    /// outside the 48-bit range.
    pub fn encrypt(&self, pt: &[u8], pub_key: &PublicKey, ad: &[u8]) -> Result<Vec<u8>, Error> {
        let (ts, ctr) = self.next_ts_ctr()?;
        encrypt(pt, pub_key, self.suite, ad, Some(ts), ctr)
    }
}

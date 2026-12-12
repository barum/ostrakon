// SPDX-License-Identifier: Apache-2.0

//! OstrakonSeal v2 DRAFT — Rust port (TSEAL-00069, remediation task V2.5).
//!
//! **DRAFT. Do not seal data you need to keep with this module.** It
//! implements `../SPEC-v2.md` (draft-00 + the TSEAL-00065 clarifications).
//! Variant byte `0x06` is *draft* in `REGISTRY.md`; every OstrakonSeal v1
//! decoder (the rest of this crate included) rejects it, no frozen vector
//! pins it, and the wire format may change until the freeze gates of
//! remediation task V2.12 are met. Until then SPEC-v2.md outranks this file,
//! then the Python reference `../python/ostrakon_seal_v2.py`.
//!
//! **Shipped in the published crate, draft and unfrozen** (TSEAL-00118, owner
//! decision `docs/decisions/2026-12-12-seal-v2-in-releases.md`): this module
//! is not covered by the crate's semver; a patch or minor release may change
//! or remove it, and an envelope sealed with it may not open with a frozen v2
//! decoder.
//!
//! What this module implements (SPEC-v2.md section in brackets):
//!
//! * profile `0x01` (HPKE KEM `0x0042` ML-KEM-1024, KDF `0x0002`
//!   HKDF-SHA384, AEAD `0x0002` AES-256-GCM), the RFC 9180 key schedule
//!   written over the pinned `ml-kem`, `hkdf`, `sha2` and `aes-gcm` crates
//!   and checked against Wycheproof [3, 6.1];
//! * the fixed header, stanzas, per-envelope tags, the ANONYMOUS flag [4, 6];
//! * the 64-byte header MAC, compared in constant time before any payload
//!   byte [7];
//! * the payload as c2sp.org/chunked-encryption@v1 Cobblestone-256, streamed
//!   in constant memory and checked against Wycheproof [8];
//! * Padmé padding [9.2] and the ML-DSA-87 signer trailer (`ml-dsa`, exact
//!   pin) [9.3];
//! * sealing, opening (streaming, one-shot and the temporary-file API),
//!   re-wrapping and inspection [10, 11, 12]; key identifiers [5]; the error
//!   classes and their precedence [15];
//! * epoch recipient keys [13] (TSEAL-00082, the Rust half of remediation
//!   V2.8; `epoch.rs`): [`issue_epoch_key`] draws a fresh epoch seed from the
//!   OS CSPRNG and signs its bundle with a long-term ML-DSA-87 identity key;
//!   [`epoch_recipient`] verifies a bundle against pinned identity keys
//!   before anyone can seal to it; [`Identity::from_epoch_seed`] binds an
//!   epoch seed to its verified bundle so the opener's recipient kid is the
//!   bundle's IDENTITY_KID (issue I7).
//!
//! * profile `0x02` (HPKE KEM `0x0051` MLKEM1024-P384, TSEAL-00097): the
//!   P-384 half from the pinned RustCrypto `p384`, the SHA3-256 combiner and
//!   the SHAKE-256 seed expansion exactly as Go's `crypto/hpke` does them,
//!   checked against the draft-ietf-hpke-pq MLKEM1024-P384 test vector and
//!   against Go (seed import and both sealing directions,
//!   `tests/v2_go_p384.rs`); the 32-byte seed is the private-key interchange
//!   form [3.2]; the peer P-384 point of a stanza is validated before any KEM
//!   step (issue I2) [11];
//! * decapsulator identities [14] (TSEAL-00097, remediation V2.9):
//!   [`Identity::from_decapsulator`] takes a [`Decapsulator`] (the v1
//!   custody contract, unchanged) and, for profile `0x02`, a
//!   [`P384KeyExchange`]; at most one call of each per candidate stanza; a
//!   failing custodian is [`Error::CustodyFailed`].
//!
//! Random-access opening [11, "Random access"] (TSEAL-00099) lives in
//! `random_access.rs`: [`open_random_access`] runs opening steps 1-7,
//! verifies the final chunk and locates the message;
//! [`RandomAccessReader::read_at`] verifies only the chunks a range touches.
//! No signer is ever reported on this path.
//!
//! TSEAL-00102 (fixes from an internal AI adversarial review of the draft,
//! not the external review; SPEC-v2.md 24): the tagged-mode bound
//! [`MAX_TAGGED_CANDIDATES`], one meaning for `max_anonymous_stanzas` (0
//! refuses), recipient binding only for a verified trailer, a supplied
//! recipient kid only with exactly one identity, the end-of-input check
//! before the final chunk is released, an owner-only exclusive temporary
//! file in [`open_file`], declared-length checks and checked [`padme`],
//! epoch recipients that carry and re-check their validity window, the
//! previous-bundle SEQ rules ([`EpochPolicy::previous`]),
//! [`Identity::from_epoch_decapsulator`], and wiping of held-back plaintext
//! and HMAC/HKDF state.
//!
//! No `unsafe` (the crate forbids it). Randomness (file key, payload salt,
//! encapsulation randomness, stanza order, hedged-signature randomness) comes
//! only from the OS CSPRNG through `getrandom` (the `cfg(test)`-only
//! `derand` seam, compiled into this crate's unit-test binary and nothing
//! else, replaces it for the byte-exact signed-envelope KATs, TSEAL-00077).
//! Rust is not measured for
//! constant time (`../docs/side-channel-disclaimer.md`); the secret-derived
//! comparisons (header MAC, AD, payload commitment) are constant-time.

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{Aes256Gcm, Key as AesKey, aead::{Aead, KeyInit, Nonce as AeadNonce, Payload}};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::{MlDsa87, Signature, ExpandedSigningKey, SigningKey, VerifyingKey, B32, EncodedVerifyingKey};
use ml_kem::{MlKem1024, kem::{FromSeed, KeyExport}};
use ml_kem::array::Array;
use sha2::{Digest, Sha384, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub use crate::Decapsulator;

mod epoch;
mod hpke;
mod random_access;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wycheproof_tests;
#[cfg(test)]
mod signed_kat_tests;
#[cfg(test)]
mod random_access_tests;

pub use random_access::{MAX_RANDOM_ACCESS_READ, RandomAccessOptions, RandomAccessReader, open_random_access};
pub use epoch::{
    DEFAULT_EPOCH_MAX_LIFETIME, EPOCH_BUNDLE_VERSION, EPOCH_HEAD_LEN, EPOCH_OVERLAP, EPOCH_PERIOD,
    EpochBundle, EpochPolicy, epoch_recipient, issue_epoch_key, verify_epoch_bundle,
};

type EncapsulationKey1024 = ml_kem::kem::EncapsulationKey<MlKem1024>;
type DecapsulationKey1024 = ml_kem::kem::DecapsulationKey<MlKem1024>;
type HmacSha512 = Hmac<Sha512>;

// ---------------------------------------------------------------------------
// Constants (SPEC-v2.md sections 3, 4, 16, 17)
// ---------------------------------------------------------------------------

pub const VARIANT: u8 = 0x06;

/// HPKE KEM 0x0042 ML-KEM-1024, KDF 0x0002 HKDF-SHA384, AEAD 0x0002 AES-256-GCM.
pub const PROFILE_MLKEM1024: u8 = 0x01;
/// HPKE KEM 0x0051 MLKEM1024-P384, same KDF and AEAD (TSEAL-00097).
pub const PROFILE_MLKEM1024_P384: u8 = 0x02;

pub const FLAG_SIGNED: u16 = 0x0001;
pub const FLAG_ANONYMOUS: u16 = 0x0002;
pub const FLAG_PADDED: u16 = 0x0004;
const RESERVED_FLAGS: u16 = !(FLAG_SIGNED | FLAG_ANONYMOUS | FLAG_PADDED);

pub const FIXED_LEN: usize = 16;
pub const PREFIX_LEN: usize = 14;
pub const TAG_LEN: usize = 4;
pub const HPKE_CT_LEN: usize = 48;
pub const HEADER_MAC_LEN: usize = 64;
pub const FILE_KEY_LEN: usize = 32;

pub const SALT_LEN: usize = 24;
pub const COMMITMENT_LEN: usize = 32;
pub const CHUNK_SIZE: usize = 16 * 1024;
pub const AEAD_TAG_LEN: usize = 16;
const SEALED_CHUNK: usize = CHUNK_SIZE + AEAD_TAG_LEN;

pub const MAX_AD_LEN: usize = 65_536;
pub const MAX_RECIPIENTS: usize = 1_024;
/// SPEC-v2.md 6.5 (TSEAL-00102): in a tagged envelope an opener attempts, per
/// identity, at most this many tag-matching stanzas (the first ones in stanza
/// order); further matches are never attempted (no decapsulation, no
/// custodian call). A constant of the format, not a setting.
pub const MAX_TAGGED_CANDIDATES: usize = 4;
/// c2sp.org/chunked-encryption limit; also this port's limit.
pub const MAX_CHUNKS: u64 = 1 << 38;
/// The payload limit of SPEC-v2.md 10 step 1: `(2^38 - 1) * 16 384` bytes of
/// payload plaintext (and so of message).
pub const MAX_PAYLOAD_LEN: u64 = (MAX_CHUNKS - 1) * CHUNK_SIZE as u64;

pub const KEY_ID_LEN: usize = 48;
pub const KEY_ID_ALG_ML_DSA_87: u8 = 0x81;
pub const MLDSA87_SEED_LEN: usize = 32;
pub const MLDSA87_PK_LEN: usize = 2_592;
pub const MLDSA87_SIG_LEN: usize = 4_627;

pub const TRAILER_FIXED_LEN: usize = KEY_ID_LEN + 2 + MLDSA87_SIG_LEN;            // 4 677
pub const TRAILER_MIN_LEN: usize = TRAILER_FIXED_LEN + KEY_ID_LEN;                 // 4 725
pub const TRAILER_MAX_LEN: usize = TRAILER_FIXED_LEN + KEY_ID_LEN * MAX_RECIPIENTS; // 53 829

pub const MLKEM1024_PK_LEN: usize = 1_568;
pub const MLKEM1024_SEED_LEN: usize = 64;
/// Profile `0x02` public key: ML-KEM-1024 `ek` (1 568) || P-384 point (97).
pub const MLKEM1024_P384_PK_LEN: usize = hpke::NENC_P384;
/// Profile `0x02` private key: the draft-ietf-hpke-pq 32-byte seed.
pub const HYBRID_SEED_LEN: usize = hpke::HYBRID_SEED_LEN;

// Labels (section 17). New v2 labels; none is a frozen v1 "pqcrypt v1" tag.
const KEY_ID_LABEL: &[u8] = b"ostrakon key id v1"; // shared with v1 (TSEAL-00058)
const WRAP_INFO: &[u8] = b"ostrakon-seal v2 wrap\0";
const TAG_INFO: &[u8] = b"ostrakon-seal v2 tag";
const HEADER_INFO: &[u8] = b"ostrakon-seal v2 header";
const CTX_LABEL: &[u8] = b"ostrakon-seal v2 ctx\0";
const SIG_LABEL: &[u8] = b"ostrakon-seal v2 sig\0";
/// c2sp.org/chunked-encryption@v1 key-derivation prefix for Cobblestone-256.
const C2SP_INFO: &[u8] = b"c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM\0";

const IO_BLOCK: usize = 1 << 16;

/// Per-profile sizes (SPEC-v2.md 3.2). `None` for an unknown profile.
fn profile_nenc(profile: u8) -> Option<usize> {
    match profile {
        PROFILE_MLKEM1024 => Some(hpke::NENC),
        PROFILE_MLKEM1024_P384 => Some(hpke::NENC_P384),
        _ => None,
    }
}

fn stanza_len(nenc: usize) -> usize { TAG_LEN + nenc + HPKE_CT_LEN }

// ---------------------------------------------------------------------------
// Errors (section 15). Precedence: InvalidFormat -> BadKey ->
// NoMatchingRecipient -> CustodyFailed -> DecryptionError -> SignerError.
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum Error {
    /// Header structure or limits; unknown profile; invalid sealing arguments.
    InvalidFormat(String),
    /// No identity of the envelope's profile; on sealing, a wrong-profile,
    /// malformed or duplicate recipient key, or an invalid, expired or
    /// unpinned epoch bundle.
    BadKey(String),
    /// Tagged envelope: no stanza tag matches any identity (public data only).
    NoMatchingRecipient,
    /// A decapsulator identity's custodian failed or returned a reply of the
    /// wrong length (SPEC-v2.md 14). Retryable, unlike `DecryptionError`.
    /// Opening stops at the first custodian failure.
    CustodyFailed(String),
    /// Every authentication failure. One class; the message never names the
    /// failing check.
    DecryptionError,
    /// Signed-envelope failure after the payload authenticated, or
    /// `require_signer` unmet.
    SignerError(String),
    /// Reading the source or writing the destination failed (not a
    /// format or authentication result).
    Io(io::Error),
    /// CSPRNG failure or a broken internal invariant.
    Internal(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidFormat(s) => write!(f, "ostrakon_seal v2: invalid format: {s}"),
            Error::BadKey(s) => write!(f, "ostrakon_seal v2: bad key: {s}"),
            Error::NoMatchingRecipient => write!(f, "ostrakon_seal v2: no stanza tag matches any identity"),
            Error::DecryptionError => write!(f, "ostrakon_seal v2: envelope failed authentication"),
            Error::SignerError(s) => write!(f, "ostrakon_seal v2: signer: {s}"),
            Error::CustodyFailed(s) => write!(f, "ostrakon_seal v2: custody failure: {s}"),
            Error::Io(e) => write!(f, "ostrakon_seal v2: I/O: {e}"),
            Error::Internal(s) => write!(f, "ostrakon_seal v2: internal: {s}"),
        }
    }
}

impl std::error::Error for Error {}

fn invalid(s: impl Into<String>) -> Error { Error::InvalidFormat(s.into()) }

fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    #[cfg(test)]
    if derand::fill(buf) {
        return Ok(());
    }
    // Umbrella security invariant #1: OS CSPRNG only; failure is an error.
    getrandom::fill(buf).map_err(|_| Error::Internal("CSPRNG"))
}

/// Private derandomisation seam for the byte-exact signed-envelope KATs
/// (TSEAL-00077, `signed_kat_tests.rs`). Compiled only into this crate's own
/// unit-test binary (`cfg(test)`): no library build, no integration test, no
/// conformance runner and no feature flag can reach it (the TSEAL-00063 rule
/// that no exported or runner-reachable hook may fix sealing randomness).
///
/// While a [`derand::Guard`] is alive on the current thread, `fill_random`
/// (file key, payload salt, ML-KEM encapsulation randomness, stanza order)
/// draws from `SHA-512("ostrakon-seal v2 test derand" || seed || call || block)`
/// and ML-DSA-87 signs with `rnd = 0^32`, the FIPS 204 deterministic variant,
/// so another implementation (Go `SignDeterministic`) reproduces the
/// signature byte for byte.
#[cfg(test)]
pub(crate) mod derand {
    use std::cell::RefCell;

    use sha2::{Digest, Sha512};

    thread_local! {
        static STATE: RefCell<Option<([u8; 32], u64)>> = const { RefCell::new(None) };
    }

    /// Removes the seam from the current thread when dropped.
    pub(crate) struct Guard(());

    impl Drop for Guard {
        fn drop(&mut self) {
            STATE.with(|s| *s.borrow_mut() = None);
        }
    }

    pub(crate) fn install(seed: [u8; 32]) -> Guard {
        STATE.with(|s| *s.borrow_mut() = Some((seed, 0)));
        Guard(())
    }

    pub(crate) fn active() -> bool {
        STATE.with(|s| s.borrow().is_some())
    }

    pub(super) fn fill(buf: &mut [u8]) -> bool {
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            let Some((seed, call)) = st.as_mut() else { return false };
            for (block, out) in buf.chunks_mut(64).enumerate() {
                let d = Sha512::new()
                    .chain_update(b"ostrakon-seal v2 test derand")
                    .chain_update(*seed)
                    .chain_update(call.to_be_bytes())
                    .chain_update((block as u64).to_be_bytes())
                    .finalize();
                out.copy_from_slice(&d[..out.len()]);
            }
            *call += 1;
            true
        })
    }
}

/// Constant-time equality (SPEC-v2.md `CT-EQ`) through `subtle`
/// (TSEAL-00102, review B4; the pinned crate v1 uses since TSEAL-00085). The
/// lengths are public; a length mismatch returns early, before any byte is
/// compared.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

// ---------------------------------------------------------------------------
// Key identifiers (section 5)
// ---------------------------------------------------------------------------

/// `kid(ALG, pk) = SHA-384("ostrakon key id v1" || 0x06 || ALG || pk)`.
fn kid(alg: u8, pk: &[u8]) -> [u8; KEY_ID_LEN] {
    let mut h = Sha384::new();
    h.update(KEY_ID_LABEL);
    h.update([VARIANT, alg]);
    h.update(pk);
    let mut out = [0u8; KEY_ID_LEN];
    out.copy_from_slice(&h.finalize());
    out
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// A recipient public key (SPEC-v2.md 3.2): for profile `0x01` the 1 568-byte
/// ML-KEM-1024 encapsulation key; for profile `0x02` that key followed by
/// the 97-byte SEC 1 uncompressed P-384 point (1 665 bytes).
#[derive(Clone)]
pub struct RecipientPublicKey {
    profile: u8,
    bytes: Vec<u8>,
    ek: EncapsulationKey1024,
    /// The P-384 half of a profile `0x02` key.
    t: Option<p384::PublicKey>,
    /// Set only by [`epoch_recipient`]: the IDENTITY_KID of the verified
    /// bundle, listed for this recipient in a signer trailer (9.3).
    epoch_kid: Option<[u8; KEY_ID_LEN]>,
    /// Set only by [`epoch_recipient`]: the verified bundle's validity
    /// window, checked again at sealing (SPEC-v2.md 10 step 1, TSEAL-00102).
    epoch_window: Option<EpochWindow>,
}

/// NOT_BEFORE / NOT_AFTER of a verified epoch bundle. Nothing else: a `now`
/// given to [`epoch_recipient`] is never stored (TSEAL-00102 round 2).
#[derive(Clone, Copy, Debug)]
pub(crate) struct EpochWindow {
    pub(crate) not_before: u64,
    pub(crate) not_after: u64,
}

fn now_unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The clock sealing and re-wrapping read for the epoch window re-check:
/// always the system clock, except through the `cfg(test)`-only
/// [`seal_clock`] seam (no Cargo feature, not reachable from a runner).
fn seal_now_unix() -> u64 {
    #[cfg(test)]
    if let Some(t) = seal_clock::get() {
        return t;
    }
    now_unix_secs()
}

/// Test-only clock for the seal-time epoch window re-check (TSEAL-00102
/// round 2). Thread-local and scoped by a guard, like [`derand`].
#[cfg(test)]
pub(crate) mod seal_clock {
    use std::cell::Cell;

    thread_local! {
        static NOW: Cell<Option<u64>> = const { Cell::new(None) };
    }

    /// Restores the system clock when dropped.
    pub(crate) struct Guard(());

    impl Drop for Guard {
        fn drop(&mut self) {
            NOW.with(|n| n.set(None));
        }
    }

    pub(crate) fn set(now: u64) -> Guard {
        NOW.with(|n| n.set(Some(now)));
        Guard(())
    }

    pub(super) fn get() -> Option<u64> {
        NOW.with(Cell::get)
    }
}

fn parse_mlkem_ek(data: &[u8]) -> Result<EncapsulationKey1024, Error> {
    let arr = Array::<u8, _>::try_from(data).map_err(|_| Error::BadKey("ek size".into()))?;
    // `new` runs the FIPS 203 section 7.2 modulus check.
    EncapsulationKey1024::new(&arr).map_err(|_| Error::BadKey("invalid ML-KEM-1024 encapsulation key".into()))
}

impl RecipientPublicKey {
    /// Parses a recipient public key. A wrong length, an ML-KEM-1024 key
    /// failing the FIPS 203 encapsulation-key check or, for profile `0x02`,
    /// a P-384 point that is not an uncompressed point on the curve is
    /// `BadKey`; an unknown profile is `InvalidFormat`.
    pub fn from_bytes(profile: u8, data: &[u8]) -> Result<Self, Error> {
        let want = match profile {
            PROFILE_MLKEM1024 => MLKEM1024_PK_LEN,
            PROFILE_MLKEM1024_P384 => MLKEM1024_P384_PK_LEN,
            p => return Err(invalid(format!("unknown profile 0x{p:02x}"))),
        };
        if data.len() != want {
            return Err(Error::BadKey(format!(
                "profile 0x{profile:02x} public key must be {want} bytes, got {}", data.len())));
        }
        let ek = parse_mlkem_ek(&data[..MLKEM1024_PK_LEN])?;
        let t = if profile == PROFILE_MLKEM1024_P384 {
            Some(hpke::parse_p384_point(&data[MLKEM1024_PK_LEN..]).ok_or_else(|| Error::BadKey(
                "profile 0x02 P-384 point must be an uncompressed point on the curve".into()))?)
        } else {
            None
        };
        Ok(Self { profile, bytes: data.to_vec(), ek, t, epoch_kid: None, epoch_window: None })
    }

    pub fn profile(&self) -> u8 { self.profile }
    pub fn to_bytes(&self) -> &[u8] { &self.bytes }
    /// `kid(PROFILE, pk)` (SPEC-v2.md 5).
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] { kid(self.profile, &self.bytes) }
    /// The IDENTITY_KID of the verified epoch bundle this key came from
    /// ([`epoch_recipient`]), or `None`.
    pub fn epoch_identity_kid(&self) -> Option<[u8; KEY_ID_LEN]> { self.epoch_kid }
    /// The kid listed for this recipient in a signer trailer (SPEC-v2.md
    /// 9.3): the identity kid for an epoch recipient.
    fn trailer_kid(&self) -> [u8; KEY_ID_LEN] { self.epoch_kid.unwrap_or_else(|| self.key_id()) }

    /// For an epoch recipient: `NOT_BEFORE <= now < NOT_AFTER` again, at
    /// sealing time (SPEC-v2.md 10 step 1, TSEAL-00102), `BadKey` otherwise.
    /// `now` is always the current Unix time: a `now` given to
    /// [`epoch_recipient`] applies to bundle verification only.
    fn check_epoch_window(&self) -> Result<(), Error> {
        let Some(w) = self.epoch_window else { return Ok(()) };
        let now = seal_now_unix();
        if w.not_before <= now && now < w.not_after {
            Ok(())
        } else {
            Err(Error::BadKey("epoch recipient is outside its bundle's validity window".into()))
        }
    }
}

impl PartialEq for RecipientPublicKey {
    fn eq(&self, other: &Self) -> bool { self.profile == other.profile && self.bytes == other.bytes }
}
impl Eq for RecipientPublicKey {}

impl std::fmt::Debug for RecipientPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RecipientPublicKey(profile=0x{:02x}, kid={})", self.profile, hex8(&self.key_id()))
    }
}

fn hex8(b: &[u8]) -> String { b[..8].iter().map(|x| format!("{x:02x}")).collect() }

/// The P-384 half of a profile-`0x02` decapsulator identity (SPEC-v2.md 14):
/// P-384 key agreement with the recipient's P-384 private key. Input: the
/// peer's 97-byte SEC 1 uncompressed point, already validated by this module
/// (issue I2). Output: the 48-byte x-coordinate of the shared point, or an
/// error for a custody failure. Closures
/// `Fn(&[u8]) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>>` implement it.
pub trait P384KeyExchange {
    fn exchange(&self, peer_point: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>;
}

impl<F> P384KeyExchange for F
where
    F: Fn(&[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>,
{
    fn exchange(&self, peer_point: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        self(peer_point)
    }
}

/// Where an identity's private key lives.
enum IdentityKey {
    /// In memory, derived from the seed. `t` is the P-384 scalar of a
    /// profile `0x02` identity.
    Local { dk: DecapsulationKey1024, t: Option<p384::SecretKey> },
    /// With a custodian (KMS, HSM): the ML-KEM-1024 half and, for profile
    /// `0x02`, the P-384 half.
    Custodian {
        pq: Box<dyn Decapsulator + Send + Sync>,
        t: Option<Box<dyn P384KeyExchange + Send + Sync>>,
    },
}

/// A recipient private key: what an opener supplies. Imported and exported
/// only as its seed (SPEC-v2.md 3.2): the 64-byte FIPS 203 seed `d || z` for
/// profile `0x01`, the 32-byte draft-ietf-hpke-pq seed for profile `0x02`;
/// or held by a custodian ([`Identity::from_decapsulator`]).
pub struct Identity {
    profile: u8,
    key: IdentityKey,
    public: RecipientPublicKey,
    /// Empty for a decapsulator identity.
    seed: Vec<u8>,
    /// The IDENTITY_KID of the verified bundle for an epoch identity
    /// (SPEC-v2.md 13), `None` otherwise.
    epoch_kid: Option<[u8; KEY_ID_LEN]>,
}

fn seed_len(profile: u8) -> Result<usize, Error> {
    match profile {
        PROFILE_MLKEM1024 => Ok(MLKEM1024_SEED_LEN),
        PROFILE_MLKEM1024_P384 => Ok(HYBRID_SEED_LEN),
        p => Err(invalid(format!("unknown profile 0x{p:02x}"))),
    }
}

impl Identity {
    /// A fresh identity from the OS CSPRNG.
    pub fn generate(profile: u8) -> Result<Self, Error> {
        let mut seed = Zeroizing::new(vec![0u8; seed_len(profile)?]);
        fill_random(&mut seed)?;
        Self::from_seed(profile, &seed)
    }

    /// Imports the seed: 64 bytes for profile `0x01`, 32 bytes for profile
    /// `0x02` (expanded with SHAKE-256 exactly as Go's `crypto/hpke`
    /// `MLKEM1024P384().NewPrivateKey`). Any other length (an expanded key
    /// included) is `BadKey`; an unknown profile is `InvalidFormat`.
    pub fn from_seed(profile: u8, seed: &[u8]) -> Result<Self, Error> {
        let want = seed_len(profile)?;
        if seed.len() != want {
            return Err(Error::BadKey(format!(
                "profile 0x{profile:02x} private key is the {want}-byte seed, got {} bytes", seed.len())));
        }
        let (dk, ek, t) = if profile == PROFILE_MLKEM1024 {
            // Copied once, into a buffer wiped on drop (TSEAL-00102, B8).
            let mut s: Zeroizing<ml_kem::Seed> = Zeroizing::new(Array::default());
            s.copy_from_slice(seed);
            let (dk, ek) = MlKem1024::from_seed(&s);
            (dk, ek, None)
        } else {
            let mut s = Zeroizing::new([0u8; HYBRID_SEED_LEN]);
            s.copy_from_slice(seed);
            let (dk, ek, t) = hpke::hybrid_from_seed(&s);
            (dk, ek, Some(t))
        };
        let mut bytes = ek.to_bytes().to_vec();
        let t_pub = t.as_ref().map(p384::SecretKey::public_key);
        if let Some(p) = &t_pub {
            bytes.extend_from_slice(&hpke::p384_point_bytes(p));
        }
        let public = RecipientPublicKey { profile, bytes, ek, t: t_pub, epoch_kid: None, epoch_window: None };
        Ok(Self { profile, key: IdentityKey::Local { dk, t }, public, seed: seed.to_vec(), epoch_kid: None })
    }

    /// An identity whose private key stays with a custodian (KMS, HSM;
    /// SPEC-v2.md 14, remediation V2.9).
    ///
    /// Profile `0x01`: `decapsulate` is ML-KEM-1024 Decaps with implicit
    /// rejection (1 568-byte ciphertext in, 32-byte shared secret out); a v1
    /// [`Decapsulator`] (TSEAL-00059) serves it unchanged; `exchange` must be
    /// `None`. Profile `0x02` (MLKEM1024-P384): `decapsulate` is the
    /// ML-KEM-1024 half and `exchange` the P-384 half ([`P384KeyExchange`]);
    /// this module validates the peer point before any custodian call (issue
    /// I2) and computes the draft-ietf-hpke-pq combiner locally.
    ///
    /// At most one `decapsulate` call (and, for `0x02`, one `exchange` call)
    /// is made per candidate stanza. A custodian error, or a reply of the
    /// wrong length, stops opening with [`Error::CustodyFailed`]. The
    /// custodian sees the shared secret, so it is inside the recipient's
    /// trust boundary. The identity has no seed ([`Identity::seed`] is
    /// empty). A missing or superfluous `exchange` is `BadKey`. Remote back
    /// ends must fail closed unless their channel negotiated a post-quantum
    /// TLS group (`../docs/kms-decapsulator.md`).
    ///
    /// The public key is TRUSTED INPUT (SPEC-v2.md 14): this module cannot
    /// check that the custodian holds the matching private key. A wrong key
    /// makes every open fail and the identity's recipient kid wrong; run a
    /// one-time self-test when configuring one (seal a random message to the
    /// key and open it through the custodian).
    ///
    /// Epoch keys (SPEC-v2.md 13, TSEAL-00102): for a custodian holding an
    /// epoch key use [`Identity::from_epoch_decapsulator`], which verifies
    /// the bundle against the opener's pinned identity key. A key returned by
    /// [`epoch_recipient`] (a verified bundle) keeps its IDENTITY_KID here
    /// too, so the identity is an epoch identity (recipient kid derived from
    /// the bundle, a supplied kid refused). The raw bytes of an epoch key
    /// parsed with [`RecipientPublicKey::from_bytes`] carry no bundle, and
    /// the identity is then an ordinary one.
    pub fn from_decapsulator(
        public_key: &RecipientPublicKey,
        decapsulate: Box<dyn Decapsulator + Send + Sync>,
        exchange: Option<Box<dyn P384KeyExchange + Send + Sync>>,
    ) -> Result<Self, Error> {
        match (public_key.profile, exchange.is_some()) {
            (PROFILE_MLKEM1024, false) | (PROFILE_MLKEM1024_P384, true) => {}
            (PROFILE_MLKEM1024, true) => {
                return Err(Error::BadKey("profile 0x01 decapsulator identities take no P-384 exchange".into()));
            }
            _ => return Err(Error::BadKey("profile 0x02 decapsulator identities need a P-384 exchange".into())),
        }
        let epoch_kid = public_key.epoch_kid;
        let mut public = public_key.clone();
        public.epoch_kid = None;
        public.epoch_window = None;
        Ok(Self {
            profile: public.profile,
            key: IdentityKey::Custodian { pq: decapsulate, t: exchange },
            public,
            seed: Vec::new(),
            epoch_kid,
        })
    }

    pub fn profile(&self) -> u8 { self.profile }
    pub fn public_key(&self) -> &RecipientPublicKey { &self.public }
    /// The seed (64 bytes for profile `0x01`, 32 for `0x02`); empty for a
    /// decapsulator identity, whose custodian holds the key.
    pub fn seed(&self) -> &[u8] { &self.seed }
    /// Whether a custodian holds this identity's private key.
    pub fn is_decapsulator(&self) -> bool { matches!(self.key, IdentityKey::Custodian { .. }) }
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] { self.public.key_id() }
    /// The IDENTITY_KID of the verified bundle for an epoch identity, or
    /// `None`.
    pub fn epoch_identity_kid(&self) -> Option<[u8; KEY_ID_LEN]> { self.epoch_kid }
    /// The kid this identity is checked under in a signer trailer's
    /// recipient list (SPEC-v2.md 9.3 step 3): the bundle's IDENTITY_KID for
    /// an epoch identity, the kid of its own public key otherwise. A
    /// recipient that re-wraps an envelope to an archive key records this
    /// value in its own archive record.
    pub fn recipient_kid(&self) -> [u8; KEY_ID_LEN] { self.epoch_kid.unwrap_or_else(|| self.key_id()) }
}

impl Drop for Identity {
    fn drop(&mut self) { self.seed.zeroize(); }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity(profile=0x{:02x}, kid={}{})", self.profile, hex8(&self.key_id()),
               if self.is_decapsulator() { ", decapsulator" } else { "" })
    }
}

/// An ML-DSA-87 public key (2 592 bytes).
#[derive(Clone)]
pub struct SignerPublicKey {
    bytes: Vec<u8>,
    vk: VerifyingKey<MlDsa87>,
}

impl SignerPublicKey {
    pub fn from_bytes(data: &[u8]) -> Result<Self, Error> {
        let enc = EncodedVerifyingKey::<MlDsa87>::try_from(data).map_err(|_| Error::BadKey(format!(
            "ML-DSA-87 public key must be {MLDSA87_PK_LEN} bytes, got {}", data.len())))?;
        Ok(Self { bytes: data.to_vec(), vk: VerifyingKey::<MlDsa87>::decode(&enc) })
    }
    pub fn to_bytes(&self) -> &[u8] { &self.bytes }
    /// `kid(0x81, pk)` (SPEC-v2.md 5).
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] { kid(KEY_ID_ALG_ML_DSA_87, &self.bytes) }
}

impl PartialEq for SignerPublicKey {
    fn eq(&self, other: &Self) -> bool { self.bytes == other.bytes }
}
impl Eq for SignerPublicKey {}

/// An ML-DSA-87 signing key, held as its 32-byte FIPS 204 seed `ξ`.
pub struct SignerKey {
    seed: [u8; MLDSA87_SEED_LEN],
    esk: ExpandedSigningKey<MlDsa87>,
    public: SignerPublicKey,
}

impl SignerKey {
    pub fn generate() -> Result<Self, Error> {
        let mut seed = [0u8; MLDSA87_SEED_LEN];
        fill_random(&mut seed)?;
        let out = Self::from_seed(&seed);
        seed.zeroize();
        out
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        if seed.len() != MLDSA87_SEED_LEN {
            return Err(Error::BadKey(format!(
                "ML-DSA-87 seed must be {MLDSA87_SEED_LEN} bytes, got {}", seed.len())));
        }
        // No unwiped stack copy of the seed (TSEAL-00102, B8): `xi` is wiped
        // on drop and the stored copy by `Drop for SignerKey`.
        let mut xi: Zeroizing<B32> = Zeroizing::new(B32::default());
        xi.copy_from_slice(seed);
        let sk = SigningKey::<MlDsa87>::from_seed(&xi);
        let esk = sk.expanded_key().clone();
        let vk = esk.verifying_key();
        let bytes = vk.encode().to_vec();
        let mut out = Self { seed: [0u8; MLDSA87_SEED_LEN], esk, public: SignerPublicKey { bytes, vk } };
        out.seed.copy_from_slice(seed);
        Ok(out)
    }

    pub fn seed(&self) -> &[u8] { &self.seed }
    pub fn public_key(&self) -> &SignerPublicKey { &self.public }
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] { self.public.key_id() }

    /// Pure ML-DSA-87, hedged (FIPS 204 randomized signing, `rnd` from the
    /// OS CSPRNG), empty context string: `M' = 0x00 || 0x00 || msg`.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rnd = [0u8; 32];
        // The cfg(test) seam (`derand`) signs deterministically (rnd = 0^32).
        #[cfg(test)]
        let deterministic = derand::active();
        #[cfg(not(test))]
        let deterministic = false;
        if !deterministic {
            fill_random(&mut rnd)?;
        }
        let r = Zeroizing::new(B32::from(rnd));
        rnd.zeroize();
        let sig = self.esk.sign_internal(&[&[0u8, 0u8], msg], &r);
        Ok(sig.encode().to_vec())
    }
}

impl Drop for SignerKey {
    fn drop(&mut self) { self.seed.zeroize(); }
}

fn verify_sig(pk: &SignerPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    match Signature::<MlDsa87>::try_from(sig) {
        Ok(s) => pk.vk.verify_with_context(msg, b"", &s),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Padmé (Nikitin et al., PETS 2019), SPEC-v2.md 9.2, with checked
/// arithmetic (TSEAL-00102, review B7): `None` when the padded length does
/// not fit in 64 bits.
pub fn padme(len: u64) -> Option<u64> {
    if len <= 2 {
        return Some(len);
    }
    let e = 63 - u64::from(len.leading_zeros()); // floor(log2 L) >= 1
    let s = 64 - u64::from(e.leading_zeros());   // floor(log2 E) + 1 <= E
    let z = e - s;
    let mask = (1u64 << z) - 1;
    len.checked_add(mask).map(|v| v & !mask)
}

/// SPEC-v2.md 4.6: the envelope size for a payload plaintext of `plen` bytes.
pub fn envelope_size(profile: u8, nrecip: usize, ad_len: usize, plen: u64) -> Result<u64, Error> {
    let nenc = profile_nenc(profile).ok_or_else(|| invalid(format!("unknown profile 0x{profile:02x}")))?;
    Ok((FIXED_LEN + nrecip * stanza_len(nenc) + HEADER_MAC_LEN + ad_len + SALT_LEN + COMMITMENT_LEN) as u64
        + plen + (AEAD_TAG_LEN as u64) * (plen / CHUNK_SIZE as u64 + 1))
}

/// Reads up to `n` bytes, looping over short reads; shorter only at EOF.
fn read_up_to<R: Read + ?Sized>(src: &mut R, n: usize) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match src.read(&mut out[got..]) {
            Ok(0) => break,
            Ok(k) => got += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    out.truncate(got);
    Ok(out)
}

fn write_all<W: Write + ?Sized>(dst: &mut W, data: &[u8]) -> Result<(), Error> {
    dst.write_all(data).map_err(Error::Io)
}

fn fixed(ts_ms: u64, profile: u8, flags: u16, ad_len: usize, nrecip: usize) -> [u8; FIXED_LEN] {
    let mut f = [0u8; FIXED_LEN];
    f[0..6].copy_from_slice(&ts_ms.to_be_bytes()[2..8]);
    f[6] = VARIANT;
    f[7] = profile;
    f[8..10].copy_from_slice(&flags.to_be_bytes());
    f[10..14].copy_from_slice(&(ad_len as u32).to_be_bytes());
    f[14..16].copy_from_slice(&(nrecip as u16).to_be_bytes());
    f
}

/// SPEC-v2.md 6.2: `HKDF-SHA-384(salt = SHA-384(pkR), ikm = HPKE_ENC,
/// info = "ostrakon-seal v2 tag", L = 4)`.
fn stanza_tag(pk: &[u8], enc: &[u8]) -> [u8; TAG_LEN] {
    let salt = Sha384::digest(pk);
    let hk = Hkdf::<Sha384>::new(Some(&salt), enc);
    let mut tag = [0u8; TAG_LEN];
    hk.expand(TAG_INFO, &mut tag).expect("4 bytes is a valid HKDF-SHA-384 length");
    tag
}

/// SPEC-v2.md 6.1: `HPKE.SealBase(pkR, info = label || FIXED, aad = "", file_key)`.
fn make_stanza(file_key: &[u8; FILE_KEY_LEN], r: &RecipientPublicKey, fixed: &[u8], anonymous: bool) -> Result<Vec<u8>, Error> {
    let mut info = Vec::with_capacity(WRAP_INFO.len() + FIXED_LEN);
    info.extend_from_slice(WRAP_INFO);
    info.extend_from_slice(fixed);
    let nenc = profile_nenc(r.profile).ok_or(Error::Internal("profile"))?;
    let out = hpke::seal_base(r, &info, b"", file_key)?;
    if out.len() != nenc + HPKE_CT_LEN {
        return Err(Error::Internal("HPKE output length"));
    }
    let tag = if anonymous { [0u8; TAG_LEN] } else { stanza_tag(&r.bytes, &out[..nenc]) };
    let mut s = Vec::with_capacity(TAG_LEN + out.len());
    s.extend_from_slice(&tag);
    s.extend_from_slice(&out);
    Ok(s)
}

/// RFC 5869 HKDF-Expand with HMAC-SHA-512 over a PRK of any length. The
/// `hkdf` crate refuses a PRK shorter than HashLen; v2 (like
/// chunked-encryption) uses the 32-byte file key as the PRK.
fn hkdf_expand_sha512(prk: &[u8], info: &[&[u8]], out: &mut [u8]) {
    let mut prev: Vec<u8> = Vec::new();
    for (counter, chunk) in (1u8..).zip(out.chunks_mut(64)) {
        let mut m = <HmacSha512 as KeyInit>::new_from_slice(prk).expect("HMAC accepts any key length");
        Mac::update(&mut m, &prev);
        for part in info {
            Mac::update(&mut m, part);
        }
        Mac::update(&mut m, &[counter]);
        let mut t = m.finalize().into_bytes();
        chunk.copy_from_slice(&t[..chunk.len()]);
        prev.zeroize();
        prev = t.to_vec();
        t.zeroize();
    }
    prev.zeroize();
}

/// SPEC-v2.md 7: `K_hdr = HKDF-Expand-SHA-512(file_key, label, 64)`;
/// `HEADER_MAC = HMAC-SHA-512(K_hdr, FIXED || stanzas || AD)`.
fn header_mac(file_key: &[u8], fixed: &[u8], stanzas: &[Vec<u8>], ad: &[u8]) -> [u8; HEADER_MAC_LEN] {
    let mut k_hdr = [0u8; HEADER_MAC_LEN];
    hkdf_expand_sha512(file_key, &[HEADER_INFO], &mut k_hdr);
    let mut m = <HmacSha512 as KeyInit>::new_from_slice(&k_hdr).expect("HMAC key");
    k_hdr.zeroize();
    Mac::update(&mut m, fixed);
    for s in stanzas {
        Mac::update(&mut m, s);
    }
    Mac::update(&mut m, ad);
    let mut out = [0u8; HEADER_MAC_LEN];
    out.copy_from_slice(&m.finalize().into_bytes());
    out
}

/// SPEC-v2.md 8: `context = SHA-512("ostrakon-seal v2 ctx\0" || PREFIX || AD)`.
fn payload_context(prefix: &[u8], ad: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(CTX_LABEL);
    h.update(prefix);
    h.update(ad);
    let mut out = [0u8; 64];
    out.copy_from_slice(&h.finalize());
    out
}

// ---------------------------------------------------------------------------
// c2sp.org/chunked-encryption@v1, Cobblestone-256 (SPEC-v2.md 8)
// ---------------------------------------------------------------------------

struct PayloadKeys {
    key: [u8; 32],
    base_nonce: [u8; 12],
    commitment: [u8; COMMITMENT_LEN],
}

impl Drop for PayloadKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.base_nonce.zeroize();
    }
}

/// `key(32) || base_nonce(12) || commitment(32) = HKDF-Expand-SHA-512(input_key,
/// "c2sp.org/chunked-encryption@v1+AEAD_AES_256_GCM\0" || salt || context, 76)`.
fn cobblestone_keys(input_key: &[u8], salt: &[u8], context: &[u8]) -> PayloadKeys {
    let mut okm = [0u8; 32 + 12 + COMMITMENT_LEN];
    hkdf_expand_sha512(input_key, &[C2SP_INFO, salt, context], &mut okm);
    let mut k = PayloadKeys { key: [0u8; 32], base_nonce: [0u8; 12], commitment: [0u8; COMMITMENT_LEN] };
    k.key.copy_from_slice(&okm[..32]);
    k.base_nonce.copy_from_slice(&okm[32..44]);
    k.commitment.copy_from_slice(&okm[44..]);
    okm.zeroize();
    k
}

/// `nonce_i = base_nonce XOR I2OSP(i, 12)`.
fn chunk_nonce(base: &[u8; 12], i: u64) -> AeadNonce<Aes256Gcm> {
    let mut n = *base;
    for (b, x) in n[4..].iter_mut().zip(i.to_be_bytes()) {
        *b ^= x;
    }
    AeadNonce::<Aes256Gcm>::from(n)
}

fn aes(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new(&AesKey::<Aes256Gcm>::from(*key))
}

/// Constant-memory chunk loop. Writes each full chunk as it fills; `finish`
/// writes the final chunk, shorter than CHUNK_SIZE and possibly empty.
struct ChunkWriter<'w, W: Write + ?Sized> {
    dst: &'w mut W,
    aead: Aes256Gcm,
    base: [u8; 12],
    i: u64,
    buf: Vec<u8>,
}

impl<'w, W: Write + ?Sized> ChunkWriter<'w, W> {
    fn emit(&mut self, chunk: &[u8]) -> Result<(), Error> {
        if self.i >= MAX_CHUNKS {
            return Err(invalid("payload exceeds 2^38 chunks"));
        }
        let ct = self.aead.encrypt(&chunk_nonce(&self.base, self.i), Payload { msg: chunk, aad: b"" })
            .map_err(|_| Error::Internal("AES-GCM seal"))?;
        write_all(self.dst, &ct)?;
        self.i += 1;
        Ok(())
    }

    fn write(&mut self, mut data: &[u8]) -> Result<(), Error> {
        while !data.is_empty() {
            let take = (CHUNK_SIZE - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == CHUNK_SIZE {
                let mut chunk = std::mem::take(&mut self.buf);
                let r = self.emit(&chunk);
                chunk.zeroize(); // also on an error path (TSEAL-00102, B8)
                chunk.clear();
                self.buf = chunk;
                r?;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(), Error> {
        let mut chunk = std::mem::take(&mut self.buf);
        let r = self.emit(&chunk);
        chunk.zeroize(); // the last chunk's plaintext (TSEAL-00102, B8)
        r
    }
}

impl<W: Write + ?Sized> Drop for ChunkWriter<'_, W> {
    fn drop(&mut self) {
        self.base.zeroize();
        self.buf.zeroize();
    }
}

/// Opens a Cobblestone-256 payload, passing each verified chunk's plaintext
/// to `sink`. Every authentication failure is `DecryptionError`. The
/// commitment is compared (constant time) before any chunk is decrypted.
fn chunked_open<R: Read + ?Sized>(
    src: &mut R,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
    input_key: &[u8],
    context: &[u8],
) -> Result<(), Error> {
    let head = read_up_to(src, SALT_LEN + COMMITMENT_LEN)?;
    if head.len() != SALT_LEN + COMMITMENT_LEN || input_key.len() != FILE_KEY_LEN {
        return Err(Error::DecryptionError);
    }
    let keys = cobblestone_keys(input_key, &head[..SALT_LEN], context);
    if !ct_eq(&head[SALT_LEN..], &keys.commitment) {
        return Err(Error::DecryptionError);
    }
    let aead = aes(&keys.key);
    let mut i: u64 = 0;
    loop {
        if i >= MAX_CHUNKS {
            return Err(Error::DecryptionError);
        }
        let buf = read_up_to(src, SEALED_CHUNK)?;
        if buf.len() < AEAD_TAG_LEN {
            return Err(Error::DecryptionError); // missing or truncated final chunk
        }
        let mut pt = Zeroizing::new(
            aead.decrypt(&chunk_nonce(&keys.base_nonce, i), Payload { msg: &buf, aad: b"" })
                .map_err(|_| Error::DecryptionError)?);
        let last = buf.len() < SEALED_CHUNK;
        // A short chunk is the final one. Anything after it is trailing data,
        // checked BEFORE the chunk's plaintext reaches the sink, so such an
        // envelope releases nothing from its final chunk (SPEC-v2.md 11 step
        // 8, TSEAL-00102, review B3).
        if last && !read_up_to(src, 1)?.is_empty() {
            return Err(Error::DecryptionError);
        }
        sink(&pt)?;
        pt.zeroize();
        if last {
            return Ok(());
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Header parsing (opening step 1), no secrets
// ---------------------------------------------------------------------------

struct Header {
    fixed: [u8; FIXED_LEN],
    ts_ms: u64,
    profile: u8,
    flags: u16,
    nrecip: usize,
    nenc: usize,
    stanzas: Vec<Vec<u8>>,
    header_mac: Vec<u8>,
    ad: Vec<u8>,
}

impl Header {
    fn prefix(&self) -> &[u8] { &self.fixed[..PREFIX_LEN] }
    fn length(&self) -> usize { FIXED_LEN + self.nrecip * stanza_len(self.nenc) + HEADER_MAC_LEN + self.ad.len() }
    fn enc(&self, k: usize) -> &[u8] { &self.stanzas[k][TAG_LEN..TAG_LEN + self.nenc] }
}

fn read_header<R: Read + ?Sized>(src: &mut R, max_anonymous_stanzas: usize) -> Result<Header, Error> {
    let f = read_up_to(src, FIXED_LEN)?;
    if f.len() != FIXED_LEN {
        return Err(invalid("truncated fixed header"));
    }
    if f[6] != VARIANT {
        return Err(invalid(format!("variant byte 0x{:02x} is not OstrakonSeal v2 (0x06)", f[6])));
    }
    let profile = f[7];
    let nenc = profile_nenc(profile).ok_or_else(|| invalid(format!("unknown profile 0x{profile:02x}")))?;
    let flags = u16::from_be_bytes([f[8], f[9]]);
    if flags & RESERVED_FLAGS != 0 {
        return Err(invalid("reserved FLAGS bit set"));
    }
    let ad_len = u32::from_be_bytes([f[10], f[11], f[12], f[13]]) as usize;
    if ad_len > MAX_AD_LEN {
        return Err(invalid("AD_LEN exceeds 65 536"));
    }
    let nrecip = u16::from_be_bytes([f[14], f[15]]) as usize;
    if !(1..=MAX_RECIPIENTS).contains(&nrecip) {
        return Err(invalid("NRECIP outside 1..1 024"));
    }
    let anonymous = flags & FLAG_ANONYMOUS != 0;
    if anonymous && nrecip > max_anonymous_stanzas {
        return Err(invalid(format!("anonymous envelope has more than {max_anonymous_stanzas} stanzas")));
    }
    let sl = stanza_len(nenc);
    let blob = read_up_to(src, nrecip * sl)?;
    if blob.len() != nrecip * sl {
        return Err(invalid("truncated stanzas"));
    }
    let stanzas: Vec<Vec<u8>> = blob.chunks(sl).map(<[u8]>::to_vec).collect();
    let header_mac = read_up_to(src, HEADER_MAC_LEN)?;
    let ad = read_up_to(src, ad_len)?;
    if header_mac.len() != HEADER_MAC_LEN || ad.len() != ad_len {
        return Err(invalid("truncated header"));
    }
    if anonymous && stanzas.iter().any(|s| s[..TAG_LEN] != [0u8; TAG_LEN]) {
        return Err(invalid("ANONYMOUS envelope with a non-zero tag"));
    }
    let mut fixed = [0u8; FIXED_LEN];
    fixed.copy_from_slice(&f);
    let mut ts = [0u8; 8];
    ts[2..].copy_from_slice(&f[0..6]);
    Ok(Header { fixed, ts_ms: u64::from_be_bytes(ts), profile, flags, nrecip, nenc, stanzas, header_mac, ad })
}

/// Opening steps 1-5. Returns (header, file key, index of the identity that opened).
fn open_header<R: Read + ?Sized>(
    src: &mut R,
    identities: &[&Identity],
    max_anonymous_stanzas: usize,
) -> Result<(Header, [u8; FILE_KEY_LEN], usize), Error> {
    let h = read_header(src, max_anonymous_stanzas)?;                       // step 1
    let kept: Vec<usize> = (0..identities.len()).filter(|&i| identities[i].profile == h.profile).collect();
    if kept.is_empty() {                                                    // step 2
        return Err(Error::BadKey(format!("no identity of profile 0x{:02x}", h.profile)));
    }
    let mut candidates: Vec<(usize, usize)> = Vec::new();                   // step 3
    if h.flags & FLAG_ANONYMOUS != 0 {
        for k in 0..h.nrecip {
            for &i in &kept {
                candidates.push((i, k));
            }
        }
    } else {
        // Per identity only its first MAX_TAGGED_CANDIDATES tag-matching
        // stanzas, in stanza order (SPEC-v2.md 6.5, TSEAL-00102): tags are
        // public, so anyone holding the public key can make every stanza
        // match it. The rest are never attempted.
        let mut attempts = vec![0usize; identities.len()];
        for k in 0..h.nrecip {
            for &i in &kept {
                // Public data only: the tag and the identity's public key.
                if attempts[i] < MAX_TAGGED_CANDIDATES
                    && h.stanzas[k][..TAG_LEN] == stanza_tag(&identities[i].public.bytes, h.enc(k))
                {
                    candidates.push((i, k));
                    attempts[i] += 1;
                }
            }
        }
        if candidates.is_empty() {
            return Err(Error::NoMatchingRecipient);
        }
    }
    let mut info = Vec::with_capacity(WRAP_INFO.len() + FIXED_LEN);
    info.extend_from_slice(WRAP_INFO);
    info.extend_from_slice(&h.fixed);
    for (i, k) in candidates {                                              // step 4
        let s = &h.stanzas[k];
        // hpke::open_base validates a profile-0x02 peer P-384 point before
        // any KEM step, local or custodian (issue I2): an invalid point is a
        // failed candidate, never a custody failure. A custodian failure
        // stops opening (CustodyFailed).
        let opened = hpke::open_base(identities[i], h.enc(k), &info, b"", &s[TAG_LEN + h.nenc..])?;
        let Some(mut fk) = opened else { continue };
        if fk.len() != FILE_KEY_LEN {
            fk.zeroize();
            return Err(Error::DecryptionError);
        }
        let mut file_key = [0u8; FILE_KEY_LEN];
        file_key.copy_from_slice(&fk);
        fk.zeroize();
        // Step 5: only the first stanza that opens is checked; no retry
        // after a MAC failure.
        if !ct_eq(&h.header_mac, &header_mac(&file_key, &h.fixed, &h.stanzas, &h.ad)) {
            file_key.zeroize();
            return Err(Error::DecryptionError);
        }
        return Ok((h, file_key, i));
    }
    Err(Error::DecryptionError)
}

// ---------------------------------------------------------------------------
// Signer trailer (SPEC-v2.md 9.3)
// ---------------------------------------------------------------------------

fn sigmsg(profile: u8, signer_kid: &[u8], ad: &[u8], kids: &[[u8; KEY_ID_LEN]], m_sha512: &[u8], m_len: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(SIG_LABEL.len() + 1 + 48 + 64 + 2 + 48 * kids.len() + 64 + 8);
    v.extend_from_slice(SIG_LABEL);
    v.push(profile);
    v.extend_from_slice(signer_kid);
    v.extend_from_slice(&Sha512::digest(ad));
    v.extend_from_slice(&(kids.len() as u16).to_be_bytes());
    for k in kids {
        v.extend_from_slice(k);
    }
    v.extend_from_slice(m_sha512);
    v.extend_from_slice(&m_len.to_be_bytes());
    v
}

fn normalise_kids(kids: &[[u8; KEY_ID_LEN]]) -> Result<Vec<[u8; KEY_ID_LEN]>, Error> {
    let mut out = kids.to_vec();
    out.sort();
    if !(1..=MAX_RECIPIENTS).contains(&out.len()) {
        return Err(invalid("signer recipient list must have 1..1 024 kids"));
    }
    if out.windows(2).any(|w| w[0] == w[1]) {
        return Err(invalid("duplicate recipient kid"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Sealing (SPEC-v2.md 10)
// ---------------------------------------------------------------------------

/// Options of [`seal_stream`] / [`seal`].
#[derive(Default)]
pub struct SealOptions<'a> {
    /// Adds the ML-DSA-87 trailer (FLAGS.SIGNED).
    pub signer: Option<&'a SignerKey>,
    /// The signer's intended recipients; by default the kids of the
    /// recipients (for an epoch recipient from [`epoch_recipient`], the
    /// bundle's IDENTITY_KID, SPEC-v2.md 9.3). Only with `signer`.
    pub signer_recipient_kids: Option<Vec<[u8; KEY_ID_LEN]>>,
    /// Padmé padding (FLAGS.PADDED). Needs `length`.
    pub pad: bool,
    /// Zero tags (FLAGS.ANONYMOUS).
    pub anonymous: bool,
    /// The exact message length, if known. Required with `pad`.
    pub length: Option<u64>,
    /// The TS field; defaults to the current time. Pass `Some(0)` to hide
    /// the sealing time.
    pub ts_ms: Option<u64>,
}

fn check_recipients(profile: u8, recipients: &[&RecipientPublicKey]) -> Result<(), Error> {
    if !(1..=MAX_RECIPIENTS).contains(&recipients.len()) {
        return Err(invalid("number of recipients outside 1..1 024"));
    }
    for (n, r) in recipients.iter().enumerate() {
        if r.profile != profile {
            return Err(Error::BadKey(format!(
                "recipient key of profile 0x{:02x} under profile 0x{profile:02x}", r.profile)));
        }
        if recipients[..n].iter().any(|q| q.bytes == r.bytes) {
            return Err(Error::BadKey("duplicate recipient public key".into()));
        }
        r.check_epoch_window()?;
    }
    Ok(())
}

/// SPEC-v2.md 10 step 1 (TSEAL-00102, review B7): with a declared message
/// length `L`, the payload plaintext length (`L + trailer`, or
/// `padme(8 + L + trailer)` with `pad`) must fit in [`MAX_PAYLOAD_LEN`];
/// checked with overflow-safe arithmetic before anything is written.
/// Returns the payload plaintext length.
fn declared_payload_len(length: u64, trailer_len: u64, pad: bool) -> Result<u64, Error> {
    let too_long = || invalid("declared length exceeds the payload limit");
    if length > MAX_PAYLOAD_LEN {
        return Err(too_long());
    }
    let body = length.checked_add(trailer_len).ok_or_else(too_long)?;
    let plen = if pad { body.checked_add(8).and_then(padme).ok_or_else(too_long)? } else { body };
    if plen > MAX_PAYLOAD_LEN {
        return Err(too_long());
    }
    Ok(plen)
}

/// A uniformly random permutation from the OS CSPRNG (Fisher-Yates with
/// rejection sampling), so stanza order does not reveal the caller's order.
fn shuffled<'r>(items: &[&'r RecipientPublicKey]) -> Result<Vec<&'r RecipientPublicKey>, Error> {
    let mut v = items.to_vec();
    for i in (1..v.len()).rev() {
        let bound = (i + 1) as u32;
        let zone = u32::MAX - (u32::MAX % bound);
        let j = loop {
            let mut b = [0u8; 4];
            fill_random(&mut b)?;
            let x = u32::from_be_bytes(b);
            if x < zone {
                break (x % bound) as usize;
            }
        };
        v.swap(i, j);
    }
    Ok(v)
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Seals the message read from `src` to `recipients`, writing the envelope
/// to `dst`, in constant memory. A source that yields a different number of
/// bytes than `opts.length` aborts with `InvalidFormat`, as does a source
/// longer than the payload limit; on abort `dst` holds a partial, unopenable
/// envelope. A declared `opts.length` whose payload (with the trailer, and
/// padded with `pad`) would exceed [`MAX_PAYLOAD_LEN`] is `InvalidFormat`
/// before any byte is written, and so is an epoch recipient whose bundle's
/// validity window has passed (`BadKey`; TSEAL-00102).
pub fn seal_stream<R: Read + ?Sized, W: Write + ?Sized>(
    src: &mut R,
    dst: &mut W,
    recipients: &[&RecipientPublicKey],
    ad: &[u8],
    profile: u8,
    opts: &SealOptions<'_>,
) -> Result<(), Error> {
    if profile_nenc(profile).is_none() {                                    // step 1
        return Err(invalid(format!("unknown profile 0x{profile:02x}")));
    }
    check_recipients(profile, recipients)?;
    if ad.len() > MAX_AD_LEN {
        return Err(invalid("AD exceeds 65 536 bytes"));
    }
    let ts_ms = opts.ts_ms.unwrap_or_else(now_ms);
    if ts_ms >= 1 << 48 {
        return Err(invalid("ts_ms outside the 48-bit range"));
    }
    let kids = match (opts.signer, &opts.signer_recipient_kids) {
        (Some(_), Some(k)) => Some(normalise_kids(k)?),
        (Some(_), None) => Some(normalise_kids(&recipients.iter().map(|r| r.trailer_kid()).collect::<Vec<_>>())?),
        (None, Some(_)) => return Err(invalid("signer_recipient_kids without a signer")),
        (None, None) => None,
    };
    let trailer_len = kids.as_ref().map_or(0, |k| TRAILER_FIXED_LEN + KEY_ID_LEN * k.len()) as u64;
    if opts.pad && opts.length.is_none() {
        return Err(invalid("pad needs a source of known length (SealOptions::length)"));
    }
    if let Some(l) = opts.length {
        declared_payload_len(l, trailer_len, opts.pad)?;
    }

    let flags = (if kids.is_some() { FLAG_SIGNED } else { 0 })
        | (if opts.anonymous { FLAG_ANONYMOUS } else { 0 })
        | (if opts.pad { FLAG_PADDED } else { 0 });
    let fixed = fixed(ts_ms, profile, flags, ad.len(), recipients.len());     // step 3
    let mut file_key = [0u8; FILE_KEY_LEN];
    fill_random(&mut file_key)?;                                            // step 2
    let result = seal_body(src, dst, recipients, ad, profile, opts, &fixed, &file_key, kids.as_deref(), trailer_len);
    file_key.zeroize();                                                     // step 8
    result
}

#[allow(clippy::too_many_arguments)]
fn seal_body<R: Read + ?Sized, W: Write + ?Sized>(
    src: &mut R,
    dst: &mut W,
    recipients: &[&RecipientPublicKey],
    ad: &[u8],
    profile: u8,
    opts: &SealOptions<'_>,
    fixed: &[u8; FIXED_LEN],
    file_key: &[u8; FILE_KEY_LEN],
    kids: Option<&[[u8; KEY_ID_LEN]]>,
    trailer_len: u64,
) -> Result<(), Error> {
    let mut stanzas = Vec::with_capacity(recipients.len());
    for r in shuffled(recipients)? {                                        // step 4
        stanzas.push(make_stanza(file_key, r, fixed, opts.anonymous)?);
    }
    let mac = header_mac(file_key, fixed, &stanzas, ad);                     // step 5
    write_all(dst, fixed)?;
    for s in &stanzas {
        write_all(dst, s)?;
    }
    write_all(dst, &mac)?;
    write_all(dst, ad)?;

    let mut salt = [0u8; SALT_LEN];                                         // step 6
    fill_random(&mut salt)?;
    let keys = cobblestone_keys(file_key, &salt, &payload_context(&fixed[..PREFIX_LEN], ad));
    write_all(dst, &salt)?;
    write_all(dst, &keys.commitment)?;
    let mut w = ChunkWriter { aead: aes(&keys.key), base: keys.base_nonce, dst, i: 0, buf: Vec::with_capacity(CHUNK_SIZE) };
    drop(keys);
    if opts.pad {                                                           // step 7
        // seal_stream checked the declared length (no overflow).
        let body_len = opts.length.unwrap_or(0).checked_add(trailer_len).ok_or(Error::Internal("length"))?;
        w.write(&body_len.to_be_bytes())?;
    }
    let mut m_hash = kids.map(|_| Sha512::new());
    let mut m_len: u64 = 0;
    let max_m = MAX_PAYLOAD_LEN;
    let mut block = Zeroizing::new(vec![0u8; IO_BLOCK]);
    loop {
        let want = match opts.length {
            None => IO_BLOCK,
            // One byte past the declared length detects a longer source.
            Some(l) => (IO_BLOCK as u64).min((l - m_len.min(l)).saturating_add(1)) as usize,
        };
        let n = loop {
            match src.read(&mut block[..want]) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Io(e)),
            }
        };
        if n == 0 {
            break;
        }
        m_len += n as u64;
        if opts.length.is_some_and(|l| m_len > l) {
            return Err(invalid("source is longer than the declared length"));
        }
        if m_len > max_m {
            return Err(invalid("message exceeds the payload limit"));
        }
        if let Some(h) = m_hash.as_mut() {
            h.update(&block[..n]);
        }
        w.write(&block[..n])?;
    }
    block.zeroize();
    if opts.length.is_some_and(|l| m_len != l) {
        return Err(invalid("source is shorter than the declared length"));
    }
    if let (Some(kids), Some(h), Some(signer)) = (kids, m_hash, opts.signer) {
        let signer_kid = signer.key_id();
        let sig = signer.sign(&sigmsg(profile, &signer_kid, ad, kids, &h.finalize(), m_len))?;
        w.write(&signer_kid)?;
        for k in kids {
            w.write(k)?;
        }
        w.write(&(kids.len() as u16).to_be_bytes())?;
        w.write(&sig)?;
    }
    if opts.pad {
        let plen = declared_payload_len(m_len, trailer_len, false)?.checked_add(8).ok_or(Error::Internal("length"))?;
        let mut zeros = declared_payload_len(m_len, trailer_len, true)? - plen;
        let z = [0u8; 4096];
        while zeros > 0 {
            let n = zeros.min(z.len() as u64) as usize;
            w.write(&z[..n])?;
            zeros -= n as u64;
        }
    }
    w.finish()
}

/// One-shot [`seal_stream`] over an in-memory message (sets `length`).
pub fn seal(message: &[u8], recipients: &[&RecipientPublicKey], ad: &[u8], profile: u8, opts: &SealOptions<'_>) -> Result<Vec<u8>, Error> {
    let len = message.len() as u64;
    if opts.length.is_some_and(|l| l != len) {
        return Err(invalid("SealOptions::length differs from the message length"));
    }
    let o = SealOptions {
        signer: opts.signer,
        signer_recipient_kids: opts.signer_recipient_kids.clone(),
        pad: opts.pad,
        anonymous: opts.anonymous,
        length: Some(len),
        ts_ms: opts.ts_ms,
    };
    let mut out = Vec::new();
    let mut src = message;
    seal_stream(&mut src, &mut out, recipients, ad, profile, &o)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Opening (SPEC-v2.md 11)
// ---------------------------------------------------------------------------

/// Options of [`open_stream`] / [`open`] / [`open_file`].
pub struct OpenOptions<'a> {
    /// Signer public keys the caller trusts.
    pub trusted_signers: &'a [&'a SignerPublicKey],
    /// An unsigned envelope or an untrusted signer is `SignerError`.
    pub require_signer: bool,
    /// Overrides the kid checked against a signed envelope's recipient list
    /// (an envelope opened through an archive key after re-wrap; SPEC-v2.md
    /// 9.3 step 3). Without it the kid is derived from the identity that
    /// opened the stanza ([`Identity::recipient_kid`]: for an epoch identity
    /// the IDENTITY_KID of its verified bundle). It may not be combined with
    /// an epoch identity (`InvalidFormat`: that path is derived, never
    /// supplied). It is TRUSTED INPUT: recipient binding on this path holds
    /// only for a kid taken from the opener's own records (an archive record
    /// this identity wrote when it re-wrapped its own envelope), never for one
    /// received with the envelope or from its sender (security-argument issue
    /// I7). With a supplied kid the caller MUST pass exactly ONE identity,
    /// the one the kid belongs to: zero or several identities is
    /// `InvalidFormat`, checked before any secret is used (SPEC-v2.md 9.3
    /// step 3, TSEAL-00102). The 48-byte length is enforced by the type.
    pub recipient_kid: Option<[u8; KEY_ID_LEN]>,
    /// `max_anonymous_stanzas` (SPEC-v2.md 6.3), this opener's bound for
    /// ANONYMOUS envelopes: an anonymous envelope with NRECIP above it is
    /// `InvalidFormat` at parse. Default 1 024 (the format maximum); `0`
    /// refuses every anonymous envelope. Tagged envelopes are bounded by
    /// [`MAX_TAGGED_CANDIDATES`] instead.
    pub max_anonymous_stanzas: usize,
}

impl Default for OpenOptions<'_> {
    fn default() -> Self {
        Self { trusted_signers: &[], require_signer: false, recipient_kid: None, max_anonymous_stanzas: MAX_RECIPIENTS }
    }
}

/// Exactly one of: unsigned; signed and verified by a kid; signed by a kid
/// not in `trusted_signers` (never treat it as authenticated).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignerStatus {
    Unsigned,
    Verified([u8; KEY_ID_LEN]),
    Unverified([u8; KEY_ID_LEN]),
}

/// What a successful open reports.
#[derive(Clone, Debug)]
pub struct OpenResult {
    pub profile: u8,
    pub flags: u16,
    pub ts_ms: u64,
    pub ad: Vec<u8>,
    pub nrecip: usize,
    pub recipient_kid: [u8; KEY_ID_LEN],
    pub message_length: u64,
    pub signer: SignerStatus,
}

/// Removes padding and holds back the signer trailer (SPEC-v2.md 9).
struct Framer<'w, W: Write + ?Sized> {
    out: &'w mut W,
    padded: bool,
    signed: bool,
    p_len: u64,
    prefix: Vec<u8>,
    body_len: Option<u64>,
    body_seen: u64,
    pad_ok: bool,
    hold: Vec<u8>,
    m_hash: Sha512,
    m_len: u64,
}

impl<W: Write + ?Sized> Drop for Framer<'_, W> {
    fn drop(&mut self) {
        // Held-back plaintext is wiped on every path (TSEAL-00102, B8).
        self.hold.zeroize();
        self.prefix.zeroize();
    }
}

impl<W: Write + ?Sized> Framer<'_, W> {
    fn feed(&mut self, mut data: &[u8]) -> Result<(), Error> {
        self.p_len += data.len() as u64;
        if !self.padded {
            return self.body(data);
        }
        if self.body_len.is_none() {
            let need = (8 - self.prefix.len()).min(data.len());
            self.prefix.extend_from_slice(&data[..need]);
            data = &data[need..];
            if self.prefix.len() < 8 {
                return Ok(());
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&self.prefix);
            self.body_len = Some(u64::from_be_bytes(b));
        }
        let remaining = self.body_len.unwrap_or(0) - self.body_seen;
        let take = remaining.min(data.len() as u64) as usize;
        let (body, padding) = data.split_at(take);
        self.body_seen += take as u64;
        if padding.iter().any(|&b| b != 0) {
            self.pad_ok = false;
        }
        self.body(body)
    }

    fn body(&mut self, data: &[u8]) -> Result<(), Error> {
        if !self.signed {
            return self.release(data);
        }
        self.hold.extend_from_slice(data);
        if self.hold.len() > TRAILER_MAX_LEN {
            let excess = self.hold.len() - TRAILER_MAX_LEN;
            let out: Zeroizing<Vec<u8>> = Zeroizing::new(self.hold.drain(..excess).collect());
            self.release(&out)?;
        }
        Ok(())
    }

    fn release(&mut self, data: &[u8]) -> Result<(), Error> {
        if !data.is_empty() {
            self.m_hash.update(data);
            self.m_len += data.len() as u64;
            write_all(self.out, data)?;
        }
        Ok(())
    }

    fn check_padding(&self) -> Result<(), Error> {
        if !self.padded {
            return Ok(());
        }
        // `LEN <= len(P) - 8` first, so `8 + LEN` cannot overflow (SPEC-v2.md
        // 9.2, TSEAL-00102).
        let ok = match self.body_len {
            Some(bl) => self.p_len >= 8 && bl <= self.p_len - 8 && padme(bl + 8) == Some(self.p_len) && self.pad_ok,
            None => false,
        };
        if ok { Ok(()) } else { Err(Error::DecryptionError) }
    }
}

/// Opens an envelope from `src`, streaming the message to `dst`.
///
/// WARNING (SPEC-v2.md 11, "Release of plaintext"): bytes reach `dst` as
/// soon as their chunk verifies, after the header MAC, the AD and the
/// payload commitment have verified. A failure at a later chunk, in the
/// padding or in the signer trailer returns an error and INVALIDATES
/// everything already written; the caller must discard it. With
/// FLAGS.SIGNED the last 53 829 message bytes are held back until the
/// signature has verified. Use [`open_file`] (temporary name + rename) or
/// [`open`] to never see unauthenticated output.
///
/// Tagged envelopes: at most [`MAX_TAGGED_CANDIDATES`] tag-matching stanzas
/// are attempted per identity. Signed envelopes: recipient binding is checked
/// only when the signer is in `trusted_signers` and its signature verified;
/// an unknown signer is reported [`SignerStatus::Unverified`] without the
/// binding check (SPEC-v2.md 9.3 step 3, TSEAL-00102).
pub fn open_stream<R: Read + ?Sized, W: Write + ?Sized>(
    src: &mut R,
    dst: &mut W,
    identities: &[&Identity],
    expected_ad: &[u8],
    opts: &OpenOptions<'_>,
) -> Result<OpenResult, Error> {
    if opts.recipient_kid.is_some() {
        // SPEC-v2.md 9.3 step 3 (TSEAL-00102): the supplied kid belongs to
        // exactly one identity; checked before any secret is used.
        if identities.len() != 1 {
            return Err(invalid("recipient_kid needs exactly one identity, the one it belongs to"));
        }
        if identities[0].epoch_kid.is_some() {
            return Err(invalid(
                "recipient_kid cannot be supplied for an epoch identity (its kid is derived from the verified bundle)"));
        }
    }
    let (h, mut file_key, who) = open_header(src, identities, opts.max_anonymous_stanzas)?; // steps 1-5
    let r = open_after_header(src, dst, &h, &file_key, identities[who], expected_ad, opts);
    file_key.zeroize();
    r
}

fn open_after_header<R: Read + ?Sized, W: Write + ?Sized>(
    src: &mut R,
    dst: &mut W,
    h: &Header,
    file_key: &[u8; FILE_KEY_LEN],
    ident: &Identity,
    expected_ad: &[u8],
    opts: &OpenOptions<'_>,
) -> Result<OpenResult, Error> {
    // Step 6: lengths are public; bytes compared in constant time.
    if !ct_eq(&h.ad, expected_ad) {
        return Err(Error::DecryptionError);
    }
    let signed = h.flags & FLAG_SIGNED != 0;
    let mut framer = Framer {
        out: dst, padded: h.flags & FLAG_PADDED != 0, signed, p_len: 0, prefix: Vec::new(),
        body_len: None, body_seen: 0, pad_ok: true, hold: Vec::new(), m_hash: Sha512::new(), m_len: 0,
    };
    let ctx = payload_context(h.prefix(), &h.ad);
    chunked_open(src, &mut |pt| framer.feed(pt), file_key, &ctx)?;            // steps 7-8
    framer.check_padding()?;                                                 // step 9
    let my_kid = opts.recipient_kid.unwrap_or_else(|| ident.recipient_kid());
    let signer = if signed {
        finish_trailer(&mut framer, h, opts, &my_kid)?
    } else if opts.require_signer {
        return Err(Error::SignerError("envelope is not signed".into()));
    } else {
        SignerStatus::Unsigned
    };
    Ok(OpenResult {
        profile: h.profile, flags: h.flags, ts_ms: h.ts_ms, ad: h.ad.clone(), nrecip: h.nrecip,
        recipient_kid: my_kid, message_length: framer.m_len, signer,
    })
}

fn finish_trailer<W: Write + ?Sized>(
    framer: &mut Framer<'_, W>,
    h: &Header,
    opts: &OpenOptions<'_>,
    my_kid: &[u8; KEY_ID_LEN],
) -> Result<SignerStatus, Error> {
    // Wiped on every path out of this function (TSEAL-00102, B8).
    let hold = Zeroizing::new(std::mem::take(&mut framer.hold));
    if hold.len() < TRAILER_MIN_LEN {
        return Err(Error::SignerError("signer trailer too short".into()));
    }
    let sig = &hold[hold.len() - MLDSA87_SIG_LEN..];
    let nb = &hold[hold.len() - MLDSA87_SIG_LEN - 2..hold.len() - MLDSA87_SIG_LEN];
    let n = u16::from_be_bytes([nb[0], nb[1]]) as usize;
    if !(1..=MAX_RECIPIENTS).contains(&n) {
        return Err(Error::SignerError("signer trailer recipient count outside 1..1 024".into()));
    }
    let tlen = TRAILER_FIXED_LEN + KEY_ID_LEN * n;
    if hold.len() < tlen {
        return Err(Error::SignerError("signer trailer too short".into()));
    }
    let trailer = &hold[hold.len() - tlen..];
    let mut signer_kid = [0u8; KEY_ID_LEN];
    signer_kid.copy_from_slice(&trailer[..KEY_ID_LEN]);
    let kids: Vec<[u8; KEY_ID_LEN]> = trailer[KEY_ID_LEN..KEY_ID_LEN * (n + 1)]
        .chunks(KEY_ID_LEN)
        .map(|c| c.try_into().expect("48-byte chunk"))
        .collect();
    if kids.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::SignerError("signer trailer recipient kids not strictly ascending".into()));
    }
    let rest = &hold[..hold.len() - tlen];
    let mut m_hash = framer.m_hash.clone();
    m_hash.update(rest);
    let m_len = framer.m_len + rest.len() as u64;
    let pk = opts.trusted_signers.iter().find(|p| p.key_id() == signer_kid);
    if let Some(pk) = pk {
        let msg = sigmsg(h.profile, &signer_kid, &h.ad, &kids, &m_hash.finalize(), m_len);
        if !verify_sig(pk, &msg, sig) {
            return Err(Error::SignerError("signature does not verify".into()));
        }
        // Step 3, only for a verified trailer (TSEAL-00102): an unknown
        // signer's trailer is unauthenticated (anyone who can seal can write
        // any list), so a binding failure there proves nothing.
        if !kids.contains(my_kid) {
            return Err(Error::SignerError("this recipient is not in the signer's recipient list".into()));
        }
    } else if opts.require_signer {
        return Err(Error::SignerError("signer is not trusted".into()));
    }
    framer.release(rest)?;
    Ok(if pk.is_some() { SignerStatus::Verified(signer_kid) } else { SignerStatus::Unverified(signer_kid) })
}

/// One-shot open. Returns (message, result); nothing is returned on failure.
pub fn open(envelope: &[u8], identities: &[&Identity], expected_ad: &[u8], opts: &OpenOptions<'_>) -> Result<(Vec<u8>, OpenResult), Error> {
    let mut out = Vec::new();
    let mut src = envelope;
    match open_stream(&mut src, &mut out, identities, expected_ad, opts) {
        Ok(r) => Ok((out, r)),
        Err(e) => {
            out.zeroize();
            Err(e)
        }
    }
}

/// The default file API (SPEC-v2.md 11): the message is written to a
/// temporary file in the destination directory and renamed to `dst_path`
/// only after the final chunk (and, if signed, the signature and recipient
/// binding) verified; on any failure the temporary file is removed and
/// `dst_path` is untouched.
///
/// The temporary file (TSEAL-00102, review B1) is created exclusively
/// (`create_new`: `O_CREAT | O_EXCL`, so an existing file or symbolic link at
/// that name is an error and no link is followed), with mode `0600` on Unix
/// (readable and writable by the owner only; the renamed file keeps it),
/// written only through the handle that created it, and flushed to stable
/// storage (`sync_all`) before the rename.
pub fn open_file(src_path: &Path, dst_path: &Path, identities: &[&Identity], expected_ad: &[u8], opts: &OpenOptions<'_>) -> Result<OpenResult, Error> {
    let dir = match dst_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    let base = dst_path.file_name().ok_or_else(|| invalid("destination has no file name"))?.to_string_lossy().into_owned();
    let mut rnd = [0u8; 8];
    fill_random(&mut rnd)?;
    let suffix: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".{base}.{suffix}.partial"));
    let result = (|| {
        let mut src = io::BufReader::new(fs::File::open(src_path).map_err(Error::Io)?);
        let mut oo = fs::OpenOptions::new();
        oo.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            oo.mode(0o600);
        }
        let f = oo.open(&tmp).map_err(Error::Io)?;
        let mut out = io::BufWriter::new(f);
        let r = open_stream(&mut src, &mut out, identities, expected_ad, opts)?;
        let f = out.into_inner().map_err(|e| Error::Io(e.into_error()))?;
        f.sync_all().map_err(Error::Io)?;
        drop(f);
        fs::rename(&tmp, dst_path).map_err(Error::Io)?;
        Ok(r)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

// ---------------------------------------------------------------------------
// Re-wrapping (SPEC-v2.md 12)
// ---------------------------------------------------------------------------

/// Re-wraps the envelope in `src` to `new_recipients`, writing it to `dst`.
/// Runs opening steps 1-5 and the payload-commitment check (step 7), wraps
/// the same file key under `FIXED'` (only NRECIP changed), and copies the
/// payload byte for byte. The ANONYMOUS flag is kept. `max_anonymous_stanzas`
/// has the meaning of [`OpenOptions::max_anonymous_stanzas`] (0 refuses every
/// anonymous envelope); an epoch recipient among `new_recipients` whose
/// validity window has passed is `BadKey` (TSEAL-00102).
///
/// Forward secrecy (SPEC-v2.md 13): a recipient re-wraps each envelope it
/// received under an epoch key to its archive key, records the epoch
/// identity's [`Identity::recipient_kid`] (the bundle's IDENTITY_KID) in its
/// own archive record for later signed opens, and destroys the epoch seed at
/// NOT_AFTER plus its grace period.
pub fn rewrap_stream<R: Read + ?Sized, W: Write + ?Sized>(
    src: &mut R,
    dst: &mut W,
    identities: &[&Identity],
    new_recipients: &[&RecipientPublicKey],
    max_anonymous_stanzas: usize,
) -> Result<(), Error> {
    let (h, mut file_key, _who) = open_header(src, identities, max_anonymous_stanzas)?;
    let r = rewrap_after_header(src, dst, &h, &file_key, new_recipients);
    file_key.zeroize();
    r
}

fn rewrap_after_header<R: Read + ?Sized, W: Write + ?Sized>(
    src: &mut R,
    dst: &mut W,
    h: &Header,
    file_key: &[u8; FILE_KEY_LEN],
    new_recipients: &[&RecipientPublicKey],
) -> Result<(), Error> {
    check_recipients(h.profile, new_recipients)?;
    let head = read_up_to(src, SALT_LEN + COMMITMENT_LEN)?;
    if head.len() != SALT_LEN + COMMITMENT_LEN {
        return Err(Error::DecryptionError);
    }
    let keys = cobblestone_keys(file_key, &head[..SALT_LEN], &payload_context(h.prefix(), &h.ad));
    if !ct_eq(&head[SALT_LEN..], &keys.commitment) {
        return Err(Error::DecryptionError);
    }
    drop(keys);
    let mut fixed2 = h.fixed;
    fixed2[14..16].copy_from_slice(&(new_recipients.len() as u16).to_be_bytes());
    let anonymous = h.flags & FLAG_ANONYMOUS != 0;
    let mut stanzas = Vec::with_capacity(new_recipients.len());
    for r in shuffled(new_recipients)? {
        stanzas.push(make_stanza(file_key, r, &fixed2, anonymous)?);
    }
    let mac = header_mac(file_key, &fixed2, &stanzas, &h.ad);
    write_all(dst, &fixed2)?;
    for s in &stanzas {
        write_all(dst, s)?;
    }
    write_all(dst, &mac)?;
    write_all(dst, &h.ad)?;
    write_all(dst, &head)?;
    let mut block = vec![0u8; 1 << 20];
    loop {
        let n = match src.read(&mut block) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        };
        write_all(dst, &block[..n])?;
    }
}

/// One-shot [`rewrap_stream`].
pub fn rewrap(envelope: &[u8], identities: &[&Identity], new_recipients: &[&RecipientPublicKey]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut src = envelope;
    rewrap_stream(&mut src, &mut out, identities, new_recipients, MAX_RECIPIENTS)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Inspection
// ---------------------------------------------------------------------------

/// Public header fields. NOTHING here is authenticated: the header MAC can
/// be checked only with a file key (open or rewrap).
#[derive(Clone, Debug)]
pub struct Inspection {
    pub ts_ms: u64,
    pub profile: u8,
    pub flags: u16,
    pub signed: bool,
    pub anonymous: bool,
    pub padded: bool,
    pub nrecip: usize,
    pub tags: Vec<[u8; TAG_LEN]>,
    pub ad: Vec<u8>,
    pub header_length: usize,
    pub payload_length: usize,
    /// For each recipient passed in, the stanza indices whose tag matches
    /// (what anyone holding that public key can learn, SPEC-v2.md 19).
    pub matching_stanzas: Vec<Vec<usize>>,
}

/// Parses the header without secrets.
pub fn inspect(envelope: &[u8], recipients: &[&RecipientPublicKey]) -> Result<Inspection, Error> {
    let mut src = envelope;
    let h = read_header(&mut src, MAX_RECIPIENTS)?;
    let mut matching = Vec::new();
    if h.flags & FLAG_ANONYMOUS == 0 {
        for r in recipients {
            if r.profile != h.profile {
                matching.push(Vec::new());
                continue;
            }
            matching.push((0..h.nrecip).filter(|&k| h.stanzas[k][..TAG_LEN] == stanza_tag(&r.bytes, h.enc(k))).collect());
        }
    }
    Ok(Inspection {
        ts_ms: h.ts_ms, profile: h.profile, flags: h.flags,
        signed: h.flags & FLAG_SIGNED != 0, anonymous: h.flags & FLAG_ANONYMOUS != 0,
        padded: h.flags & FLAG_PADDED != 0, nrecip: h.nrecip,
        tags: h.stanzas.iter().map(|s| s[..TAG_LEN].try_into().expect("tag")).collect(),
        ad: h.ad.clone(), header_length: h.length(), payload_length: envelope.len() - h.length(),
        matching_stanzas: matching,
    })
}

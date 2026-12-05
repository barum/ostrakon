// SPDX-License-Identifier: Apache-2.0

//! Epoch recipient keys (SPEC-v2.md 13; TSEAL-00082, the Rust half of
//! remediation V2.8 after the Python reference and the Go port, TSEAL-00078).
//!
//! An identity key is a long-term ML-DSA-87 key. An epoch bundle publishes a
//! short-lived recipient public key signed by it:
//!
//! ```text
//! EPOCH_BUNDLE = BVER(1)=0x01 || PROFILE(1) || IDENTITY_KID(48) ||
//!                NOT_BEFORE(8) || NOT_AFTER(8) || SEQ(8) || EPOCH_PK(Npk) ||
//!                BSIG(4 627)
//! BSIG = ML-DSA-87.Sign(sk_identity, "ostrakon-seal v2 epoch\0" ||
//!                       EPOCH_BUNDLE[0 : len - 4 627], ctx = "")
//! ```
//!
//! Every bundle failure is [`Error::BadKey`]. Both profiles are supported
//! (profile `0x02` since TSEAL-00097); an epoch seed is 64 bytes for `0x01`
//! and 32 bytes for `0x02`.

use super::{
    Decapsulator, EpochWindow, Error, Identity, KEY_ID_LEN, MLDSA87_SIG_LEN, MLKEM1024_PK_LEN,
    P384KeyExchange, PROFILE_MLKEM1024, PROFILE_MLKEM1024_P384, RecipientPublicKey, SignerKey,
    SignerPublicKey, invalid, verify_sig,
};

/// BVER of the only bundle version (SPEC-v2.md 13).
pub const EPOCH_BUNDLE_VERSION: u8 = 0x01;
/// How often a new epoch key is issued (7 days, in seconds).
pub const EPOCH_PERIOD: u64 = 7 * 86_400;
/// The overlap of one epoch with the next (1 day, in seconds).
pub const EPOCH_OVERLAP: u64 = 86_400;
/// The default bound on NOT_AFTER - NOT_BEFORE: a 7-day epoch plus 1 day of
/// overlap (8 days).
pub const DEFAULT_EPOCH_MAX_LIFETIME: u64 = EPOCH_PERIOD + EPOCH_OVERLAP;
/// BVER || PROFILE || IDENTITY_KID || NOT_BEFORE || NOT_AFTER || SEQ.
pub const EPOCH_HEAD_LEN: usize = 1 + 1 + KEY_ID_LEN + 8 + 8 + 8; // 74

const EPOCH_LABEL: &[u8] = b"ostrakon-seal v2 epoch\0";

/// EPOCH_PK length per profile (SPEC-v2.md 3.2).
fn profile_npk(profile: u8) -> Option<usize> {
    match profile {
        PROFILE_MLKEM1024 => Some(MLKEM1024_PK_LEN),
        PROFILE_MLKEM1024_P384 => Some(1_665),
        _ => None,
    }
}

fn bad(s: &str) -> Error {
    Error::BadKey(s.into())
}

/// A parsed epoch bundle. [`EpochBundle::from_bytes`] checks structure only;
/// seal to an epoch key only through [`epoch_recipient`], which verifies it.
///
/// The epoch public key is exposed only as raw bytes
/// ([`EpochBundle::epoch_public_key_bytes`]), never as a sealable
/// [`RecipientPublicKey`]: an unverified bundle's key must not reach the
/// sealing functions (SPEC-v2.md 13, TSEAL-00102, review B5):
///
/// ```compile_fail
/// // The parsed (unverified) bundle's key is not reachable as a recipient.
/// fn sealable(b: &ostrakon_seal::v2::EpochBundle) -> &ostrakon_seal::v2::RecipientPublicKey {
///     &b.epoch_public_key
/// }
/// ```
#[derive(Clone, Debug)]
pub struct EpochBundle {
    pub version: u8,
    pub profile: u8,
    pub identity_kid: [u8; KEY_ID_LEN],
    /// Unix seconds.
    pub not_before: u64,
    /// Unix seconds.
    pub not_after: u64,
    pub seq: u64,
    epoch_public_key: RecipientPublicKey,
    pub signature: Vec<u8>,
}

impl EpochBundle {
    /// EPOCH_PK as bytes (not sealable; use [`epoch_recipient`]).
    pub fn epoch_public_key_bytes(&self) -> &[u8] { self.epoch_public_key.to_bytes() }

    /// `kid(PROFILE, EPOCH_PK)` (SPEC-v2.md 5): the epoch key's own kid.
    pub fn epoch_key_id(&self) -> [u8; KEY_ID_LEN] { self.epoch_public_key.key_id() }

    fn signed_part(&self) -> Vec<u8> {
        let pk = self.epoch_public_key.to_bytes();
        let mut out = Vec::with_capacity(EPOCH_HEAD_LEN + pk.len());
        out.extend_from_slice(&[self.version, self.profile]);
        out.extend_from_slice(&self.identity_kid);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.not_after.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(pk);
        out
    }

    fn signed_message(&self) -> Vec<u8> {
        let mut m = EPOCH_LABEL.to_vec();
        m.extend_from_slice(&self.signed_part());
        m
    }

    /// The bundle's encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.signed_part();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Structural parse. Every failure is `BadKey` (SPEC-v2.md 13: any
    /// bundle failure is BadKey), including an EPOCH_PK that fails the
    /// profile's public-key checks.
    pub fn from_bytes(data: &[u8]) -> Result<Self, Error> {
        if data.len() < EPOCH_HEAD_LEN + MLDSA87_SIG_LEN {
            return Err(bad("epoch bundle too short"));
        }
        if data[0] != EPOCH_BUNDLE_VERSION {
            return Err(Error::BadKey(format!("epoch bundle version 0x{:02x} is not 0x01", data[0])));
        }
        let profile = data[1];
        let npk = profile_npk(profile)
            .ok_or_else(|| Error::BadKey(format!("epoch bundle for unknown profile 0x{profile:02x}")))?;
        if data.len() != EPOCH_HEAD_LEN + npk + MLDSA87_SIG_LEN {
            return Err(bad("epoch bundle has the wrong length for its profile"));
        }
        let mut identity_kid = [0u8; KEY_ID_LEN];
        identity_kid.copy_from_slice(&data[2..2 + KEY_ID_LEN]);
        let u = |o: usize| u64::from_be_bytes(data[o..o + 8].try_into().expect("8 bytes"));
        let o = 2 + KEY_ID_LEN;
        let (not_before, not_after, seq) = (u(o), u(o + 8), u(o + 16));
        let o = EPOCH_HEAD_LEN;
        let epoch_public_key = match RecipientPublicKey::from_bytes(profile, &data[o..o + npk]) {
            Ok(k) => k,
            Err(e) => return Err(Error::BadKey(format!("epoch bundle public key: {e}"))),
        };
        Ok(Self {
            version: data[0], profile, identity_kid, not_before, not_after, seq, epoch_public_key,
            signature: data[o + npk..].to_vec(),
        })
    }
}

/// What a sender checks an epoch bundle against.
///
/// Rollback (SPEC-v2.md 13, TSEAL-00102): `SEQ` is scoped per (identity,
/// profile). A sender that remembers nothing cannot detect rollback: an
/// attacker holding an older bundle can serve it until its NOT_AFTER, a
/// window of up to `max_lifetime` after its NOT_BEFORE. Persist the
/// last accepted bundle per (identity, profile) and pass it as `previous`
/// (or its SEQ as `min_seq`), or shorten `max_lifetime`.
#[derive(Clone, Copy)]
pub struct EpochPolicy<'a> {
    /// The identity public keys the caller trusts; the bundle's IDENTITY_KID
    /// must be the kid of one of them and BSIG must verify under it.
    pub pinned: &'a [&'a SignerPublicKey],
    /// The current time in Unix seconds for verifying this bundle; `None`
    /// means the system clock. It is never stored: sealing and re-wrapping
    /// re-check the window against the system clock (SPEC-v2.md 10 step 1).
    pub now_unix: Option<u64>,
    /// Bound on NOT_AFTER - NOT_BEFORE in seconds (default
    /// [`DEFAULT_EPOCH_MAX_LIFETIME`], 8 days).
    pub max_lifetime: u64,
    /// Refuses a bundle whose SEQ is lower: pass the highest SEQ seen for
    /// this (identity, profile) (the SHOULD of SPEC-v2.md 13 against
    /// rollback). Remembering it is the caller's job.
    pub min_seq: u64,
    /// The last bundle this sender accepted for the same (identity,
    /// profile), as bytes (TSEAL-00102). It must parse (`BadKey`
    /// otherwise); its IDENTITY_KID and PROFILE must equal the new
    /// bundle's (`InvalidFormat` otherwise: a caller error). The new bundle
    /// is `BadKey` if its SEQ is lower, or if its SEQ is equal and its
    /// signed part (every byte but the trailing BSIG) differs
    /// (equivocation). An equal signed part is accepted even with another
    /// BSIG (an honest hedged re-signature), and so is a higher SEQ.
    pub previous: Option<&'a [u8]>,
}

impl<'a> EpochPolicy<'a> {
    /// The default policy over `pinned`: system clock, 8-day maximum
    /// lifetime, no SEQ floor, no previous bundle.
    pub fn new(pinned: &'a [&'a SignerPublicKey]) -> Self {
        Self { pinned, now_unix: None, max_lifetime: DEFAULT_EPOCH_MAX_LIFETIME, min_seq: 0, previous: None }
    }
}

fn now_unix() -> u64 {
    super::now_unix_secs()
}

/// The previous-bundle rules of SPEC-v2.md 13 (TSEAL-00102).
fn check_previous(new: &EpochBundle, new_bytes: &[u8], previous: &[u8]) -> Result<(), Error> {
    let prev = EpochBundle::from_bytes(previous)
        .map_err(|e| Error::BadKey(format!("previous epoch bundle: {e}")))?;
    if prev.identity_kid != new.identity_kid || prev.profile != new.profile {
        return Err(invalid("previous epoch bundle is for another (identity, profile)"));
    }
    if new.seq < prev.seq {
        return Err(bad("epoch bundle SEQ is below the previous bundle's for this (identity, profile)"));
    }
    // Compare only the signed part: hedged ML-DSA-87 makes a second
    // signature over the same content differ (TSEAL-00102 round 2). Both
    // bundles parsed, so each is longer than BSIG.
    let signed = |b: &[u8]| b.len() - MLDSA87_SIG_LEN;
    if new.seq == prev.seq && new_bytes[..signed(new_bytes)] != previous[..signed(previous)] {
        return Err(bad(
            "epoch bundle has the same SEQ as the previous bundle for this (identity, profile) but different signed content"));
    }
    Ok(())
}

/// Section 13 checks. `window` `None` skips the validity window, the
/// lifetime bound and the SEQ floor (opening with an epoch seed is allowed
/// until the seed is destroyed).
fn verify_bundle(
    data: &[u8],
    profile: Option<u8>,
    pinned: &[&SignerPublicKey],
    window: Option<&EpochPolicy<'_>>,
) -> Result<EpochBundle, Error> {
    let b = EpochBundle::from_bytes(data)?;
    if let Some(p) = profile
        && b.profile != p
    {
        return Err(Error::BadKey(format!(
            "epoch bundle of profile 0x{:02x} under profile 0x{p:02x}", b.profile)));
    }
    let pk = pinned
        .iter()
        .find(|k| k.key_id() == b.identity_kid)
        .ok_or_else(|| bad("epoch bundle IDENTITY_KID is not a pinned identity key"))?;
    if !verify_sig(pk, &b.signed_message(), &b.signature) {
        return Err(bad("epoch bundle signature does not verify"));
    }
    let Some(pol) = window else { return Ok(b) };
    let now = pol.now_unix.unwrap_or_else(now_unix);
    if !(b.not_before <= now && now < b.not_after) {
        return Err(bad("epoch bundle is expired or not yet valid"));
    }
    // NOT_BEFORE <= now < NOT_AFTER: no underflow.
    if b.not_after - b.not_before > pol.max_lifetime {
        return Err(bad("epoch bundle lifetime exceeds the configured maximum"));
    }
    if b.seq < pol.min_seq {
        return Err(bad("epoch bundle SEQ is below the highest seen for this (identity, profile)"));
    }
    if let Some(prev) = pol.previous {
        check_previous(&b, data, prev)?;
    }
    Ok(b)
}

/// Verifies an epoch bundle as a sender must before sealing to it
/// (SPEC-v2.md 13): BVER = 0x01; PROFILE = `profile`; IDENTITY_KID is the kid
/// of a key in `policy.pinned` and BSIG verifies under it; NOT_BEFORE <= now
/// < NOT_AFTER; NOT_AFTER - NOT_BEFORE <= the maximum lifetime; SEQ >=
/// `min_seq`; and, with `policy.previous`, the SEQ rules against the previous
/// bundle. Any failure is `BadKey` (a previous bundle for another identity
/// or profile is `InvalidFormat`); never fall back to another key.
pub fn verify_epoch_bundle(bundle: &[u8], profile: u8, policy: &EpochPolicy<'_>) -> Result<EpochBundle, Error> {
    verify_bundle(bundle, Some(profile), policy.pinned, Some(policy))
}

/// The recipient key to seal to, from a bundle that passes
/// [`verify_epoch_bundle`]. The key carries the bundle's IDENTITY_KID, which
/// a signed seal lists in the trailer's recipient kids by default
/// (SPEC-v2.md 9.3: the identity kid, so the list stays meaningful after the
/// epoch key is destroyed). Seal to an epoch key only through this call, so
/// the bundle is always verified first.
///
/// The key also carries NOT_BEFORE and NOT_AFTER (nothing else), and sealing
/// and re-wrapping check the window again against the system clock
/// (SPEC-v2.md 10 step 1, TSEAL-00102): a key kept past NOT_AFTER is
/// `BadKey` there. `policy.now_unix` applies to this verification only and is
/// never reused at sealing.
pub fn epoch_recipient(bundle: &[u8], profile: u8, policy: &EpochPolicy<'_>) -> Result<RecipientPublicKey, Error> {
    let b = verify_epoch_bundle(bundle, profile, policy)?;
    let mut r = b.epoch_public_key;
    r.epoch_kid = Some(b.identity_kid);
    r.epoch_window = Some(EpochWindow { not_before: b.not_before, not_after: b.not_after });
    Ok(r)
}

impl Identity {
    /// An epoch identity (SPEC-v2.md 13): the epoch private key imported
    /// from its seed and bound to the bundle that published its public key.
    /// The bundle's signature, version and IDENTITY_KID are verified against
    /// `pinned`, and the seed must derive the bundle's EPOCH_PK; any failure
    /// is `BadKey`. The validity window is not checked: a recipient opens
    /// envelopes until it destroys the seed at NOT_AFTER plus its grace
    /// period. The identity's [`Identity::recipient_kid`] is the bundle's
    /// IDENTITY_KID, which opening uses for recipient binding (9.3 step 3,
    /// issue I7); it is derived here, never supplied per envelope.
    pub fn from_epoch_seed(seed: &[u8], bundle: &[u8], pinned: &[&SignerPublicKey]) -> Result<Self, Error> {
        let b = verify_bundle(bundle, None, pinned, None)?;
        let mut id = Identity::from_seed(b.profile, seed)?;
        if id.public != b.epoch_public_key {
            return Err(bad("epoch seed does not derive the bundle's epoch public key"));
        }
        id.epoch_kid = Some(b.identity_kid);
        Ok(id)
    }

    /// An epoch identity whose private key stays with a custodian
    /// (SPEC-v2.md 13 and 14, TSEAL-00102, review B10). The bundle is
    /// verified as in [`Identity::from_epoch_seed`] (signature, BVER,
    /// IDENTITY_KID against `pinned`, the opener's own identity key; any
    /// failure `BadKey`; no validity-window check), and the custodian's key
    /// is the bundle's EPOCH_PK, so the given public key equals EPOCH_PK by
    /// construction. The identity carries the epoch flag: its recipient kid
    /// is the bundle's IDENTITY_KID and a supplied `recipient_kid` is
    /// refused (`InvalidFormat`). `decapsulate` and `exchange` are as in
    /// [`Identity::from_decapsulator`].
    pub fn from_epoch_decapsulator(
        bundle: &[u8],
        pinned: &[&SignerPublicKey],
        decapsulate: Box<dyn Decapsulator + Send + Sync>,
        exchange: Option<Box<dyn P384KeyExchange + Send + Sync>>,
    ) -> Result<Self, Error> {
        let b = verify_bundle(bundle, None, pinned, None)?;
        let mut id = Identity::from_decapsulator(&b.epoch_public_key, decapsulate, exchange)?;
        id.epoch_kid = Some(b.identity_kid);
        Ok(id)
    }
}

/// Signs a bundle for an existing epoch public key. Private: the only public
/// way to obtain a bundle is [`issue_epoch_key`], which never takes a seed
/// (issue I1). Unit tests reach it to build bundles with chosen fields.
pub(super) fn sign_epoch_bundle(
    identity_key: &SignerKey,
    epoch_key: &RecipientPublicKey,
    not_before: u64,
    not_after: u64,
    seq: u64,
) -> Result<EpochBundle, Error> {
    if not_after <= not_before {
        return Err(invalid("not_after must be later than not_before"));
    }
    let mut epoch_public_key = epoch_key.clone();
    epoch_public_key.epoch_kid = None;
    epoch_public_key.epoch_window = None;
    let mut b = EpochBundle {
        version: EPOCH_BUNDLE_VERSION, profile: epoch_key.profile, identity_kid: identity_key.key_id(),
        not_before, not_after, seq, epoch_public_key, signature: Vec::new(),
    };
    b.signature = identity_key.sign(&b.signed_message())?;
    Ok(b)
}

/// Issues a new epoch key (SPEC-v2.md 13) and returns the epoch identity and
/// its bundle.
///
/// The epoch private key is generated from a FRESH seed drawn from the OS
/// CSPRNG, independent of `identity_key` and of every other secret: it is
/// never derived from a long-term secret (issue I1), so destroying the seed
/// leaves nothing to recompute it from. `seq` must increase with every bundle
/// the identity issues (the caller keeps the counter). `not_before` is in
/// Unix seconds (`None`: now); `lifetime` `None` means
/// [`DEFAULT_EPOCH_MAX_LIFETIME`] (a 7-day epoch plus 1 day of overlap; issue
/// the next one every [`EPOCH_PERIOD`]).
///
/// The returned identity is already bound to the bundle (its
/// [`Identity::recipient_kid`] is the identity kid). Keep its seed only until
/// NOT_AFTER plus a grace period, re-wrap what must stay readable to an
/// archive key first (SPEC-v2.md 12), then destroy it.
pub fn issue_epoch_key(
    identity_key: &SignerKey,
    profile: u8,
    not_before: Option<u64>,
    lifetime: Option<u64>,
    seq: u64,
) -> Result<(Identity, EpochBundle), Error> {
    let lifetime = lifetime.unwrap_or(DEFAULT_EPOCH_MAX_LIFETIME);
    if lifetime == 0 {
        return Err(invalid("lifetime must be positive"));
    }
    let not_before = not_before.unwrap_or_else(now_unix);
    let not_after = not_before
        .checked_add(lifetime)
        .ok_or_else(|| invalid("not_after outside the 64-bit range"))?;
    let mut epoch = Identity::generate(profile)?; // fresh seed from getrandom
    let b = sign_epoch_bundle(identity_key, &epoch.public, not_before, not_after, seq)?;
    epoch.epoch_kid = Some(b.identity_kid);
    Ok((epoch, b))
}

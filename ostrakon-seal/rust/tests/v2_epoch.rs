// SPDX-License-Identifier: Apache-2.0

//! OstrakonSeal v2 DRAFT epoch recipient keys (SPEC-v2.md 13; TSEAL-00082),
//! through the public API only. The cross-port records are
//! `conformance/vectors-v2-draft/epoch.json`, consumed by the Rust seal runner;
//! these tests cover what a fixed vector cannot (fresh seeds, issue I1) and
//! every sender-gate check on bundles issued here.

use ostrakon_seal::v2::{
    self, DEFAULT_EPOCH_MAX_LIFETIME, EPOCH_HEAD_LEN, EpochBundle, EpochPolicy, Error, Identity,
    KEY_ID_LEN, MLDSA87_SIG_LEN, MLKEM1024_PK_LEN, OpenOptions, PROFILE_MLKEM1024,
    PROFILE_MLKEM1024_P384, SealOptions, SignerKey, SignerPublicKey, SignerStatus,
};

const NB: u64 = 1_764_892_800; // 2025-12-05T00:00:00Z

/// NOT_BEFORE for tests that seal to the epoch key: one hour before the
/// current time, fixed once per process. Sealing re-checks the window against
/// the system clock (TSEAL-00102), and integration tests cannot reach the
/// crate's `cfg(test)` clock seam.
fn cur_nb() -> u64 {
    static NOW: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *NOW.get_or_init(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() - 3_600
    })
}
const AD: &[u8] = b"epoch test ad";

fn signer(tag: u8) -> SignerKey {
    SignerKey::from_seed(&[tag; 32]).unwrap()
}

fn policy<'a>(pinned: &'a [&'a SignerPublicKey], now: u64) -> EpochPolicy<'a> {
    EpochPolicy { now_unix: Some(now), ..EpochPolicy::new(pinned) }
}

fn is_bad_key<T: std::fmt::Debug>(r: Result<T, Error>) -> bool {
    matches!(r, Err(Error::BadKey(_)))
}

#[test]
fn issue_seal_open_signed_lists_identity_kid() {
    let ik = signer(1);
    let sender = signer(2);
    let (epoch, bundle) = v2::issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(cur_nb()), None, 7).unwrap();
    assert_eq!(bundle.not_after - bundle.not_before, DEFAULT_EPOCH_MAX_LIFETIME);
    assert_eq!(bundle.seq, 7);
    assert_eq!(bundle.identity_kid, ik.key_id());
    assert_eq!(epoch.recipient_kid(), ik.key_id());
    assert_eq!(epoch.epoch_identity_kid(), Some(ik.key_id()));
    let bytes = bundle.to_bytes();
    assert_eq!(bytes.len(), EPOCH_HEAD_LEN + MLKEM1024_PK_LEN + MLDSA87_SIG_LEN);
    assert_eq!(EpochBundle::from_bytes(&bytes).unwrap().to_bytes(), bytes);

    let pinned = [ik.public_key()];
    let r = v2::epoch_recipient(&bytes, PROFILE_MLKEM1024, &policy(&pinned, cur_nb() + 3600)).unwrap();
    assert_eq!(r.epoch_identity_kid(), Some(ik.key_id()));
    assert_eq!(r.key_id(), epoch.key_id());
    let env = v2::seal(b"forward secret", &[&r], AD, PROFILE_MLKEM1024,
                       &SealOptions { signer: Some(&sender), ..Default::default() }).unwrap();

    // The recipient re-imports its epoch seed bound to the bundle.
    let id = Identity::from_epoch_seed(epoch.seed(), &bytes, &pinned).unwrap();
    assert_eq!(id.recipient_kid(), ik.key_id());
    let trusted = [sender.public_key()];
    let opts = OpenOptions { trusted_signers: &trusted, require_signer: true, ..Default::default() };
    let (pt, res) = v2::open(&env, &[&id], AD, &opts).unwrap();
    assert_eq!(pt, b"forward secret");
    assert_eq!(res.recipient_kid, ik.key_id());
    assert_eq!(res.signer, SignerStatus::Verified(sender.key_id()));
    let (pt, _) = v2::open(&env, &[&epoch], AD, &opts).unwrap();
    assert_eq!(pt, b"forward secret");

    // The same seed imported as a plain identity checks the epoch key's own
    // kid, which the trailer does not list.
    let plain = Identity::from_seed(PROFILE_MLKEM1024, epoch.seed()).unwrap();
    assert!(matches!(v2::open(&env, &[&plain], AD, &opts), Err(Error::SignerError(_))));
}

#[test]
fn every_epoch_key_has_a_fresh_seed() {
    let ik = signer(1);
    let (a, ba) = v2::issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(NB), None, 1).unwrap();
    let (b, bb) = v2::issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(NB), None, 1).unwrap();
    assert_ne!(a.seed(), b.seed());
    assert_ne!(ba.epoch_public_key_bytes(), bb.epoch_public_key_bytes());
    // The seed of one epoch does not bind to the other's bundle.
    assert!(is_bad_key(Identity::from_epoch_seed(b.seed(), &ba.to_bytes(), &[ik.public_key()])));
}

#[test]
fn sender_gate_refuses_bad_bundles() {
    let ik = signer(1);
    let other = signer(3);
    let (_, bundle) = v2::issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(NB), None, 5).unwrap();
    let b = bundle.to_bytes();
    let pinned = [ik.public_key()];
    let na = bundle.not_after;
    let ok = |data: &[u8], now: u64| v2::epoch_recipient(data, PROFILE_MLKEM1024, &policy(&pinned, now));

    assert!(ok(&b, NB).is_ok());
    assert!(ok(&b, na - 1).is_ok());
    assert!(is_bad_key(ok(&b, na)));                       // expired at NOT_AFTER
    assert!(is_bad_key(ok(&b, NB - 1)));                   // not yet valid
    let wrong = [other.public_key()];
    assert!(is_bad_key(v2::epoch_recipient(&b, PROFILE_MLKEM1024, &policy(&wrong, NB))));
    assert!(is_bad_key(v2::epoch_recipient(&b, PROFILE_MLKEM1024, &policy(&[], NB))));
    let short = EpochPolicy { max_lifetime: 86_400, ..policy(&pinned, NB) };
    assert!(is_bad_key(v2::epoch_recipient(&b, PROFILE_MLKEM1024, &short)));
    let floor = EpochPolicy { min_seq: 6, ..policy(&pinned, NB) };
    assert!(is_bad_key(v2::epoch_recipient(&b, PROFILE_MLKEM1024, &floor)));
    let floor = EpochPolicy { min_seq: 5, ..policy(&pinned, NB) };
    assert!(v2::epoch_recipient(&b, PROFILE_MLKEM1024, &floor).is_ok());
    // Profile 0x02 requested for a 0x01 bundle.
    assert!(is_bad_key(v2::epoch_recipient(&b, PROFILE_MLKEM1024_P384, &policy(&pinned, NB))));

    // Every byte region tampered: version, profile, kid, window, seq, key, signature.
    let off_na = 2 + KEY_ID_LEN + 8;
    for i in [0, 1, 2, 2 + KEY_ID_LEN, off_na + 7, off_na + 15, EPOCH_HEAD_LEN + 5, b.len() - 1] {
        let mut t = b.clone();
        t[i] ^= 0x01;
        assert!(is_bad_key(ok(&t, NB)), "flip at {i}");
    }
    assert!(is_bad_key(ok(&b[..b.len() - 1], NB)));
    let mut long = b.clone();
    long.push(0);
    assert!(is_bad_key(ok(&long, NB)));
    let mut p3 = b.clone();
    p3[1] = 0x03;
    assert!(is_bad_key(ok(&p3, NB)));
}

#[test]
fn epoch_identity_refuses_supplied_recipient_kid() {
    let ik = signer(1);
    let (epoch, _) = v2::issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(NB), None, 1).unwrap();
    let env = v2::seal(b"m", &[epoch.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let opts = OpenOptions { recipient_kid: Some([7u8; KEY_ID_LEN]), ..Default::default() };
    assert!(matches!(v2::open(&env, &[&epoch], AD, &opts), Err(Error::InvalidFormat(_))));
    let mut sink = Vec::new();
    let mut src = env.as_slice();
    assert!(matches!(v2::open_stream(&mut src, &mut sink, &[&epoch], AD, &opts), Err(Error::InvalidFormat(_))));
    assert!(sink.is_empty());
}

#[test]
fn rewrap_to_archive_then_open_with_record() {
    let ik = signer(1);
    let sender = signer(2);
    let (epoch, bundle) = v2::issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(cur_nb()), None, 1).unwrap();
    let pinned = [ik.public_key()];
    let r = v2::epoch_recipient(&bundle.to_bytes(), PROFILE_MLKEM1024, &policy(&pinned, cur_nb())).unwrap();
    let env = v2::seal(b"archive me", &[&r], AD, PROFILE_MLKEM1024,
                       &SealOptions { signer: Some(&sender), ..Default::default() }).unwrap();
    let archive = Identity::generate(PROFILE_MLKEM1024).unwrap();
    let arch = v2::rewrap(&env, &[&epoch], &[archive.public_key()]).unwrap();
    let record = epoch.recipient_kid();
    drop(epoch); // the epoch seed is destroyed; the archive copy stays readable

    let trusted = [sender.public_key()];
    let opts = OpenOptions { trusted_signers: &trusted, require_signer: true, recipient_kid: Some(record),
                             ..Default::default() };
    let (pt, res) = v2::open(&arch, &[&archive], AD, &opts).unwrap();
    assert_eq!(pt, b"archive me");
    assert_eq!(res.signer, SignerStatus::Verified(sender.key_id()));
    let no_record = OpenOptions { recipient_kid: None, ..opts };
    assert!(matches!(v2::open(&arch, &[&archive], AD, &no_record), Err(Error::SignerError(_))));
}

#[test]
fn issue_argument_checks() {
    let ik = signer(1);
    assert!(matches!(v2::issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(NB), Some(0), 1), Err(Error::InvalidFormat(_))));
    assert!(matches!(v2::issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(u64::MAX), Some(2), 1), Err(Error::InvalidFormat(_))));
    // Profile 0x02 (TSEAL-00097): a 32-byte epoch seed, full round trip.
    let (e2, b2) = v2::issue_epoch_key(&ik, PROFILE_MLKEM1024_P384, Some(cur_nb()), None, 1).unwrap();
    assert_eq!(e2.seed().len(), 32);
    let pinned2 = [ik.public_key()];
    let r2 = v2::epoch_recipient(&b2.to_bytes(), PROFILE_MLKEM1024_P384, &policy(&pinned2, cur_nb())).unwrap();
    assert!(is_bad_key(v2::epoch_recipient(&b2.to_bytes(), PROFILE_MLKEM1024, &policy(&pinned2, NB))));
    let env2 = v2::seal(b"p2 epoch", &[&r2], AD, PROFILE_MLKEM1024_P384, &SealOptions::default()).unwrap();
    let id2 = Identity::from_epoch_seed(e2.seed(), &b2.to_bytes(), &pinned2).unwrap();
    let (pt2, res2) = v2::open(&env2, &[&id2], AD, &OpenOptions::default()).unwrap();
    assert_eq!(pt2, b"p2 epoch");
    assert_eq!(res2.recipient_kid, ik.key_id());
    assert!(matches!(v2::issue_epoch_key(&ik, 0x03, Some(NB), None, 1), Err(Error::InvalidFormat(_))));
    // Default not_before is the current time, so the default policy accepts it.
    let (_, b) = v2::issue_epoch_key(&ik, PROFILE_MLKEM1024, None, None, 1).unwrap();
    let pinned = [ik.public_key()];
    assert!(v2::epoch_recipient(&b.to_bytes(), PROFILE_MLKEM1024, &EpochPolicy::new(&pinned)).is_ok());
}

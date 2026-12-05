// SPDX-License-Identifier: Apache-2.0

//! Opens envelopes sealed by the Python reference (TSEAL-00069): the
//! committed `tests/data/v2_interop_python.json`, or the file named by
//! `OSTRAKON_V2_INTEROP_PYTHON` (set by `tests/v2_interop.sh` for a fresh
//! sample). Keys are derived here from the same labels as
//! `tests/v2_interop.py`, so the check also compares key identifiers. The
//! fixture's epoch section (TSEAL-00082) carries a Python-issued epoch bundle
//! under identity key "I", a signed envelope sealed to it and its re-wrap to
//! identity A.

use std::path::PathBuf;

use ostrakon_seal::v2::{
    self, EpochBundle, EpochPolicy, Error, HEADER_MAC_LEN, Identity, OpenOptions, PROFILE_MLKEM1024,
    PROFILE_MLKEM1024_P384, SignerKey, SignerStatus,
};
use serde_json::Value;
use sha2::{Digest, Sha512};

fn seed(label: &str, n: usize) -> Vec<u8> {
    let mut h = Sha512::new();
    h.update(b"ostrakon-seal v2 interop ");
    h.update(label.as_bytes());
    h.finalize()[..n].to_vec()
}

fn fixture() -> Value {
    let p = std::env::var_os("OSTRAKON_V2_INTEROP_PYTHON").map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/v2_interop_python.json")
    });
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}

fn unhx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).unwrap()
}

#[test]
fn python_sealed_envelopes_open_in_rust() {
    let doc = fixture();
    assert_eq!(doc["sealed_by"], "python");
    let ids: Vec<Identity> = ["A", "B", "C"].iter()
        .map(|x| Identity::from_seed(PROFILE_MLKEM1024, &seed(x, 64)).unwrap())
        .collect();
    let id = |s: &str| &ids[(s.as_bytes()[0] - b'A') as usize];
    let signer = SignerKey::from_seed(&seed("S", 32)).unwrap();
    for (x, i) in ["A", "B", "C"].iter().zip(&ids) {
        assert_eq!(unhx(&doc["kids"][x]), i.key_id(), "kid {x}");
    }
    assert_eq!(unhx(&doc["kids"]["S"]), signer.key_id(), "signer kid");

    let trusted = [signer.public_key()];
    let mut n = 0;
    for c in doc["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let env = unhx(&c["envelope"]);
        let ad = unhx(&c["ad"]);
        let opener = id(c["opener"].as_str().unwrap());
        let opts = OpenOptions {
            trusted_signers: if c["trusted"].as_bool().unwrap() { &trusted } else { &[] },
            ..Default::default()
        };
        let (msg, res) = v2::open(&env, &[opener], &ad, &opts).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(msg.len() as u64, c["message_len"].as_u64().unwrap(), "{name}");
        assert_eq!(Sha512::digest(&msg).to_vec(), unhx(&c["message_sha512"]), "{name}");
        if !c["message"].is_null() {
            assert_eq!(msg, unhx(&c["message"]), "{name}");
        }
        let want = match c["signer"].as_str().unwrap() {
            "unsigned" => SignerStatus::Unsigned,
            "verified" => SignerStatus::Verified(signer.key_id()),
            "unverified" => SignerStatus::Unverified(signer.key_id()),
            s => panic!("{name}: signer {s}"),
        };
        assert_eq!(res.signer, want, "{name}");
        assert_eq!(res.recipient_kid, opener.key_id(), "{name}");
        assert_eq!(res.ad, ad, "{name}");
        // Random access (TSEAL-00099) agrees with the full open.
        let mut ra = v2::open_random_access(std::io::Cursor::new(env.clone()), &[opener], &ad,
                                            &v2::RandomAccessOptions::default())
            .unwrap_or_else(|e| panic!("{name}: random access: {e}"));
        assert_eq!(ra.message_length(), msg.len() as u64, "{name}");
        assert_eq!(ra.read_at(0, msg.len() + 1).unwrap(), msg, "{name}");
        let mid = msg.len() / 2;
        assert_eq!(ra.read_at(mid as u64, 17_000).unwrap(), msg[mid..(mid + 17_000).min(msg.len())], "{name}");
        if !c["original"].is_null() {
            let orig = unhx(&c["original"]);
            let h_old = v2::inspect(&orig, &[]).unwrap().header_length;
            let h_new = v2::inspect(&env, &[]).unwrap().header_length;
            assert_eq!(orig[h_old..], env[h_new..], "rewrap copies the payload byte for byte");
            v2::open(&orig, &[id("A")], &ad, &OpenOptions::default()).unwrap();
            for x in ["B", "C"] {
                v2::open(&env, &[id(x)], &ad, &OpenOptions::default()).unwrap();
            }
        }
        n += 1;
    }
    assert_eq!(n, 11);

    // Generic negatives on the basic envelope.
    let basic = doc["cases"].as_array().unwrap().iter().find(|c| c["name"] == "basic").unwrap();
    let env = unhx(&basic["envelope"]);
    let ad = b"interop ad";
    let flip = |i: usize| { let mut b = env.clone(); b[i] ^= 1; b };
    let stanza = 4 + 1568 + 48;
    let hdr = v2::inspect(&env, &[]).unwrap().header_length;
    assert_eq!(hdr, 16 + stanza + HEADER_MAC_LEN + ad.len());
    let cases: Vec<(Vec<u8>, &[u8])> = vec![
        (env.clone(), b"other ad"),
        (flip(16 + 4 + 1568), ad),       // HPKE ciphertext of the file key
        (flip(16 + stanza), ad),         // header MAC
        (flip(env.len() - 1), ad),       // last chunk tag
        (env[..env.len() - 1].to_vec(), ad),
        (flip(hdr), ad),                 // payload salt
        (flip(hdr + 30), ad),            // payload commitment
    ];
    for (bad, exp_ad) in &cases {
        assert!(matches!(v2::open(bad, &[id("A")], exp_ad, &OpenOptions::default()), Err(Error::DecryptionError)));
    }
    assert!(matches!(v2::open(&env, &[id("C")], ad, &OpenOptions::default()), Err(Error::NoMatchingRecipient)));
    assert!(matches!(v2::open(&flip(16), &[id("A")], ad, &OpenOptions::default()), Err(Error::NoMatchingRecipient)));

    // Tags of a three-recipient envelope: each key matches exactly one stanza.
    let multi = doc["cases"].as_array().unwrap().iter().find(|c| c["name"] == "multi_recipient").unwrap();
    let pks: Vec<_> = ids.iter().map(|i| i.public_key()).collect();
    let ins = v2::inspect(&unhx(&multi["envelope"]), &pks).unwrap();
    let mut m: Vec<usize> = ins.matching_stanzas.iter().map(|v| { assert_eq!(v.len(), 1); v[0] }).collect();
    m.sort();
    assert_eq!(m, [0, 1, 2]);

    // Profile 0x02 parses; this port has no 0x02 identity, so opening is BadKey.
    let p02 = unhx(&doc["profile_02"]);
    let ins = v2::inspect(&p02, &[]).unwrap();
    assert_eq!(ins.profile, PROFILE_MLKEM1024_P384);
    assert_eq!(ins.header_length, 16 + (4 + 1665 + 48) + HEADER_MAC_LEN);
    assert!(matches!(v2::open(&p02, &[id("A")], b"", &OpenOptions::default()), Err(Error::BadKey(_))));

    check_epoch(&doc["epoch"], &ids[0], &signer);
}

/// Epoch section (SPEC-v2.md 13): verify the Python-issued bundle against the
/// pinned identity key "I", bind the epoch seed to it, open the signed
/// envelope (recipient kid = IDENTITY_KID) and its re-wrap to A.
fn check_epoch(e: &Value, a: &Identity, signer: &SignerKey) {
    let ik = SignerKey::from_seed(&seed("I", 32)).unwrap();
    assert_eq!(unhx(&e["identity_kid"]), ik.key_id(), "identity kid");
    let bundle = unhx(&e["bundle"]);
    let now = e["now"].as_u64().unwrap();
    let b = EpochBundle::from_bytes(&bundle).unwrap();
    assert_eq!(b.identity_kid, ik.key_id());
    let pinned = [ik.public_key()];
    let at = |t: u64| EpochPolicy { now_unix: Some(t), ..EpochPolicy::new(&pinned) };
    let r = v2::epoch_recipient(&bundle, PROFILE_MLKEM1024, &at(now)).unwrap();
    assert_eq!(r.epoch_identity_kid(), Some(ik.key_id()));
    assert!(matches!(v2::epoch_recipient(&bundle, PROFILE_MLKEM1024, &at(b.not_before - 1)), Err(Error::BadKey(_))));
    assert!(matches!(v2::epoch_recipient(&bundle, PROFILE_MLKEM1024, &at(b.not_after)), Err(Error::BadKey(_))));
    let wrong = [signer.public_key()];
    let wrong_pol = EpochPolicy { now_unix: Some(now), ..EpochPolicy::new(&wrong) };
    assert!(matches!(v2::epoch_recipient(&bundle, PROFILE_MLKEM1024, &wrong_pol), Err(Error::BadKey(_))));

    let id = Identity::from_epoch_seed(&unhx(&e["epoch_seed"]), &bundle, &pinned).unwrap();
    assert_eq!(id.recipient_kid(), ik.key_id());
    assert_eq!(id.key_id(), r.key_id());
    let ad = unhx(&e["ad"]);
    let msg = unhx(&e["message"]);
    let trusted = [signer.public_key()];
    let opts = OpenOptions { trusted_signers: &trusted, require_signer: true, ..Default::default() };
    let (pt, res) = v2::open(&unhx(&e["envelope"]), &[&id], &ad, &opts).unwrap();
    assert_eq!(pt, msg);
    assert_eq!(res.recipient_kid, ik.key_id());
    assert_eq!(res.signer, SignerStatus::Verified(signer.key_id()));
    let supplied = OpenOptions { recipient_kid: Some(ik.key_id()), ..opts };
    assert!(matches!(v2::open(&unhx(&e["envelope"]), &[&id], &ad, &supplied), Err(Error::InvalidFormat(_))));

    let arch = unhx(&e["archived_to_A"]);
    let (pt, res) = v2::open(&arch, &[a], &ad, &supplied).unwrap();
    assert_eq!(pt, msg);
    assert_eq!(res.signer, SignerStatus::Verified(signer.key_id()));
    assert!(matches!(v2::open(&arch, &[a], &ad, &opts), Err(Error::SignerError(_))));
}

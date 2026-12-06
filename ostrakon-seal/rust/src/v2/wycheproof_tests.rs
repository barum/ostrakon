// SPDX-License-Identifier: Apache-2.0

//! Wycheproof checks of the v2 primitive layers (TSEAL-00069), through the
//! module-private functions:
//!
//! * HPKE KEM 0x0042 / HKDF-SHA384 / AES-256-GCM `Open` and `SetupBaseS +
//!   Seal` (`hpke_mlkem1024_decrypt` / `_encap`), the RFC 9180 key schedule
//!   this port writes over `ml-kem`, `hkdf`, `sha2` and `aes-gcm`;
//! * c2sp.org/chunked-encryption@v1 Cobblestone-256 (open, and re-encryption
//!   of every valid record with the derived key and base nonce);
//! * HPKE KEM 0x0051 MLKEM1024-P384 (profile `0x02`, TSEAL-00097): the
//!   draft-ietf-hpke-pq test vector that Go's `crypto/hpke` tests consume
//!   (`../../tests/data/hpke_pq_mlkem1024_p384.json`): seed import, `SealBase`
//!   with the vector's `ikmE` and `OpenBase`, byte for byte. No Wycheproof
//!   file covers KEM 0x0051 at the pinned commit;
//! * HPKE KEM 0x0051 against the draft-ietf-hpke-pq-05 vector (TSEAL-00113),
//!   the IETF working group's own `test-vectors.json` pinned by commit and
//!   SHA-256 in `tools/upstream-vectors/` (`hpke-pq-mlkem1024-p384.txt`).
//!
//! The Wycheproof data files are pinned subsets under
//! `tools/upstream-vectors/data/` (see that directory's README and
//! manifest.json).

use std::path::PathBuf;

use sha2::{Digest, Sha512};

use super::{
    ChunkWriter, Error, Identity, PROFILE_MLKEM1024, RecipientPublicKey, aes, chunked_open,
    cobblestone_keys, hpke,
};

fn data_file(name: &str) -> Vec<Vec<String>> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tools/upstream-vectors/data").join(name);
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split(' ').map(str::to_owned).collect())
        .collect()
}

fn unhx(s: &str) -> Vec<u8> {
    if s == "-" { Vec::new() } else { hex::decode(s).expect("hex field") }
}

#[test]
fn hpke_mlkem1024_decrypt() {
    let recs = data_file("wycheproof-hpke-mlkem1024-decrypt.txt");
    assert_eq!(recs.len(), 45);
    let (mut valid, mut invalid) = (0, 0);
    for r in &recs {
        let (tc, result) = (&r[0], r[1].as_str());
        let id = Identity::from_seed(PROFILE_MLKEM1024, &unhx(&r[3])).expect("64-byte seed");
        let (info, aad, enc, ct, pt) = (unhx(&r[4]), unhx(&r[5]), unhx(&r[6]), unhx(&r[7]), unhx(&r[8]));
        let got = hpke::open_base(&id, &enc, &info, &aad, &ct).expect("no internal error");
        match result {
            "valid" => {
                assert_eq!(got.as_deref(), Some(&pt[..]), "tc{tc}: valid record must open");
                valid += 1;
            }
            "invalid" => {
                assert!(got.is_none(), "tc{tc}: invalid record must not open");
                invalid += 1;
            }
            // tc34: a 1 024-byte info, which this port accepts.
            "acceptable" => assert!(got.is_none() || got.as_deref() == Some(&pt[..]), "tc{tc}"),
            other => panic!("tc{tc}: result {other}"),
        }
    }
    assert!(valid > 0 && invalid > 0);
}

#[test]
fn hpke_mlkem1024_encap() {
    let recs = data_file("wycheproof-hpke-mlkem1024-encap.txt");
    assert_eq!(recs.len(), 22);
    for r in &recs {
        let (tc, result) = (&r[0], r[1].as_str());
        let pk = RecipientPublicKey::from_bytes(PROFILE_MLKEM1024, &unhx(&r[3]));
        match result {
            "valid" => {
                let pk = pk.unwrap_or_else(|e| panic!("tc{tc}: valid key refused: {e}"));
                let m = unhx(&r[4]);
                assert_eq!(m.len(), 32, "tc{tc}: 32-byte ikmE");
                let out = hpke::seal_base_derand(&pk, &unhx(&r[5]), &unhx(&r[6]), &unhx(&r[7]), &m).unwrap();
                let mut want = unhx(&r[8]);
                want.extend_from_slice(&unhx(&r[9]));
                assert_eq!(out, want, "tc{tc}: enc || ct");
            }
            "invalid" => assert!(matches!(pk, Err(Error::BadKey(_))), "tc{tc}: invalid key must be BadKey"),
            other => panic!("tc{tc}: result {other}"),
        }
    }
}

/// draft-ietf-hpke-pq MLKEM1024-P384 (KEM 0x0051), the vector Go's
/// `crypto/hpke` tests use: the 32-byte seed `skRm` derives `pkRm` (SHAKE-256
/// expansion, P-384 rejection sampling), `SealBase` with `ikmE` (ML-KEM `m`
/// || P-384 ephemeral scalar) gives `enc || ct`, and `OpenBase` recovers the
/// plaintext; a tampered P-384 half of `enc` fails.
#[test]
fn hpke_mlkem1024_p384_draft_vector() {
    use super::{PROFILE_MLKEM1024_P384, hpke::{KEM_ID_MLKEM1024_P384, hybrid_combine, NENC}};
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/hpke_pq_mlkem1024_p384.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    let f = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    assert_eq!(v["kem_id"].as_u64(), Some(u64::from(KEM_ID_MLKEM1024_P384)));
    let id = Identity::from_seed(PROFILE_MLKEM1024_P384, &f("skRm")).unwrap();
    assert_eq!(id.public_key().to_bytes(), &f("pkRm")[..], "seed import");
    let pk = RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, &f("pkRm")).unwrap();
    let (info, aad, pt) = (f("info"), f("aad"), f("pt"));
    let out = hpke::seal_base_derand(&pk, &info, &aad, &pt, &f("ikmE")).unwrap();
    let (enc, ct) = (f("enc"), f("ct"));
    assert_eq!(&out[..enc.len()], &enc[..], "enc");
    assert_eq!(&out[enc.len()..], &ct[..], "ct");
    assert_eq!(hpke::open_base(&id, &enc, &info, &aad, &ct).unwrap().as_deref(), Some(&pt[..]));
    // The combiner alone, from the vector's shared secret: recompute ss_T
    // from the ephemeral scalar and check SHA3-256(ss_PQ || ss_T || ct_T ||
    // ek_T || label) against `shared_secret` through a local decapsulation.
    {
        use ml_kem::kem::Decapsulate;
        use super::IdentityKey;
        let IdentityKey::Local { dk, t: Some(sk) } = &id.key else { panic!("local 0x02 identity") };
        let ct_arr = ml_kem::array::Array::<u8, _>::try_from(&enc[..NENC]).unwrap();
        let ss_pq = dk.decapsulate(&ct_arr);
        let peer = hpke::parse_p384_point(&enc[NENC..]).unwrap();
        let ss_t = sk.diffie_hellman(&peer);
        let ss = hybrid_combine(&ss_pq, ss_t.raw_secret_bytes(), &enc[NENC..], &f("pkRm")[NENC..]);
        assert_eq!(&ss[..], &f("shared_secret")[..], "shared secret");
    }
    let mut bad = enc.clone();
    bad[NENC + 10] ^= 1;
    assert_eq!(hpke::open_base(&id, &bad, &info, &aad, &ct).unwrap(), None);
    let mut bad = enc.clone();
    bad[10] ^= 1;
    assert_eq!(hpke::open_base(&id, &bad, &info, &aad, &ct).unwrap(), None);
}

/// draft-ietf-hpke-pq-05 (TSEAL-00113): the KEM 0x0051 record of the IETF
/// HPKE working group's `test-vectors.json` at tag `draft-ietf-hpke-pq-05`,
/// pinned by commit and SHA-256 (`tools/upstream-vectors/data/
/// hpke-pq-mlkem1024-p384.txt`). The -05 set was regenerated, so this is a
/// different key pair and encapsulation from the Go 1.27.4 copy above.
/// Seed import (`skRm` -> `pkRm`), `SealBase` with `ikmE` for sequence 0
/// (`enc` and `ct` byte for byte), `OpenBase`, the combiner against
/// `shared_secret`, the key schedule against `key` / `base_nonce`, and the
/// ten sequential AES-256-GCM records. `DeriveKeyPair(ikmR)` is not checked:
/// this port has no DeriveKeyPair (the seed is the interchange form).
#[test]
fn hpke_pq_draft05_mlkem1024_p384() {
    use aes_gcm::{Aes256Gcm, Key as AesKey, aead::{Aead, KeyInit, Nonce as AeadNonce, Payload}};
    use super::{PROFILE_MLKEM1024_P384, hpke::{KEM_ID_MLKEM1024_P384, NENC, hybrid_combine, key_schedule}};

    let rows = data_file("hpke-pq-mlkem1024-p384.txt");
    let line = |kind: &str| rows.iter().find(|r| r[0] == kind).unwrap_or_else(|| panic!("{kind} line")).clone();
    let (key_l, encap_l, sched_l) = (line("key"), line("encap"), line("schedule"));
    let seals: Vec<_> = rows.iter().filter(|r| r[0] == "seal").cloned().collect();
    assert_eq!(seals.len(), 10);
    let (sk_rm, pk_rm) = (unhx(&key_l[2]), unhx(&key_l[3]));
    let (ikm_e, enc, ss) = (unhx(&encap_l[1]), unhx(&encap_l[2]), unhx(&encap_l[3]));
    let (info, key, base_nonce) = (unhx(&sched_l[1]), unhx(&sched_l[2]), unhx(&sched_l[3]));

    let id = Identity::from_seed(PROFILE_MLKEM1024_P384, &sk_rm).expect("32-byte seed");
    assert_eq!(id.public_key().to_bytes(), &pk_rm[..], "seed import");
    let pk = RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, &pk_rm).expect("pkRm");

    // Sequence 0 through SealBase with the vector's ikmE, and OpenBase.
    let (aad0, pt0, ct0) = (unhx(&seals[0][2]), unhx(&seals[0][4]), unhx(&seals[0][5]));
    let out = hpke::seal_base_derand(&pk, &info, &aad0, &pt0, &ikm_e).unwrap();
    assert_eq!(&out[..enc.len()], &enc[..], "enc");
    assert_eq!(&out[enc.len()..], &ct0[..], "ct of sequence 0");
    assert_eq!(hpke::open_base(&id, &enc, &info, &aad0, &ct0).unwrap().as_deref(), Some(&pt0[..]));

    // The combiner from a local decapsulation, against shared_secret.
    {
        use ml_kem::kem::Decapsulate;
        use super::IdentityKey;
        let IdentityKey::Local { dk, t: Some(sk) } = &id.key else { panic!("local 0x02 identity") };
        let ct_arr = ml_kem::array::Array::<u8, _>::try_from(&enc[..NENC]).unwrap();
        let ss_pq = dk.decapsulate(&ct_arr);
        let peer = hpke::parse_p384_point(&enc[NENC..]).unwrap();
        let ss_t = sk.diffie_hellman(&peer);
        let got = hybrid_combine(&ss_pq, ss_t.raw_secret_bytes(), &enc[NENC..], &pk_rm[NENC..]);
        assert_eq!(&got[..], &ss[..], "shared secret");
    }

    // Key schedule, then every sequential record.
    let (k, n) = key_schedule(KEM_ID_MLKEM1024_P384, &ss, &info).unwrap();
    assert_eq!(&k[..], &key[..], "key");
    assert_eq!(&n[..], &base_nonce[..], "base_nonce");
    let cipher = Aes256Gcm::new(&AesKey::<Aes256Gcm>::from(k));
    for (seq, r) in seals.iter().enumerate() {
        assert_eq!(r[1], seq.to_string());
        let (aad, nonce, pt, ct) = (unhx(&r[2]), unhx(&r[3]), unhx(&r[4]), unhx(&r[5]));
        let mut want_nonce = n;
        for (i, b) in (seq as u64).to_be_bytes().iter().enumerate() {
            want_nonce[NN_LEN - 8 + i] ^= b;
        }
        assert_eq!(&want_nonce[..], &nonce[..], "nonce {seq}");
        let nn = AeadNonce::<Aes256Gcm>::from(want_nonce);
        assert_eq!(cipher.encrypt(&nn, Payload { msg: &pt, aad: &aad }).unwrap(), ct, "seal {seq}");
        assert_eq!(cipher.decrypt(&nn, Payload { msg: &ct, aad: &aad }).unwrap(), pt, "open {seq}");
    }
}

const NN_LEN: usize = 12;

struct Chunked {
    tc: String,
    valid: bool,
    flags: Vec<String>,
    key: Vec<u8>,
    ctx: Vec<u8>,
    n: Option<usize>,
    sha: Vec<u8>,
    ct: Vec<u8>,
}

fn chunked_records() -> Vec<Chunked> {
    data_file("wycheproof-c2sp-chunked-aes-256-gcm.txt")
        .into_iter()
        .map(|r| Chunked {
            tc: r[0].clone(),
            valid: r[1] == "valid",
            flags: if r[2] == "-" { Vec::new() } else { r[2].split(',').map(str::to_owned).collect() },
            key: unhx(&r[3]),
            ctx: unhx(&r[4]),
            n: if r[5] == "-" { None } else { Some(r[5].parse().unwrap()) },
            sha: unhx(&r[6]),
            ct: miniz_oxide::inflate::decompress_to_vec_zlib(&unhx(&r[7])).expect("zlib"),
        })
        .collect()
}

fn run_open(rec: &Chunked) -> (Result<(), Error>, Vec<u8>) {
    let mut out = Vec::new();
    let mut src = &rec.ct[..];
    let r = chunked_open(&mut src, &mut |pt: &[u8]| { out.extend_from_slice(pt); Ok(()) }, &rec.key, &rec.ctx);
    (r, out)
}

#[test]
fn chunked_encryption_cobblestone_256() {
    let recs = chunked_records();
    assert_eq!(recs.len(), 35);
    for rec in &recs {
        let tc = &rec.tc;
        let (r, out) = run_open(rec);
        if rec.valid {
            r.unwrap_or_else(|e| panic!("tc{tc}: valid record failed: {e}"));
            assert_eq!(Some(out.len()), rec.n, "tc{tc}: length");
            assert_eq!(Sha512::digest(&out).to_vec(), rec.sha, "tc{tc}: SHA-512");
            continue;
        }
        assert!(matches!(r, Err(Error::DecryptionError)), "tc{tc}: invalid record must be DecryptionError");
        if rec.flags.iter().any(|f| f == "PartialPlaintext") {
            let n = rec.n.expect("PartialPlaintext has a length");
            assert!(out.len() <= n, "tc{tc}: released beyond the valid prefix");
            if out.len() == n {
                assert_eq!(Sha512::digest(&out).to_vec(), rec.sha, "tc{tc}: prefix SHA-512");
            }
        } else {
            assert!(out.is_empty(), "tc{tc}: released plaintext");
        }
    }
}

#[test]
fn chunked_encryption_reencrypt_valid_records() {
    // Wycheproof "Encryption", way 1: re-encrypt with the derived key and
    // base nonce and compare with the ciphertext minus its 56-byte header.
    for rec in chunked_records().iter().filter(|r| r.valid) {
        let (r, msg) = run_open(rec);
        r.unwrap();
        let keys = cobblestone_keys(&rec.key, &rec.ct[..24], &rec.ctx);
        assert_eq!(&keys.commitment[..], &rec.ct[24..56], "tc{}", rec.tc);
        let mut out = Vec::new();
        let mut w = ChunkWriter { aead: aes(&keys.key), base: keys.base_nonce, dst: &mut out, i: 0, buf: Vec::new() };
        w.write(&msg).unwrap();
        w.finish().unwrap();
        assert_eq!(out, rec.ct[56..], "tc{}", rec.tc);
    }
}

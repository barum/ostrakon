// SPDX-License-Identifier: Apache-2.0

//! Behaviour of the v2 DRAFT port (TSEAL-00069), mirroring
//! `python/test_ostrakon_seal_v2.py`. Lives inside the module so the
//! equivocating-sender, padding and trailer cases can build envelopes from
//! the private pieces (`make_stanza`, `header_mac`, `ChunkWriter`).

use std::io::{self, Read, Write};

use sha2::{Digest, Sha512};

use super::*;

/// (name, envelope, expected AD, expected class, bytes released)
type TamperCase<'a> = (&'a str, Vec<u8>, &'a [u8], &'a str, usize);
type Tweak = Box<dyn Fn(Vec<u8>) -> Vec<u8>>;

const AD: &[u8] = b"v2 test ad";

struct Ids {
    a: Identity,
    b: Identity,
    c: Identity,
}

fn ids() -> Ids {
    let s = |x: u8| [x; 64];
    Ids {
        a: Identity::from_seed(PROFILE_MLKEM1024, &s(1)).unwrap(),
        b: Identity::from_seed(PROFILE_MLKEM1024, &s(2)).unwrap(),
        c: Identity::from_seed(PROFILE_MLKEM1024, &s(3)).unwrap(),
    }
}

fn signer() -> SignerKey {
    SignerKey::from_seed(&[9u8; 32]).unwrap()
}

fn rand(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    fill_random(&mut v).unwrap();
    v
}

fn flip(env: &[u8], i: usize) -> Vec<u8> {
    let mut b = env.to_vec();
    b[i] ^= 1;
    b
}

/// Opens through the streaming API; returns the error class name ("OK" on
/// success) and the bytes released to the destination.
fn try_open(env: &[u8], id: &Identity, ad: &[u8], opts: &OpenOptions<'_>) -> (String, Vec<u8>) {
    let mut out = Vec::new();
    let mut src = env;
    let r = open_stream(&mut src, &mut out, &[id], ad, opts);
    (class(&r), out)
}

fn class<T>(r: &Result<T, Error>) -> String {
    match r {
        Ok(_) => "OK",
        Err(Error::InvalidFormat(_)) => "InvalidFormat",
        Err(Error::BadKey(_)) => "BadKey",
        Err(Error::NoMatchingRecipient) => "NoMatchingRecipient",
        Err(Error::DecryptionError) => "DecryptionError",
        Err(Error::SignerError(_)) => "SignerError",
        Err(Error::CustodyFailed(_)) => "CustodyFailed",
        Err(Error::Io(_)) => "Io",
        Err(Error::Internal(_)) => "Internal",
    }
    .to_string()
}

fn def() -> OpenOptions<'static> {
    OpenOptions::default()
}

/// Builds an envelope around an arbitrary payload plaintext `p` (padding and
/// trailer already applied by the caller), optionally with one file key per
/// recipient (an equivocating sender).
fn raw_envelope(p: &[u8], recipients: &[&RecipientPublicKey], ad: &[u8], flags: u16, file_keys: Option<&[[u8; 32]]>) -> Vec<u8> {
    let fixed = fixed(0, PROFILE_MLKEM1024, flags, ad.len(), recipients.len());
    let fk0: [u8; 32] = rand(32).try_into().unwrap();
    let keys: Vec<[u8; 32]> = match file_keys {
        Some(k) => k.to_vec(),
        None => vec![fk0; recipients.len()],
    };
    let anonymous = flags & FLAG_ANONYMOUS != 0;
    let stanzas: Vec<Vec<u8>> = recipients.iter().zip(&keys).map(|(r, k)| make_stanza(k, r, &fixed, anonymous).unwrap()).collect();
    let mut out = Vec::new();
    out.extend_from_slice(&fixed);
    for s in &stanzas {
        out.extend_from_slice(s);
    }
    out.extend_from_slice(&header_mac(&keys[0], &fixed, &stanzas, ad));
    out.extend_from_slice(ad);
    let salt = rand(SALT_LEN);
    let pk = cobblestone_keys(&keys[0], &salt, &payload_context(&fixed[..PREFIX_LEN], ad));
    out.extend_from_slice(&salt);
    out.extend_from_slice(&pk.commitment);
    let mut payload = Vec::new();
    let mut w = ChunkWriter { aead: aes(&pk.key), base: pk.base_nonce, dst: &mut payload, i: 0, buf: Vec::new() };
    w.write(p).unwrap();
    w.finish().unwrap();
    out.extend_from_slice(&payload);
    out
}

// ---------------------------------------------------------------------------
// Constants and helpers
// ---------------------------------------------------------------------------

#[test]
fn sizes_and_spec_example() {
    assert_eq!(stanza_len(hpke::NENC), 1_620);
    assert_eq!(stanza_len(1_665), 1_717);
    assert_eq!(TRAILER_FIXED_LEN, 4_677);
    assert_eq!(TRAILER_MAX_LEN, 53_829);
    assert_eq!(envelope_size(PROFILE_MLKEM1024, 1, 0, 0).unwrap(), 1_772);
    // SPEC-v2.md 16: the largest header, profile 0x02.
    assert_eq!(FIXED_LEN + 1_024 * stanza_len(1_665) + HEADER_MAC_LEN + MAX_AD_LEN, 1_823_824);
    let i = ids();
    for n in [0usize, 1, 16_383, 16_384, 16_385, 40_000] {
        let env = seal(&vec![7u8; n], &[i.a.public_key(), i.b.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
        assert_eq!(env.len() as u64, envelope_size(PROFILE_MLKEM1024, 2, AD.len(), n as u64).unwrap(), "n={n}");
    }
}

#[test]
fn padme_values() {
    let cases = [(0u64, 0u64), (1, 1), (2, 2), (3, 3), (9, 10), (100, 104), (1_000, 1_024), (1_008, 1_024), (65_537, 67_584), (1_000_000_000, 1_006_632_960)];
    for (l, want) in cases {
        assert_eq!(padme(l), Some(want), "padme({l})");
    }
    // Overhead stays under 12 % and the result is never smaller.
    for l in (3..200_000u64).step_by(997) {
        let p = padme(l).unwrap();
        assert!(p >= l && (p - l) * 100 <= l * 12, "padme({l}) = {p}");
    }
}

#[test]
fn key_ids() {
    let i = ids();
    let s = signer();
    let mut h = Sha384::new();
    h.update(b"ostrakon key id v1");
    h.update([0x06, 0x01]);
    h.update(i.a.public_key().to_bytes());
    assert_eq!(i.a.key_id().to_vec(), h.finalize().to_vec());
    assert_eq!(s.public_key().to_bytes().len(), MLDSA87_PK_LEN);
    let mut h = Sha384::new();
    h.update(b"ostrakon key id v1");
    h.update([0x06, 0x81]);
    h.update(s.public_key().to_bytes());
    assert_eq!(s.key_id().to_vec(), h.finalize().to_vec());
    // v1 and v2 key ids for the same ML-KEM key differ (SPEC-v2.md 5).
    let v1 = crate::PublicKey::from_bytes(i.a.public_key().to_bytes(), crate::SUITE_MLKEM1024_AESGCM).unwrap();
    assert_ne!(crate::key_id(&v1).unwrap(), i.a.key_id());
}

// ---------------------------------------------------------------------------
// Round trips
// ---------------------------------------------------------------------------

#[test]
fn round_trip_flags_and_sizes() {
    let i = ids();
    let s = signer();
    let trusted = [s.public_key()];
    for n in [0usize, 1, 100, 16_384, 16_385, 70_000] {
        let m = rand(n);
        for (signed, anonymous, pad) in [(false, false, false), (true, false, false), (false, true, false),
                                         (false, false, true), (true, true, true)] {
            let opts = SealOptions { signer: signed.then_some(&s), anonymous, pad, ..Default::default() };
            let env = seal(&m, &[i.a.public_key(), i.b.public_key()], AD, PROFILE_MLKEM1024, &opts).unwrap();
            let ins = inspect(&env, &[i.a.public_key(), i.c.public_key()]).unwrap();
            assert_eq!((ins.signed, ins.anonymous, ins.padded), (signed, anonymous, pad));
            assert_eq!(ins.nrecip, 2);
            if anonymous {
                assert!(ins.tags.iter().all(|t| *t == [0u8; 4]));
                assert!(ins.matching_stanzas.is_empty());
            } else {
                assert_eq!(ins.matching_stanzas[0].len(), 1);
                assert!(ins.matching_stanzas[1].is_empty());
            }
            for who in [&i.b, &i.a] {
                let (pt, r) = open(&env, &[&i.c, who], AD, &OpenOptions { trusted_signers: &trusted, ..def() }).unwrap();
                assert_eq!(pt, m);
                assert_eq!(r.message_length, n as u64);
                assert_eq!(r.recipient_kid, who.key_id());
                assert_eq!(r.signer, if signed { SignerStatus::Verified(s.key_id()) } else { SignerStatus::Unsigned });
            }
            assert_eq!(class(&open(&env, &[&i.c], AD, &def())), if anonymous { "DecryptionError" } else { "NoMatchingRecipient" });
        }
    }
}

#[test]
fn ts_field() {
    let i = ids();
    let env = seal(b"m", &[i.a.public_key()], b"", PROFILE_MLKEM1024, &SealOptions { ts_ms: Some(0), ..Default::default() }).unwrap();
    assert_eq!(&env[..6], &[0u8; 6]);
    let env = seal(b"m", &[i.a.public_key()], b"", PROFILE_MLKEM1024, &SealOptions { ts_ms: Some((1 << 48) - 1), ..Default::default() }).unwrap();
    assert_eq!(open(&env, &[&i.a], b"", &def()).unwrap().1.ts_ms, (1 << 48) - 1);
    let r = seal(b"m", &[i.a.public_key()], b"", PROFILE_MLKEM1024, &SealOptions { ts_ms: Some(1 << 48), ..Default::default() });
    assert_eq!(class(&r), "InvalidFormat");
    let env = seal(b"m", &[i.a.public_key()], b"", PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    assert!(inspect(&env, &[]).unwrap().ts_ms > 1_700_000_000_000);
}

#[test]
fn stanza_order_is_random() {
    let i = ids();
    let mut positions = std::collections::HashSet::new();
    for _ in 0..40 {
        let env = seal(b"m", &[i.a.public_key(), i.b.public_key(), i.c.public_key()], b"", PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
        positions.insert(inspect(&env, &[i.a.public_key()]).unwrap().matching_stanzas[0][0]);
    }
    assert_eq!(positions.len(), 3);
}

#[test]
fn identities_are_seed_only() {
    let i = ids();
    assert_eq!(i.a.seed(), &[1u8; 64]);
    let again = Identity::from_seed(PROFILE_MLKEM1024, i.a.seed()).unwrap();
    assert_eq!(again.public_key(), i.a.public_key());
    for n in [0usize, 32, 63, 65, 3_168] {
        assert_eq!(class(&Identity::from_seed(PROFILE_MLKEM1024, &vec![0u8; n])), "BadKey", "{n}");
    }
    // Profile 0x02: the 32-byte draft-ietf-hpke-pq seed, nothing else.
    let h = Identity::from_seed(PROFILE_MLKEM1024_P384, &[7u8; 32]).unwrap();
    assert_eq!(h.seed(), &[7u8; 32]);
    assert_eq!(h.public_key().to_bytes().len(), MLKEM1024_P384_PK_LEN);
    assert_eq!(Identity::from_seed(PROFILE_MLKEM1024_P384, h.seed()).unwrap().public_key(), h.public_key());
    for n in [0usize, 31, 33, 64, 96] {
        assert_eq!(class(&Identity::from_seed(PROFILE_MLKEM1024_P384, &vec![0u8; n])), "BadKey", "{n}");
    }
    let g2 = Identity::generate(PROFILE_MLKEM1024_P384).unwrap();
    assert_eq!(g2.seed().len(), HYBRID_SEED_LEN);
    assert_ne!(g2.public_key(), h.public_key());
    assert_eq!(class(&Identity::from_seed(0x03, &[0u8; 64])), "InvalidFormat");
    let g = Identity::generate(PROFILE_MLKEM1024).unwrap();
    assert_ne!(g.public_key(), i.a.public_key());
    assert_eq!(class(&SignerKey::from_seed(&[0u8; 31])), "BadKey");
    assert_eq!(class(&SignerPublicKey::from_bytes(&[0u8; 100])), "BadKey");
}

#[test]
fn v1_decoders_reject_v2() {
    let i = ids();
    let env = seal(b"m", &[i.a.public_key()], b"", PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    assert!(matches!(crate::peek_header(&env), Err(crate::Error::UnknownVariant(0x06))));
    assert!(!crate::validate(&env));
}

#[test]
fn streaming_large_message() {
    // 24 MiB through a pattern source and a hashing sink: nothing holds the
    // message (the payload is buffered here only to feed it back).
    struct Pattern(u64, u64);
    impl Read for Pattern {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = (buf.len() as u64).min(self.1 - self.0) as usize;
            for b in &mut buf[..n] {
                *b = (self.0 % 251) as u8;
                self.0 += 1;
            }
            Ok(n)
        }
    }
    struct Hash(Sha512, u64);
    impl Write for Hash {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> { self.0.update(b); self.1 += b.len() as u64; Ok(b.len()) }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    let i = ids();
    let s = signer();
    let size = 24 << 20;
    let mut env = Vec::new();
    let opts = SealOptions { signer: Some(&s), pad: true, length: Some(size), ..Default::default() };
    seal_stream(&mut Pattern(0, size), &mut env, &[i.a.public_key()], AD, PROFILE_MLKEM1024, &opts).unwrap();
    let mut want = Hash(Sha512::new(), 0);
    io::copy(&mut Pattern(0, size), &mut want).unwrap();
    let mut got = Hash(Sha512::new(), 0);
    let trusted = [s.public_key()];
    let r = open_stream(&mut &env[..], &mut got, &[&i.a], AD, &OpenOptions { trusted_signers: &trusted, ..def() }).unwrap();
    assert_eq!((got.1, r.message_length), (size, size));
    assert_eq!(got.0.finalize(), want.0.finalize());
    assert_eq!(r.signer, SignerStatus::Verified(s.key_id()));
}

#[test]
fn declared_length_must_match_source() {
    let i = ids();
    for (len, src) in [(10u64, vec![0u8; 9]), (10, vec![0u8; 11])] {
        let opts = SealOptions { length: Some(len), ..Default::default() };
        let r = seal_stream(&mut &src[..], &mut Vec::new(), &[i.a.public_key()], b"", PROFILE_MLKEM1024, &opts);
        assert_eq!(class(&r), "InvalidFormat");
    }
    let opts = SealOptions { pad: true, ..Default::default() };
    let r = seal_stream(&mut &b"abc"[..], &mut Vec::new(), &[i.a.public_key()], b"", PROFILE_MLKEM1024, &opts);
    assert_eq!(class(&r), "InvalidFormat");
    let r = seal(b"abc", &[i.a.public_key()], b"", PROFILE_MLKEM1024, &SealOptions { length: Some(4), ..Default::default() });
    assert_eq!(class(&r), "InvalidFormat");
}

// ---------------------------------------------------------------------------
// Tamper matrix and uniform failure
// ---------------------------------------------------------------------------

#[test]
fn tamper_matrix() {
    let i = ids();
    let m = rand(2 * CHUNK_SIZE + 77);
    let env = seal(&m, &[i.a.public_key(), i.b.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let ins = inspect(&env, &[i.a.public_key()]).unwrap();
    let k = ins.matching_stanzas[0][0];
    let st = FIXED_LEN + k * 1_620;
    let other = FIXED_LEN + (1 - k) * 1_620;
    let mac = FIXED_LEN + 2 * 1_620;
    let hdr = ins.header_length;
    let pay = hdr + SALT_LEN + COMMITMENT_LEN;
    let n = env.len();
    let mut swapped = env.clone();
    swapped[pay..pay + SEALED_CHUNK].copy_from_slice(&env[pay + SEALED_CHUNK..pay + 2 * SEALED_CHUNK]);
    swapped[pay + SEALED_CHUNK..pay + 2 * SEALED_CHUNK].copy_from_slice(&env[pay..pay + SEALED_CHUNK]);
    let mut extended = env.clone();
    extended.extend_from_slice(&[0u8; 17]);
    let full_trunc = env[..pay + 2 * SEALED_CHUNK].to_vec();
    // enc changed and the tag recomputed: the stanza is a candidate, ML-KEM
    // implicit rejection yields a wrong secret, HPKE open fails.
    let mut enc_retagged = flip(&env, st + 4 + 700);
    let t = stanza_tag(i.a.public_key().to_bytes(), &enc_retagged[st + 4..st + 4 + 1_568]);
    enc_retagged[st..st + 4].copy_from_slice(&t);
    let cases: Vec<TamperCase> = vec![
        ("ts", flip(&env, 0), AD, "DecryptionError", 0),
        ("variant", flip(&env, 6), AD, "InvalidFormat", 0),
        ("profile", flip(&env, 7), AD, "InvalidFormat", 0),
        ("reserved flag", flip(&env, 8), AD, "InvalidFormat", 0),
        ("flag signed", flip(&env, 9), AD, "DecryptionError", 0),
        ("ad_len", flip(&env, 13), AD, "DecryptionError", 0),
        ("nrecip", flip(&env, 15), AD, "DecryptionError", 0),
        ("own tag", flip(&env, st), AD, "NoMatchingRecipient", 0),
        ("own enc (tag input)", flip(&env, st + 4), AD, "NoMatchingRecipient", 0),
        ("own enc last (tag input)", flip(&env, st + 4 + 1_567), AD, "NoMatchingRecipient", 0),
        ("own enc, tag recomputed", enc_retagged, AD, "DecryptionError", 0),
        ("own hpke ct", flip(&env, st + 4 + 1_568), AD, "DecryptionError", 0),
        ("own hpke tag", flip(&env, st + 1_619), AD, "DecryptionError", 0),
        ("other tag", flip(&env, other), AD, "DecryptionError", 0),
        ("other enc", flip(&env, other + 100), AD, "DecryptionError", 0),
        ("header mac first", flip(&env, mac), AD, "DecryptionError", 0),
        ("header mac last", flip(&env, mac + 63), AD, "DecryptionError", 0),
        ("ad byte", flip(&env, mac + 64), AD, "DecryptionError", 0),
        ("expected ad", env.clone(), b"v2 test ae", "DecryptionError", 0),
        ("expected ad longer", env.clone(), b"v2 test ad!", "DecryptionError", 0),
        ("salt", flip(&env, hdr), AD, "DecryptionError", 0),
        ("commitment", flip(&env, hdr + SALT_LEN + 31), AD, "DecryptionError", 0),
        ("chunk 0", flip(&env, pay + 5), AD, "DecryptionError", 0),
        ("chunk 0 tag", flip(&env, pay + SEALED_CHUNK - 1), AD, "DecryptionError", 0),
        ("chunk 1", flip(&env, pay + SEALED_CHUNK + 9), AD, "DecryptionError", CHUNK_SIZE),
        ("last chunk", flip(&env, n - 1), AD, "DecryptionError", 2 * CHUNK_SIZE),
        ("reordered", swapped, AD, "DecryptionError", 0),
        ("truncated 1", env[..n - 1].to_vec(), AD, "DecryptionError", 2 * CHUNK_SIZE),
        ("truncated last chunk", full_trunc, AD, "DecryptionError", 2 * CHUNK_SIZE),
        ("truncated header", env[..hdr - 1].to_vec(), AD, "InvalidFormat", 0),
        ("truncated payload head", env[..hdr + 10].to_vec(), AD, "DecryptionError", 0),
        ("extended", extended, AD, "DecryptionError", 2 * CHUNK_SIZE),
    ];
    assert!(cases.len() >= 27);
    assert_eq!(try_open(&env, &i.a, AD, &def()), ("OK".to_string(), m.clone()));
    for (name, bad, ad, want, released) in &cases {
        let (got, out) = try_open(bad, &i.a, ad, &def());
        assert_eq!((got.as_str(), out.len()), (*want, *released), "{name}");
        let one = open(bad, &[&i.a], ad, &def());
        assert!(one.is_err(), "{name}");
        if *want == "DecryptionError" {
            assert_eq!(one.unwrap_err().to_string(), "ostrakon_seal v2: envelope failed authentication");
        }
    }
    // Any single-bit flip anywhere in the header is rejected.
    for off in (0..hdr).step_by(37) {
        assert_ne!(try_open(&flip(&env, off), &i.a, AD, &def()).0, "OK", "offset {off}");
    }
}

#[test]
fn equivocating_sender_is_rejected_before_any_plaintext() {
    let i = ids();
    let p = rand(2 * CHUNK_SIZE + 3);
    let keys = [rand(32).try_into().unwrap(), rand(32).try_into().unwrap()];
    let env = raw_envelope(&p, &[i.a.public_key(), i.b.public_key()], AD, 0, Some(&keys));
    assert_eq!(try_open(&env, &i.a, AD, &def()), ("OK".to_string(), p));
    // B's file key differs: the header MAC fails and nothing past the header is read.
    struct Counting<'a>(&'a [u8], usize);
    impl Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1 += n;
            Ok(n)
        }
    }
    let mut src = Counting(&env, 0);
    let mut out = Vec::new();
    let r = open_stream(&mut src, &mut out, &[&i.b], AD, &def());
    assert_eq!(class(&r), "DecryptionError");
    assert!(out.is_empty());
    assert_eq!(src.1, inspect(&env, &[]).unwrap().header_length);
    assert_eq!(class(&rewrap(&env, &[&i.b], &[i.c.public_key()])), "DecryptionError");
}

#[test]
fn payload_under_other_key_fails_commitment() {
    let i = ids();
    let fixed = fixed(0, PROFILE_MLKEM1024, 0, AD.len(), 1);
    let fk_hdr: [u8; 32] = rand(32).try_into().unwrap();
    let fk_payload = rand(32);
    let st = vec![make_stanza(&fk_hdr, i.b.public_key(), &fixed, false).unwrap()];
    let mut env = Vec::new();
    env.extend_from_slice(&fixed);
    env.extend_from_slice(&st[0]);
    env.extend_from_slice(&header_mac(&fk_hdr, &fixed, &st, AD));
    env.extend_from_slice(AD);
    let salt = rand(SALT_LEN);
    let k = cobblestone_keys(&fk_payload, &salt, &payload_context(&fixed[..PREFIX_LEN], AD));
    env.extend_from_slice(&salt);
    env.extend_from_slice(&k.commitment);
    let mut w = ChunkWriter { aead: aes(&k.key), base: k.base_nonce, dst: &mut env, i: 0, buf: Vec::new() };
    w.write(b"secret").unwrap();
    w.finish().unwrap();
    assert_eq!(try_open(&env, &i.b, AD, &def()), ("DecryptionError".to_string(), Vec::new()));
}

// ---------------------------------------------------------------------------
// Re-wrap
// ---------------------------------------------------------------------------

#[test]
fn rewrap_keeps_payload_bytes() {
    let i = ids();
    for (anonymous, pad) in [(false, false), (true, false), (false, true)] {
        let m = rand(2 * CHUNK_SIZE + 99);
        let opts = SealOptions { anonymous, pad, ..Default::default() };
        let env = seal(&m, &[i.a.public_key(), i.b.public_key()], AD, PROFILE_MLKEM1024, &opts).unwrap();
        let new = rewrap(&env, &[&i.a], &[i.a.public_key(), i.c.public_key()]).unwrap();
        let (h0, h1) = (inspect(&env, &[]).unwrap(), inspect(&new, &[]).unwrap());
        assert_eq!(env[h0.header_length..], new[h1.header_length..]);
        assert_eq!(env[..14], new[..14], "TS, profile, flags, AD_LEN unchanged");
        assert_eq!(h1.anonymous, anonymous);
        assert_eq!(open(&new, &[&i.c], AD, &def()).unwrap().0, m);
        assert_eq!(open(&new, &[&i.a], AD, &def()).unwrap().0, m);
        assert_eq!(class(&open(&new, &[&i.b], AD, &def())), if anonymous { "DecryptionError" } else { "NoMatchingRecipient" });
    }
}

#[test]
fn rewrap_changes_count_and_checks_commitment_and_recipients() {
    let i = ids();
    let env = seal(b"m", &[i.a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let new = rewrap(&env, &[&i.a], &[i.a.public_key(), i.b.public_key(), i.c.public_key()]).unwrap();
    assert_eq!(inspect(&new, &[]).unwrap().nrecip, 3);
    let hdr = inspect(&env, &[]).unwrap().header_length;
    assert_eq!(class(&rewrap(&flip(&env, hdr), &[&i.a], &[i.b.public_key()])), "DecryptionError");
    assert_eq!(class(&rewrap(&env, &[&i.a], &[])), "InvalidFormat");
    assert_eq!(class(&rewrap(&env, &[&i.a], &[i.b.public_key(), i.b.public_key()])), "BadKey");
}

// ---------------------------------------------------------------------------
// Errors and precedence
// ---------------------------------------------------------------------------

#[test]
fn seal_argument_errors() {
    let i = ids();
    let s = signer();
    let a = i.a.public_key();
    let d = SealOptions::default();
    assert_eq!(class(&seal(b"m", &[], b"", PROFILE_MLKEM1024, &d)), "InvalidFormat");
    assert_eq!(class(&seal(b"m", &[a, a], b"", PROFILE_MLKEM1024, &d)), "BadKey");
    assert_eq!(class(&seal(b"m", &[a], &vec![0u8; MAX_AD_LEN + 1], PROFILE_MLKEM1024, &d)), "InvalidFormat");
    assert!(seal(b"m", &[a], &vec![0u8; MAX_AD_LEN], PROFILE_MLKEM1024, &d).is_ok());
    assert_eq!(class(&seal(b"m", &[a], b"", 0x00, &d)), "InvalidFormat");
    assert_eq!(class(&seal(b"m", &[a], b"", 0x03, &d)), "InvalidFormat");
    assert_eq!(class(&seal(b"m", &[a], b"", PROFILE_MLKEM1024_P384, &d)), "BadKey");
    let kids_only = SealOptions { signer_recipient_kids: Some(vec![[0u8; 48]]), ..Default::default() };
    assert_eq!(class(&seal(b"m", &[a], b"", PROFILE_MLKEM1024, &kids_only)), "InvalidFormat");
    let empty = SealOptions { signer: Some(&s), signer_recipient_kids: Some(Vec::new()), ..Default::default() };
    assert_eq!(class(&seal(b"m", &[a], b"", PROFILE_MLKEM1024, &empty)), "InvalidFormat");
    let k = i.a.key_id();
    let dup = SealOptions { signer: Some(&s), signer_recipient_kids: Some(vec![k, k]), ..Default::default() };
    assert_eq!(class(&seal(b"m", &[a], b"", PROFILE_MLKEM1024, &dup)), "InvalidFormat");
}

#[test]
fn recipient_key_validation() {
    let i = ids();
    let pk = i.a.public_key().to_bytes();
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024, &pk[..1_567])), "BadKey");
    let mut long = pk.to_vec();
    long.push(0);
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024, &long)), "BadKey");
    // First coefficient = q = 3329 (0x0D01, 12-bit little-endian packing).
    let mut q = pk.to_vec();
    q[0] = 0x01;
    q[1] = (q[1] & 0xF0) | 0x0D;
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024, &q)), "BadKey");
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, &[0u8; 1_665])), "BadKey");
    // Profile 0x02: length, ML-KEM half, and the P-384 point (uncompressed
    // tag, on the curve).
    let h = Identity::from_seed(PROFILE_MLKEM1024_P384, &[7u8; 32]).unwrap();
    let hp = h.public_key().to_bytes();
    assert_eq!(RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, hp).unwrap(), *h.public_key());
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, &hp[..1_664])), "BadKey");
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, pk)), "BadKey");
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024, hp)), "BadKey");
    let mut off = hp.to_vec();
    off[1_664] ^= 1; // last y byte: off the curve
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, &off)), "BadKey");
    let mut comp = hp.to_vec();
    comp[1_568] = 0x02; // compressed tag on an uncompressed-length point
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, &comp)), "BadKey");
    let mut zero = hp.to_vec();
    zero[1_568..].fill(0);
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, &zero)), "BadKey");
    let mut hq = hp.to_vec();
    hq[0] = 0x01;
    hq[1] = (hq[1] & 0xF0) | 0x0D;
    assert_eq!(class(&RecipientPublicKey::from_bytes(PROFILE_MLKEM1024_P384, &hq)), "BadKey");
    assert_eq!(class(&RecipientPublicKey::from_bytes(0xFF, pk)), "InvalidFormat");
    assert_eq!(RecipientPublicKey::from_bytes(PROFILE_MLKEM1024, pk).unwrap(), *i.a.public_key());
}

#[test]
fn header_errors_and_precedence() {
    let i = ids();
    let env = seal(b"m", &[i.a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    assert_eq!(class(&open(&env[..15], &[&i.a], AD, &def())), "InvalidFormat");
    let mut e = env.clone();
    e[14..16].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(class(&open(&e, &[&i.a], AD, &def())), "InvalidFormat");
    let mut e = env.clone();
    e[14..16].copy_from_slice(&1_025u16.to_be_bytes());
    assert_eq!(class(&open(&e, &[&i.a], AD, &def())), "InvalidFormat");
    let mut e = env.clone();
    e[10..14].copy_from_slice(&65_537u32.to_be_bytes());
    assert_eq!(class(&open(&e, &[&i.a], AD, &def())), "InvalidFormat");
    for bit in 3..16 {
        let mut e = env.clone();
        let f = u16::from_be_bytes([e[8], e[9]]) | (1 << bit);
        e[8..10].copy_from_slice(&f.to_be_bytes());
        assert_eq!(class(&open(&e, &[&i.a], AD, &def())), "InvalidFormat", "bit {bit}");
    }
    // InvalidFormat before BadKey: a bad variant with no usable identity.
    assert_eq!(class(&open(&flip(&env, 6), &[], AD, &def())), "InvalidFormat");
    assert_eq!(class(&open(&env, &[], AD, &def())), "BadKey");
    // A profile 0x02 header (structurally valid) with only 0x01 identities.
    let mut e = env.clone();
    e[7] = PROFILE_MLKEM1024_P384;
    e.splice(FIXED_LEN..FIXED_LEN, std::iter::repeat_n(0u8, 97));
    assert_eq!(class(&open(&e, &[&i.a], AD, &def())), "BadKey");
}

#[test]
fn anonymous_bound_and_nonzero_tag() {
    let i = ids();
    let opts = SealOptions { anonymous: true, ..Default::default() };
    let env = seal(b"m", &[i.a.public_key(), i.b.public_key()], AD, PROFILE_MLKEM1024, &opts).unwrap();
    let bound = OpenOptions { max_anonymous_stanzas: 1, ..def() };
    assert_eq!(try_open(&env, &i.b, AD, &bound).0, "InvalidFormat");
    assert_eq!(try_open(&env, &i.b, AD, &def()).0, "OK");
    assert_eq!(try_open(&flip(&env, FIXED_LEN + 1_620 + 3), &i.b, AD, &def()).0, "InvalidFormat");
}

#[test]
fn open_file_temp_and_rename() {
    let i = ids();
    let dir = std::env::temp_dir().join(format!("ostrakon-v2-{}", hex8(&rand(8))));
    fs::create_dir(&dir).unwrap();
    let env = seal(&rand(40_000), &[i.a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let good = dir.join("good.ost");
    let bad = dir.join("bad.ost");
    fs::write(&good, &env).unwrap();
    fs::write(&bad, flip(&env, env.len() - 1)).unwrap();
    let out = dir.join("out.bin");
    assert_eq!(class(&open_file(&bad, &out, &[&i.a], AD, &def())), "DecryptionError");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "no output and no temporary file left");
    let r = open_file(&good, &out, &[&i.a], AD, &def()).unwrap();
    assert_eq!(r.message_length, 40_000);
    assert_eq!(fs::read(&out).unwrap().len(), 40_000);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
    fs::remove_dir_all(&dir).unwrap();
}

// ---------------------------------------------------------------------------
// Padding
// ---------------------------------------------------------------------------

fn padded(body: &[u8], total: Option<u64>, pad_byte: u8) -> Vec<u8> {
    let total = total.unwrap_or_else(|| padme(8 + body.len() as u64).unwrap()) as usize;
    let mut p = (body.len() as u64).to_be_bytes().to_vec();
    p.extend_from_slice(body);
    p.resize(total, pad_byte);
    p
}

#[test]
fn padding_valid_and_invalid() {
    let i = ids();
    let a = [i.a.public_key()];
    let body = b"hello".repeat(50);
    let env = raw_envelope(&padded(&body, None, 0), &a, AD, FLAG_PADDED, None);
    assert_eq!(open(&env, &[&i.a], AD, &def()).unwrap().0, body);
    let body = vec![b'x'; 1_000];
    assert!(padme(1_008).unwrap() > 1_008);
    let mut too_big = 2_000u64.to_be_bytes().to_vec();
    too_big.extend_from_slice(&body);
    too_big.resize(padme(1_008).unwrap() as usize, 0);
    for (name, p) in [
        ("short", vec![0u8; 7]),
        ("len_too_big", too_big),
        ("not_padme", padded(&body, Some(padme(1_008).unwrap() + 1), 0)),
        ("nonzero_pad", padded(&body, None, 1)),
    ] {
        let env = raw_envelope(&p, &a, AD, FLAG_PADDED, None);
        assert_eq!(try_open(&env, &i.a, AD, &def()).0, "DecryptionError", "{name}");
    }
}

// ---------------------------------------------------------------------------
// Signer trailer
// ---------------------------------------------------------------------------

fn signed_raw(i: &Ids, s: &SignerKey, m: &[u8], kids: &[[u8; 48]], sig_m: Option<&[u8]>,
              recipients: &[&RecipientPublicKey], tweak: Option<&dyn Fn(Vec<u8>) -> Vec<u8>>) -> Vec<u8> {
    let _ = i;
    let mut kids = kids.to_vec();
    kids.sort();
    let skid = s.key_id();
    let sm = sig_m.unwrap_or(m);
    let sig = s.sign(&sigmsg(PROFILE_MLKEM1024, &skid, AD, &kids, &Sha512::digest(sm), sm.len() as u64)).unwrap();
    let mut trailer = skid.to_vec();
    for k in &kids {
        trailer.extend_from_slice(k);
    }
    trailer.extend_from_slice(&(kids.len() as u16).to_be_bytes());
    trailer.extend_from_slice(&sig);
    if let Some(t) = tweak {
        trailer = t(trailer);
    }
    let mut p = m.to_vec();
    p.extend_from_slice(&trailer);
    raw_envelope(&p, recipients, AD, FLAG_SIGNED, None)
}

#[test]
fn signer_verified_unverified_required() {
    let i = ids();
    let s = signer();
    let other = SignerKey::generate().unwrap();
    let m = rand(60_000);
    for pad in [false, true] {
        let opts = SealOptions { signer: Some(&s), pad, ..Default::default() };
        let env = seal(&m, &[i.a.public_key(), i.b.public_key()], AD, PROFILE_MLKEM1024, &opts).unwrap();
        let t = [s.public_key()];
        let (pt, r) = open(&env, &[&i.b], AD, &OpenOptions { trusted_signers: &t, ..def() }).unwrap();
        assert_eq!((pt.as_slice(), r.signer.clone(), r.message_length), (&m[..], SignerStatus::Verified(s.key_id()), 60_000));
        let (pt, r) = open(&env, &[&i.b], AD, &def()).unwrap();
        assert_eq!((pt, r.signer), (m.clone(), SignerStatus::Unverified(s.key_id())));
        assert_eq!(try_open(&env, &i.b, AD, &OpenOptions { require_signer: true, ..def() }).0, "SignerError");
        let o = [other.public_key()];
        assert_eq!(try_open(&env, &i.b, AD, &OpenOptions { trusted_signers: &o, require_signer: true, ..def() }).0, "SignerError");
        // An archive key opening after re-wrap supplies the original recipient kid.
        let new = rewrap(&env, &[&i.a], &[i.c.public_key()]).unwrap();
        assert_eq!(try_open(&new, &i.c, AD, &OpenOptions { trusted_signers: &t, ..def() }).0, "SignerError");
        let o2 = OpenOptions { trusted_signers: &t, recipient_kid: Some(i.a.key_id()), ..def() };
        assert_eq!(open(&new, &[&i.c], AD, &o2).unwrap().1.signer, SignerStatus::Verified(s.key_id()));
    }
    let env = seal(b"m", &[i.a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    assert_eq!(try_open(&env, &i.a, AD, &OpenOptions { require_signer: true, ..def() }).0, "SignerError");
}

#[test]
fn signer_holdback() {
    // A failure in the last chunk: the held-back tail of the message is
    // never released.
    let i = ids();
    let s = signer();
    let m = rand(100_000);
    let env = seal(&m, &[i.a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions { signer: Some(&s), ..Default::default() }).unwrap();
    let (got, out) = try_open(&flip(&env, env.len() - 20), &i.a, AD, &def());
    assert_eq!(got, "DecryptionError");
    let trailer = TRAILER_FIXED_LEN + KEY_ID_LEN;
    assert!(out.len() <= m.len() + trailer - TRAILER_MAX_LEN);
    assert_eq!(out, m[..out.len()]);
}

#[test]
fn signer_rejects_swapped_forwarded_and_malformed() {
    let i = ids();
    let s = signer();
    let t = [s.public_key()];
    let trusted = OpenOptions { trusted_signers: &t, ..def() };
    let (ka, kb) = (i.a.key_id(), i.b.key_id());
    // A co-recipient that knows the file key swaps the message.
    let env = signed_raw(&i, &s, b"forged", &[ka], Some(b"original"), &[i.a.public_key()], None);
    assert_eq!(try_open(&env, &i.a, AD, &trusted).0, "SignerError");
    assert_eq!(open(&env, &[&i.a], AD, &def()).unwrap().1.signer, SignerStatus::Unverified(s.key_id()));
    // B forwards M and a trailer listing only B to C.
    let env = signed_raw(&i, &s, b"m", &[kb], None, &[i.c.public_key()], None);
    assert_eq!(try_open(&env, &i.c, AD, &trusted).0, "SignerError");
    // Nothing trusted: the trailer is unauthenticated, binding is skipped and
    // the open is reported unverified (SPEC-v2.md 9.3 step 3, TSEAL-00102),
    // still SignerError with require_signer.
    assert_eq!(open(&env, &[&i.c], AD, &def()).unwrap().1.signer, SignerStatus::Unverified(s.key_id()));
    assert_eq!(try_open(&env, &i.c, AD, &OpenOptions { require_signer: true, ..def() }).0, "SignerError");
    // Re-encryption to a listed recipient is accepted.
    let env = signed_raw(&i, &s, b"m", &[ka, kb], None, &[i.b.public_key()], None);
    assert_eq!(open(&env, &[&i.b], AD, &trusted).unwrap().1.signer, SignerStatus::Verified(s.key_id()));
    // Malformed trailers.
    let (hi, lo) = (ka.max(kb), ka.min(kb));
    let so = |t: &Vec<u8>| t.len() - MLDSA87_SIG_LEN;
    let tweaks: Vec<(&str, Tweak)> = vec![
        ("n0", Box::new(move |mut t: Vec<u8>| { let o = so(&t); t[o - 2..o].copy_from_slice(&[0, 0]); t })),
        ("n_big", Box::new(move |mut t: Vec<u8>| { let o = so(&t); t[o - 2..o].copy_from_slice(&1_025u16.to_be_bytes()); t })),
        ("unsorted", Box::new(move |mut t: Vec<u8>| { t[48..96].copy_from_slice(&hi); t[96..144].copy_from_slice(&lo); t })),
        ("sig", Box::new(|mut t: Vec<u8>| { let n = t.len(); t[n - 1] ^= 1; t })),
        ("signer_kid", Box::new(|mut t: Vec<u8>| { t[0] ^= 1; t })),
    ];
    let req = OpenOptions { trusted_signers: &t, require_signer: true, ..def() };
    for (name, tw) in &tweaks {
        let env = signed_raw(&i, &s, b"payload", &[ka, kb], None, &[i.a.public_key()], Some(tw.as_ref()));
        assert_eq!(try_open(&env, &i.a, AD, &req).0, "SignerError", "{name}");
    }
    let env = raw_envelope(&[1u8; 4_700], &[i.a.public_key()], AD, FLAG_SIGNED, None);
    assert_eq!(try_open(&env, &i.a, AD, &req).0, "SignerError", "short");
    // SIGNED with a garbage trailer: SignerError only after the payload
    // authenticated; a payload failure is still DecryptionError.
    let env = raw_envelope(&rand(10), &[i.a.public_key()], AD, FLAG_SIGNED, None);
    assert_eq!(try_open(&env, &i.a, AD, &def()).0, "SignerError");
    assert_eq!(try_open(&flip(&env, env.len() - 1), &i.a, AD, &def()).0, "DecryptionError");
}

#[test]
fn signatures_are_hedged() {
    let s = signer();
    let a = s.sign(b"msg").unwrap();
    let b = s.sign(b"msg").unwrap();
    assert_eq!(a.len(), MLDSA87_SIG_LEN);
    assert_ne!(a, b);
    assert!(verify_sig(s.public_key(), b"msg", &a));
    assert!(verify_sig(s.public_key(), b"msg", &b));
    assert!(!verify_sig(s.public_key(), b"msh", &a));
    assert!(!verify_sig(s.public_key(), b"msg", &a[..100]));
}

// ---------------------------------------------------------------------------
// Profile 0x02 (MLKEM1024-P384) and decapsulator identities (TSEAL-00097)
// ---------------------------------------------------------------------------

fn p2(x: u8) -> Identity {
    Identity::from_seed(PROFILE_MLKEM1024_P384, &[x; 32]).unwrap()
}

#[test]
fn profile2_round_trip_and_sizes() {
    let (h, h2) = (p2(1), p2(2));
    for n in [0usize, 1, 16_384, 40_000] {
        let m = rand(n);
        let env = seal(&m, &[h.public_key(), h2.public_key()], AD, PROFILE_MLKEM1024_P384, &SealOptions::default()).unwrap();
        assert_eq!(env.len() as u64, envelope_size(PROFILE_MLKEM1024_P384, 2, AD.len(), n as u64).unwrap());
        let ins = inspect(&env, &[h.public_key(), h2.public_key()]).unwrap();
        assert_eq!(ins.profile, PROFILE_MLKEM1024_P384);
        assert_eq!(ins.header_length, FIXED_LEN + 2 * 1_717 + HEADER_MAC_LEN + AD.len());
        for id in [&h, &h2] {
            let (pt, res) = open(&env, &[id], AD, &def()).unwrap();
            assert_eq!(pt, m);
            assert_eq!(res.recipient_kid, id.key_id());
        }
    }
    // Signed, anonymous, padded; re-wrap within the profile.
    let s = signer();
    let tr = [s.public_key()];
    let opts = SealOptions { signer: Some(&s), anonymous: true, pad: true, length: Some(100), ..Default::default() };
    let env = seal(&[5u8; 100], &[h.public_key()], AD, PROFILE_MLKEM1024_P384, &opts).unwrap();
    let o = OpenOptions { trusted_signers: &tr, require_signer: true, ..def() };
    assert_eq!(open(&env, &[&h], AD, &o).unwrap().0, [5u8; 100]);
    let rw = rewrap(&env, &[&h], &[h2.public_key()]).unwrap();
    assert_eq!(open(&rw, &[&h2], AD, &OpenOptions { recipient_kid: Some(h.key_id()), ..o }).unwrap().0, [5u8; 100]);
    // Profile/key consistency (SPEC-v2.md 15): BadKey both ways.
    let a = ids().a;
    assert_eq!(class(&seal(b"m", &[a.public_key()], b"", PROFILE_MLKEM1024_P384, &SealOptions::default())), "BadKey");
    assert_eq!(class(&seal(b"m", &[h.public_key()], b"", PROFILE_MLKEM1024, &SealOptions::default())), "BadKey");
    assert_eq!(class(&open(&env, &[&a], AD, &def())), "BadKey");
    assert_eq!(class(&rewrap(&env, &[&h], &[a.public_key()])), "BadKey");
    // The wrong 0x02 identity: NoMatchingRecipient for a tagged envelope.
    let tagged = seal(b"m", &[h.public_key()], AD, PROFILE_MLKEM1024_P384, &SealOptions::default()).unwrap();
    assert_eq!(class(&open(&tagged, &[&h2], AD, &def())), "NoMatchingRecipient");
}

/// Offset of the P-384 ephemeral point in the first profile-0x02 stanza.
const P2_PT: usize = FIXED_LEN + TAG_LEN + 1_568;

#[test]
fn profile2_tamper_is_one_class() {
    let h = p2(3);
    let anon = SealOptions { anonymous: true, ..Default::default() };
    let env = seal(b"tamper", &[h.public_key()], AD, PROFILE_MLKEM1024_P384, &anon).unwrap();
    // Anonymous, so no tag filters the stanza: every flip reaches the point
    // check or the KEM step.
    for i in [FIXED_LEN + TAG_LEN, FIXED_LEN + TAG_LEN + 1_567, P2_PT + 1, P2_PT + 96, P2_PT + 97, P2_PT + 97 + 47] {
        assert_eq!(class(&open(&flip(&env, i), &[&h], AD, &def())), "DecryptionError", "byte {i}");
    }
    // An invalid point (compressed tag, all zero) is a failed candidate:
    // DecryptionError, decided before the KEM step (I2).
    let mut e = env.clone();
    e[P2_PT] = 0x02;
    assert_eq!(class(&open(&e, &[&h], AD, &def())), "DecryptionError");
    let mut e = env.clone();
    e[P2_PT..P2_PT + 97].fill(0);
    assert_eq!(class(&open(&e, &[&h], AD, &def())), "DecryptionError");
}

/// Custodian call counters.
struct Calls {
    pq: std::sync::atomic::AtomicUsize,
    t: std::sync::atomic::AtomicUsize,
}

fn calls() -> std::sync::Arc<Calls> {
    std::sync::Arc::new(Calls { pq: 0.into(), t: 0.into() })
}

type Custodian = (Box<dyn Decapsulator + Send + Sync>, Option<Box<dyn P384KeyExchange + Send + Sync>>);
type Reply = Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>;

/// Custodian stand-ins over a local identity's key, counting calls; the
/// P-384 half fails when `fail_t`.
fn custodian_for(id: &Identity, c: std::sync::Arc<Calls>, fail_t: bool) -> Custodian {
    use std::sync::atomic::Ordering::SeqCst;
    let IdentityKey::Local { dk, t } = &id.key else { panic!("local identity") };
    let dk = dk.clone();
    let c1 = c.clone();
    let pq = Box::new(move |ct: &[u8]| -> Reply {
        use ml_kem::kem::Decapsulate;
        c1.pq.fetch_add(1, SeqCst);
        let arr = Array::<u8, _>::try_from(ct).map_err(|_| "ct length")?;
        Ok(dk.decapsulate(&arr).to_vec())
    });
    let t = t.clone().map(|sk| {
        Box::new(move |peer: &[u8]| -> Reply {
            c.t.fetch_add(1, SeqCst);
            if fail_t {
                return Err("HSM offline".into());
            }
            let p = hpke::parse_p384_point(peer).ok_or("bad point")?;
            Ok(sk.diffie_hellman(&p).raw_secret_bytes().to_vec())
        }) as Box<dyn P384KeyExchange + Send + Sync>
    });
    (pq, t)
}

#[test]
fn decapsulator_identities() {
    use std::sync::atomic::Ordering::SeqCst;
    for (id, other) in [(ids().a, ids().b), (p2(4), p2(5))] {
        let profile = id.profile();
        let c = calls();
        let (pq, t) = custodian_for(&id, c.clone(), false);
        let cust = Identity::from_decapsulator(id.public_key(), pq, t).unwrap();
        assert!(cust.is_decapsulator() && !id.is_decapsulator());
        assert!(cust.seed().is_empty());
        assert_eq!(cust.key_id(), id.key_id());
        let env = seal(b"kms", &[other.public_key(), id.public_key()], AD, profile, &SealOptions::default()).unwrap();
        assert_eq!(open(&env, &[&cust], AD, &def()).unwrap().0, b"kms");
        // Tagged: one custodian call (per half) for the matching stanza.
        assert_eq!(c.pq.load(SeqCst), 1);
        assert_eq!(c.t.load(SeqCst), usize::from(profile == PROFILE_MLKEM1024_P384));
        // Anonymous: at most one call per stanza.
        let anon = SealOptions { anonymous: true, ..Default::default() };
        let aenv = seal(b"kms", &[other.public_key(), id.public_key()], AD, profile, &anon).unwrap();
        let c = calls();
        let (pq, t) = custodian_for(&id, c.clone(), false);
        let cust = Identity::from_decapsulator(id.public_key(), pq, t).unwrap();
        assert_eq!(open(&aenv, &[&cust], AD, &def()).unwrap().0, b"kms");
        assert!((1..=2).contains(&c.pq.load(SeqCst)));
        // Authentication failures stay DecryptionError through a custodian.
        assert_eq!(class(&open(&env, &[&cust], b"other", &def())), "DecryptionError");
        // Re-wrap through a custodian.
        let rw = rewrap(&env, &[&cust], &[other.public_key()]).unwrap();
        assert_eq!(open(&rw, &[&other], AD, &def()).unwrap().0, b"kms");
    }
    // A failing custodian is CustodyFailed, distinct from DecryptionError.
    let h = p2(6);
    let env = seal(b"m", &[h.public_key()], AD, PROFILE_MLKEM1024_P384, &SealOptions::default()).unwrap();
    let (pq, t) = custodian_for(&h, calls(), true);
    let cust = Identity::from_decapsulator(h.public_key(), pq, t).unwrap();
    assert_eq!(class(&open(&env, &[&cust], AD, &def())), "CustodyFailed");
    let a = ids().a;
    let short: Box<dyn Decapsulator + Send + Sync> = Box::new(|_: &[u8]| -> Reply { Ok(vec![0u8; 31]) });
    let cust = Identity::from_decapsulator(a.public_key(), short, None).unwrap();
    let env1 = seal(b"m", &[a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    assert_eq!(class(&open(&env1, &[&cust], AD, &def())), "CustodyFailed");
    // I2: an invalid P-384 point never reaches a custodian (anonymous, so no
    // tag filters the stanza first).
    let anon = SealOptions { anonymous: true, ..Default::default() };
    let mut e = seal(b"m", &[h.public_key()], AD, PROFILE_MLKEM1024_P384, &anon).unwrap();
    e[P2_PT] = 0x03;
    let c = calls();
    let (pq, t) = custodian_for(&h, c.clone(), true);
    let cust = Identity::from_decapsulator(h.public_key(), pq, t).unwrap();
    assert_eq!(class(&open(&e, &[&cust], AD, &def())), "DecryptionError");
    assert_eq!((c.pq.load(SeqCst), c.t.load(SeqCst)), (0, 0));
    // Shape errors: BadKey.
    let (pq, _) = custodian_for(&h, calls(), false);
    assert_eq!(class(&Identity::from_decapsulator(h.public_key(), pq, None)), "BadKey");
    let (pq, _) = custodian_for(&a, calls(), false);
    let (_, t) = custodian_for(&h, calls(), false);
    assert_eq!(class(&Identity::from_decapsulator(a.public_key(), pq, t)), "BadKey");
}

// ---------------------------------------------------------------------------
// TSEAL-00102: fixes from an internal AI adversarial review of the v2 draft
// (not the external review).
// ---------------------------------------------------------------------------

/// A tagged envelope with `n` stanzas, all wrapping one file key to `pk` (so
/// every tag matches `pk`), the first `bad` with a corrupted HPKE_CT (tag
/// kept); the header MAC is valid.
fn tagged_flood(pk: &RecipientPublicKey, n: usize, bad: usize, m: &[u8]) -> Vec<u8> {
    let fixed = fixed(0, pk.profile(), 0, AD.len(), n);
    let fk: [u8; 32] = rand(32).try_into().unwrap();
    let mut stanzas: Vec<Vec<u8>> = (0..n).map(|_| make_stanza(&fk, pk, &fixed, false).unwrap()).collect();
    for s in stanzas.iter_mut().take(bad) {
        let l = s.len();
        s[l - 1] ^= 1;
    }
    let mut out = fixed.to_vec();
    for s in &stanzas {
        out.extend_from_slice(s);
    }
    out.extend_from_slice(&header_mac(&fk, &fixed, &stanzas, AD));
    out.extend_from_slice(AD);
    let salt = rand(SALT_LEN);
    let k = cobblestone_keys(&fk, &salt, &payload_context(&fixed[..PREFIX_LEN], AD));
    out.extend_from_slice(&salt);
    out.extend_from_slice(&k.commitment);
    let mut payload = Vec::new();
    let mut w = ChunkWriter { aead: aes(&k.key), base: k.base_nonce, dst: &mut payload, i: 0, buf: Vec::new() };
    w.write(m).unwrap();
    w.finish().unwrap();
    out.extend_from_slice(&payload);
    out
}

#[test]
fn tagged_bound_attempts_at_most_four_stanzas() {
    use std::sync::atomic::Ordering::SeqCst;
    assert_eq!(MAX_TAGGED_CANDIDATES, 4);
    let i = ids();
    for (n, bad, want) in [(4, 3, "OK"), (5, 4, "DecryptionError"), (64, 63, "DecryptionError")] {
        let env = tagged_flood(i.a.public_key(), n, bad, b"flood");
        assert_eq!(inspect(&env, &[i.a.public_key()]).unwrap().matching_stanzas[0].len(), n);
        assert_eq!(try_open(&env, &i.a, AD, &def()).0, want, "local n={n}");
        let c = calls();
        let (pq, t) = custodian_for(&i.a, c.clone(), false);
        let cust = Identity::from_decapsulator(i.a.public_key(), pq, t).unwrap();
        assert_eq!(try_open(&env, &cust, AD, &def()).0, want, "custodian n={n}");
        assert_eq!(c.pq.load(SeqCst), 4, "custodian calls n={n}");
        // Every path through the header opener has the bound.
        assert_eq!(class(&rewrap(&env, &[&i.a], &[i.b.public_key()])), want, "rewrap n={n}");
        let ra = open_random_access(io::Cursor::new(env.clone()), &[&i.a], AD, &RandomAccessOptions::default());
        assert_eq!(class(&ra), want, "random access n={n}");
    }
}

#[test]
fn anonymous_bound_zero_refuses_every_anonymous_envelope() {
    let i = ids();
    let anon = SealOptions { anonymous: true, ..Default::default() };
    let env = seal(b"m", &[i.a.public_key()], AD, PROFILE_MLKEM1024, &anon).unwrap();
    let zero = OpenOptions { max_anonymous_stanzas: 0, ..def() };
    assert_eq!(try_open(&env, &i.a, AD, &zero), ("InvalidFormat".to_string(), Vec::new()));
    let one = OpenOptions { max_anonymous_stanzas: 1, ..def() };
    assert_eq!(try_open(&env, &i.a, AD, &one).0, "OK");
    let mut out = Vec::new();
    let rw = rewrap_stream(&mut env.as_slice(), &mut out, &[&i.a], &[i.b.public_key()], 0);
    assert_eq!(class(&rw), "InvalidFormat");
    assert!(out.is_empty());
    let ra = open_random_access(io::Cursor::new(env.clone()), &[&i.a], AD, &RandomAccessOptions { max_anonymous_stanzas: 0 });
    assert_eq!(class(&ra), "InvalidFormat");
    // Tagged envelopes are not affected by the anonymous bound.
    let tagged = seal(b"m", &[i.a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    assert_eq!(try_open(&tagged, &i.a, AD, &zero).0, "OK");
}

#[test]
fn supplied_recipient_kid_needs_exactly_one_identity() {
    use std::sync::atomic::Ordering::SeqCst;
    let i = ids();
    let s = signer();
    let t = [s.public_key()];
    let env = seal(b"m", &[i.a.public_key(), i.b.public_key()], AD, PROFILE_MLKEM1024,
                   &SealOptions { signer: Some(&s), ..Default::default() }).unwrap();
    let o = OpenOptions { trusted_signers: &t, recipient_kid: Some(i.a.key_id()), ..def() };
    let c = calls();
    let (pq, tt) = custodian_for(&i.b, c.clone(), false);
    let cust = Identity::from_decapsulator(i.b.public_key(), pq, tt).unwrap();
    for set in [vec![&i.a, &i.b], vec![&cust, &i.a], vec![]] {
        let mut out = Vec::new();
        let r = open_stream(&mut env.as_slice(), &mut out, &set, AD, &o);
        assert_eq!(class(&r), "InvalidFormat");
        assert!(out.is_empty());
    }
    assert_eq!(c.pq.load(SeqCst), 0, "no secret used before the check");
    assert_eq!(open(&env, &[&i.a], AD, &o).unwrap().1.signer, SignerStatus::Verified(s.key_id()));
}

#[test]
fn streaming_releases_nothing_from_a_final_chunk_with_trailing_data() {
    let i = ids();
    for len in [10usize, CHUNK_SIZE + 10] {
        let m = rand(len);
        let mut env = seal(&m, &[i.a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
        env.push(0);
        let (got, out) = try_open(&env, &i.a, AD, &def());
        assert_eq!(got, "DecryptionError");
        // Only the full chunks before the final one may have been released.
        assert_eq!(out.len(), len - len % CHUNK_SIZE, "len={len}");
    }
}

#[test]
fn declared_lengths_are_checked_before_writing() {
    let i = ids();
    let s = signer();
    let a = [i.a.public_key()];
    let sealing = |length: u64, pad: bool, signed: bool| {
        let o = SealOptions { length: Some(length), pad, signer: if signed { Some(&s) } else { None },
                              ..Default::default() };
        let mut out = Vec::new();
        let r = seal_stream(&mut io::empty(), &mut out, &a, AD, PROFILE_MLKEM1024, &o);
        (class(&r), out.len())
    };
    let bad = ("InvalidFormat".to_string(), 0);
    assert_eq!(sealing(MAX_PAYLOAD_LEN + 1, false, false), bad);
    assert_eq!(sealing(u64::MAX, false, false), bad);
    assert_eq!(sealing(u64::MAX, true, true), bad);
    // L fits, L + trailer does not.
    assert_eq!(sealing(MAX_PAYLOAD_LEN - 10, false, true), bad);
    // 8 + L fits, padme(8 + L) does not.
    assert_eq!(sealing(MAX_PAYLOAD_LEN - 8, true, false), bad);
    // A declared length that fits fails only because the source is empty,
    // after the header was written.
    let (got, written) = sealing(MAX_PAYLOAD_LEN, false, false);
    assert_eq!(got, "InvalidFormat");
    assert!(written > 0);
    assert_eq!(declared_payload_len(1_000, 0, true).unwrap(), padme(1_008).unwrap());
    // padme: checked arithmetic.
    assert_eq!(padme(u64::MAX), None);
    assert_eq!(padme(u64::MAX - 1), None);
    assert_eq!(padme(1 << 63), Some(1 << 63));
    // A hostile LEN in the padding prefix is DecryptionError, never a panic.
    let mut p = u64::MAX.to_be_bytes().to_vec();
    p.extend_from_slice(&[0u8; 100]);
    let env = raw_envelope(&p, &a, AD, FLAG_PADDED, None);
    assert_eq!(try_open(&env, &i.a, AD, &def()).0, "DecryptionError");
}

#[test]
fn ct_eq_is_length_checked() {
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"ab"));
    assert!(ct_eq(b"", b""));
}

#[cfg(unix)]
#[test]
fn open_file_temporary_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let i = ids();
    let dir = std::env::temp_dir().join(format!("ostrakon-v2-mode-{}", hex8(&rand(8))));
    fs::create_dir(&dir).unwrap();
    let env = seal(&rand(1_000), &[i.a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let src = dir.join("in.ost");
    fs::write(&src, &env).unwrap();
    let out = dir.join("out.bin");
    open_file(&src, &out, &[&i.a], AD, &def()).unwrap();
    // The renamed file is the temporary file, created with mode 0600.
    assert_eq!(fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    fs::remove_dir_all(&dir).unwrap();
}

// --- epoch keys ----------------------------------------------------------------

const EPOCH_NB: u64 = 1_764_892_800; // 2025-12-05T00:00:00Z

fn at<'a>(pinned: &'a [&'a SignerPublicKey], now: u64) -> EpochPolicy<'a> {
    EpochPolicy { now_unix: Some(now), ..EpochPolicy::new(pinned) }
}

#[test]
fn epoch_window_is_rechecked_at_sealing() {
    let ik = signer();
    let i = ids();
    let pinned = [ik.public_key()];
    let (_, old) = issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(EPOCH_NB), None, 1).unwrap();
    let na = old.not_after;
    // Verified with a `now` inside the window: the `now` is not stored.
    let r = epoch_recipient(&old.to_bytes(), PROFILE_MLKEM1024, &at(&pinned, EPOCH_NB + 10)).unwrap();
    {
        // The seam (cfg(test) only) puts the seal-time clock inside the window.
        let _c = seal_clock::set(EPOCH_NB + 20);
        assert!(seal(b"m", &[&r], AD, PROFILE_MLKEM1024, &SealOptions::default()).is_ok());
    }
    let env = seal(b"m", &[i.a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    // Sealing and re-wrapping read the clock, never the verification `now`:
    // at NOT_AFTER (seam) and on the real clock (a year later), BadKey and
    // nothing written.
    for clock in [Some(na), Some(EPOCH_NB - 1), None] {
        let _c = clock.map(seal_clock::set);
        let mut out = Vec::new();
        let res = seal_stream(&mut &b"m"[..], &mut out, &[&r], AD, PROFILE_MLKEM1024, &SealOptions::default());
        assert_eq!(class(&res), "BadKey", "{clock:?}");
        assert!(out.is_empty());
        let mut out = Vec::new();
        let res = rewrap_stream(&mut env.as_slice(), &mut out, &[&i.a], &[&r], MAX_RECIPIENTS);
        assert_eq!(class(&res), "BadKey", "{clock:?}");
        assert!(out.is_empty());
    }
    // System clock with a bundle valid now: sealable without any seam.
    let (_, cur) = issue_epoch_key(&ik, PROFILE_MLKEM1024, None, None, 2).unwrap();
    let r = epoch_recipient(&cur.to_bytes(), PROFILE_MLKEM1024, &EpochPolicy::new(&pinned)).unwrap();
    assert!(seal(b"m", &[&r], AD, PROFILE_MLKEM1024, &SealOptions::default()).is_ok());
    // A plain key parsed from the bundle's bytes carries no window or kid.
    let plain = RecipientPublicKey::from_bytes(PROFILE_MLKEM1024, old.epoch_public_key_bytes()).unwrap();
    assert_eq!(plain.epoch_identity_kid(), None);
    assert_eq!(old.epoch_key_id(), plain.key_id());
}

#[test]
fn epoch_previous_bundle_rules() {
    let ik = signer();
    let other = SignerKey::from_seed(&[8u8; 32]).unwrap();
    let pinned = [ik.public_key(), other.public_key()];
    let (e5, b5) = issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(EPOCH_NB), None, 5).unwrap();
    let (na, b5) = (b5.not_after, b5.to_bytes());
    // The same signed content signed again: hedged ML-DSA-87, so another BSIG.
    let b5_resigned = epoch::sign_epoch_bundle(&ik, e5.public_key(), EPOCH_NB, na, 5).unwrap().to_bytes();
    assert_eq!(b5_resigned[..b5.len() - MLDSA87_SIG_LEN], b5[..b5.len() - MLDSA87_SIG_LEN]);
    assert_ne!(b5_resigned, b5);
    // Equal SEQ, other signed content (another epoch key).
    let (_, b5_other) = issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(EPOCH_NB), None, 5).unwrap();
    let b6 = epoch::sign_epoch_bundle(&ik, e5.public_key(), EPOCH_NB, EPOCH_NB + 86_400, 6).unwrap().to_bytes();
    let (_, x5) = issue_epoch_key(&other, PROFILE_MLKEM1024, Some(EPOCH_NB), None, 5).unwrap();
    let (_, p2b) = issue_epoch_key(&ik, PROFILE_MLKEM1024_P384, Some(EPOCH_NB), None, 1).unwrap();
    let check = |new: &[u8], prev: &[u8]| {
        let pol = EpochPolicy { previous: Some(prev), ..at(&pinned, EPOCH_NB + 1) };
        epoch_recipient(new, PROFILE_MLKEM1024, &pol)
    };
    let cls = |new: &[u8], prev: &[u8]| class(&check(new, prev));
    assert_eq!(cls(&b5, &b5), "OK");                                // same bytes
    assert_eq!(cls(&b5_resigned, &b5), "OK");                       // same signed part, other BSIG
    assert_eq!(cls(&b6, &b5), "OK");                                // higher SEQ
    assert_eq!(cls(&b5, &b6), "BadKey");                            // rollback
    assert_eq!(cls(&b5_other.to_bytes(), &b5), "BadKey");           // equal SEQ, other signed part
    assert_eq!(cls(&b5, &x5.to_bytes()), "InvalidFormat");          // other identity
    assert_eq!(cls(&b5, &p2b.to_bytes()), "InvalidFormat");         // other profile
    assert_eq!(cls(&b5, &b5[..100]), "BadKey");                     // unparsable
    // The messages name the (identity, profile) scope.
    let msg = |r: Result<RecipientPublicKey, Error>| match r { Err(e) => e.to_string(), Ok(_) => String::new() };
    assert!(msg(check(&b5, &b6)).contains("for this (identity, profile)"));
    assert!(msg(check(&b5_other.to_bytes(), &b5))
        .contains("same SEQ as the previous bundle for this (identity, profile) but different signed content"));
    let floor = EpochPolicy { min_seq: 6, ..at(&pinned, EPOCH_NB + 1) };
    assert!(msg(epoch_recipient(&b5, PROFILE_MLKEM1024, &floor))
        .contains("epoch bundle SEQ is below the highest seen for this (identity, profile)"));
}

#[test]
fn epoch_decapsulator_identity_carries_the_identity_kid() {
    use std::sync::atomic::Ordering::SeqCst;
    let ik = signer();
    let sender = SignerKey::from_seed(&[7u8; 32]).unwrap();
    let pinned = [ik.public_key()];
    let (epoch, bundle) = issue_epoch_key(&ik, PROFILE_MLKEM1024, Some(EPOCH_NB), None, 1).unwrap();
    let bb = bundle.to_bytes();
    let r = epoch_recipient(&bb, PROFILE_MLKEM1024, &at(&pinned, EPOCH_NB + 1)).unwrap();
    let env = {
        let _c = seal_clock::set(EPOCH_NB + 1);
        seal(b"epoch kms", &[&r], AD, PROFILE_MLKEM1024, &SealOptions { signer: Some(&sender), ..Default::default() })
            .unwrap()
    };
    let trusted = [sender.public_key()];
    let opts = OpenOptions { trusted_signers: &trusted, require_signer: true, ..def() };

    let c = calls();
    let (pq, t) = custodian_for(&epoch, c.clone(), false);
    let cust = Identity::from_epoch_decapsulator(&bb, &pinned, pq, t).unwrap();
    assert!(cust.is_decapsulator());
    assert_eq!(cust.recipient_kid(), ik.key_id());
    assert_eq!(cust.epoch_identity_kid(), Some(ik.key_id()));
    let (pt, res) = open(&env, &[&cust], AD, &opts).unwrap();
    assert_eq!((pt.as_slice(), res.recipient_kid), (&b"epoch kms"[..], ik.key_id()));
    assert_eq!(c.pq.load(SeqCst), 1);
    // A supplied kid is refused for it.
    let sup = OpenOptions { recipient_kid: Some(ik.key_id()), ..opts };
    assert_eq!(class(&open(&env, &[&cust], AD, &sup)), "InvalidFormat");
    // Opener-side checks: unpinned identity key, tampered bundle.
    let wrong = [sender.public_key()];
    let (pq, t) = custodian_for(&epoch, calls(), false);
    assert_eq!(class(&Identity::from_epoch_decapsulator(&bb, &wrong, pq, t)), "BadKey");
    let mut tb = bb.clone();
    tb[EPOCH_HEAD_LEN + 3] ^= 1;
    let (pq, t) = custodian_for(&epoch, calls(), false);
    assert_eq!(class(&Identity::from_epoch_decapsulator(&tb, &pinned, pq, t)), "BadKey");
    // A key from epoch_recipient (a verified bundle) keeps the flag too.
    let (pq, t) = custodian_for(&epoch, calls(), false);
    let via = Identity::from_decapsulator(&r, pq, t).unwrap();
    assert_eq!(via.recipient_kid(), ik.key_id());
    assert_eq!(class(&open(&env, &[&via], AD, &sup)), "InvalidFormat");
    assert!(open(&env, &[&via], AD, &opts).is_ok());
    // Seed-based epoch identity: a seed that does not derive EPOCH_PK is BadKey.
    let other_seed = Identity::generate(PROFILE_MLKEM1024).unwrap();
    assert_eq!(class(&Identity::from_epoch_seed(other_seed.seed(), &bb, &pinned)), "BadKey");
}

#[test]
fn random_access_reads_above_the_cap_are_refused() {
    let i = ids();
    let m = rand(MAX_RANDOM_ACCESS_READ + 100);
    let env = seal(&m, &[i.a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let mut r = open_random_access(io::Cursor::new(env), &[&i.a], AD, &RandomAccessOptions::default()).unwrap();
    // Above the cap: InvalidFormat before any chunk is read, reader not spent.
    assert_eq!(class(&r.read_at(0, MAX_RANDOM_ACCESS_READ + 1)), "InvalidFormat");
    assert_eq!(class(&r.read_at(0, usize::MAX)), "InvalidFormat");
    let first = r.read_at(0, MAX_RANDOM_ACCESS_READ).unwrap();
    assert_eq!(first, m[..MAX_RANDOM_ACCESS_READ]);
    let rest = r.read_at(MAX_RANDOM_ACCESS_READ as u64, MAX_RANDOM_ACCESS_READ).unwrap();
    assert_eq!(rest, m[MAX_RANDOM_ACCESS_READ..]);
    assert!(r.read_at(u64::MAX, MAX_RANDOM_ACCESS_READ).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// TSEAL-00103: coverage gaps left by the internal AI review (section C),
// counted in custodian calls.
// ---------------------------------------------------------------------------

/// `n` stanzas all wrapping one file key to `pk` with all-zero tags
/// (ANONYMOUS); the header MAC is valid.
fn anonymous_flood(pk: &RecipientPublicKey, n: usize, m: &[u8]) -> Vec<u8> {
    let fixed = fixed(0, pk.profile(), FLAG_ANONYMOUS, AD.len(), n);
    let fk: [u8; 32] = rand(32).try_into().unwrap();
    let stanzas: Vec<Vec<u8>> = (0..n).map(|_| make_stanza(&fk, pk, &fixed, true).unwrap()).collect();
    let mut out = fixed.to_vec();
    for s in &stanzas {
        out.extend_from_slice(s);
    }
    out.extend_from_slice(&header_mac(&fk, &fixed, &stanzas, AD));
    out.extend_from_slice(AD);
    let salt = rand(SALT_LEN);
    let k = cobblestone_keys(&fk, &salt, &payload_context(&fixed[..PREFIX_LEN], AD));
    out.extend_from_slice(&salt);
    out.extend_from_slice(&k.commitment);
    let mut payload = Vec::new();
    let mut w = ChunkWriter { aead: aes(&k.key), base: k.base_nonce, dst: &mut payload, i: 0, buf: Vec::new() };
    w.write(m).unwrap();
    w.finish().unwrap();
    out.extend_from_slice(&payload);
    out
}

/// SPEC-v2.md 6.5 for profile 0x02 (MLKEM1024-P384): each attempted candidate
/// costs one call to each custodian half; the fifth tag-matching stanza is
/// never attempted, on the open, re-wrap and random-access paths.
#[test]
fn tagged_bound_profile2_counts_both_custodian_halves() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = p2(21);
    let target = p2(22);
    for (n, bad, want) in [(4, 3, "OK"), (5, 4, "DecryptionError"), (24, 23, "DecryptionError")] {
        let env = tagged_flood(h.public_key(), n, bad, b"flood");
        assert_eq!(inspect(&env, &[h.public_key()]).unwrap().matching_stanzas[0].len(), n);
        assert_eq!(try_open(&env, &h, AD, &def()).0, want, "seed identity n={n}");
        let c = calls();
        let (pq, t) = custodian_for(&h, c.clone(), false);
        let cust = Identity::from_decapsulator(h.public_key(), pq, t).unwrap();
        let reset = || {
            c.pq.store(0, SeqCst);
            c.t.store(0, SeqCst);
        };
        let counted = || (c.pq.load(SeqCst), c.t.load(SeqCst));
        assert_eq!(try_open(&env, &cust, AD, &def()).0, want, "custodian n={n}");
        assert_eq!(counted(), (4, 4), "open n={n}");
        reset();
        assert_eq!(class(&rewrap(&env, &[&cust], &[target.public_key()])), want, "rewrap n={n}");
        assert_eq!(counted(), (4, 4), "rewrap n={n}");
        reset();
        let ra = open_random_access(io::Cursor::new(env.clone()), &[&cust], AD, &RandomAccessOptions::default());
        assert_eq!(class(&ra), want, "random access n={n}");
        assert_eq!(counted(), (4, 4), "random access n={n}");
    }
}

/// SPEC-v2.md 11 step 5: the first stanza opens, the header MAC fails, and
/// the second stanza (which would open too) is never tried: one custodian
/// call, DecryptionError, nothing read past the header.
#[test]
fn mac_failure_stops_the_candidate_search() {
    use std::sync::atomic::Ordering::SeqCst;
    struct Counting<'a>(&'a [u8], usize);
    impl Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1 += n;
            Ok(n)
        }
    }
    for id in [ids().a, p2(23)] {
        let hybrid = id.profile() == PROFILE_MLKEM1024_P384;
        let env = tagged_flood(id.public_key(), 2, 0, b"m");
        let hdr = inspect(&env, &[]).unwrap().header_length;
        let mac = hdr - AD.len() - HEADER_MAC_LEN;
        let c = calls();
        let (pq, t) = custodian_for(&id, c.clone(), false);
        let cust = Identity::from_decapsulator(id.public_key(), pq, t).unwrap();
        assert_eq!(try_open(&env, &cust, AD, &def()), ("OK".to_string(), b"m".to_vec()));
        assert_eq!((c.pq.load(SeqCst), c.t.load(SeqCst)), (1, usize::from(hybrid)));
        c.pq.store(0, SeqCst);
        c.t.store(0, SeqCst);
        let bad = flip(&env, mac + 5);
        let mut src = Counting(&bad, 0);
        let mut out = Vec::new();
        let r = open_stream(&mut src, &mut out, &[&cust], AD, &def());
        assert_eq!(class(&r), "DecryptionError");
        assert_eq!((c.pq.load(SeqCst), c.t.load(SeqCst)), (1, usize::from(hybrid)), "hybrid: {hybrid}");
        assert!(out.is_empty());
        assert_eq!(src.1, hdr);
    }
}

/// SPEC-v2.md 6.3: the default bound is 1 024, so the largest anonymous
/// envelope opens with it; 1 023 and 0 refuse it before any custodian call.
#[test]
fn anonymous_bound_default_is_1024() {
    use std::sync::atomic::Ordering::SeqCst;
    assert_eq!(def().max_anonymous_stanzas, 1_024);
    assert_eq!(RandomAccessOptions::default().max_anonymous_stanzas, 1_024);
    let i = ids();
    let env = anonymous_flood(i.a.public_key(), MAX_RECIPIENTS, b"anon");
    assert_eq!(inspect(&env, &[]).unwrap().nrecip, 1_024);
    let c = calls();
    let (pq, t) = custodian_for(&i.a, c.clone(), false);
    let cust = Identity::from_decapsulator(i.a.public_key(), pq, t).unwrap();
    assert_eq!(try_open(&env, &cust, AD, &def()), ("OK".to_string(), b"anon".to_vec()));
    assert_eq!(c.pq.load(SeqCst), 1);
    let ra = open_random_access(io::Cursor::new(env.clone()), &[&cust], AD, &RandomAccessOptions::default());
    assert!(ra.is_ok());
    assert!(rewrap(&env, &[&cust], &[i.b.public_key()]).is_ok());
    c.pq.store(0, SeqCst);
    for bound in [1_023, 0] {
        let lower = OpenOptions { max_anonymous_stanzas: bound, ..def() };
        assert_eq!(try_open(&env, &cust, AD, &lower), ("InvalidFormat".to_string(), Vec::new()), "{bound}");
        let ra = open_random_access(io::Cursor::new(env.clone()), &[&cust], AD,
                                    &RandomAccessOptions { max_anonymous_stanzas: bound });
        assert_eq!(class(&ra), "InvalidFormat", "{bound}");
        let mut out = Vec::new();
        let rw = rewrap_stream(&mut env.as_slice(), &mut out, &[&cust], &[i.b.public_key()], bound);
        assert_eq!(class(&rw), "InvalidFormat", "{bound}");
        assert!(out.is_empty());
    }
    assert_eq!(c.pq.load(SeqCst), 0, "no custodian call before the bound check");
}

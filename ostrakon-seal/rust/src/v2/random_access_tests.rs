// SPDX-License-Identifier: Apache-2.0

//! Random-access opening (SPEC-v2.md 11; TSEAL-00099), mirroring
//! `python/test_ostrakon_seal_v2_random_access.py` and
//! `go/v2/random_access_test.go`. Inside the module so the padding and
//! trailer cases can build envelopes from the private pieces.

use std::io::{self, Cursor, Read, Seek, SeekFrom};

use sha2::{Digest, Sha512};

use super::*;

const AD: &[u8] = b"v2 random access ad";
const E: usize = SEALED_CHUNK;

/// (name, envelope, opener, expected AD, expected class)
type FailCase<'a> = (&'a str, Vec<u8>, &'a Identity, &'a [u8], &'a str);

fn id(x: u8) -> Identity {
    Identity::from_seed(PROFILE_MLKEM1024, &[x; 64]).unwrap()
}

fn rand(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    fill_random(&mut v).unwrap();
    v
}

fn class<T>(r: &Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "OK",
        Err(Error::InvalidFormat(_)) => "InvalidFormat",
        Err(Error::BadKey(_)) => "BadKey",
        Err(Error::NoMatchingRecipient) => "NoMatchingRecipient",
        Err(Error::DecryptionError) => "DecryptionError",
        Err(Error::SignerError(_)) => "SignerError",
        Err(_) => "other",
    }
}

fn ra(env: &[u8], who: &Identity, ad: &[u8]) -> Result<RandomAccessReader<Cursor<Vec<u8>>>, Error> {
    open_random_access(Cursor::new(env.to_vec()), &[who], ad, &RandomAccessOptions::default())
}

fn clamp(m: &[u8], off: usize, n: usize) -> &[u8] {
    if off >= m.len() { &[] } else { &m[off..(off + n).min(m.len())] }
}

fn raw_envelope(p: &[u8], recipients: &[&RecipientPublicKey], ad: &[u8], flags: u16) -> Vec<u8> {
    let fixed = fixed(0, PROFILE_MLKEM1024, flags, ad.len(), recipients.len());
    let fk: [u8; 32] = rand(32).try_into().unwrap();
    let stanzas: Vec<Vec<u8>> = recipients.iter().map(|r| make_stanza(&fk, r, &fixed, false).unwrap()).collect();
    let mut out = fixed.to_vec();
    for s in &stanzas {
        out.extend_from_slice(s);
    }
    out.extend_from_slice(&header_mac(&fk, &fixed, &stanzas, ad));
    out.extend_from_slice(ad);
    let salt = rand(SALT_LEN);
    let pk = cobblestone_keys(&fk, &salt, &payload_context(&fixed[..PREFIX_LEN], ad));
    out.extend_from_slice(&salt);
    out.extend_from_slice(&pk.commitment);
    let mut payload = Vec::new();
    let mut w = ChunkWriter { aead: aes(&pk.key), base: pk.base_nonce, dst: &mut payload, i: 0, buf: Vec::new() };
    w.write(p).unwrap();
    w.finish().unwrap();
    out.extend_from_slice(&payload);
    out
}

fn padded(body: &[u8], pad_byte: u8) -> Vec<u8> {
    let total = padme(8 + body.len() as u64).unwrap() as usize;
    let mut p = (body.len() as u64).to_be_bytes().to_vec();
    p.extend_from_slice(body);
    p.resize(total, pad_byte);
    p
}

fn signed_raw(s: &SignerKey, m: &[u8], kids: &[[u8; 48]], sig_m: &[u8], r: &RecipientPublicKey,
              n_override: Option<u16>) -> Vec<u8> {
    let mut kids = kids.to_vec();
    kids.sort();
    let skid = s.key_id();
    let sig = s.sign(&sigmsg(PROFILE_MLKEM1024, &skid, AD, &kids, &Sha512::digest(sig_m), sig_m.len() as u64)).unwrap();
    let mut p = m.to_vec();
    p.extend_from_slice(&skid);
    for k in &kids {
        p.extend_from_slice(k);
    }
    p.extend_from_slice(&n_override.unwrap_or(kids.len() as u16).to_be_bytes());
    p.extend_from_slice(&sig);
    raw_envelope(&p, &[r], AD, FLAG_SIGNED)
}

#[test]
fn round_trip_every_flag_combination() {
    let (a, b) = (id(1), id(2));
    let s = SignerKey::from_seed(&[9u8; 32]).unwrap();
    for n in [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE + 100] {
        let m = rand(n);
        for (pad, signed, anonymous) in [(false, false, false), (true, false, false), (false, true, false),
                                         (true, true, false), (false, false, true)] {
            let opts = SealOptions { pad, signer: signed.then_some(&s), anonymous, ..Default::default() };
            let env = seal(&m, &[b.public_key(), a.public_key()], AD, PROFILE_MLKEM1024, &opts).unwrap();
            let mut r = ra(&env, &a, AD).unwrap();
            assert_eq!(r.message_length(), n as u64);
            assert_eq!(r.signed(), signed);
            assert_eq!(r.nrecip(), 2);
            assert_eq!(r.ad(), AD);
            assert_eq!(r.recipient_kid(), a.key_id());
            for (off, len) in [(0, n), (0, 5), (n / 2, CHUNK_SIZE + 7), (n.saturating_sub(3), 10),
                               (CHUNK_SIZE - 2, 4), (n + 5, 3)] {
                assert_eq!(r.read_at(off as u64, len).unwrap(), clamp(&m, off, len), "n={n} pad={pad} signed={signed} {off}+{len}");
            }
            assert_eq!(r.read_at(u64::MAX, 10).unwrap(), Vec::<u8>::new());
            let (full, _) = open(&env, &[&a], AD, &OpenOptions::default()).unwrap();
            assert_eq!(r.read_at(0, n + 1).unwrap(), full);
        }
    }
}

/// Profile 0x02 (MLKEM1024-P384, TSEAL-00097) opens through the random-access
/// path like profile 0x01; a key of the other profile is BadKey, as for `open`.
#[test]
fn profile2_random_access() {
    let h = Identity::from_seed(PROFILE_MLKEM1024_P384, &[7u8; 32]).unwrap();
    let n = 2 * CHUNK_SIZE + 33;
    let m = rand(n);
    let env = seal(&m, &[h.public_key()], AD, PROFILE_MLKEM1024_P384, &SealOptions::default()).unwrap();
    let mut r = ra(&env, &h, AD).unwrap();
    assert_eq!(r.profile(), PROFILE_MLKEM1024_P384);
    assert_eq!(r.message_length(), n as u64);
    assert_eq!(r.recipient_kid(), h.key_id());
    for (off, len) in [(0, n), (CHUNK_SIZE - 2, 4), (n - 3, 10)] {
        assert_eq!(r.read_at(off as u64, len).unwrap(), clamp(&m, off, len));
    }
    assert_eq!(class(&ra(&env, &id(1), AD)), "BadKey");
}

#[test]
fn open_failures() {
    let (a, b) = (id(1), id(2));
    let m = rand(2 * CHUNK_SIZE + 10);
    let env = seal(&m, &[a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let hl = FIXED_LEN + stanza_len(hpke::NENC) + HEADER_MAC_LEN + AD.len();
    let pay = hl + SALT_LEN + COMMITMENT_LEN;
    let flip = |i: usize| { let mut e = env.clone(); e[i] ^= 1; e };
    let mut ext = env.clone();
    ext.push(0);
    let mut ext_chunk = env.clone();
    ext_chunk.extend_from_slice(&vec![0u8; E]);
    let cases: Vec<FailCase<'_>> = vec![
        ("header MAC", flip(hl - AD.len() - 1), &a, AD, "DecryptionError"),
        ("AD", env.clone(), &a, b"other ad", "DecryptionError"),
        ("salt", flip(hl), &a, AD, "DecryptionError"),
        ("commitment", flip(hl + SALT_LEN), &a, AD, "DecryptionError"),
        ("final chunk", flip(env.len() - 1), &a, AD, "DecryptionError"),
        ("truncated 1", env[..env.len() - 1].to_vec(), &a, AD, "DecryptionError"),
        ("cut at boundary", env[..pay + 2 * E].to_vec(), &a, AD, "DecryptionError"),
        ("cut to 15", env[..pay + 2 * E + 15].to_vec(), &a, AD, "DecryptionError"),
        ("no chunks", env[..pay].to_vec(), &a, AD, "DecryptionError"),
        ("no payload", env[..hl + 10].to_vec(), &a, AD, "DecryptionError"),
        ("extended 1", ext, &a, AD, "DecryptionError"),
        ("extended chunk", ext_chunk, &a, AD, "DecryptionError"),
        ("wrong identity", env.clone(), &b, AD, "NoMatchingRecipient"),
        ("bad variant", { let mut e = env.clone(); e[6] = 4; e }, &a, AD, "InvalidFormat"),
        ("truncated header", env[..FIXED_LEN + 5].to_vec(), &a, AD, "InvalidFormat"),
    ];
    for (name, e, who, ad, want) in cases {
        assert_eq!(class(&ra(&e, who, ad)), want, "{name}");
    }
}

#[test]
fn chunk_tamper_spends_the_reader() {
    let a = id(1);
    let m = rand(3 * CHUNK_SIZE + 10);
    let env = seal(&m, &[a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let pay = env.len() - (m.len() + 16 * 4);
    let mut bad = env.clone();
    bad[pay + E + 5] ^= 0x80; // chunk 1
    let mut r = ra(&bad, &a, AD).expect("chunk 1 is not read at open");
    assert_eq!(r.read_at(0, 100).unwrap(), &m[..100]);
    assert_eq!(class(&r.read_at(CHUNK_SIZE as u64 + 1, 10)), "DecryptionError");
    assert_eq!(class(&r.read_at(0, 10)), "DecryptionError", "spent after a failure");
    let mut sw = env.clone();
    sw[pay..pay + E].copy_from_slice(&env[pay + E..pay + 2 * E]);
    sw[pay + E..pay + 2 * E].copy_from_slice(&env[pay..pay + E]);
    let mut r = ra(&sw, &a, AD).unwrap();
    assert_eq!(class(&r.read_at(0, 1)), "DecryptionError", "reordered chunks");
}

/// A source whose visible length can shrink after the reader opened it.
struct Shrinking {
    data: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
    pos: u64,
}

impl Read for Shrinking {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let d = self.data.borrow();
        let p = (self.pos as usize).min(d.len());
        let n = buf.len().min(d.len() - p);
        buf[..n].copy_from_slice(&d[p..p + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Shrinking {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.pos = match to {
            SeekFrom::Start(p) => p,
            SeekFrom::End(d) => (self.data.borrow().len() as i64 + d) as u64,
            SeekFrom::Current(d) => (self.pos as i64 + d) as u64,
        };
        Ok(self.pos)
    }
}

#[test]
fn source_that_shrinks_is_decryption_error() {
    let a = id(1);
    let m = rand(3 * CHUNK_SIZE + 10);
    let env = seal(&m, &[a.public_key()], AD, PROFILE_MLKEM1024, &SealOptions::default()).unwrap();
    let data = std::rc::Rc::new(std::cell::RefCell::new(env.clone()));
    let src = Shrinking { data: data.clone(), pos: 0 };
    let mut r = open_random_access(src, &[&a], AD, &RandomAccessOptions::default()).unwrap();
    data.borrow_mut().truncate(env.len() - 2 * E);
    assert_eq!(class(&r.read_at(CHUNK_SIZE as u64 + 3, 4)), "DecryptionError");
}

#[test]
fn padding() {
    let a = id(1);
    let pk = [a.public_key()];
    let body = rand(3 * CHUNK_SIZE + 500);
    assert_eq!(class(&ra(&raw_envelope(&padded(&body, 1), &pk, AD, FLAG_PADDED), &a, AD)), "DecryptionError",
               "non-zero padding in the final chunk");
    for l in [body.len() as u64 + (1 << 20), 0] {
        let mut p = padded(&body, 0);
        p[..8].copy_from_slice(&l.to_be_bytes());
        assert_eq!(class(&ra(&raw_envelope(&p, &pk, AD, FLAG_PADDED), &a, AD)), "DecryptionError", "prefix {l}");
    }
    assert_eq!(class(&ra(&raw_envelope(&[0, 0, 0], &pk, AD, FLAG_PADDED), &a, AD)), "DecryptionError", "P < 8");
    // 8 + LEN = 2^21 + 1: Padmé pads to 2^21 + 65 536, so chunks 129-131 are
    // all padding. Non-zero padding there: random access opens (unread), a
    // full open rejects.
    let blen = (1usize << 21) - 7;
    let mut p = padded(&vec![0u8; blen], 0);
    let mid = ((8 + blen) / CHUNK_SIZE + 1) * CHUNK_SIZE;
    p[mid + 3] = 7;
    let env = raw_envelope(&p, &pk, AD, FLAG_PADDED);
    let mut r = ra(&env, &a, AD).expect("open must succeed");
    assert_eq!(r.message_length(), blen as u64);
    assert_eq!(r.read_at(0, 16).unwrap(), vec![0u8; 16]);
    assert_eq!(r.read_at(blen as u64 - 1, 1).unwrap(), vec![0u8]);
    assert_eq!(class(&open(&env, &[&a], AD, &OpenOptions::default())), "DecryptionError");
}

#[test]
fn signed_envelopes_report_no_signer_and_check_structure_only() {
    let (a, b) = (id(1), id(2));
    let s = SignerKey::from_seed(&[9u8; 32]).unwrap();
    let m = rand(CHUNK_SIZE + 77);
    let ka = [a.key_id()];
    // Forwarded (A not listed) and a bad signature still open: the documented limit.
    for (name, env) in [("not listed", signed_raw(&s, &m, &[b.key_id()], &m, a.public_key(), None)),
                        ("bad sig", signed_raw(&s, &m, &ka, b"other", a.public_key(), None))] {
        let mut r = ra(&env, &a, AD).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(r.signed());
        assert_eq!(r.message_length(), m.len() as u64, "{name}");
        assert_eq!(r.read_at(0, m.len() + 100).unwrap(), m, "{name}");
    }
    for (name, env) in [
        ("N=0", signed_raw(&s, &m, &ka, &m, a.public_key(), Some(0))),
        ("N=1025", signed_raw(&s, &m, &ka, &m, a.public_key(), Some(1025))),
        ("N too big", signed_raw(&s, b"", &ka, b"", a.public_key(), Some(2))),
        ("short", raw_envelope(&rand(TRAILER_MIN_LEN - 1), &[a.public_key()], AD, FLAG_SIGNED)),
    ] {
        assert_eq!(class(&ra(&env, &a, AD)), "SignerError", "{name}");
    }
}

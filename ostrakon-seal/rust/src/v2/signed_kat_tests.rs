// SPDX-License-Identifier: Apache-2.0

//! Byte-exact signed-envelope KATs (TSEAL-00077, remediation task V2.7).
//!
//! Builds `conformance/vectors-v2-draft/signed_kat.json` through the private
//! `cfg(test)` seam [`super::derand`]: every random draw (file key, salt,
//! ML-KEM encapsulation randomness, stanza order) comes from a per-record
//! SHA-512 stream, and ML-DSA-87 signs with `rnd = 0^32` (the FIPS 204
//! deterministic variant). The file is therefore reproducible byte for byte
//! from this test alone, and every signature in it can be recomputed by any
//! FIPS 204 implementation (`go/v2/signed_kat_test.go` does so with
//! `crypto/mldsa` `SignDeterministic`).
//!
//! The file is harness input (ops `v2_open`, `v2_open_should_fail`): the
//! Python, Go and Rust runners open every record through their public APIs
//! only (verify-only). Default run: regenerate in memory and require the
//! committed file to equal it. `OSTRAKON_SEAL_V2_WRITE_SIGNED_KAT=1`
//! rewrites the file instead (the draft vectors are unfrozen until V2.12).

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha512};

use super::*;

const TS: u64 = 1_764_892_800_000; // 2025-12-05T00:00:00Z, as in generate_v2_draft.py
const AD: &[u8] = b"ostrakon-seal v2 signed kat AD";
const AD_SWAPPED: &[u8] = b"ostrakon-seal v2 signed kat AD, swapped";
const FILE: &str = "signed_kat.json";
const INLINE_PT: usize = 1024;

fn path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conformance/vectors-v2-draft").join(FILE)
}

fn hx(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `n` bytes of SHA-512 counter stream under `label`.
fn stream(label: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 64);
    let mut i = 0u64;
    while out.len() < n {
        out.extend_from_slice(&sha512(&[b"ostrakon-seal v2 signed kat ", label.as_bytes(), &i.to_be_bytes()]));
        i += 1;
    }
    out.truncate(n);
    out
}

fn record_seed(name: &str) -> [u8; 32] {
    stream(&format!("derand {name}"), 32).try_into().unwrap()
}

struct Keys {
    ids: Vec<(&'static str, Identity)>,
    s: SignerKey,
    sb: SignerKey,
}

impl Keys {
    fn new() -> Self {
        let ids = ["A", "B", "C"]
            .into_iter()
            .map(|k| (k, Identity::from_seed(PROFILE_MLKEM1024, &stream(&format!("identity {k}"), 64)).unwrap()))
            .collect();
        Keys {
            ids,
            s: SignerKey::from_seed(&stream("signer S", 32)).unwrap(),
            sb: SignerKey::from_seed(&stream("signer SB (B's own signing key)", 32)).unwrap(),
        }
    }
    fn id(&self, k: &str) -> &Identity {
        &self.ids.iter().find(|(n, _)| *n == k).unwrap().1
    }
    fn pk(&self, k: &str) -> &RecipientPublicKey {
        self.id(k).public_key()
    }
    fn kid(&self, k: &str) -> [u8; KEY_ID_LEN] {
        self.pk(k).key_id()
    }
}

/// The trailer `SIGNER_KID ‖ RECIPIENT_KIDS ‖ N ‖ SIG` over (`ad`, `m`),
/// signed deterministically.
fn trailer(signer: &SignerKey, kids: &[[u8; KEY_ID_LEN]], ad: &[u8], m: &[u8]) -> Vec<u8> {
    let kids = normalise_kids(kids).unwrap();
    let skid = signer.key_id();
    let _g = derand::install([0u8; 32]);
    let sig = signer.sign(&sigmsg(PROFILE_MLKEM1024, &skid, ad, &kids, &sha512(&[m]), m.len() as u64)).unwrap();
    let mut t = skid.to_vec();
    for k in &kids {
        t.extend_from_slice(k);
    }
    t.extend_from_slice(&(kids.len() as u16).to_be_bytes());
    t.extend_from_slice(&sig);
    t
}

/// What a FIPS 204 implementation needs to recompute the trailer signature.
fn signature_kat(signer: &SignerKey, kids: &[[u8; KEY_ID_LEN]], ad: &[u8], m: &[u8]) -> Value {
    let t = trailer(signer, kids, ad, m);
    let kids = normalise_kids(kids).unwrap();
    json!({
        "signer_seed_hex": hx(signer.seed()),
        "signer_public_key_hex": hx(&signer.public_key().bytes),
        "ad_hex": hx(ad),
        "recipient_kids_hex": kids.iter().map(|k| hx(k)).collect::<Vec<_>>(),
        "message_sha512_hex": hx(&sha512(&[m])),
        "message_length": m.len(),
        "signature_hex": hx(&t[t.len() - MLDSA87_SIG_LEN..]),
    })
}

/// Public-API seal under the seam, seeded by the record name.
fn sealed(name: &str, m: &[u8], recipients: &[&RecipientPublicKey], ad: &[u8], opts: SealOptions<'_>) -> Vec<u8> {
    let _g = derand::install(record_seed(name));
    seal(m, recipients, ad, PROFILE_MLKEM1024, &SealOptions { ts_ms: Some(TS), ..opts }).unwrap()
}

/// An envelope around a caller-built payload plaintext (what an insider who
/// knows the message and the trailer can produce), under the seam.
fn raw(name: &str, p: &[u8], recipients: &[&RecipientPublicKey], ad: &[u8], flags: u16) -> Vec<u8> {
    let _g = derand::install(record_seed(name));
    let fixed = fixed(TS, PROFILE_MLKEM1024, flags, ad.len(), recipients.len());
    let mut fk = [0u8; FILE_KEY_LEN];
    fill_random(&mut fk).unwrap();
    let stanzas: Vec<Vec<u8>> = recipients.iter().map(|r| make_stanza(&fk, r, &fixed, false).unwrap()).collect();
    let mut out = fixed.to_vec();
    for s in &stanzas {
        out.extend_from_slice(s);
    }
    out.extend_from_slice(&header_mac(&fk, &fixed, &stanzas, ad));
    out.extend_from_slice(ad);
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt).unwrap();
    let pk = cobblestone_keys(&fk, &salt, &payload_context(&fixed[..PREFIX_LEN], ad));
    out.extend_from_slice(&salt);
    out.extend_from_slice(&pk.commitment);
    let mut w = ChunkWriter { aead: aes(&pk.key), base: pk.base_nonce, dst: &mut out, i: 0, buf: Vec::new() };
    w.write(p).unwrap();
    w.finish().unwrap();
    out
}

/// The decrypted payload plaintext of `env` for `id` (header MAC, AD and
/// chunks verified), so a test can compare trailers byte for byte.
fn payload_plaintext(env: &[u8], id: &Identity, ad: &[u8]) -> Vec<u8> {
    let mut src = env;
    let (h, fk, _) = open_header(&mut src, &[id], MAX_RECIPIENTS).unwrap();
    assert!(ct_eq(&h.ad, ad));
    let mut out = Vec::new();
    let mut sink = |d: &[u8]| -> Result<(), Error> {
        out.extend_from_slice(d);
        Ok(())
    };
    chunked_open(&mut src, &mut sink, &fk, &payload_context(&h.fixed[..PREFIX_LEN], &h.ad)).unwrap();
    out
}

#[derive(Default)]
struct Opts<'a> {
    trusted: Vec<&'a SignerKey>,
    require: bool,
    recipient_kid: Option<[u8; KEY_ID_LEN]>,
}

fn kind(e: &Error) -> &'static str {
    match e {
        Error::InvalidFormat(_) => "INVALID_FORMAT",
        Error::BadKey(_) => "BAD_KEY",
        Error::NoMatchingRecipient => "NO_MATCHING_RECIPIENT",
        Error::DecryptionError => "DECRYPT_FAILED",
        Error::SignerError(_) => "SIGNER_ERROR",
        _ => "OTHER",
    }
}

struct Builder<'k> {
    keys: &'k Keys,
    recs: Vec<Value>,
    envs: Vec<(String, Vec<u8>)>,
}

impl<'k> Builder<'k> {
    /// Common fields; an envelope already used by an earlier record is
    /// referenced through `envelope_segments` (TSEAL-00070 format).
    #[allow(clippy::too_many_arguments)] // test-only KAT writer (TSEAL-00085 clippy gate)
    fn base(&mut self, name: &str, op: &str, desc: &str, env: &[u8], ids: &[&str], ad: &[u8], o: &Opts<'_>) -> Map<String, Value> {
        let mut r = Map::new();
        r.insert("name".into(), json!(name));
        r.insert("op".into(), json!(op));
        r.insert("description".into(), json!(desc));
        match self.envs.iter().find(|(_, e)| e == env) {
            Some((from, _)) => {
                r.insert("envelope_segments".into(), json!([{"from": from, "start": 0, "end": env.len()}]));
            }
            None => {
                r.insert("envelope_hex".into(), json!(hx(env)));
                self.envs.push((name.to_string(), env.to_vec()));
            }
        }
        r.insert("identities".into(), json!(ids.iter().map(|k| json!({
            "profile": PROFILE_MLKEM1024, "seed_hex": hx(self.keys.id(k).seed())})).collect::<Vec<_>>()));
        r.insert("expected_ad_hex".into(), json!(hx(ad)));
        if !o.trusted.is_empty() {
            r.insert("trusted_signers_hex".into(),
                     json!(o.trusted.iter().map(|s| hx(&s.public_key().bytes)).collect::<Vec<_>>()));
        }
        if o.require {
            r.insert("require_signer".into(), json!(true));
        }
        if let Some(k) = o.recipient_kid {
            r.insert("recipient_kid_hex".into(), json!(hx(&k)));
        }
        r
    }

    fn open(&self, env: &[u8], ids: &[&str], ad: &[u8], o: &Opts<'_>) -> (Result<OpenResult, Error>, Vec<u8>) {
        let tr: Vec<&SignerPublicKey> = o.trusted.iter().map(|s| s.public_key()).collect();
        let opts = OpenOptions { trusted_signers: &tr, require_signer: o.require, recipient_kid: o.recipient_kid,
                                 ..OpenOptions::default() };
        let idr: Vec<&Identity> = ids.iter().map(|k| self.keys.id(k)).collect();
        let mut out = Vec::new();
        let mut src = env;
        let r = open_stream(&mut src, &mut out, &idr, ad, &opts);
        (r, out)
    }

    #[allow(clippy::too_many_arguments)]
    fn ok(&mut self, name: &str, desc: &str, env: &[u8], ids: &[&str], ad: &[u8], m: &[u8], o: Opts<'_>,
          want_signer: &str, sig: Option<Value>) {
        let (r, pt) = self.open(env, ids, ad, &o);
        let res = r.unwrap_or_else(|e| panic!("{name}: does not open: {e}"));
        assert_eq!(pt, m, "{name}: plaintext");
        let (signer, skid) = match &res.signer {
            SignerStatus::Unsigned => ("unsigned", Value::Null),
            SignerStatus::Verified(k) => ("verified", json!(hx(k))),
            SignerStatus::Unverified(k) => ("unverified", json!(hx(k))),
        };
        assert_eq!(signer, want_signer, "{name}: signer status");
        let mut r = self.base(name, "v2_open", desc, env, ids, ad, &o);
        let mut exp = Map::new();
        if pt.len() <= INLINE_PT {
            exp.insert("plaintext_hex".into(), json!(hx(&pt)));
        } else {
            exp.insert("plaintext_sha512".into(), json!(hx(&sha512(&[&pt]))));
        }
        for (k, val) in [
            ("profile", json!(res.profile)), ("flags", json!(res.flags)), ("ts_ms", json!(res.ts_ms)),
            ("nrecip", json!(res.nrecip)), ("recipient_kid_hex", json!(hx(&res.recipient_kid))),
            ("message_length", json!(res.message_length)), ("signer", json!(signer)), ("signer_kid_hex", skid),
        ] {
            exp.insert(k.into(), val);
        }
        r.insert("expected".into(), Value::Object(exp));
        if let Some(s) = sig {
            r.insert("signature_kat".into(), s);
        }
        self.recs.push(Value::Object(r));
    }

    #[allow(clippy::too_many_arguments)]
    fn fail(&mut self, name: &str, desc: &str, env: &[u8], ids: &[&str], ad: &[u8], o: Opts<'_>, want: &str) {
        self.fail_max(name, desc, env, ids, ad, o, want, 0)
    }

    /// `max` bounds the bytes an opener may release before the failure: an
    /// unsigned envelope is released as it verifies, before `require_signer`
    /// rejects it at the end (SPEC-v2.md 11, release of plaintext).
    #[allow(clippy::too_many_arguments)]
    fn fail_max(&mut self, name: &str, desc: &str, env: &[u8], ids: &[&str], ad: &[u8], o: Opts<'_>, want: &str,
                max: usize) {
        let (r, out) = self.open(env, ids, ad, &o);
        match r {
            Ok(_) => panic!("{name}: opened, want {want}"),
            Err(e) => assert_eq!(kind(&e), want, "{name}: {e}"),
        }
        assert!(out.len() <= max, "{name}: released {} bytes", out.len());
        let mut r = self.base(name, "v2_open_should_fail", desc, env, ids, ad, &o);
        r.insert("error_kind".into(), json!(want));
        r.insert("max_released_bytes".into(), json!(max));
        self.recs.push(Value::Object(r));
    }
}

fn build() -> Vec<Value> {
    let keys = Keys::new();
    let (s, sb) = (&keys.s, &keys.sb);
    let (pa, pb, pc) = (keys.pk("A"), keys.pk("B"), keys.pk("C"));
    let (ka, kb, kc) = (keys.kid("A"), keys.kid("B"), keys.kid("C"));
    let mut b = Builder { keys: &keys, recs: Vec::new(), envs: Vec::new() };
    let m = stream("message", 300);
    let t1 = trailer(s, &[ka, kb], AD, &m);
    let sig1 = || Some(signature_kat(s, &[ka, kb], AD, &m));

    // --- signed and verified -------------------------------------------
    let env1 = sealed("signed_det_open_A", &m, &[pa, pb], AD, SealOptions { signer: Some(s), ..Default::default() });
    let mut p1 = m.clone();
    p1.extend_from_slice(&t1);
    assert_eq!(payload_plaintext(&env1, keys.id("A"), AD), p1, "the sealed trailer is the deterministic one");
    b.ok("signed_det_open_A", "SIGNED by S to [A, B] (deterministic ML-DSA-87, rnd = 0^32); A opens, S trusted",
         &env1, &["A"], AD, &m, Opts { trusted: vec![s], ..Default::default() }, "verified", sig1());
    b.ok("signed_det_open_B_require_signer", "same envelope; B opens, S trusted, require_signer", &env1, &["B"],
         AD, &m, Opts { trusted: vec![s], require: true, ..Default::default() }, "verified", None);
    b.ok("signed_det_unverified", "same envelope; nothing trusted: reported unverified, never authenticated",
         &env1, &["A"], AD, &m, Opts::default(), "unverified", None);
    let mp = stream("padded message", 20_000);
    let envp = sealed("signed_det_padded_multi_chunk", &mp, &[pa], AD,
                      SealOptions { signer: Some(s), pad: true, ..Default::default() });
    b.ok("signed_det_padded_multi_chunk", "SIGNED and PADDED, 20 000-byte message over two chunks; S trusted",
         &envp, &["A"], AD, &mp, Opts { trusted: vec![s], ..Default::default() }, "verified",
         Some(signature_kat(s, &[ka], AD, &mp)));
    let envn = sealed("signed_det_anonymous", &m, &[pa, pb], AD,
                      SealOptions { signer: Some(s), anonymous: true, ..Default::default() });
    b.ok("signed_det_anonymous", "SIGNED and ANONYMOUS to [A, B]; B opens by trial decapsulation; S trusted",
         &envn, &["B"], AD, &m, Opts { trusted: vec![s], ..Default::default() }, "verified", sig1());

    // --- forwarded signatures (SPEC-v2.md 9.3 recipient binding) --------
    // B decrypts and re-encrypts M and S's trailer (listing A and B). With a
    // deterministic signature, sealing with signer_recipient_kids = [A, B]
    // reproduces S's trailer exactly, so these are faithful forwards.
    let fwd_listed = sealed("forwarded_to_listed_recipient", &m, &[pa], AD,
                            SealOptions { signer: Some(s), signer_recipient_kids: Some(vec![ka, kb]), ..Default::default() });
    assert_eq!(payload_plaintext(&fwd_listed, keys.id("A"), AD), p1);
    b.ok("forwarded_to_listed_recipient", "B forwards M and S's trailer (listing A, B) to A alone: A was \
         intended, so this is accepted (SPEC-v2.md 9.3)", &fwd_listed, &["A"], AD, &m,
         Opts { trusted: vec![s], ..Default::default() }, "verified", sig1());
    let fwd = sealed("forwarded_unlisted_trusted", &m, &[pc], AD,
                     SealOptions { signer: Some(s), signer_recipient_kids: Some(vec![ka, kb]), ..Default::default() });
    assert_eq!(payload_plaintext(&fwd, keys.id("C"), AD), p1);
    b.fail("forwarded_unlisted_trusted", "B forwards M and S's trailer (listing A, B) to C, not listed; S \
           trusted: SignerError", &fwd, &["C"], AD, Opts { trusted: vec![s], ..Default::default() }, "SIGNER_ERROR");
    b.ok("forwarded_unlisted_untrusted_unverified", "same forward, nothing trusted: the trailer is unauthenticated, so \
         recipient binding is skipped and the open is reported unverified (SPEC-v2.md 9.3 step 3, TSEAL-00102)",
         &fwd, &["C"], AD, &m, Opts::default(), "unverified", None);
    b.fail("forwarded_unlisted_require_signer", "same forward, S trusted, require_signer", &fwd, &["C"], AD,
           Opts { trusted: vec![s], require: true, ..Default::default() }, "SIGNER_ERROR");
    let mut kids3 = vec![ka, kb, kc];
    kids3.sort();
    let mut t_ext = s.key_id().to_vec();
    for k in &kids3 {
        t_ext.extend_from_slice(k);
    }
    t_ext.extend_from_slice(&3u16.to_be_bytes());
    t_ext.extend_from_slice(&t1[t1.len() - MLDSA87_SIG_LEN..]);
    let mut p_ext = m.clone();
    p_ext.extend_from_slice(&t_ext);
    let ext = raw("forwarded_recipient_list_extended", &p_ext, &[pc], AD, FLAG_SIGNED);
    b.fail("forwarded_recipient_list_extended", "B adds C to RECIPIENT_KIDS (N = 3) under S's signature and \
           forwards to C; S trusted: the signature covers the list", &ext, &["C"], AD,
           Opts { trusted: vec![s], ..Default::default() }, "SIGNER_ERROR");
    let rew = {
        let _g = derand::install(record_seed("signed_det_rewrap"));
        rewrap(&env1, &[keys.id("A")], &[pc]).unwrap()
    };
    b.ok("rewrapped_with_archive_recipient_kid", "SIGNED to [A, B]; A re-wraps to its archive key C; C opens \
         with recipient_kid = kid(A) from A's own archive record", &rew, &["C"], AD, &m,
         Opts { trusted: vec![s], recipient_kid: Some(ka), ..Default::default() }, "verified", sig1());
    b.fail("rewrapped_without_recipient_kid", "same re-wrap; C opens without recipient_kid: kid(C) is not \
           listed", &rew, &["C"], AD, Opts { trusted: vec![s], ..Default::default() }, "SIGNER_ERROR");

    // --- stripped signatures -------------------------------------------
    let unsigned = sealed("stripped_resealed_unsigned", &m, &[pa], AD, SealOptions::default());
    b.ok("stripped_resealed_unsigned_reported_unsigned", "B strips the trailer and re-seals M unsigned to A; \
         without require_signer it opens and is reported unsigned (never as S's)", &unsigned, &["A"], AD, &m,
         Opts { trusted: vec![s], ..Default::default() }, "unsigned", None);
    b.fail_max("stripped_resealed_unsigned_require_signer", "same stripped re-seal; require_signer rejects it \
               (an unsigned message may be released before the rejection)", &unsigned, &["A"], AD,
               Opts { trusted: vec![s], require: true, ..Default::default() }, "SIGNER_ERROR", m.len());
    let nt = raw("stripped_trailer_flag_kept", &m, &[pa], AD, FLAG_SIGNED);
    b.fail("stripped_trailer_flag_kept", "SIGNED set, trailer removed (payload = M only)", &nt, &["A"], AD,
           Opts { trusted: vec![s], ..Default::default() }, "SIGNER_ERROR");
    let mut p_nosig = m.clone();
    p_nosig.extend_from_slice(&t1[..t1.len() - MLDSA87_SIG_LEN]);
    let ns = raw("stripped_signature_only", &p_nosig, &[pa], AD, FLAG_SIGNED);
    b.fail("stripped_signature_only", "SIGNED set, trailer kept but its 4 627-byte SIG removed", &ns, &["A"], AD,
           Opts { trusted: vec![s], ..Default::default() }, "SIGNER_ERROR");
    let mut cleared = env1.clone();
    cleared[9] ^= FLAG_SIGNED as u8;
    b.fail("stripped_flag_cleared_on_wire", "an outsider clears FLAGS.SIGNED on the wire: the header MAC fails",
           &cleared, &["A"], AD, Opts { trusted: vec![s], ..Default::default() }, "DECRYPT_FAILED");

    // --- swapped content under a valid signature ------------------------
    let swap_ad = raw("swapped_ad", &p1, &[pa], AD_SWAPPED, FLAG_SIGNED);
    b.fail("swapped_ad", "a co-recipient re-seals M and S's trailer under another AD; S trusted", &swap_ad,
           &["A"], AD_SWAPPED, Opts { trusted: vec![s], ..Default::default() }, "SIGNER_ERROR");
    let mut p_swapm = stream("swapped message", 300);
    p_swapm.extend_from_slice(&t1);
    let swap_m = raw("swapped_message", &p_swapm, &[pa], AD, FLAG_SIGNED);
    b.fail("swapped_message", "a co-recipient swaps M under S's trailer; S trusted", &swap_m, &["A"], AD,
           Opts { trusted: vec![s], ..Default::default() }, "SIGNER_ERROR");
    let mut p_kid = m.clone();
    p_kid.extend_from_slice(&sb.key_id());
    p_kid.extend_from_slice(&t1[KEY_ID_LEN..]);
    let swap_kid = raw("signer_kid_substituted", &p_kid, &[pa], AD, FLAG_SIGNED);
    b.fail("signer_kid_substituted", "B replaces SIGNER_KID with its own kid, keeping S's signature; S and B's \
           key trusted", &swap_kid, &["A"], AD, Opts { trusted: vec![s, sb], ..Default::default() }, "SIGNER_ERROR");

    // --- documented limit: a recipient can re-sign as itself -------------
    let resigned = sealed("resigned_by_co_recipient", &m, &[pa], AD,
                          SealOptions { signer: Some(sb), signer_recipient_kids: Some(vec![ka, kb]), ..Default::default() });
    b.ok("resigned_by_co_recipient", "B decrypts and re-signs M as itself to A: verified, but as B's kid, not \
         S's (a recipient can always re-sign; SPEC-v2.md 9.3)", &resigned, &["A"], AD, &m,
         Opts { trusted: vec![s, sb], ..Default::default() }, "verified",
         Some(signature_kat(sb, &[ka, kb], AD, &m)));

    let mut recs = vec![json!({"name": "doc", "doc":
        "OstrakonSeal v2 DRAFT signed-envelope KATs (signed_kat.json, TSEAL-00077, remediation V2.7). \
         Generated by ostrakon-seal/rust/src/v2/signed_kat_tests.rs through the private cfg(test) \
         derandomisation seam (SHA-512 stream for the file key, salt, ML-KEM encapsulation randomness and \
         stanza order; ML-DSA-87 with rnd = 0^32, the FIPS 204 deterministic variant), so the file is \
         reproducible byte for byte and every signature_kat can be recomputed by any FIPS 204 implementation. \
         Harness input, verify-only: runners open through their public APIs. NOT FROZEN until V2.12."})];
    recs.extend(b.recs);
    recs
}

fn dump(recs: &[Value]) -> String {
    let mut buf = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    serde::Serialize::serialize(&recs, &mut ser).unwrap();
    String::from_utf8(buf).unwrap() + "\n"
}

#[test]
fn signed_kat_file_is_reproducible() {
    let recs = build();
    let p = path();
    if std::env::var("OSTRAKON_SEAL_V2_WRITE_SIGNED_KAT").as_deref() == Ok("1") {
        std::fs::write(&p, dump(&recs)).unwrap();
        return;
    }
    let shipped: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!(
        "{}: {e} (regenerate with OSTRAKON_SEAL_V2_WRITE_SIGNED_KAT=1 cargo test --lib signed_kat)", p.display())))
        .unwrap();
    assert_eq!(shipped.len(), recs.len(), "record count");
    for (a, b) in shipped.iter().zip(&recs) {
        assert_eq!(a, b, "record {} differs from the deterministic build", b["name"]);
    }
}

#[test]
fn derand_seam_is_thread_local_and_scoped() {
    {
        let _g = derand::install([7u8; 32]);
        assert!(derand::active());
        let mut a = [0u8; 16];
        fill_random(&mut a).unwrap();
        let _g2 = derand::install([7u8; 32]);
        let mut b2 = [0u8; 16];
        fill_random(&mut b2).unwrap();
        assert_eq!(a, b2);
        std::thread::spawn(|| assert!(!derand::active())).join().unwrap();
    }
    assert!(!derand::active());
    // Outside the seam signing is hedged: two signatures of one message differ.
    let k = SignerKey::from_seed(&[5u8; 32]).unwrap();
    assert_ne!(k.sign(b"m").unwrap(), k.sign(b"m").unwrap());
}

// SPDX-License-Identifier: Apache-2.0

//! OstrakonSeal v2 DRAFT ops for the Rust seal runner (TSEAL-00073,
//! remediation V2.6).
//!
//! Consumes `ostrakon-seal/conformance/vectors-v2-draft/*.json` with the same
//! `v2_*` ops and pass/fail rules as the Python runner
//! (`tools/conformance/python/seal_v2_ops.py`), through the PUBLIC API of
//! `ostrakon_seal::v2` only; no private seam is reachable from here.
//! These records keep their own PASS/FAIL path (never piped to judge.py).
//!
//! Both profiles are covered: profile `0x02` (HPKE KEM `0x0051`
//! MLKEM1024-P384) landed in the Rust port with TSEAL-00097, which removed
//! the profile-`0x02` SKIPs. The only remaining SKIP is a record the Rust API
//! cannot express (a signer recipient kid that is not 48 bytes), allow-listed
//! by name in `tools/conformance/expected.json` (`_draft` section), so a new
//! one fails the harness.
//!
//! `--v2-seal <cases.json>` is the sealing side of the cross-port matrix
//! (`tools/conformance/seal_v2_matrix.py`): one envelope per `v2_seal_open`
//! record, printed as `SEALED <name> <envelope hex>`.

use std::collections::HashMap;

use ostrakon_seal::v2::{
    self, DEFAULT_EPOCH_MAX_LIFETIME, EpochBundle, EpochPolicy, Error, Identity, KEY_ID_LEN,
    MAX_RECIPIENTS, OpenOptions, OpenResult, PREFIX_LEN, RecipientPublicKey, SealOptions, SignerKey,
    SignerPublicKey, SignerStatus,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha512};

pub enum V2Outcome {
    Pass,
    Fail(String),
    Skip(String),
}

/// A record-level failure.
enum Stop {
    Fail(String),
}

impl From<Stop> for V2Outcome {
    fn from(s: Stop) -> Self {
        match s {
            Stop::Fail(d) => V2Outcome::Fail(d),
        }
    }
}

type R<T> = Result<T, Stop>;

fn kind(e: &Error) -> String {
    match e {
        Error::InvalidFormat(_) => "INVALID_FORMAT".into(),
        Error::BadKey(_) => "BAD_KEY".into(),
        Error::NoMatchingRecipient => "NO_MATCHING_RECIPIENT".into(),
        Error::DecryptionError => "DECRYPT_FAILED".into(),
        Error::SignerError(_) => "SIGNER_ERROR".into(),
        Error::CustodyFailed(_) => "CUSTODY_ERROR".into(),
        other => format!("UNEXPECTED({other})"),
    }
}

/// Library error while setting up or running an operation that must succeed.
fn lib(what: &str) -> impl Fn(Error) -> Stop + '_ {
    move |e| Stop::Fail(format!("{what}: {}", kind(&e)))
}

/// Compare an expected error class.
fn want_kind<T>(r: &Value, res: Result<T, Error>, verb: &str) -> V2Outcome {
    let want = s(r, "error_kind");
    match res {
        Ok(_) => V2Outcome::Fail(format!("expected {want}, {verb}")),
        Err(e) if kind(&e) == want => V2Outcome::Pass,
        Err(e) => V2Outcome::Fail(format!("got={} want={want}", kind(&e))),
    }
}

fn s<'a>(r: &'a Value, k: &str) -> &'a str {
    r.get(k).and_then(Value::as_str).unwrap_or("")
}

fn h(r: &Value, k: &str) -> Vec<u8> {
    hex::decode(s(r, k)).expect("bad hex in vector")
}

fn u(r: &Value, k: &str) -> u64 {
    r.get(k).and_then(Value::as_u64).unwrap_or(0)
}

fn profile(r: &Value) -> u8 {
    u(r, "profile") as u8
}

fn list<'a>(r: &'a Value, k: &str) -> &'a [Value] {
    r.get(k)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn identities(r: &Value, k: &str) -> Result<Vec<Identity>, Error> {
    list(r, k)
        .iter()
        .map(|spec| Identity::from_seed(profile(spec), &h(spec, "seed_hex")))
        .collect()
}

fn recipient(spec: &Value) -> Result<RecipientPublicKey, Error> {
    RecipientPublicKey::from_bytes(profile(spec), &h(spec, "public_key_hex"))
}

fn recipients(r: &Value, k: &str) -> Result<Vec<RecipientPublicKey>, Error> {
    list(r, k).iter().map(recipient).collect()
}

fn trusted(r: &Value) -> Result<Vec<SignerPublicKey>, Error> {
    list(r, "trusted_signers_hex")
        .iter()
        .map(|p| SignerPublicKey::from_bytes(&hex::decode(p.as_str().unwrap_or("")).expect("hex")))
        .collect()
}

fn kid_opt(r: &Value) -> Option<[u8; KEY_ID_LEN]> {
    // A kid that is not 48 bytes is not expressible in the Rust API
    // ([u8; 48]); `open_kid_inexpressible` SKIPs such a record first.
    r.get("recipient_kid_hex")
        .map(|_| h(r, "recipient_kid_hex").try_into().expect("kid length"))
}

/// A record whose supplied recipient kid is not 48 bytes: the Rust type
/// system refuses it at compile time, so there is no library call to report.
fn open_kid_inexpressible(r: &Value) -> bool {
    r.get("recipient_kid_hex").is_some() && s(r, "recipient_kid_hex").len() != 2 * KEY_ID_LEN
}

/// `max_anonymous_stanzas` (SPEC-v2.md 6.3): absent -> the default (1 024);
/// present, 0 included -> that value.
fn max_anon(r: &Value) -> usize {
    r.get("max_anonymous_stanzas")
        .and_then(Value::as_u64)
        .map_or(MAX_RECIPIENTS, |n| usize::try_from(n).unwrap_or(usize::MAX))
}

fn open_options<'a>(r: &Value, trusted: &'a [&'a SignerPublicKey]) -> OpenOptions<'a> {
    OpenOptions {
        trusted_signers: trusted,
        require_signer: r
            .get("require_signer")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        recipient_kid: kid_opt(r),
        max_anonymous_stanzas: max_anon(r),
    }
}

fn refs<T>(v: &[T]) -> Vec<&T> {
    v.iter().collect()
}

fn sha512_hex(b: &[u8]) -> String {
    hex::encode(Sha512::digest(b))
}

fn signer_name(st: &SignerStatus) -> &'static str {
    match st {
        SignerStatus::Unsigned => "unsigned",
        SignerStatus::Verified(_) => "verified",
        SignerStatus::Unverified(_) => "unverified",
    }
}

fn result_fields(res: &OpenResult, pt: &[u8]) -> Value {
    let signer_kid = match &res.signer {
        SignerStatus::Unsigned => Value::Null,
        SignerStatus::Verified(k) | SignerStatus::Unverified(k) => json!(hex::encode(k)),
    };
    json!({
        "plaintext_hex": hex::encode(pt), "plaintext_sha512": sha512_hex(pt),
        "profile": res.profile, "flags": res.flags, "ts_ms": res.ts_ms,
        "nrecip": res.nrecip, "recipient_kid_hex": hex::encode(res.recipient_kid),
        "message_length": res.message_length, "signer": signer_name(&res.signer),
        "signer_kid_hex": signer_kid,
    })
}

/// Every key of `want` must equal the same key of `got` (seal_v2_ops._diff).
fn diff(got: &Value, want: &Value) -> String {
    let empty = Map::new();
    let want = want.as_object().unwrap_or(&empty);
    let mut keys: Vec<&String> = want.keys().collect();
    keys.sort();
    keys.into_iter()
        .filter(|k| got.get(k.as_str()) != Some(&want[k.as_str()]))
        .map(|k| {
            let g = got
                .get(k.as_str())
                .map(Value::to_string)
                .unwrap_or_default();
            let w = want[k.as_str()].to_string();
            format!(
                "{k}: got={} want={}",
                &g[..g.len().min(64)],
                &w[..w.len().min(64)]
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn plaintext_matches(pt: &[u8], exp: &Value) -> bool {
    match exp.get("plaintext_hex").and_then(Value::as_str) {
        Some(p) => hex::encode(pt) == p,
        None => sha512_hex(pt) == s(exp, "plaintext_sha512"),
    }
}

fn run_open(r: &Value) -> R<()> {
    let env = h(r, "envelope_hex");
    let ad = h(r, "expected_ad_hex");
    let ids = identities(r, "identities").map_err(lib("identity"))?;
    let ts = trusted(r).map_err(lib("trusted signer"))?;
    let tr = refs(&ts);
    let opts = open_options(r, &tr);
    let mut out = Vec::new();
    let mut src = env.as_slice();
    let res =
        v2::open_stream(&mut src, &mut out, &refs(&ids), &ad, &opts).map_err(lib("open_stream"))?;
    let d = diff(&result_fields(&res, &out), &r["expected"]);
    if !d.is_empty() {
        return Err(Stop::Fail(d));
    }
    // The one-shot wrapper must agree.
    match v2::open(&env, &refs(&ids), &ad, &opts) {
        Ok((pt, res2)) if pt == out && result_fields(&res2, &pt) == result_fields(&res, &out) => {
            Ok(())
        }
        _ => Err(Stop::Fail("open disagrees with open_stream".into())),
    }
}

fn run_open_should_fail(r: &Value) -> R<()> {
    let env = h(r, "envelope_hex");
    let ad = h(r, "expected_ad_hex");
    let want = s(r, "error_kind");
    let ids = identities(r, "identities").map_err(lib("identity"))?;
    let ts = trusted(r).map_err(lib("trusted signer"))?;
    let tr = refs(&ts);
    let opts = open_options(r, &tr);
    let mut out = Vec::new();
    let mut src = env.as_slice();
    match v2::open_stream(&mut src, &mut out, &refs(&ids), &ad, &opts) {
        Ok(_) => {
            return Err(Stop::Fail(format!(
                "expected {want}, opened {} bytes",
                out.len()
            )));
        }
        Err(e) if kind(&e) != want => {
            return Err(Stop::Fail(format!("got={} want={want}", kind(&e))));
        }
        Err(_) => {}
    }
    let max = u(r, "max_released_bytes") as usize;
    if out.len() > max {
        return Err(Stop::Fail(format!(
            "released {} bytes before failing, max {max}",
            out.len()
        )));
    }
    match v2::open(&env, &refs(&ids), &ad, &opts) {
        Ok(_) => Err(Stop::Fail("open returned plaintext".into())),
        Err(e) if kind(&e) != want => Err(Stop::Fail(format!("open got={} want={want}", kind(&e)))),
        Err(_) => Ok(()),
    }
}

fn run_inspect(r: &Value) -> R<()> {
    let rs = recipients(r, "recipients").map_err(lib("recipient"))?;
    let i = v2::inspect(&h(r, "envelope_hex"), &refs(&rs)).map_err(lib("inspect"))?;
    let got = json!({
        "ts_ms": i.ts_ms, "profile": i.profile, "flags": i.flags, "signed": i.signed,
        "anonymous": i.anonymous, "padded": i.padded, "nrecip": i.nrecip,
        "tags_hex": i.tags.iter().map(hex::encode).collect::<Vec<_>>(),
        "ad_hex": hex::encode(&i.ad), "header_length": i.header_length,
        "payload_length": i.payload_length, "matching_stanzas": i.matching_stanzas,
    });
    let d = diff(&got, &r["expected"]);
    if d.is_empty() {
        Ok(())
    } else {
        Err(Stop::Fail(d))
    }
}

fn run_rewrap_then_open(r: &Value) -> R<()> {
    let env = h(r, "envelope_hex");
    let ad = h(r, "expected_ad_hex");
    let exp = &r["expected"];
    let opener = identities(r, "identities").map_err(lib("identity"))?;
    let new_ids = identities(r, "new_recipients").map_err(lib("new recipient"))?;
    let pubs: Vec<&RecipientPublicKey> = new_ids.iter().map(Identity::public_key).collect();
    let new = v2::rewrap(&env, &refs(&opener), &pubs).map_err(lib("rewrap"))?;
    let h_old = v2::inspect(&env, &[]).map_err(lib("inspect old"))?;
    let h_new = v2::inspect(&new, &[]).map_err(lib("inspect new"))?;
    if env[h_old.header_length..] != new[h_new.header_length..] {
        return Err(Stop::Fail("payload bytes changed by rewrap".into()));
    }
    if env[..PREFIX_LEN] != new[..PREFIX_LEN] {
        return Err(Stop::Fail("FIXED prefix changed by rewrap".into()));
    }
    if h_new.nrecip as u64 != u(exp, "nrecip") || h_new.anonymous != h_old.anonymous {
        return Err(Stop::Fail(format!(
            "nrecip={} anonymous={}",
            h_new.nrecip, h_new.anonymous
        )));
    }
    let ts = trusted(r).map_err(lib("trusted signer"))?;
    let tr = refs(&ts);
    let opts = open_options(r, &tr);
    for (i, id) in new_ids.iter().enumerate() {
        let (pt, res) = v2::open(&new, &[id], &ad, &opts)
            .map_err(|e| Stop::Fail(format!("new recipient {i} failed: {}", kind(&e))))?;
        if !plaintext_matches(&pt, exp) {
            return Err(Stop::Fail(format!("new recipient {i}: plaintext differs")));
        }
        if let Some(want) = exp.get("signer").and_then(Value::as_str) {
            if signer_name(&res.signer) != want {
                return Err(Stop::Fail(format!(
                    "new recipient {i}: signer={} want={want}",
                    signer_name(&res.signer)
                )));
            }
        }
    }
    let dropped = identities(r, "dropped_identities").map_err(lib("dropped identity"))?;
    let want = s(r, "dropped_error_kind");
    for (i, id) in dropped.iter().enumerate() {
        match v2::open(&new, &[id], &ad, &OpenOptions::default()) {
            Ok(_) => return Err(Stop::Fail(format!("dropped identity {i} still opens"))),
            Err(e) if kind(&e) != want => {
                return Err(Stop::Fail(format!(
                    "dropped identity {i}: got={} want={want}",
                    kind(&e)
                )));
            }
            Err(_) => {}
        }
    }
    Ok(())
}

fn run_rewrap_should_fail(r: &Value) -> V2Outcome {
    let res = identities(r, "identities").and_then(|opener| {
        let new = recipients(r, "new_recipients")?;
        v2::rewrap(&h(r, "envelope_hex"), &refs(&opener), &refs(&new))
    });
    want_kind(r, res, "re-wrapped")
}

/// Mirrors seal_v2_ops._seal_args.
struct SealArgs {
    recipients: Vec<RecipientPublicKey>,
    signer: Option<SignerKey>,
    kids: Option<Vec<[u8; KEY_ID_LEN]>>,
}

fn seal_args(r: &Value) -> Result<SealArgs, Error> {
    let recipients = recipients(r, "recipients")?;
    let signer = match r.get("signer_seed_hex") {
        Some(_) => Some(SignerKey::from_seed(&h(r, "signer_seed_hex"))?),
        None => None,
    };
    // The Rust API types a kid as [u8; 48]; run_seal_should_fail SKIPs a
    // record whose kid has another length before calling this.
    let kids = r.get("signer_recipient_kids_hex").map(|v| {
        v.as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .map(|k| {
                hex::decode(k.as_str().unwrap_or(""))
                    .expect("hex")
                    .try_into()
                    .expect("signer_recipient_kids_hex entries must be 48 bytes (Rust API type)")
            })
            .collect::<Vec<[u8; KEY_ID_LEN]>>()
    });
    Ok(SealArgs {
        recipients,
        signer,
        kids,
    })
}

fn seal_options<'a>(r: &Value, a: &'a SealArgs) -> SealOptions<'a> {
    SealOptions {
        signer: a.signer.as_ref(),
        signer_recipient_kids: a.kids.clone(),
        pad: r.get("pad").and_then(Value::as_bool).unwrap_or(false),
        anonymous: r.get("anonymous").and_then(Value::as_bool).unwrap_or(false),
        length: None,
        ts_ms: Some(u(r, "ts_ms")),
    }
}

fn run_seal_open(r: &Value) -> R<()> {
    let m = h(r, "message_hex");
    let ad = h(r, "ad_hex");
    let exp = &r["expected"];
    let a = seal_args(r).map_err(lib("seal arguments"))?;
    let opts = seal_options(r, &a);
    let rs = refs(&a.recipients);
    let mut envs = Vec::new();
    for _ in 0..2 {
        envs.push(v2::seal(&m, &rs, &ad, profile(r), &opts).map_err(lib("seal"))?);
    }
    if envs[0] == envs[1] {
        return Err(Stop::Fail("two seals produced identical envelopes".into()));
    }
    let ids = identities(r, "identities").map_err(lib("identity"))?;
    let tr: Vec<&SignerPublicKey> = a.signer.iter().map(SignerKey::public_key).collect();
    for env in &envs {
        let i = v2::inspect(env, &rs).map_err(lib("inspect"))?;
        if (i.profile, i.flags as u64, i.nrecip as u64, i.ts_ms, &i.ad)
            != (
                profile(r),
                u(exp, "flags"),
                u(exp, "nrecip"),
                u(r, "ts_ms"),
                &ad,
            )
        {
            return Err(Stop::Fail(format!(
                "header fields ({}, {}, {}, {})",
                i.profile, i.flags, i.nrecip, i.ts_ms
            )));
        }
        if !i.anonymous {
            let mut all: Vec<usize> = i.matching_stanzas.iter().flatten().copied().collect();
            all.sort_unstable();
            if all != (0..i.nrecip).collect::<Vec<_>>() {
                return Err(Stop::Fail(format!(
                    "stanza tags do not match the recipients: {:?}",
                    i.matching_stanzas
                )));
            }
        }
        if let Some(l) = exp.get("envelope_length").and_then(Value::as_u64) {
            if env.len() as u64 != l {
                return Err(Stop::Fail(format!("length {} want {l}", env.len())));
            }
        }
        for id in &ids {
            let o = OpenOptions {
                trusted_signers: &tr,
                ..OpenOptions::default()
            };
            let (pt, res) = v2::open(env, &[id], &ad, &o)
                .map_err(|e| Stop::Fail(format!("open failed: {}", kind(&e))))?;
            if pt != m || signer_name(&res.signer) != s(exp, "signer") {
                return Err(Stop::Fail(format!(
                    "open: plaintext or signer ({}) differs",
                    signer_name(&res.signer)
                )));
            }
        }
    }
    Ok(())
}

fn run_seal_should_fail(r: &Value) -> V2Outcome {
    // A kid that is not 48 bytes cannot be passed to the Rust API at all
    // (SealOptions::signer_recipient_kids is Vec<[u8; 48]>): the type system
    // rejects it at compile time, so there is no library call to report.
    if list(r, "signer_recipient_kids_hex")
        .iter()
        .any(|k| k.as_str().unwrap_or("").len() != 2 * KEY_ID_LEN)
    {
        return V2Outcome::Skip(
            "recipient kid of the wrong length is not expressible: the Rust API types it [u8; 48]"
                .into(),
        );
    }
    let ad = match r.get("ad_zero_length").and_then(Value::as_u64) {
        Some(n) => vec![0u8; n as usize],
        None => h(r, "ad_hex"),
    };
    let res = seal_args(r).and_then(|a| {
        let opts = seal_options(r, &a);
        v2::seal(b"m", &refs(&a.recipients), &ad, profile(r), &opts)
    });
    want_kind(r, res, "sealed")
}

fn run_key_id(r: &Value) -> R<()> {
    let data = h(r, "public_key_hex");
    let kid = if s(r, "key_kind") == "signer" {
        SignerPublicKey::from_bytes(&data)
            .map_err(lib("signer key"))?
            .key_id()
    } else {
        RecipientPublicKey::from_bytes(profile(r), &data)
            .map_err(lib("recipient key"))?
            .key_id()
    };
    let (got, want) = (hex::encode(kid), s(r, "expected_hex"));
    if got == want {
        Ok(())
    } else {
        Err(Stop::Fail(format!("got={got} want={want}")))
    }
}

fn run_identity_from_seed(r: &Value) -> R<()> {
    let id = Identity::from_seed(profile(r), &h(r, "seed_hex")).map_err(lib("identity"))?;
    if hex::encode(id.public_key().to_bytes()) == s(r, "expected_public_key_hex") {
        Ok(())
    } else {
        Err(Stop::Fail("public key differs".into()))
    }
}

fn run_signer_from_seed(r: &Value) -> R<()> {
    let k = SignerKey::from_seed(&h(r, "seed_hex")).map_err(lib("signer"))?;
    if hex::encode(k.public_key().to_bytes()) != s(r, "expected_public_key_hex") {
        return Err(Stop::Fail("public key differs".into()));
    }
    if hex::encode(k.public_key().key_id()) != s(r, "expected_key_id_hex") {
        return Err(Stop::Fail("key id differs".into()));
    }
    Ok(())
}

fn run_recipient_key(r: &Value) -> R<()> {
    let k = recipient(r).map_err(lib("recipient key"))?;
    let (got, want) = (hex::encode(k.key_id()), s(r, "expected_key_id_hex"));
    if got == want {
        Ok(())
    } else {
        Err(Stop::Fail(format!("key id got={got} want={want}")))
    }
}

fn run_padme(r: &Value) -> R<()> {
    let (got, want) = (v2::padme(u(r, "length")).unwrap_or(u64::MAX), u(r, "expected"));
    if got == want {
        Ok(())
    } else {
        Err(Stop::Fail(format!("got={got} want={want}")))
    }
}

fn done(res: R<()>) -> V2Outcome {
    match res {
        Ok(()) => V2Outcome::Pass,
        Err(s) => s.into(),
    }
}

fn dispatch(r: &Value) -> V2Outcome {
    match s(r, "op") {
        "v2_open" | "v2_open_should_fail" | "v2_epoch_open" | "v2_epoch_open_should_fail"
            if open_kid_inexpressible(r) =>
        {
            V2Outcome::Skip("recipient kid of the wrong length is not expressible: the Rust API types it [u8; 48]".into())
        }
        "v2_open" => done(run_open(r)),
        "v2_open_should_fail" => done(run_open_should_fail(r)),
        "v2_inspect" => done(run_inspect(r)),
        "v2_inspect_should_fail" => want_kind(r, v2::inspect(&h(r, "envelope_hex"), &[]), "parsed"),
        "v2_rewrap_then_open" => done(run_rewrap_then_open(r)),
        "v2_rewrap_should_fail" => run_rewrap_should_fail(r),
        "v2_seal_open" => done(run_seal_open(r)),
        "v2_seal_should_fail" => run_seal_should_fail(r),
        "v2_key_id" => done(run_key_id(r)),
        "v2_identity_from_seed" => done(run_identity_from_seed(r)),
        "v2_identity_should_fail" => want_kind(
            r,
            Identity::from_seed(profile(r), &h(r, "seed_hex")),
            "imported",
        ),
        "v2_signer_from_seed" => done(run_signer_from_seed(r)),
        "v2_recipient_key" => done(run_recipient_key(r)),
        "v2_recipient_key_should_fail" => want_kind(r, recipient(r), "imported"),
        "v2_padme" => done(run_padme(r)),
        // Epoch bundles (SPEC-v2.md 13; TSEAL-00078 Python/Go, TSEAL-00082 Rust).
        "v2_epoch_recipient" => done(run_epoch_recipient(r)),
        "v2_epoch_recipient_should_fail" => want_kind(r, epoch_recipient_call(r), "accepted"),
        "v2_epoch_identity_should_fail" => want_kind(r, epoch_identity(r), "imported"),
        "v2_epoch_open" => done(run_epoch_open(r)),
        "v2_epoch_open_should_fail" => want_kind(r, epoch_open_call(r), "opened"),
        "v2_epoch_rewrap_then_open" => done(run_epoch_rewrap_then_open(r)),
        // Random access (SPEC-v2.md 11; TSEAL-00099).
        "v2_open_range" => done(run_open_range(r)),
        "v2_open_range_should_fail" => run_open_range_should_fail(r),
        op => V2Outcome::Fail(format!("unknown op {op:?}")),
    }
}

// ---------------------------------------------------------------------------
// Epoch bundles (SPEC-v2.md 13; TSEAL-00082). Same records and pass/fail
// rules as tools/conformance/python/seal_v2_epoch_ops.py, through the public
// API (epoch_recipient, EpochBundle::from_bytes, Identity::from_epoch_seed,
// open, rewrap). Epoch-specific inputs sit under each record's "epoch"
// object. Both profiles (profile 0x02 since TSEAL-00097).
// ---------------------------------------------------------------------------

fn epoch_pinned(ep: &Value) -> Result<Vec<SignerPublicKey>, Error> {
    list(ep, "pinned_hex")
        .iter()
        .map(|p| SignerPublicKey::from_bytes(&hex::decode(p.as_str().unwrap_or("")).expect("hex")))
        .collect()
}

fn epoch_recipient_call(r: &Value) -> Result<RecipientPublicKey, Error> {
    let ep = &r["epoch"];
    let pins = epoch_pinned(ep)?;
    let pr = refs(&pins);
    // TSEAL-00102: an optional previous bundle for the SEQ rules.
    let previous = ep.get("previous_bundle_hex").map(|_| h(ep, "previous_bundle_hex"));
    let policy = EpochPolicy {
        pinned: &pr,
        now_unix: Some(u(ep, "now")),
        max_lifetime: ep.get("max_lifetime").and_then(Value::as_u64).unwrap_or(DEFAULT_EPOCH_MAX_LIFETIME),
        min_seq: u(ep, "min_seq"),
        previous: previous.as_deref(),
    };
    v2::epoch_recipient(&h(ep, "bundle_hex"), profile(r), &policy)
}

fn epoch_identity(r: &Value) -> Result<Identity, Error> {
    let ep = &r["epoch"];
    let pins = epoch_pinned(ep)?;
    Identity::from_epoch_seed(&h(ep, "seed_hex"), &h(ep, "bundle_hex"), &refs(&pins))
}

fn run_epoch_recipient(r: &Value) -> R<()> {
    let rk = epoch_recipient_call(r).map_err(lib("epoch recipient"))?;
    let b = EpochBundle::from_bytes(&h(&r["epoch"], "bundle_hex")).map_err(lib("parse"))?;
    let got = json!({
        "identity_kid_hex": rk.epoch_identity_kid().map(hex::encode).unwrap_or_default(),
        "not_before": b.not_before, "not_after": b.not_after, "seq": b.seq,
        "epoch_public_key_hex": hex::encode(rk.to_bytes()),
        "epoch_key_id_hex": hex::encode(rk.key_id()),
    });
    // The parsed (unverified) bundle exposes EPOCH_PK only as bytes
    // (TSEAL-00102); they must equal the verified recipient key.
    if b.epoch_public_key_bytes() != rk.to_bytes() {
        return Err(Stop::Fail("parsed EPOCH_PK differs from the verified recipient key".into()));
    }
    let d = diff(&got, &r["expected"]);
    if d.is_empty() { Ok(()) } else { Err(Stop::Fail(d)) }
}

fn epoch_open_call(r: &Value) -> Result<(Vec<u8>, OpenResult), Error> {
    let id = epoch_identity(r)?;
    let ts = trusted(r)?;
    let tr = refs(&ts);
    let opts = open_options(r, &tr);
    v2::open(&h(r, "envelope_hex"), &[&id], &h(r, "expected_ad_hex"), &opts)
}

fn run_epoch_open(r: &Value) -> R<()> {
    let (pt, res) = epoch_open_call(r).map_err(lib("open"))?;
    let exp = &r["expected"];
    if !plaintext_matches(&pt, exp) {
        return Err(Stop::Fail("plaintext differs".into()));
    }
    let d = diff(&result_fields(&res, &pt), exp);
    if d.is_empty() { Ok(()) } else { Err(Stop::Fail(d)) }
}

fn run_epoch_rewrap_then_open(r: &Value) -> R<()> {
    let ep = &r["epoch"];
    let exp = &r["expected"];
    let id = epoch_identity(r).map_err(lib("epoch identity"))?;
    let archive = Identity::from_seed(profile(&ep["archive"]), &h(&ep["archive"], "seed_hex"))
        .map_err(lib("archive identity"))?;
    let env = h(r, "envelope_hex");
    let arch = v2::rewrap(&env, &[&id], &[archive.public_key()]).map_err(lib("rewrap"))?;
    let record = id.recipient_kid();
    if hex::encode(record) != s(exp, "archive_recipient_kid_hex") {
        return Err(Stop::Fail("archive record kid differs".into()));
    }
    let ts = trusted(r).map_err(lib("trusted signer"))?;
    let tr = refs(&ts);
    let opts = open_options(r, &tr);
    let ad = h(r, "expected_ad_hex");
    let with_record = OpenOptions { recipient_kid: Some(record), require_signer: true, ..opts };
    let (pt, res) = v2::open(&arch, &[&archive], &ad, &with_record).map_err(lib("archive open"))?;
    if !plaintext_matches(&pt, exp) || signer_name(&res.signer) != s(exp, "signer") {
        return Err(Stop::Fail("archive open: plaintext or signer differs".into()));
    }
    let h_old = v2::inspect(&env, &[]).map_err(lib("inspect"))?.header_length;
    let h_new = v2::inspect(&arch, &[]).map_err(lib("inspect"))?.header_length;
    if env[h_old..] != arch[h_new..] {
        return Err(Stop::Fail("payload bytes changed by rewrap".into()));
    }
    let want = s(exp, "without_record_error_kind");
    match v2::open(&arch, &[&archive], &ad, &opts) {
        Err(e) if kind(&e) == want => Ok(()),
        Err(e) => Err(Stop::Fail(format!("without record: got={} want={want}", kind(&e)))),
        Ok(_) => Err(Stop::Fail("archive open without the recorded kid succeeded".into())),
    }
}

/// True when the file carries v2 draft records.
pub fn is_v2(records: &[Value]) -> bool {
    records.iter().any(|r| s(r, "op").starts_with("v2_"))
}

/// Resolves `envelope_segments` (slices of other records' envelopes in the
/// same file, TSEAL-00070) into `envelope_hex`.
fn resolve_segments(records: &mut [Value]) {
    let by_name: HashMap<String, String> = records
        .iter()
        .filter(|r| r.get("envelope_hex").is_some())
        .map(|r| (s(r, "name").to_string(), s(r, "envelope_hex").to_string()))
        .collect();
    for r in records.iter_mut() {
        let Some(segs) = r.get("envelope_segments").and_then(Value::as_array) else {
            continue;
        };
        let mut env = Vec::new();
        for seg in segs {
            if let Some(x) = seg.get("hex").and_then(Value::as_str) {
                env.extend(hex::decode(x).expect("hex"));
            } else {
                let src = hex::decode(&by_name[s(seg, "from")]).expect("hex");
                env.extend_from_slice(&src[u(seg, "start") as usize..u(seg, "end") as usize]);
            }
        }
        r["envelope_hex"] = json!(hex::encode(env));
    }
}

/// Runs a v2 draft vector file; returns the number of FAILs.
pub fn run_file(mut records: Vec<Value>) -> usize {
    resolve_segments(&mut records);
    let mut fails = 0;
    for r in &records {
        let name = s(r, "name");
        if name == "doc" {
            println!("SKIP doc (doc pseudo-record)");
            continue;
        }
        match dispatch(r) {
            V2Outcome::Pass => println!("PASS {name}"),
            V2Outcome::Skip(why) => println!("SKIP {name} ({why})"),
            V2Outcome::Fail(d) => {
                println!("FAIL {name} {d}");
                fails += 1;
            }
        }
    }
    fails
}

/// The sealing side of the cross-port matrix; returns the number of FAILs.
pub fn seal_matrix(records: &[Value]) -> usize {
    let mut fails = 0;
    for r in records.iter().filter(|r| s(r, "op") == "v2_seal_open") {
        let name = s(r, "name");
        let res = seal_args(r).and_then(|a| {
            let opts = seal_options(r, &a);
            v2::seal(
                &h(r, "message_hex"),
                &refs(&a.recipients),
                &h(r, "ad_hex"),
                profile(r),
                &opts,
            )
        });
        match res {
            Ok(env) => println!("SEALED {name} {}", hex::encode(env)),
            Err(e) => {
                println!("FAIL {name} seal: {}", kind(&e));
                fails += 1;
            }
        }
    }
    fails
}

// ---------------------------------------------------------------------------
// Random-access opening (SPEC-v2.md 11; TSEAL-00099). Same records and
// pass/fail rules as tools/conformance/python/seal_v2_range_ops.py, through
// the public API (open_random_access, RandomAccessReader). Range inputs sit
// under each record's "range" object.
// ---------------------------------------------------------------------------

type RaReader = v2::RandomAccessReader<std::io::Cursor<Vec<u8>>>;

fn open_ra(r: &Value) -> Result<RaReader, Error> {
    let ids = identities(r, "identities")?;
    v2::open_random_access(
        std::io::Cursor::new(h(r, "envelope_hex")),
        &refs(&ids),
        &h(r, "expected_ad_hex"),
        &v2::RandomAccessOptions { max_anonymous_stanzas: max_anon(r) },
    )
}

fn range_reads(ra: &mut RaReader, rng: &Value) -> R<()> {
    for rd in list(rng, "reads") {
        let (off, len) = (u(rd, "offset"), u(rd, "length") as usize);
        let got = ra.read_at(off, len).map_err(lib("read_at"))?;
        if !plaintext_matches(&got, rd) {
            return Err(Stop::Fail(format!(
                "read {off}+{len}: plaintext differs ({} bytes)",
                got.len()
            )));
        }
    }
    Ok(())
}

fn run_open_range(r: &Value) -> R<()> {
    let mut ra = open_ra(r).map_err(lib("open_random_access"))?;
    let got = json!({
        "message_length": ra.message_length(), "signed": ra.signed(), "profile": ra.profile(),
        "flags": ra.flags(), "nrecip": ra.nrecip(), "recipient_kid_hex": hex::encode(ra.recipient_kid()),
    });
    let d = diff(&got, &r["expected"]);
    if !d.is_empty() {
        return Err(Stop::Fail(d));
    }
    range_reads(&mut ra, &r["range"])
}

fn run_open_range_should_fail(r: &Value) -> V2Outcome {
    let rng = &r["range"];
    let Some(fr) = rng.get("fail_read") else {
        return want_kind(r, open_ra(r), "opened");
    };
    let res = (|| -> R<V2Outcome> {
        let mut ra = open_ra(r).map_err(lib("open_random_access"))?;
        range_reads(&mut ra, rng)?;
        let read = ra.read_at(u(fr, "offset"), u(fr, "length") as usize);
        let out = want_kind(r, read, "read succeeded");
        if !matches!(out, V2Outcome::Pass) {
            return Ok(out);
        }
        if !matches!(ra.read_at(0, 1), Err(Error::DecryptionError)) {
            return Err(Stop::Fail("reader not spent after a failed read".into()));
        }
        Ok(V2Outcome::Pass)
    })();
    match res {
        Ok(o) => o,
        Err(s) => s.into(),
    }
}

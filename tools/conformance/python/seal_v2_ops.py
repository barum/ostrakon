# SPDX-License-Identifier: Apache-2.0

"""OstrakonSeal v2 DRAFT ops for the Python conformance runner (TSEAL-00070, remediation V2.6).

Consumes ostrakon-seal/conformance/vectors-v2-draft/*.json (see
ostrakon-seal/conformance/scripts/generate_v2_draft.py and
ostrakon-seal/conformance/README.md). Every handler uses the PUBLIC API of
ostrakon-seal/python/ostrakon_seal_v2.py only: no module-private seam is
reachable from here (TSEAL-00063 rule; byte-exact sealing KATs live in
vectors-v2-draft/unit/ and are replayed by the unit suite).

Handlers return (True, "") / (False, detail), like the v1 handlers in
python_runner.py. Error kinds: INVALID_FORMAT, BAD_KEY,
NO_MATCHING_RECIPIENT, CUSTODY_ERROR, DECRYPT_FAILED, SIGNER_ERROR.
"""
from __future__ import annotations

import hashlib
import io

import ostrakon_seal_v2 as v

ERROR_KIND = {
    v.InvalidFormat: "INVALID_FORMAT",
    v.BadKey: "BAD_KEY",
    v.NoMatchingRecipient: "NO_MATCHING_RECIPIENT",
    v.CustodyError: "CUSTODY_ERROR",
    v.DecryptionError: "DECRYPT_FAILED",
    v.SignerError: "SIGNER_ERROR",
}


def _kind(exc: BaseException) -> str:
    return ERROR_KIND.get(type(exc), f"UNEXPECTED_{type(exc).__name__}")


def _h(s):
    return bytes.fromhex(s) if s else b""


def _identities(specs):
    return [v.Identity.from_seed(s["profile"], _h(s["seed_hex"])) for s in specs]


def _recipient(spec):
    return v.RecipientPublicKey.from_bytes(spec["profile"], _h(spec["public_key_hex"]))


def _open_kwargs(rec) -> dict:
    kw = {}
    if "trusted_signers_hex" in rec:
        kw["trusted_signers"] = [v.SignerPublicKey.from_bytes(_h(p)) for p in rec["trusted_signers_hex"]]
    if rec.get("require_signer"):
        kw["require_signer"] = True
    if "recipient_kid_hex" in rec:
        kw["recipient_kid"] = _h(rec["recipient_kid_hex"])
    if "max_anonymous_stanzas" in rec:
        kw["max_anonymous_stanzas"] = rec["max_anonymous_stanzas"]
    return kw


def _plaintext_matches(pt: bytes, exp: dict) -> bool:
    """Expected plaintexts are inline (plaintext_hex) or, when long, pinned by
    SHA-512 (plaintext_sha512)."""
    if "plaintext_hex" in exp:
        return pt.hex() == exp["plaintext_hex"]
    return hashlib.sha512(pt).hexdigest() == exp["plaintext_sha512"]


def _result_fields(r: v.OpenResult, pt: bytes) -> dict:
    return {
        "plaintext_hex": pt.hex(), "plaintext_sha512": hashlib.sha512(pt).hexdigest(),
        "profile": r.profile, "flags": r.flags, "ts_ms": r.ts_ms,
        "nrecip": r.nrecip, "recipient_kid_hex": r.recipient_kid.hex(),
        "message_length": r.message_length, "signer": r.signer,
        "signer_kid_hex": None if r.signer_kid is None else r.signer_kid.hex(),
    }


def _diff(got: dict, want: dict) -> str:
    keys = sorted(k for k in want if got.get(k) != want[k])
    return "; ".join(f"{k}: got={str(got.get(k))[:64]} want={str(want[k])[:64]}" for k in keys)


def run_open(rec):
    env = _h(rec["envelope_hex"])
    ad = _h(rec["expected_ad_hex"])
    try:
        ids = _identities(rec["identities"])
        out = io.BytesIO()
        r = v.open_stream(io.BytesIO(env), out, ids, ad, **_open_kwargs(rec))
    except Exception as e:  # noqa: BLE001 - any raise is a failure here
        return False, f"raised {type(e).__name__}: {e}"
    d = _diff(_result_fields(r, out.getvalue()), rec["expected"])
    if d:
        return False, d
    # The one-shot wrapper must agree.
    pt, r2 = v.open_envelope(env, ids, ad, **_open_kwargs(rec))
    if pt != out.getvalue() or r2 != r:
        return False, "open_envelope disagrees with open_stream"
    return True, ""


def run_open_should_fail(rec):
    env = _h(rec["envelope_hex"])
    ad = _h(rec["expected_ad_hex"])
    want = rec["error_kind"]
    ids = _identities(rec["identities"])
    kw = _open_kwargs(rec)
    out = io.BytesIO()
    try:
        v.open_stream(io.BytesIO(env), out, ids, ad, **kw)
        return False, f"expected {want}, opened {len(out.getvalue())} bytes"
    except v.SealV2Error as e:
        got = _kind(e)
    if got != want:
        return False, f"got={got} want={want}"
    released = len(out.getvalue())
    if released > rec["max_released_bytes"]:
        return False, f"released {released} bytes before failing, max {rec['max_released_bytes']}"
    try:
        v.open_envelope(env, ids, ad, **kw)
        return False, "open_envelope returned plaintext"
    except v.SealV2Error as e:
        if _kind(e) != want:
            return False, f"open_envelope got={_kind(e)} want={want}"
    return True, ""


def run_inspect(rec):
    env = _h(rec["envelope_hex"])
    try:
        i = v.inspect(env, [_recipient(r) for r in rec["recipients"]])
    except Exception as e:  # noqa: BLE001
        return False, f"raised {type(e).__name__}: {e}"
    got = {"ts_ms": i.ts_ms, "profile": i.profile, "flags": i.flags, "signed": i.signed,
           "anonymous": i.anonymous, "padded": i.padded, "nrecip": i.nrecip,
           "tags_hex": [t.hex() for t in i.tags], "ad_hex": i.ad.hex(), "header_length": i.header_length,
           "payload_length": i.payload_length, "matching_stanzas": [list(m) for m in i.matching_stanzas]}
    d = _diff(got, rec["expected"])
    return (False, d) if d else (True, "")


def run_inspect_should_fail(rec):
    try:
        v.inspect(_h(rec["envelope_hex"]))
        return False, f"expected {rec['error_kind']}, parsed"
    except v.SealV2Error as e:
        got = _kind(e)
    return (True, "") if got == rec["error_kind"] else (False, f"got={got} want={rec['error_kind']}")


def run_rewrap_then_open(rec):
    env = _h(rec["envelope_hex"])
    ad = _h(rec["expected_ad_hex"])
    exp = rec["expected"]
    try:
        opener = _identities(rec["identities"])
        new_ids = _identities(rec["new_recipients"])
        new = v.rewrap(env, opener, [i.public_key for i in new_ids])
        h_old, h_new = v.inspect(env), v.inspect(new)
    except Exception as e:  # noqa: BLE001
        return False, f"raised {type(e).__name__}: {e}"
    if env[h_old.header_length:] != new[h_new.header_length:]:
        return False, "payload bytes changed by rewrap"
    if env[:14] != new[:14]:
        return False, "FIXED prefix changed by rewrap"
    if h_new.nrecip != exp["nrecip"] or h_new.anonymous != h_old.anonymous:
        return False, f"nrecip={h_new.nrecip} anonymous={h_new.anonymous}"
    kw = _open_kwargs(rec)
    for i, ident in enumerate(new_ids):
        try:
            pt, r = v.open_envelope(new, ident, ad, **kw)
        except v.SealV2Error as e:
            return False, f"new recipient {i} failed: {_kind(e)}"
        if not _plaintext_matches(pt, exp):
            return False, f"new recipient {i}: plaintext differs"
        if "signer" in exp and r.signer != exp["signer"]:
            return False, f"new recipient {i}: signer={r.signer} want={exp['signer']}"
    for i, ident in enumerate(_identities(rec.get("dropped_identities", []))):
        try:
            v.open_envelope(new, ident, ad)
            return False, f"dropped identity {i} still opens"
        except v.SealV2Error as e:
            if _kind(e) != rec["dropped_error_kind"]:
                return False, f"dropped identity {i}: got={_kind(e)} want={rec['dropped_error_kind']}"
    return True, ""


def run_rewrap_should_fail(rec):
    want = rec["error_kind"]
    try:
        opener = _identities(rec["identities"])
        new = [_recipient(r) for r in rec["new_recipients"]]
        v.rewrap(_h(rec["envelope_hex"]), opener, new)
        return False, f"expected {want}, re-wrapped"
    except v.SealV2Error as e:
        got = _kind(e)
    return (True, "") if got == want else (False, f"got={got} want={want}")


def _seal_args(rec):
    recipients = [_recipient(r) for r in rec["recipients"]]
    kw = {"ts_ms": rec["ts_ms"]}
    if rec.get("pad"):
        kw["pad"] = True
    if rec.get("anonymous"):
        kw["anonymous"] = True
    if "signer_seed_hex" in rec:
        kw["signer"] = v.SignerKey.from_seed(_h(rec["signer_seed_hex"]))
    if "signer_recipient_kids_hex" in rec:
        kw["signer_recipient_kids"] = [_h(k) for k in rec["signer_recipient_kids_hex"]]
    return recipients, kw


def run_seal_open(rec):
    """Seal twice through the public API, then check structure and open with
    every listed identity (the port judges its own envelopes here; the
    cross-port matrix of V2.6 replaces this once Go and Rust seal)."""
    m = _h(rec["message_hex"])
    ad = _h(rec["ad_hex"])
    exp = rec["expected"]
    try:
        recipients, kw = _seal_args(rec)
        envs = [v.seal(m, recipients, ad, rec["profile"], **kw) for _ in range(2)]
    except Exception as e:  # noqa: BLE001
        return False, f"raised {type(e).__name__}: {e}"
    if envs[0] == envs[1]:
        return False, "two seals produced identical envelopes"
    for env in envs:
        i = v.inspect(env, recipients)
        if (i.profile, i.flags, i.nrecip, i.ts_ms, i.ad) != (rec["profile"], exp["flags"], exp["nrecip"],
                                                           rec["ts_ms"], ad):
            return False, f"header fields {(i.profile, i.flags, i.nrecip, i.ts_ms)}"
        if not i.anonymous and sorted(x for t in i.matching_stanzas for x in t) != list(range(i.nrecip)):
            return False, f"stanza tags do not match the recipients: {i.matching_stanzas}"
        if "envelope_length" in exp and len(env) != exp["envelope_length"]:
            return False, f"length {len(env)} want {exp['envelope_length']}"
        trusted = [kw["signer"].public_key] if "signer" in kw else None
        for ident in _identities(rec["identities"]):
            try:
                pt, r = v.open_envelope(env, ident, ad, trusted_signers=trusted)
            except v.SealV2Error as e:
                return False, f"open failed: {_kind(e)}"
            if pt != m or r.signer != exp["signer"]:
                return False, f"open: plaintext or signer ({r.signer}) differs"
    return True, ""


def seal_once(rec) -> bytes:
    """The sealing side of the cross-port matrix (TSEAL-00073,
    tools/conformance/seal_v2_matrix.py): one envelope through the public API."""
    recipients, kw = _seal_args(rec)
    return v.seal(_h(rec["message_hex"]), recipients, _h(rec["ad_hex"]), rec["profile"], **kw)


def run_seal_should_fail(rec):
    want = rec["error_kind"]
    ad = bytes(rec["ad_zero_length"]) if "ad_zero_length" in rec else _h(rec["ad_hex"])
    try:
        recipients, kw = _seal_args(rec)
        v.seal(b"m", recipients, ad, rec["profile"], **kw)
        return False, f"expected {want}, sealed"
    except v.SealV2Error as e:
        got = _kind(e)
    return (True, "") if got == want else (False, f"got={got} want={want}")


def run_key_id(rec):
    data = _h(rec["public_key_hex"])
    try:
        if rec["key_kind"] == "signer":
            key = v.SignerPublicKey.from_bytes(data)
        else:
            key = v.RecipientPublicKey.from_bytes(rec["profile"], data)
        got = v.key_id(key).hex()
    except Exception as e:  # noqa: BLE001
        return False, f"raised {type(e).__name__}: {e}"
    return (True, "") if got == rec["expected_hex"] else (False, f"got={got} want={rec['expected_hex']}")


def run_identity_from_seed(rec):
    try:
        got = v.Identity.from_seed(rec["profile"], _h(rec["seed_hex"])).public_key.to_bytes().hex()
    except Exception as e:  # noqa: BLE001
        return False, f"raised {type(e).__name__}: {e}"
    return (True, "") if got == rec["expected_public_key_hex"] else (False, "public key differs")


def run_identity_should_fail(rec):
    try:
        v.Identity.from_seed(rec["profile"], _h(rec["seed_hex"]))
        return False, f"expected {rec['error_kind']}, imported"
    except v.SealV2Error as e:
        got = _kind(e)
    return (True, "") if got == rec["error_kind"] else (False, f"got={got} want={rec['error_kind']}")


def run_signer_from_seed(rec):
    try:
        s = v.SignerKey.from_seed(_h(rec["seed_hex"]))
    except Exception as e:  # noqa: BLE001
        return False, f"raised {type(e).__name__}: {e}"
    if s.public_key.to_bytes().hex() != rec["expected_public_key_hex"]:
        return False, "public key differs"
    if v.key_id(s.public_key).hex() != rec["expected_key_id_hex"]:
        return False, "key id differs"
    return True, ""


def run_recipient_key(rec):
    try:
        got = v.key_id(_recipient(rec)).hex()
    except Exception as e:  # noqa: BLE001
        return False, f"raised {type(e).__name__}: {e}"
    want = rec["expected_key_id_hex"]
    return (True, "") if got == want else (False, f"key id got={got} want={want}")


def run_recipient_key_should_fail(rec):
    try:
        _recipient(rec)
        return False, f"expected {rec['error_kind']}, imported"
    except v.SealV2Error as e:
        got = _kind(e)
    return (True, "") if got == rec["error_kind"] else (False, f"got={got} want={rec['error_kind']}")


def run_padme(rec):
    got = v.padme(rec["length"])
    return (True, "") if got == rec["expected"] else (False, f"got={got} want={rec['expected']}")


DISPATCH = {
    "v2_open": run_open,
    "v2_open_should_fail": run_open_should_fail,
    "v2_inspect": run_inspect,
    "v2_inspect_should_fail": run_inspect_should_fail,
    "v2_rewrap_then_open": run_rewrap_then_open,
    "v2_rewrap_should_fail": run_rewrap_should_fail,
    "v2_seal_open": run_seal_open,
    "v2_seal_should_fail": run_seal_should_fail,
    "v2_key_id": run_key_id,
    "v2_identity_from_seed": run_identity_from_seed,
    "v2_identity_should_fail": run_identity_should_fail,
    "v2_signer_from_seed": run_signer_from_seed,
    "v2_recipient_key": run_recipient_key,
    "v2_recipient_key_should_fail": run_recipient_key_should_fail,
    "v2_padme": run_padme,
}

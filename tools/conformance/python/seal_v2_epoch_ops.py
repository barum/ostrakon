# SPDX-License-Identifier: Apache-2.0

"""OstrakonSeal v2 DRAFT epoch-bundle ops for the Python conformance runner
(SPEC-v2.md 13; TSEAL-00078, remediation V2.8).

Consumes ostrakon-seal/conformance/vectors-v2-draft/epoch.json through the
PUBLIC API of ostrakon_seal_v2 only (epoch_recipient,
Identity.from_epoch_seed, open_envelope, rewrap). Epoch-specific inputs sit
under each record's "epoch" object: bundle_hex, pinned_hex (identity public
keys), now (Unix seconds), optional max_lifetime / min_seq /
previous_bundle_hex (TSEAL-00102: the last bundle the sender accepted for
this identity and profile), seed_hex (the epoch seed) and archive (an
identity spec).
"""
from __future__ import annotations

import hashlib

import ostrakon_seal_v2 as v
from seal_v2_ops import _diff, _h, _identities, _kind, _plaintext_matches


def _pinned(ep):
    return [v.SignerPublicKey.from_bytes(_h(p)) for p in ep["pinned_hex"]]


def _recipient_kwargs(ep) -> dict:
    kw = {"now": ep["now"]}
    for k in ("max_lifetime", "min_seq"):
        if k in ep:
            kw[k] = ep[k]
    if "previous_bundle_hex" in ep:      # TSEAL-00102: SPEC-v2.md 13 rollback rules
        kw["previous"] = _h(ep["previous_bundle_hex"])
    return kw


def _epoch_identity(ep):
    return v.Identity.from_epoch_seed(_h(ep["seed_hex"]), _h(ep["bundle_hex"]), _pinned(ep))


def _open_kwargs(rec) -> dict:
    kw = {}
    if "trusted_signers_hex" in rec:
        kw["trusted_signers"] = [v.SignerPublicKey.from_bytes(_h(p)) for p in rec["trusted_signers_hex"]]
    if "recipient_kid_hex" in rec:
        kw["recipient_kid"] = _h(rec["recipient_kid_hex"])
    return kw


def run_epoch_recipient(rec):
    ep = rec["epoch"]
    try:
        bundle = _h(ep["bundle_hex"])
        r = v.epoch_recipient(bundle, _pinned(ep), rec["profile"], **_recipient_kwargs(ep))
        b = v.EpochBundle.from_bytes(bundle)
    except Exception as e:  # noqa: BLE001
        return False, f"raised {type(e).__name__}: {e}"
    got = {"identity_kid_hex": (r.epoch_identity_kid or b"").hex(), "not_before": b.not_before,
           "not_after": b.not_after, "seq": b.seq, "epoch_public_key_hex": r.to_bytes().hex(),
           "epoch_key_id_hex": v.key_id(r).hex()}
    d = _diff(got, rec["expected"])
    return (False, d) if d else (True, "")


def run_epoch_recipient_should_fail(rec):
    ep = rec["epoch"]
    try:
        v.epoch_recipient(_h(ep["bundle_hex"]), _pinned(ep), rec["profile"], **_recipient_kwargs(ep))
        return False, f"expected {rec['error_kind']}, accepted"
    except v.SealV2Error as e:
        got = _kind(e)
    return (True, "") if got == rec["error_kind"] else (False, f"got={got} want={rec['error_kind']}")


def run_epoch_identity_should_fail(rec):
    try:
        _epoch_identity(rec["epoch"])
        return False, f"expected {rec['error_kind']}, imported"
    except v.SealV2Error as e:
        got = _kind(e)
    return (True, "") if got == rec["error_kind"] else (False, f"got={got} want={rec['error_kind']}")


def run_epoch_open(rec):
    try:
        ident = _epoch_identity(rec["epoch"])
        pt, r = v.open_envelope(_h(rec["envelope_hex"]), ident, _h(rec["expected_ad_hex"]), **_open_kwargs(rec))
    except Exception as e:  # noqa: BLE001
        return False, f"raised {type(e).__name__}: {e}"
    exp = rec["expected"]
    if not _plaintext_matches(pt, exp):
        return False, "plaintext differs"
    got = {"recipient_kid_hex": r.recipient_kid.hex(), "signer": r.signer, "message_length": r.message_length,
           "plaintext_hex": pt.hex(), "plaintext_sha512": hashlib.sha512(pt).hexdigest()}
    d = _diff(got, exp)
    return (False, d) if d else (True, "")


def run_epoch_open_should_fail(rec):
    want = rec["error_kind"]
    try:
        ident = _epoch_identity(rec["epoch"])
        v.open_envelope(_h(rec["envelope_hex"]), ident, _h(rec["expected_ad_hex"]), **_open_kwargs(rec))
        return False, f"expected {want}, opened"
    except v.SealV2Error as e:
        got = _kind(e)
    return (True, "") if got == want else (False, f"got={got} want={want}")


def run_epoch_rewrap_then_open(rec):
    ep = rec["epoch"]
    exp = rec["expected"]
    ad = _h(rec["expected_ad_hex"])
    try:
        ident = _epoch_identity(ep)
        archive = _identities([ep["archive"]])[0]
        env = _h(rec["envelope_hex"])
        arch = v.rewrap(env, ident, [archive.public_key])
        record = ident.recipient_kid
        kw = _open_kwargs(rec)
        pt, r = v.open_envelope(arch, archive, ad, recipient_kid=record, require_signer=True, **kw)
    except Exception as e:  # noqa: BLE001
        return False, f"raised {type(e).__name__}: {e}"
    if record.hex() != exp["archive_recipient_kid_hex"]:
        return False, f"archive record kid {record.hex()[:16]}… differs"
    if not _plaintext_matches(pt, exp) or r.signer != exp["signer"]:
        return False, f"archive open: plaintext or signer ({r.signer}) differs"
    if env[v.inspect(env).header_length:] != arch[v.inspect(arch).header_length:]:
        return False, "payload bytes changed by rewrap"
    try:
        v.open_envelope(arch, archive, ad, **kw)
        return False, "archive open without the recorded kid succeeded"
    except v.SealV2Error as e:
        if _kind(e) != exp["without_record_error_kind"]:
            return False, f"without record: got={_kind(e)} want={exp['without_record_error_kind']}"
    return True, ""


DISPATCH = {
    "v2_epoch_recipient": run_epoch_recipient,
    "v2_epoch_recipient_should_fail": run_epoch_recipient_should_fail,
    "v2_epoch_identity_should_fail": run_epoch_identity_should_fail,
    "v2_epoch_open": run_epoch_open,
    "v2_epoch_open_should_fail": run_epoch_open_should_fail,
    "v2_epoch_rewrap_then_open": run_epoch_rewrap_then_open,
}

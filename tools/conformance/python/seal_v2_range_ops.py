# SPDX-License-Identifier: Apache-2.0

"""OstrakonSeal v2 DRAFT random-access ops for the Python conformance runner
(SPEC-v2.md 11, "Random access"; TSEAL-00099).

Consumes ostrakon-seal/conformance/vectors-v2-draft/range.json through the
PUBLIC API of ostrakon_seal_v2 (open_random_access, RandomAccessReader).
Range inputs sit under each record's "range" object:

  reads      [{offset, length, plaintext_hex | plaintext_sha512}], each read
             must return exactly those bytes (a range past the end is clamped)
  fail_read  {offset, length} (should_fail only): the open and every read
             succeed, then this read fails with error_kind, and the reader is
             spent (a later read of offset 0 fails with DECRYPT_FAILED)

Without fail_read a v2_open_range_should_fail record must fail at open.
"""
from __future__ import annotations

import ostrakon_seal_v2 as v
from seal_v2_ops import _diff, _h, _identities, _kind, _plaintext_matches


def _reads(r, reads):
    for rd in reads:
        got = r.read_at(rd["offset"], rd["length"])
        if not _plaintext_matches(got, rd):
            return f"read {rd['offset']}+{rd['length']}: plaintext differs ({len(got)} bytes)"
    return ""


def run_open_range(rec):
    try:
        r = v.open_random_access(_h(rec["envelope_hex"]), _identities(rec["identities"]),
                                 _h(rec["expected_ad_hex"]))
        got = {"message_length": r.message_length, "signed": r.signed, "profile": r.profile,
               "flags": r.flags, "nrecip": r.nrecip, "recipient_kid_hex": r.recipient_kid.hex()}
        d = _diff(got, rec["expected"]) or _reads(r, rec["range"]["reads"])
    except Exception as e:  # noqa: BLE001 - any raise is a failure here
        return False, f"raised {type(e).__name__}: {e}"
    return (False, d) if d else (True, "")


def run_open_range_should_fail(rec):
    want = rec["error_kind"]
    ids = _identities(rec["identities"])
    env, ad = _h(rec["envelope_hex"]), _h(rec["expected_ad_hex"])
    rng = rec.get("range", {})
    if "fail_read" not in rng:
        try:
            v.open_random_access(env, ids, ad)
            return False, f"expected {want}, opened"
        except v.SealV2Error as e:
            got = _kind(e)
        return (True, "") if got == want else (False, f"got={got} want={want}")
    try:
        r = v.open_random_access(env, ids, ad)
        d = _reads(r, rng["reads"])
    except v.SealV2Error as e:
        return False, f"open or read raised {_kind(e)}"
    if d:
        return False, d
    fr = rng["fail_read"]
    try:
        r.read_at(fr["offset"], fr["length"])
        return False, f"expected {want}, read succeeded"
    except v.SealV2Error as e:
        if _kind(e) != want:
            return False, f"got={_kind(e)} want={want}"
    try:
        r.read_at(0, 1)
        return False, "reader not spent after a failed read"
    except v.DecryptionError:
        pass
    return True, ""


DISPATCH = {
    "v2_open_range": run_open_range,
    "v2_open_range_should_fail": run_open_range_should_fail,
}

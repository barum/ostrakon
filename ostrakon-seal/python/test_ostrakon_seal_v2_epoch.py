# SPDX-License-Identifier: Apache-2.0

"""Tests for OstrakonSeal v2 DRAFT epoch recipient keys (SPEC-v2.md 13;
TSEAL-00078, remediation V2.8). Mirrors ../go/v2/epoch_test.go.

Run: python3 -m pytest test_ostrakon_seal_v2_epoch.py -q
"""
from __future__ import annotations

import io

import pytest

import ostrakon_seal_v2 as v

NB = 1_764_892_800
AD = b"record-0001"
_REAL_EPOCH_CLOCK = v._epoch_now_unix


@pytest.fixture(autouse=True)
def _epoch_clock_in_window(monkeypatch):
    """The test bundles start at NB (2025-12-05), in the past; sealing
    re-checks the window against the real clock (TSEAL-00102), so these
    tests move the module-private seal-time clock inside the window."""
    monkeypatch.setattr(v, "_epoch_now_unix", lambda: NB + 3600)


@pytest.fixture(scope="module")
def keys():
    return {"S": v.SignerKey.generate(), "S2": v.SignerKey.generate(), "T": v.SignerKey.generate(),
            "A": v.Identity.generate(), "H": v.Identity.generate(2)}   # H: profile 0x02


def issue(S, profile=1, seq=1):
    return v.issue_epoch_key(S, profile, seq=seq, not_before=NB)


def test_bundle_layout(keys):
    S = keys["S"]
    for prof, npk in ((1, 1568), (2, 1665)):
        e, b = issue(S, prof, 7)
        raw = b.to_bytes()
        assert len(raw) == 74 + npk + 4627
        assert raw[0] == 1 and raw[1] == prof and raw[2:50] == v.key_id(S.public_key)
        assert int.from_bytes(raw[50:58], "big") == NB
        assert int.from_bytes(raw[58:66], "big") == NB + 8 * 86_400
        assert int.from_bytes(raw[66:74], "big") == 7
        assert raw[74:74 + npk] == e.public_key.to_bytes()
        assert v.EpochBundle.from_bytes(raw) == b
        assert e.recipient_kid == e.epoch_identity_kid == v.key_id(S.public_key)
    assert v.DEFAULT_EPOCH_MAX_LIFETIME == v.EPOCH_PERIOD + v.EPOCH_OVERLAP == 8 * 86_400


def test_epoch_seeds_are_fresh(keys, monkeypatch):
    # Issue I1: the seed is a fresh os.urandom draw, never derived.
    calls = []
    real = v.os.urandom

    def spy(n):
        calls.append(n)
        return real(n)

    monkeypatch.setattr(v.os, "urandom", spy)
    e1, _ = issue(keys["S"])
    e2, _ = issue(keys["S"])
    assert calls.count(v.MLKEM1024_SEED_LEN) >= 2
    assert e1.seed() != e2.seed()


@pytest.mark.parametrize("prof", [1, 2])
def test_seal_open_rewrap(keys, prof):
    S, T = keys["S"], keys["T"]
    e, b = issue(S, prof)
    r = v.epoch_recipient(b.to_bytes(), [S.public_key], prof, now=NB + 3600)
    assert r.epoch_identity_kid == v.key_id(S.public_key) and v.key_id(r) == v.key_id(e.public_key)
    m = b"epoch message"
    env = v.seal(m, [r], AD, prof, signer=T)
    idents = [e]
    if prof == 1:
        e2 = v.Identity.from_epoch_seed(e.seed(), b.to_bytes(), S.public_key)
        assert e2.recipient_kid == v.key_id(S.public_key)
        idents.append(e2)
    for ident in idents:
        pt, res = v.open_envelope(env, ident, AD, trusted_signers=[T.public_key])
        assert pt == m and res.signer == "verified" and res.recipient_kid == v.key_id(S.public_key)
    with pytest.raises(v.InvalidFormat):
        v.open_envelope(env, idents[-1], AD, recipient_kid=v.key_id(S.public_key))
    archive = keys["A"] if prof == 1 else keys["H"]
    arch = v.rewrap(env, idents[-1], [archive.public_key])
    record = idents[-1].recipient_kid
    pt, res = v.open_envelope(arch, archive, AD, trusted_signers=[T.public_key], recipient_kid=record,
                              require_signer=True)
    assert pt == m and res.signer == "verified"
    with pytest.raises(v.SignerError):
        v.open_envelope(arch, archive, AD, trusted_signers=[T.public_key])


def test_signed_for_epoch_key_kid_fails(keys):
    e, b = issue(keys["S"])
    r = v.epoch_recipient(b, keys["S"].public_key, 1, now=NB)
    env = v.seal(b"m", [r], AD, signer=keys["T"], signer_recipient_kids=[v.key_id(e.public_key)])
    with pytest.raises(v.SignerError):
        v.open_envelope(env, e, AD, trusted_signers=[keys["T"].public_key])
    # TSEAL-00102: an untrusted signer's recipient list is not checked.
    _, r2 = v.open_envelope(env, e, AD)
    assert r2.signer == "unverified"


def _flip(raw, off):
    b = bytearray(raw)
    b[off] ^= 1
    return bytes(b)


def test_bundle_rejects(keys):
    S, S2 = keys["S"], keys["S2"]
    _, b = issue(S, seq=5)
    raw = b.to_bytes()
    long = v._sign_epoch_bundle(S, v.RecipientPublicKey(b.profile, b.epoch_public_key_bytes), NB, NB + 8 * 86_400 + 1, 5).to_bytes()
    claimed = raw[:2] + v.key_id(S2.public_key) + raw[50:]
    cases = [
        ("expired_at_not_after", raw, 1, [S.public_key], dict(now=b.not_after)),
        ("expired_long_ago", raw, 1, [S.public_key], dict(now=b.not_after + 365 * 86_400)),
        ("not_yet_valid", raw, 1, [S.public_key], dict(now=b.not_before - 1)),
        ("wrong_identity_pinned", raw, 1, [S2.public_key], dict(now=NB)),
        ("identity_kid_claims_other", claimed, 1, [S.public_key, S2.public_key], dict(now=NB)),
        ("no_pins", raw, 1, [], dict(now=NB)),
        ("signature_flipped", _flip(raw, len(raw) - 1), 1, [S.public_key], dict(now=NB)),
        ("not_after_extended", _flip(raw, 2 + 48 + 8 + 7), 1, [S.public_key], dict(now=NB)),
        ("epoch_pk_flipped", _flip(raw, 80), 1, [S.public_key], dict(now=NB)),
        ("version_2", b"\x02" + raw[1:], 1, [S.public_key], dict(now=NB)),
        ("profile_mismatch", raw, 2, [S.public_key], dict(now=NB)),
        ("lifetime_too_long", long, 1, [S.public_key], dict(now=NB)),
        ("lifetime_policy", raw, 1, [S.public_key], dict(now=NB, max_lifetime=86_400)),
        ("seq_rollback", raw, 1, [S.public_key], dict(now=NB, min_seq=6)),
        ("truncated", raw[:-1], 1, [S.public_key], dict(now=NB)),
        ("empty", b"", 1, [S.public_key], dict(now=NB)),
    ]
    for name, bundle, prof, pinned, kw in cases:
        with pytest.raises(v.BadKey):
            v.epoch_recipient(bundle, pinned, prof, **kw)
            pytest.fail(name)
    for now in (b.not_before, b.not_after - 1):
        v.epoch_recipient(raw, [S.public_key], 1, now=now)
    v.epoch_recipient(raw, {v.key_id(S.public_key): S.public_key}, 1, now=NB, min_seq=5)


def test_identity_rejects(keys):
    S, S2 = keys["S"], keys["S2"]
    e, b = issue(S)
    other, _ = issue(S, seq=2)
    with pytest.raises(v.BadKey):
        v.Identity.from_epoch_seed(other.seed(), b.to_bytes(), S.public_key)
    with pytest.raises(v.BadKey):
        v.Identity.from_epoch_seed(e.seed(), b.to_bytes(), S2.public_key)
    with pytest.raises(v.BadKey):
        v.Identity.from_epoch_seed(e.seed(), _flip(b.to_bytes(), len(b.to_bytes()) - 5), S.public_key)
    # The window is not checked when opening: the seed is usable until destroyed.
    v.Identity.from_epoch_seed(e.seed(), b.to_bytes(), S.public_key)


def test_issue_arguments(keys):
    with pytest.raises(v.InvalidFormat):
        v.issue_epoch_key(keys["S"], 3, seq=1)
    with pytest.raises(v.InvalidFormat):
        v.issue_epoch_key(keys["S"], 1, seq=1, lifetime=0)
    with pytest.raises(v.InvalidFormat):
        v.issue_epoch_key(keys["S"], 1, seq=-1)
    with pytest.raises(TypeError):
        v.issue_epoch_key(keys["A"], 1, seq=1)


def test_recipient_kid_length(keys):
    env = v.seal(b"m", [keys["A"].public_key], AD)
    with pytest.raises(v.InvalidFormat):
        v.open_envelope(env, keys["A"], AD, recipient_kid=b"\x00" * 47)


# ---------------------------------------------------------------------------
# TSEAL-00102 (internal AI adversarial review of the v2 draft; not the
# external review): SPEC-v2.md 10 step 1, 13 opener side, sender side and
# rollback rules.
# ---------------------------------------------------------------------------


def test_parsed_bundle_key_is_not_sealable(keys):
    # Review B5: a parsed, unverified bundle exposes its key only as bytes.
    _, b = issue(keys["S"])
    parsed = v.EpochBundle.from_bytes(b.to_bytes())
    assert isinstance(parsed.epoch_public_key_bytes, bytes)
    assert not hasattr(parsed, "epoch_public_key")
    with pytest.raises(v.BadKey):
        v.seal(b"m", [parsed.epoch_public_key_bytes], AD)
    with pytest.raises(v.BadKey):
        v.seal(b"m", [parsed], AD)


def _refused_writes_nothing(fn):
    dst = io.BytesIO()
    with pytest.raises(v.BadKey):
        fn(dst)
    assert dst.getvalue() == b""


def test_seal_rechecks_window_with_real_clock(keys, monkeypatch):
    # Review B11 (round 2): the window is checked again at sealing time
    # against the real clock; the recipient stores only NOT_BEFORE/NOT_AFTER.
    monkeypatch.setattr(v, "_epoch_now_unix", _REAL_EPOCH_CLOCK)   # undo the module fixture
    _, b = issue(keys["S"])
    monkeypatch.setattr(v.time, "time", lambda: float(b.not_before + 60))
    r = v.epoch_recipient(b, keys["S"].public_key, 1)
    assert r.epoch_window == (b.not_before, b.not_after)
    v.seal(b"m", [r], AD)
    A = keys["A"]
    env = v.seal(b"m", [A.public_key], AD)
    for t in (b.not_after, b.not_before - 1):
        monkeypatch.setattr(v.time, "time", lambda t=t: float(t))
        _refused_writes_nothing(lambda d: v.seal_stream(io.BytesIO(b"m"), d, [r], AD))
        _refused_writes_nothing(lambda d: v.seal_stream(io.BytesIO(b"m"), d, [A.public_key, r], AD))
        _refused_writes_nothing(lambda d: v.rewrap_stream(io.BytesIO(env), d, A, [r]))


def test_verification_now_is_not_reused(keys, monkeypatch):
    # A `now` given to epoch_recipient applies to that verification only: a
    # recipient verified inside the window is refused once the (seam) clock
    # is past NOT_AFTER, for seal and rewrap, and writes nothing.
    _, b = issue(keys["S"])
    r = v.epoch_recipient(b, keys["S"].public_key, 1, now=b.not_before)
    monkeypatch.setattr(v, "_epoch_now_unix", lambda: b.not_after + 10)
    A = keys["A"]
    _refused_writes_nothing(lambda d: v.seal_stream(io.BytesIO(b"m"), d, [r], AD))
    env = v.seal(b"m", [A.public_key], AD)
    _refused_writes_nothing(lambda d: v.rewrap_stream(io.BytesIO(env), d, A, [r]))
    assert r.epoch_window == (b.not_before, b.not_after)
    # The same key bytes without epoch_recipient carry no window and no
    # epoch kid: an ordinary key, not an epoch recipient.
    plain = v.RecipientPublicKey(1, r.to_bytes())
    assert plain.epoch_window is None and plain.epoch_identity_kid is None


def test_seal_clock_seam_is_private():
    assert "_epoch_now_unix" not in v.__all__
    assert _REAL_EPOCH_CLOCK() == pytest.approx(__import__("time").time(), abs=5)


def test_previous_bundle_rules(keys):
    S, S2 = keys["S"], keys["S2"]
    e, b5 = issue(S, seq=5)
    pk = S.public_key
    b4 = v._sign_epoch_bundle(S, e.public_key, NB - 1, NB + 86_400, 4)
    b5x = v._sign_epoch_bundle(S, e.public_key, NB, NB + 86_400, 5)       # same SEQ, other bytes
    b6 = v._sign_epoch_bundle(S, e.public_key, NB, NB + 86_400, 6)
    # Same signed part, new hedged signature: an honest re-signature.
    b5r = v._sign_epoch_bundle(S, e.public_key, b5.not_before, b5.not_after, 5)
    assert b5r.signed_part() == b5.signed_part() and b5r.signature != b5.signature
    for prev in (b5, b5.to_bytes(), b4, bytearray(b4.to_bytes()), b5r, b5r.to_bytes()):
        v.verify_epoch_bundle(b5, pk, 1, now=NB, previous=prev)
        v.epoch_recipient(b5.to_bytes(), pk, 1, now=NB, previous=prev)
    with pytest.raises(v.BadKey, match=r"same SEQ .*\(identity, profile\).*different signed content"):
        v.verify_epoch_bundle(b5, pk, 1, now=NB, previous=b5x)                   # equivocation
    with pytest.raises(v.BadKey, match=r"highest seen for this \(identity, profile\)"):
        v.verify_epoch_bundle(b5, pk, 1, now=NB, min_seq=6)
    with pytest.raises(v.BadKey):
        v.verify_epoch_bundle(b5, pk, 1, now=NB, previous=b6)                    # rollback
    with pytest.raises(v.BadKey):
        v.verify_epoch_bundle(b5, pk, 1, now=NB, previous=b6.to_bytes()[:-1])   # does not parse
    _, other = issue(S2, seq=1)
    with pytest.raises(v.InvalidFormat):
        v.verify_epoch_bundle(b5, pk, 1, now=NB, previous=other)                 # other identity
    _, h = issue(S, profile=2, seq=1)
    with pytest.raises(v.InvalidFormat):
        v.verify_epoch_bundle(b5, pk, 1, now=NB, previous=h)                     # other profile
    # A failing new bundle is BadKey before the previous one is looked at.
    with pytest.raises(v.BadKey):
        v.verify_epoch_bundle(b5, pk, 1, now=b5.not_after, previous=other)


def test_hand_built_bundle_object_is_reparsed(keys):
    import dataclasses
    _, b = issue(keys["S"])
    with pytest.raises(v.BadKey):
        v.epoch_recipient(dataclasses.replace(b, version=2), keys["S"].public_key, 1, now=NB)
    with pytest.raises(v.BadKey):
        v.epoch_recipient(dataclasses.replace(b, epoch_public_key_bytes=b"\x00" * 1567),
                          keys["S"].public_key, 1, now=NB)
    with pytest.raises(TypeError):
        v.epoch_recipient("not a bundle", keys["S"].public_key, 1, now=NB)


def test_opener_side_checks(keys):
    # SPEC-v2.md 13 opener side: signature, BVER, PROFILE, pinned
    # IDENTITY_KID, derived key == EPOCH_PK; no window.
    S = keys["S"]
    e, b = issue(S)
    late = v.Identity.from_epoch_seed(e.seed(), b, S.public_key)    # long after NOT_AFTER: no window
    assert late.recipient_kid == v.key_id(S.public_key)
    _, bh = issue(S, profile=2)
    with pytest.raises(v.BadKey):                                     # a profile 0x01 seed, 0x02 bundle
        v.Identity.from_epoch_seed(e.seed(), bh, S.public_key)
    with pytest.raises(v.BadKey):
        v.Identity.from_epoch_seed(e.seed(), b"\x02" + b.to_bytes()[1:], S.public_key)
    with pytest.raises(v.BadKey):
        v.Identity.from_epoch_seed(e.seed(), b, keys["S2"].public_key)

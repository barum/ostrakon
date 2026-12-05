# SPDX-License-Identifier: Apache-2.0

"""Tests for OstrakonSeal v2 DRAFT epoch recipient keys (SPEC-v2.md 13;
TSEAL-00078, remediation V2.8). Mirrors ../go/v2/epoch_test.go.

Run: python3 -m pytest test_ostrakon_seal_v2_epoch.py -q
"""
from __future__ import annotations

import pytest

import ostrakon_seal_v2 as v

NB = 1_764_892_800
AD = b"record-0001"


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
        v.open_envelope(env, e, AD)


def _flip(raw, off):
    b = bytearray(raw)
    b[off] ^= 1
    return bytes(b)


def test_bundle_rejects(keys):
    S, S2 = keys["S"], keys["S2"]
    _, b = issue(S, seq=5)
    raw = b.to_bytes()
    long = v._sign_epoch_bundle(S, b.epoch_public_key, NB, NB + 8 * 86_400 + 1, 5).to_bytes()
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

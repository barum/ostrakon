# SPDX-License-Identifier: Apache-2.0

"""TSEAL-00103: test-coverage gaps left by the internal AI review of the
OstrakonSeal v2 draft (docs/reviews/2026-12-05-v2-internal-ai-review.md,
section C), counted in custodian calls:

- the tagged-candidate bound (SPEC-v2.md 6.5) for profile 0x02, on both
  custodian halves and on every opener path;
- after a header-MAC failure no later stanza is tried (11 step 5);
- the anonymous bound (6.3): absent means 1 024, 0 refuses before any
  custodian call.
"""
from __future__ import annotations

import io
import os

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import ostrakon_seal_v2 as v

AD = b"coverage test ad"


class Custodian:
    """A local stand-in for a KMS that counts its calls."""

    def __init__(self, fn):
        self.fn = fn
        self.calls = 0

    def __call__(self, data: bytes):
        self.calls += 1
        return self.fn(data)


def _p01():
    seed = os.urandom(64)
    local = v.Identity.from_seed(v.PROFILE_MLKEM1024, seed)
    dec = Custodian(mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed).decapsulate)
    return local.public_key, dec, v.Identity.from_decapsulator(local.public_key, dec)


def _p02():
    mk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(os.urandom(64))
    ek = ec.generate_private_key(ec.SECP384R1())
    pk = v.RecipientPublicKey.from_bytes(
        v.PROFILE_MLKEM1024_P384,
        mk.public_key().public_bytes_raw()
        + ek.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    dec = Custodian(mk.decapsulate)
    exch = Custodian(lambda pt: ek.exchange(
        ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pt)))
    return pk, dec, exch, v.Identity.from_decapsulator(pk, dec, exch)


def _outcome(fn):
    try:
        fn()
        return "OK"
    except v.SealV2Error as e:
        return type(e).__name__


def _envelope(pk, n, bad=0, flags=0, message=b"coverage"):
    """n stanzas all wrapping one file key to pk (every tag matches pk, or all
    tags are zero when ANONYMOUS); the first `bad` have a corrupted HPKE_CT
    (tag kept). The header MAC is valid."""
    profile = pk.profile
    nenc = 1568 if profile == v.PROFILE_MLKEM1024 else v.MLKEM1024_CT_LEN + v.P384_POINT_LEN
    fixed = v._fixed(0, profile, flags, len(AD), n)
    fk = os.urandom(32)
    anonymous = bool(flags & v.FLAG_ANONYMOUS)
    stanzas = [v._make_stanza(fk, pk, fixed, anonymous) for _ in range(n)]
    for k in range(bad):
        s = bytearray(stanzas[k])
        s[v.TAG_LEN + nenc + 3] ^= 1
        stanzas[k] = bytes(s)
    out = io.BytesIO()
    out.write(fixed + b"".join(stanzas) + v._header_mac(fk, fixed, stanzas, AD) + AD)
    salt = os.urandom(24)
    key, base, com = v._cobblestone_keys(fk, salt, v._payload_context(fixed[:14], AD))
    out.write(salt + com)
    w = v._ChunkWriter(out, key, base)
    w.write(message)
    w.finish()
    return out.getvalue()


class TestTaggedBoundProfile02:
    """SPEC-v2.md 6.5 for MLKEM1024-P384: each attempted candidate costs one
    call to each custodian half; the fifth tag-matching stanza is never tried."""

    @pytest.mark.parametrize("n,bad,want", [(4, 3, "OK"), (5, 4, "DecryptionError"),
                                            (24, 23, "DecryptionError")])
    def test_custodian_calls(self, n, bad, want):
        pk, dec, exch, ident = _p02()
        env = _envelope(pk, n, bad)
        assert len(v.inspect(env, [pk]).matching_stanzas[0]) == n
        paths = {
            "open": lambda: v.open_envelope(env, ident, AD),
            "rewrap": lambda: v.rewrap(env, ident, [v.Identity.generate(2).public_key]),
            "random access": lambda: v.open_random_access(env, ident, AD),
        }
        for name, fn in paths.items():
            dec.calls = exch.calls = 0
            assert _outcome(fn) == want, name
            assert (dec.calls, exch.calls) == (4, 4), name

    def test_seed_identity_agrees(self):
        H = v.Identity.generate(v.PROFILE_MLKEM1024_P384)
        assert _outcome(lambda: v.open_envelope(_envelope(H.public_key, 4, 3), H, AD)) == "OK"
        assert _outcome(lambda: v.open_envelope(_envelope(H.public_key, 5, 4), H, AD)) == "DecryptionError"


class TestMACFailureStopsCandidateSearch:
    """SPEC-v2.md 11 step 5: only the first stanza that opens is checked; after
    a MAC failure no further stanza is tried and nothing past the header is read."""

    @pytest.mark.parametrize("profile", [1, 2])
    def test_one_custodian_call(self, profile):
        if profile == 1:
            pk, dec, ident = _p01()
            calls = lambda: (dec.calls,)  # noqa: E731
        else:
            pk, dec, exch, ident = _p02()
            calls = lambda: (dec.calls, exch.calls)  # noqa: E731
        env = _envelope(pk, 2)
        assert v.open_envelope(env, ident, AD)[0] == b"coverage"
        assert set(calls()) == {1}
        dec.calls = 0
        if profile == 2:
            exch.calls = 0
        hdr = v.inspect(env).header_length
        mac = hdr - len(AD) - v.HEADER_MAC_LEN
        bad = env[:mac + 5] + bytes([env[mac + 5] ^ 1]) + env[mac + 6:]

        class Counting(io.BytesIO):
            maxpos = 0

            def read(self, n=-1):
                r = super().read(n)
                self.maxpos = max(self.maxpos, self.tell())
                return r

        src, out = Counting(bad), io.BytesIO()
        with pytest.raises(v.DecryptionError):
            v.open_stream(src, out, ident, AD)
        assert set(calls()) == {1}
        assert out.getvalue() == b"" and src.maxpos == hdr


class TestAnonymousBound:
    """SPEC-v2.md 6.3: absent means 1 024; 0 refuses before any custodian call."""

    def test_absent_means_1024(self):
        pk, dec, ident = _p01()
        assert v.MAX_RECIPIENTS == 1024
        env = _envelope(pk, 1024, flags=v.FLAG_ANONYMOUS)
        assert v.inspect(env).nrecip == 1024
        assert v.open_envelope(env, ident, AD)[0] == b"coverage"
        assert v.open_envelope(env, ident, AD, max_anonymous_stanzas=None)[0] == b"coverage"
        assert v.open_envelope(env, ident, AD, max_anonymous_stanzas=1024)[0] == b"coverage"
        assert v.open_random_access(env, ident, AD).read_at(0, 100) == b"coverage"
        v.rewrap(env, ident, [v.Identity.generate().public_key])
        dec.calls = 0
        for fn in (lambda: v.open_envelope(env, ident, AD, max_anonymous_stanzas=1023),
                   lambda: v.open_random_access(env, ident, AD, max_anonymous_stanzas=1023),
                   lambda: v.rewrap(env, ident, [v.Identity.generate().public_key],
                                    max_anonymous_stanzas=1023)):
            assert _outcome(fn) == "InvalidFormat"
        assert dec.calls == 0

    def test_zero_refuses_before_any_custodian_call(self):
        pk, dec, ident = _p01()
        env = v.seal(b"m", [pk], AD, anonymous=True)
        for fn in (lambda: v.open_envelope(env, ident, AD, max_anonymous_stanzas=0),
                   lambda: v.open_random_access(env, ident, AD, max_anonymous_stanzas=0),
                   lambda: v.rewrap(env, ident, [v.Identity.generate().public_key],
                                    max_anonymous_stanzas=0)):
            assert _outcome(fn) == "InvalidFormat"
        assert dec.calls == 0


class TestV1CrossRejectionEnvelope:
    """The frozen v1 records `v2_profile1_envelope_rejected` /
    `_decrypt_rejected` in conformance/vectors/invalid.json carry a pinned v2
    draft-00 envelope (TSEAL-00103). The v1 generator checks only its structure
    and that v1 rejects it; this v2 DRAFT test checks that it still opens under
    the current v2 reference. It may change (or be dropped) with the v2 draft
    before V2.12; the frozen v1 records never do."""

    def test_pinned_envelope_opens_under_v2_draft(self):
        import json
        from pathlib import Path

        path = Path(__file__).resolve().parent.parent / "conformance" / "vectors" / "invalid.json"
        recs = {r["name"]: r for r in json.loads(path.read_text())}
        dec = recs["v2_profile1_envelope_decrypt_rejected"]
        env = bytes.fromhex(dec["envelope_hex"])
        assert env == bytes.fromhex(recs["v2_profile1_envelope_rejected"]["envelope_hex"])
        ident = v.Identity.from_seed(v.PROFILE_MLKEM1024, bytes.fromhex(dec["private_key_seed_hex"]))
        msg, res = v.open_envelope(env, ident, b"")
        assert msg == b"OstrakonSeal v2 envelope: every v1 decoder must reject variant 0x06"
        assert res.profile == v.PROFILE_MLKEM1024 and res.nrecip == 1 and res.signer == "unsigned"

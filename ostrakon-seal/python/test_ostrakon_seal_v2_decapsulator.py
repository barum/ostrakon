# SPDX-License-Identifier: Apache-2.0

"""Decapsulator identities for the OstrakonSeal v2 draft (SPEC-v2.md 14,
TSEAL-00081, remediation V2.9).

A custodian (KMS, HSM) holds the private key; the module calls it once per
candidate stanza for the KEM step and runs the RFC 9180 key schedule and the
AEAD open locally. Every custodian failure is CustodyError, never
DecryptionError or BadKey; an invalid P-384 point never reaches a custodian.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import ostrakon_seal_v2 as v

AD = b"decapsulator test ad"
REPO = Path(__file__).resolve().parents[2]
UPSTREAM_DATA = REPO / "tools" / "upstream-vectors" / "data"


class Custodian:
    """A local stand-in for a KMS: counts calls, can be told to fail."""

    def __init__(self, fn):
        self.fn = fn
        self.calls = 0
        self.fail = None          # an exception to raise
        self.reply = None         # a reply to return instead

    def __call__(self, data: bytes):
        self.calls += 1
        if self.fail is not None:
            raise self.fail
        if self.reply is not None:
            return self.reply
        return self.fn(data)


def _p01():
    seed = os.urandom(64)
    local = v.Identity.from_seed(v.PROFILE_MLKEM1024, seed)
    dec = Custodian(mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed).decapsulate)
    return local, dec, v.Identity.from_decapsulator(local.public_key, dec)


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


def _outcome(env, identities, ad=AD, **kw):
    try:
        return "OK", v.open_envelope(env, identities, ad, **kw)
    except v.SealV2Error as e:
        return type(e).__name__, None


class TestProfile01:
    def test_opens_like_the_local_key(self):
        local, dec, ident = _p01()
        other = v.Identity.generate()
        env = v.seal(b"message " * 3000, [other.public_key, local.public_key], AD)
        assert ident.is_decapsulator and not local.is_decapsulator
        pt, res = v.open_envelope(env, [ident], AD)
        assert pt == v.open_envelope(env, [local], AD)[0] == b"message " * 3000
        assert res.recipient_kid == v.key_id(local.public_key)
        assert dec.calls == 1          # tagged: one call for the one matching stanza

    def test_signed_and_padded(self):
        local, dec, ident = _p01()
        signer = v.SignerKey.generate()
        env = v.seal(b"m", [local.public_key], AD, signer=signer, pad=True)
        pt, res = v.open_envelope(env, ident, AD, trusted_signers=[signer.public_key])
        assert pt == b"m" and res.signer == "verified"

    def test_anonymous_calls_once_per_stanza_until_open(self):
        local, dec, ident = _p01()
        others = [v.Identity.generate().public_key for _ in range(3)]
        env = v.seal(b"m", others + [local.public_key], AD, anonymous=True)
        assert v.open_envelope(env, [ident], AD)[0] == b"m"
        # Stanzas are shuffled; the opener stops at the one that opens.
        assert 1 <= dec.calls <= 4

    def test_rewrap_through_custodian(self):
        local, dec, ident = _p01()
        archive = v.Identity.generate()
        env = v.seal(b"m", [local.public_key], AD)
        out = v.rewrap(env, ident, [archive.public_key])
        assert v.open_envelope(out, archive, AD)[0] == b"m"

    def test_no_seed(self):
        _, _, ident = _p01()
        with pytest.raises(v.BadKey):
            ident.seed()

    @pytest.mark.parametrize("failure", [
        ("raise", RuntimeError("kms down")),
        ("raise", v.CustodyError("no post-quantum TLS group")),
        ("reply", b"\x00" * 31),
        ("reply", b"\x00" * 33),
        ("reply", None),            # set below to a non-bytes object
        ("reply", "x" * 32),
    ], ids=["exception", "custody-error", "short", "long", "none", "str"])
    def test_custody_failures(self, failure):
        local, dec, ident = _p01()
        env = v.seal(b"m", [local.public_key], AD)
        kind, value = failure
        if kind == "raise":
            dec.fail = value
        else:
            dec.reply = value if value is not None else 12345
        with pytest.raises(v.CustodyError) as ei:
            v.open_envelope(env, [ident], AD)
        assert not isinstance(ei.value, (v.DecryptionError, v.BadKey))
        with pytest.raises(v.CustodyError):
            v.rewrap(env, ident, [v.Identity.generate().public_key])

    def test_custody_error_stops_before_later_identities(self):
        # Precedence (section 15): a custodian failure is reported, not
        # skipped in favour of a later candidate.
        local, dec, ident = _p01()
        env = v.seal(b"m", [local.public_key], AD)
        dec.fail = OSError("timeout")
        with pytest.raises(v.CustodyError):
            v.open_envelope(env, [ident, local], AD)

    def test_authentication_failures_stay_decryption_errors(self):
        local, dec, ident = _p01()
        env = v.seal(b"m", [local.public_key], AD, anonymous=True)
        # A tampered HPKE ciphertext: ML-KEM implicit rejection yields a
        # wrong secret, so the stanza does not open -> DecryptionError.
        off = v.FIXED_LEN + v.TAG_LEN + 1568 + 3
        bad = env[:off] + bytes([env[off] ^ 1]) + env[off + 1:]
        assert _outcome(bad, [ident]) == ("DecryptionError", None)
        bad_enc = env[:off - 5] + bytes([env[off - 5] ^ 1]) + env[off - 4:]
        assert _outcome(bad_enc, [ident]) == ("DecryptionError", None)
        assert _outcome(env, [ident], ad=b"other")[0] == "DecryptionError"
        # Wrong custodian (another key's Decaps): an ordinary failed candidate.
        _, dec2, _ = _p01()
        wrong = v.Identity.from_decapsulator(local.public_key, dec2)
        assert _outcome(env, [wrong])[0] == "DecryptionError"

    def test_no_matching_recipient_makes_no_call(self):
        local, dec, ident = _p01()
        env = v.seal(b"m", [v.Identity.generate().public_key], AD)
        assert _outcome(env, [ident])[0] == "NoMatchingRecipient"
        assert dec.calls == 0

    def test_construction(self):
        local, dec, _ = _p01()
        with pytest.raises(TypeError):
            v.Identity.from_decapsulator(local.public_key.to_bytes(), dec)
        with pytest.raises(v.BadKey):
            v.Identity.from_decapsulator(local.public_key, b"not callable")
        with pytest.raises(v.BadKey):
            v.Identity.from_decapsulator(local.public_key, dec, dec)


class TestProfile02:
    def test_opens(self):
        pk, dec, exch, ident = _p02()
        env = v.seal(b"hybrid " * 100, [v.Identity.generate(2).public_key, pk], AD,
                     v.PROFILE_MLKEM1024_P384)
        assert v.open_envelope(env, [ident], AD)[0] == b"hybrid " * 100
        assert dec.calls == 1 and exch.calls == 1

    def test_needs_exchange(self):
        pk, dec, _, _ = _p02()
        with pytest.raises(v.BadKey):
            v.Identity.from_decapsulator(pk, dec)

    @pytest.mark.parametrize("which", ["decapsulate", "exchange"])
    def test_custody_failures(self, which):
        pk, dec, exch, ident = _p02()
        env = v.seal(b"m", [pk], AD, v.PROFILE_MLKEM1024_P384)
        (dec if which == "decapsulate" else exch).reply = b"\x00" * 7
        assert _outcome(env, [ident])[0] == "CustodyError"

    @pytest.mark.parametrize("anonymous", [False, True])
    def test_invalid_point_never_reaches_custodian(self, anonymous):
        # Issue I2: an invalid P-384 point is a failed candidate decided from
        # public bytes; neither custodian is called, so never CustodyError.
        pk, dec, exch, ident = _p02()
        env = v.seal(b"m", [pk], AD, v.PROFILE_MLKEM1024_P384, anonymous=anonymous)
        enc_off = v.FIXED_LEN + v.TAG_LEN
        pt_off = enc_off + v.MLKEM1024_CT_LEN
        point = env[pt_off: pt_off + v.P384_POINT_LEN]
        bad = env[:pt_off] + point[:60] + bytes([point[60] ^ 1]) + point[61:] + env[pt_off + v.P384_POINT_LEN:]
        if not anonymous:
            enc = bad[enc_off: enc_off + 1665]
            bad = bad[:v.FIXED_LEN] + v._stanza_tag(pk.to_bytes(), enc) + bad[enc_off:]
        dec.fail = exch.fail = RuntimeError("must not be called")
        assert _outcome(bad, [ident])[0] == "DecryptionError"
        assert dec.calls == 0 and exch.calls == 0


def _rows(name):
    unh = lambda s: b"" if s == "-" else bytes.fromhex(s)  # noqa: E731
    out = []
    for ln in (UPSTREAM_DATA / name).read_text(encoding="ascii").splitlines():
        if ln and not ln.startswith("#"):
            f = ln.split()
            out.append([int(f[0]), f[1], [] if f[2] == "-" else f[2].split(",")] + [unh(x) for x in f[3:]])
    return out


HPKE_DECRYPT = [r for r in _rows("wycheproof-hpke-mlkem1024-decrypt.txt") if r[5] == b""]


@pytest.mark.parametrize("rec", HPKE_DECRYPT, ids=lambda r: f"tc{r[0]}")
def test_key_schedule_wycheproof(rec):
    """The module's own RFC 9180 schedule (used only for decapsulator
    identities) against the Wycheproof hpke_mlkem1024 records with aad = "",
    the only aad v2 uses."""
    tc, result, flags, seed, info, aad, enc, ct, pt = rec
    if len(enc) != 1568:
        assert result not in ("valid", "acceptable")
        return
    ss = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed).decapsulate(enc)
    got = v._hpke_open_with_secret(v.PROFILE_MLKEM1024, ss, info, ct)
    if result in ("valid", "acceptable"):
        assert got == pt
    else:
        assert got is None

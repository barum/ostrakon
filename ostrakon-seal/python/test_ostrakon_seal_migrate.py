# SPDX-License-Identifier: Apache-2.0

"""Tests for ostrakon_seal_migrate (TSEAL-00074, remediation V2.10): v1 -> v2 draft re-seal.

Run: python3 -m pytest test_ostrakon_seal_migrate.py -v
"""
from __future__ import annotations

import io

import pytest

import ostrakon_seal as v1
import ostrakon_seal_v2 as v2
import ostrakon_seal_migrate as m

AD = b"record-0001"
MSG = b"migrate me " * 3000          # > one 16 KiB chunk
V1_HYBRID = 0x06
V2_HYBRID = 0x02


@pytest.fixture(scope="module")
def v1_keys():
    return {s: v1.generate_keypair(s) for s in (0x01, 0x02, V1_HYBRID)}


@pytest.fixture(scope="module")
def ids():
    return {"A": v2.Identity.generate(), "B": v2.Identity.generate(),
            "H": v2.Identity.generate(V2_HYBRID)}


def _v1_env(v1_keys, suite, msg=MSG, ad=AD):
    _, pub = v1_keys[suite]
    return v1.encrypt(msg, pub, suite=suite, associated_data=ad)


class TestProfileMapping:
    def test_mapping(self):
        assert m.v2_profile_for_v1_suite(0x01) == v2.PROFILE_MLKEM1024
        assert m.v2_profile_for_v1_suite(0x02) == v2.PROFILE_MLKEM1024
        assert m.v2_profile_for_v1_suite(V1_HYBRID) == V2_HYBRID

    @pytest.mark.parametrize("suite", [0x00, 0x03, 0x04, 0x05, 0x07, 0xFF])
    def test_unknown_suite(self, suite):
        with pytest.raises(v1.UnknownSuite):
            m.v2_profile_for_v1_suite(suite)


class TestReseal:
    @pytest.mark.parametrize("suite", [0x01, 0x02])
    def test_pure_suites_to_profile_01(self, v1_keys, ids, suite):
        priv, _ = v1_keys[suite]
        env2 = m.reseal_v1_to_v2(_v1_env(v1_keys, suite), priv, [ids["A"].public_key],
                                 expected_ad=AD, verify_with=[ids["A"]])
        assert v2.inspect(env2).profile == v2.PROFILE_MLKEM1024
        assert env2[6] == v2.VARIANT
        msg, _ = v2.open_envelope(env2, ids["A"], AD)
        assert msg == MSG

    def test_hybrid_suite_to_profile_02(self, v1_keys, ids):
        priv, _ = v1_keys[V1_HYBRID]
        env2 = m.reseal_v1_to_v2(_v1_env(v1_keys, V1_HYBRID), priv, [ids["H"].public_key],
                                 expected_ad=AD, verify_with=[ids["H"]])
        assert v2.inspect(env2).profile == V2_HYBRID
        assert v2.open_envelope(env2, ids["H"], AD)[0] == MSG

    def test_hybrid_default_refuses_profile_01_recipient(self, v1_keys, ids):
        priv, _ = v1_keys[V1_HYBRID]
        with pytest.raises(v2.BadKey):
            m.reseal_v1_to_v2(_v1_env(v1_keys, V1_HYBRID), priv, [ids["A"].public_key],
                              expected_ad=AD)

    def test_explicit_profile(self, v1_keys, ids):
        priv, _ = v1_keys[0x01]
        env2 = m.reseal_v1_to_v2(_v1_env(v1_keys, 0x01), priv, [ids["H"].public_key],
                                 expected_ad=AD, profile=V2_HYBRID)
        assert v2.open_envelope(env2, ids["H"], AD)[0] == MSG

    def test_multi_recipient_new_ad_and_timestamp(self, v1_keys, ids):
        priv, _ = v1_keys[0x01]
        env1 = _v1_env(v1_keys, 0x01)
        ts = v1.peek_header(env1).timestamp_ms
        env2 = m.reseal_v1_to_v2(env1, priv, [ids["A"].public_key, ids["B"].public_key],
                                 expected_ad=AD, ad=b"new-ad", ts_ms=ts)
        info = v2.inspect(env2)
        assert info.nrecip == 2 and info.ts_ms == ts and info.ad == b"new-ad"
        for who in ("A", "B"):
            assert v2.open_envelope(env2, ids[who], b"new-ad")[0] == MSG
        with pytest.raises(v2.DecryptionError):
            v2.open_envelope(env2, ids["A"], AD)

    def test_empty_plaintext_and_padding(self, v1_keys, ids):
        priv, _ = v1_keys[0x02]
        env2 = m.reseal_v1_to_v2(_v1_env(v1_keys, 0x02, msg=b""), priv, [ids["A"].public_key],
                                 expected_ad=AD, pad=True, anonymous=True, verify_with=[ids["A"]])
        info = v2.inspect(env2)
        assert info.padded and info.anonymous
        assert v2.open_envelope(env2, ids["A"], AD)[0] == b""

    def test_signed(self, v1_keys, ids):
        priv, _ = v1_keys[0x01]
        signer = v2.SignerKey.generate()
        env2 = m.reseal_v1_to_v2(_v1_env(v1_keys, 0x01), priv, [ids["A"].public_key],
                                 expected_ad=AD, signer=signer, verify_with=[ids["A"]])
        msg, res = v2.open_envelope(env2, ids["A"], AD, trusted_signers=[signer.public_key],
                                    require_signer=True)
        assert msg == MSG and res.signer_kid == v2.key_id(signer)

    def test_stream_variant(self, v1_keys, ids):
        priv, _ = v1_keys[0x01]
        out = io.BytesIO()
        m.reseal_v1_to_v2_stream(_v1_env(v1_keys, 0x01), out, priv, [ids["A"].public_key],
                                 expected_ad=AD)
        assert v2.open_envelope(out.getvalue(), ids["A"], AD)[0] == MSG

    def test_decapsulator(self, v1_keys, ids):
        priv, _ = v1_keys[0x01]
        decaps = priv._mlkem.decapsulate   # a custodian stand-in
        env2 = m.reseal_v1_to_v2(_v1_env(v1_keys, 0x01), decaps, [ids["A"].public_key],
                                 expected_ad=AD, v1_suite=0x01, verify_with=[ids["A"]])
        assert v2.open_envelope(env2, ids["A"], AD)[0] == MSG

    def test_decapsulator_needs_suite(self, v1_keys, ids):
        priv, _ = v1_keys[0x01]
        with pytest.raises(TypeError):
            m.reseal_v1_to_v2(_v1_env(v1_keys, 0x01), priv._mlkem.decapsulate,
                              [ids["A"].public_key], expected_ad=AD)

    def test_bad_priv_type(self, v1_keys, ids):
        with pytest.raises(TypeError):
            m.reseal_v1_to_v2(_v1_env(v1_keys, 0x01), b"\x00" * 64, [ids["A"].public_key],
                              expected_ad=AD)


class TestNothingWrittenOnV1Failure:
    """A v1 envelope that does not authenticate never yields a v2 envelope."""

    def _attempt(self, env1, priv, ids, expected_ad=AD):
        out = io.BytesIO()
        try:
            m.reseal_v1_to_v2_stream(env1, out, priv, [ids["A"].public_key],
                                     expected_ad=expected_ad)
        finally:
            assert out.getvalue() == b""

    def test_wrong_ad(self, v1_keys, ids):
        priv, _ = v1_keys[0x01]
        with pytest.raises(v1.DecryptionError):
            self._attempt(_v1_env(v1_keys, 0x01), priv, ids, expected_ad=b"other")

    @pytest.mark.parametrize("offset", [0, 9, 20, 16 + 1568 + 5, -1])
    def test_tampered(self, v1_keys, ids, offset):
        priv, _ = v1_keys[0x01]
        env1 = bytearray(_v1_env(v1_keys, 0x01))
        env1[offset] ^= 0x01
        with pytest.raises(v1.DecryptionError):
            self._attempt(bytes(env1), priv, ids)

    def test_wrong_key(self, v1_keys, ids):
        other, _ = v1.generate_keypair(0x01)
        with pytest.raises(v1.DecryptionError):
            self._attempt(_v1_env(v1_keys, 0x01), other, ids)

    def test_suite_key_mismatch(self, v1_keys, ids):
        priv, _ = v1_keys[0x02]
        with pytest.raises(v1.BadKey):
            self._attempt(_v1_env(v1_keys, 0x01), priv, ids)

    def test_v2_envelope_is_not_v1(self, v1_keys, ids):
        priv, _ = v1_keys[0x01]
        env2 = v2.seal(MSG, [ids["A"].public_key], AD)
        with pytest.raises(v1.UnknownVariant):
            self._attempt(env2, priv, ids)

    def test_truncated(self, v1_keys, ids):
        priv, _ = v1_keys[0x01]
        with pytest.raises(v1.InvalidLength):
            self._attempt(_v1_env(v1_keys, 0x01)[:10], priv, ids)


class TestVerifyWith:
    def test_wrong_identity_fails(self, v1_keys, ids):
        priv, _ = v1_keys[0x01]
        with pytest.raises(v2.NoMatchingRecipient):
            m.reseal_v1_to_v2(_v1_env(v1_keys, 0x01), priv, [ids["A"].public_key],
                              expected_ad=AD, verify_with=[ids["B"]])

    def test_mismatch_detected(self, v1_keys, ids, monkeypatch):
        priv, _ = v1_keys[0x01]
        real = v2.open_envelope
        monkeypatch.setattr(v2, "open_envelope",
                            lambda *a, **k: (b"something else", real(*a, **k)[1]))
        with pytest.raises(m.ResealVerificationError):
            m.reseal_v1_to_v2(_v1_env(v1_keys, 0x01), priv, [ids["A"].public_key],
                              expected_ad=AD, verify_with=[ids["A"]])

# SPDX-License-Identifier: Apache-2.0

"""
test_ostrakon_seal.py — Test suite for the Python reference.

These tests exercise every invariant called out in ostrakon-seal/CLAUDE.md and
the whitepaper. They are the surface that must keep passing in every
language port; a new test added here MUST be mirrored to Go, Rust, and
the Python KAT vectors (../conformance/vectors/).

Run:
    cd ostrakon-seal/python && python3 -m pytest test_ostrakon_seal.py -v
"""
from __future__ import annotations

import json
import os
import struct

import pytest

import ostrakon_seal
from ostrakon_seal import (
    AEAD_NONCE_BYTES,
    AEAD_TAG_BYTES,
    COMMIT_BYTES,
    DecryptionError,
    HEADER_BYTES,
    InvalidLength,
    MLKEM1024_CT_BYTES,
    BadKey,
    MLKEM1024_PK_BYTES,
    MLKEM1024_SK_BYTES,
    MLKEM1024_SS_BYTES,
    OstrakonSealError,
    SUITE_MLKEM1024_AESGCM,
    SUITE_MLKEM1024_CHACHA,
    UnknownSuite,
    UnknownVariant,
    VARIANT_SEAL,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def keypair():
    priv, pub = ostrakon_seal.generate_keypair()
    yield priv, pub


@pytest.fixture
def small_plaintext():
    return b"hello world"


@pytest.fixture
def ostrakon_id_like_ad():
    """41 bytes simulating an OstrakonID — the canonical AD pattern."""
    return os.urandom(41)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------


class TestConstants:
    def test_variant_byte(self):
        assert VARIANT_SEAL == 0x04

    def test_suite_bytes(self):
        assert SUITE_MLKEM1024_AESGCM == 0x01
        assert SUITE_MLKEM1024_CHACHA == 0x02

    def test_header_size(self):
        assert HEADER_BYTES == 16

    def test_mlkem_sizes(self):
        # FIPS 203 Table 2 / §7
        assert MLKEM1024_PK_BYTES == 1568
        assert MLKEM1024_SK_BYTES == 3168
        assert MLKEM1024_CT_BYTES == 1568
        assert MLKEM1024_SS_BYTES == 32

    def test_aead_field_sizes(self):
        assert AEAD_NONCE_BYTES == 12
        assert AEAD_TAG_BYTES == 16
        assert COMMIT_BYTES == 32


# ---------------------------------------------------------------------------
# Round-trip per suite
# ---------------------------------------------------------------------------


class TestRoundTrip:
    @pytest.mark.parametrize("suite", [SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA])
    def test_empty_plaintext(self, suite):
        priv, pub = ostrakon_seal.generate_keypair(suite=suite)
        env = ostrakon_seal.encrypt(b"", pub, suite=suite)
        assert ostrakon_seal.decrypt(env, priv, expected_ad=b"") == b""

    @pytest.mark.parametrize("suite", [SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA])
    def test_small(self, suite, small_plaintext):
        priv, pub = ostrakon_seal.generate_keypair(suite=suite)
        env = ostrakon_seal.encrypt(small_plaintext, pub, suite=suite)
        assert ostrakon_seal.decrypt(env, priv, expected_ad=b"") == small_plaintext

    @pytest.mark.parametrize("suite", [SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA])
    def test_1kb(self, suite):
        priv, pub = ostrakon_seal.generate_keypair(suite=suite)
        pt = os.urandom(1024)
        env = ostrakon_seal.encrypt(pt, pub, suite=suite)
        assert ostrakon_seal.decrypt(env, priv, expected_ad=b"") == pt

    @pytest.mark.parametrize("suite", [SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA])
    def test_64kb(self, suite):
        priv, pub = ostrakon_seal.generate_keypair(suite=suite)
        pt = os.urandom(64 * 1024)
        env = ostrakon_seal.encrypt(pt, pub, suite=suite)
        assert ostrakon_seal.decrypt(env, priv, expected_ad=b"") == pt


# ---------------------------------------------------------------------------
# Envelope structure
# ---------------------------------------------------------------------------


class TestEnvelopeStructure:
    def test_header_layout(self, keypair, small_plaintext):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(small_plaintext, pub, associated_data=b"abc")
        h = ostrakon_seal.peek_header(env)
        assert h.variant == 0x04
        assert h.suite == 0x01
        assert h.kem_ct_len == 1568
        assert h.ad_len == 3
        assert h.timestamp_ms > 0

    def test_envelope_length_formula(self, keypair):
        """envelope = header(16) + KEM_CT + AD + nonce(12) + ct + tag(16) + commit(32)."""
        priv, pub = keypair
        pt = b"X" * 100
        ad = b"Y" * 50
        env = ostrakon_seal.encrypt(pt, pub, associated_data=ad)
        expected = 16 + 1568 + 50 + 12 + len(pt) + 16 + 32
        assert len(env) == expected

    def test_validate_accepts_well_formed(self, keypair, small_plaintext):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(small_plaintext, pub)
        assert ostrakon_seal.validate(env) is True

    def test_validate_rejects_truncated(self):
        assert ostrakon_seal.validate(b"") is False
        assert ostrakon_seal.validate(b"\x00" * 5) is False


# ---------------------------------------------------------------------------
# Variant byte cross-rejection (whitepaper §3, appendix B)
# ---------------------------------------------------------------------------


class TestVariantRejection:
    @pytest.mark.parametrize(
        "variant",
        [0x00, 0x01, 0x02, 0x03, 0x05, 0x10, 0x7F, 0x80, 0xFE, 0xFF],
    )
    def test_non_seal_variants_rejected(self, keypair, small_plaintext, variant):
        priv, pub = keypair
        env = bytearray(ostrakon_seal.encrypt(small_plaintext, pub))
        env[6] = variant
        with pytest.raises(UnknownVariant):
            ostrakon_seal.peek_header(bytes(env))
        with pytest.raises((UnknownVariant, DecryptionError)):
            ostrakon_seal.decrypt(bytes(env), priv, expected_ad=b"")


# ---------------------------------------------------------------------------
# Suite byte
# ---------------------------------------------------------------------------


class TestSuiteRejection:
    @pytest.mark.parametrize("suite", [0x00, 0x03, 0x04, 0x10, 0x7F, 0xFE, 0xFF])
    def test_unallocated_suites_rejected(self, keypair, small_plaintext, suite):
        priv, pub = keypair
        env = bytearray(ostrakon_seal.encrypt(small_plaintext, pub))
        env[7] = suite
        with pytest.raises(UnknownSuite):
            ostrakon_seal.peek_header(bytes(env))


# ---------------------------------------------------------------------------
# AD binding (whitepaper §8)
# ---------------------------------------------------------------------------


class TestADBinding:
    def test_matching_ad(self, keypair, small_plaintext, ostrakon_id_like_ad):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(
            small_plaintext, pub, associated_data=ostrakon_id_like_ad
        )
        assert (
            ostrakon_seal.decrypt(env, priv, expected_ad=ostrakon_id_like_ad) == small_plaintext
        )

    def test_wrong_ad(self, keypair, small_plaintext, ostrakon_id_like_ad):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(
            small_plaintext, pub, associated_data=ostrakon_id_like_ad
        )
        wrong = bytearray(ostrakon_id_like_ad)
        wrong[0] ^= 0x01  # one-bit flip
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt(env, priv, expected_ad=bytes(wrong))

    def test_empty_ad_decrypts_with_empty(self, keypair, small_plaintext):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(small_plaintext, pub, associated_data=b"")
        assert ostrakon_seal.decrypt(env, priv, expected_ad=b"") == small_plaintext

    def test_wrong_length_ad(self, keypair, small_plaintext, ostrakon_id_like_ad):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(
            small_plaintext, pub, associated_data=ostrakon_id_like_ad
        )
        # AD declared 41 bytes on the wire; caller offers 40 — must fail.
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt(env, priv, expected_ad=ostrakon_id_like_ad[:-1])


# ---------------------------------------------------------------------------
# Tamper detection (whitepaper §3, §6)
# ---------------------------------------------------------------------------


class TestTamper:
    def _make_env(self, keypair, small_plaintext):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(small_plaintext, pub, associated_data=b"id")
        return priv, env

    def test_flip_each_header_byte(self, keypair, small_plaintext):
        """Every header byte flip MUST cause a non-success result.

        Bytes 6 and 7 (variant/suite) raise UnknownVariant/UnknownSuite;
        other bytes raise DecryptionError. None of them succeed.
        """
        priv, env = self._make_env(keypair, small_plaintext)
        for byte_idx in range(HEADER_BYTES):
            tampered = bytearray(env)
            tampered[byte_idx] ^= 0x01
            with pytest.raises(
                (UnknownVariant, UnknownSuite, InvalidLength, DecryptionError)
            ):
                ostrakon_seal.decrypt(bytes(tampered), priv, expected_ad=b"id")

    def test_flip_kem_ct(self, keypair, small_plaintext):
        priv, env = self._make_env(keypair, small_plaintext)
        # Flip a byte in the middle of the KEM ciphertext.
        idx = HEADER_BYTES + 500
        tampered = bytearray(env)
        tampered[idx] ^= 0xFF
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt(bytes(tampered), priv, expected_ad=b"id")

    def test_flip_aead_ct(self, keypair, small_plaintext):
        priv, env = self._make_env(keypair, small_plaintext)
        # Flip the last byte of the AEAD ciphertext (just before tag+commit).
        idx = len(env) - AEAD_TAG_BYTES - COMMIT_BYTES - 1
        tampered = bytearray(env)
        tampered[idx] ^= 0x01
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt(bytes(tampered), priv, expected_ad=b"id")

    def test_flip_aead_tag(self, keypair, small_plaintext):
        priv, env = self._make_env(keypair, small_plaintext)
        idx = len(env) - COMMIT_BYTES - 1
        tampered = bytearray(env)
        tampered[idx] ^= 0x01
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt(bytes(tampered), priv, expected_ad=b"id")

    def test_flip_commit_tag(self, keypair, small_plaintext):
        priv, env = self._make_env(keypair, small_plaintext)
        # Flip the last byte of the commit tag.
        tampered = bytearray(env)
        tampered[-1] ^= 0x01
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt(bytes(tampered), priv, expected_ad=b"id")

    def test_flip_nonce(self, keypair, small_plaintext):
        """Flipping the on-wire nonce must fail: ostrakon_seal verifies that the
        wire nonce equals the deterministically-derived nonce."""
        priv, env = self._make_env(keypair, small_plaintext)
        # Nonce sits at offset 16 + 1568 + ad_len (= 2 here for AD "id").
        h = ostrakon_seal.peek_header(env)
        nonce_off = HEADER_BYTES + h.kem_ct_len + h.ad_len
        tampered = bytearray(env)
        tampered[nonce_off] ^= 0x01
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt(bytes(tampered), priv, expected_ad=b"id")


# ---------------------------------------------------------------------------
# Length limits
# ---------------------------------------------------------------------------


class TestLengthLimits:
    def test_envelope_too_short_for_header(self, keypair):
        priv, _ = keypair
        with pytest.raises(InvalidLength):
            ostrakon_seal.decrypt(b"\x00" * 4, priv, expected_ad=b"")

    def test_truncated_after_header(self, keypair, small_plaintext):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(small_plaintext, pub)
        with pytest.raises((InvalidLength, DecryptionError)):
            ostrakon_seal.decrypt(env[: HEADER_BYTES + 100], priv, expected_ad=b"")

    def test_oversized_ad_rejected_on_encrypt(self, keypair):
        priv, pub = keypair
        oversize = b"A" * (65_537)
        with pytest.raises(InvalidLength):
            ostrakon_seal.encrypt(b"x", pub, associated_data=oversize)


# ---------------------------------------------------------------------------
# Determinism (KAT precondition)
# ---------------------------------------------------------------------------


class TestDeterminism:
    def test_same_inputs_with_same_counter_and_ts_differ_only_in_KEM(
        self, keypair, small_plaintext
    ):
        """Two encryptions with the same plaintext/ad/key/suite/counter/ts
        differ at the KEM ciphertext + AEAD ciphertext (ML-KEM Encaps uses
        fresh randomness each call); but the header bytes 0..16 are
        deterministic given the fixed ts+counter."""
        priv, pub = keypair
        ostrakon_seal._set_now_ms_for_testing(1_700_000_000_000)
        try:
            e1 = ostrakon_seal.encrypt(small_plaintext, pub, sender_counter=42)
            e2 = ostrakon_seal.encrypt(small_plaintext, pub, sender_counter=42)
            assert e1[:HEADER_BYTES] == e2[:HEADER_BYTES]
            # KEM CT and AEAD CT diverge (ML-KEM encaps randomness).
            assert e1 != e2
        finally:
            ostrakon_seal._set_now_ms_for_testing(None)


# ---------------------------------------------------------------------------
# Sender timestamp/counter never stall (TESS-00054)
# ---------------------------------------------------------------------------


class TestSenderClock:
    T = 1_800_000_000_000

    def test_backward_step_stays_on_last_ts(self):
        ctx = ostrakon_seal.SenderContext()
        ostrakon_seal._set_now_ms_for_testing(self.T)
        try:
            assert ctx._next_ts_ctr() == (self.T, 0)
            ostrakon_seal._set_now_ms_for_testing(self.T - 500)
            assert ctx._next_ts_ctr() == (self.T, 1)
            assert ctx.lead_ms() == 500
        finally:
            ostrakon_seal._set_now_ms_for_testing(None)

    def test_exhaustion_borrows_next_ms_without_waiting(self):
        ctx = ostrakon_seal.SenderContext()
        ostrakon_seal._set_now_ms_for_testing(self.T)
        try:
            prev = ctx._next_ts_ctr()
            for _ in range(0x10000):  # frozen clock: exactly one exhaustion
                cur = ctx._next_ts_ctr()
                assert cur > prev
                prev = cur
            assert prev == (self.T + 1, 0)
        finally:
            ostrakon_seal._set_now_ms_for_testing(None)

    @pytest.mark.parametrize("bad", [-1, -86_400_000, 1 << 48])
    def test_out_of_range_clock_raises_and_keeps_state(self, bad):
        ctx = ostrakon_seal.SenderContext()
        ostrakon_seal._set_now_ms_for_testing(self.T)
        try:
            ctx._next_ts_ctr()
            ostrakon_seal._set_now_ms_for_testing(bad)
            with pytest.raises(ostrakon_seal.ClockRangeError):
                ctx._next_ts_ctr()
            ostrakon_seal._set_now_ms_for_testing(self.T)
            assert ctx._next_ts_ctr() == (self.T, 1)
        finally:
            ostrakon_seal._set_now_ms_for_testing(None)

    def test_exhaustion_at_max_timestamp_raises(self):
        top = ostrakon_seal.MAX_TIMESTAMP_MS
        ctx = ostrakon_seal.SenderContext()
        ostrakon_seal._set_now_ms_for_testing(top)
        try:
            assert ctx._next_ts_ctr() == (top, 0)
            ctx._counter = 0xFFFF
            with pytest.raises(ostrakon_seal.ClockRangeError):
                ctx._next_ts_ctr()
            assert (ctx._last_ts, ctx._counter) == (top, 0xFFFF)
        finally:
            ostrakon_seal._set_now_ms_for_testing(None)

    def test_encrypt_surfaces_clock_range_error(self, keypair, small_plaintext):
        priv, pub = keypair
        ctx = ostrakon_seal.SenderContext()
        ostrakon_seal._set_now_ms_for_testing(-1)
        try:
            with pytest.raises(ostrakon_seal.ClockRangeError):
                ctx.encrypt(small_plaintext, pub)
        finally:
            ostrakon_seal._set_now_ms_for_testing(None)


# ---------------------------------------------------------------------------
# Header parsing and validate_min_timestamp
# ---------------------------------------------------------------------------


class TestPeekAndValidate:
    def test_peek_header_round_trip(self, keypair, small_plaintext):
        priv, pub = keypair
        ostrakon_seal._set_now_ms_for_testing(1_700_000_123_456)
        try:
            env = ostrakon_seal.encrypt(small_plaintext, pub, sender_counter=7)
            h = ostrakon_seal.peek_header(env)
            assert h.timestamp_ms == 1_700_000_123_456
            assert h.counter == 7
            assert h.variant == 0x04
            assert h.suite == 0x01
        finally:
            ostrakon_seal._set_now_ms_for_testing(None)

    def test_validate_min_timestamp(self, keypair, small_plaintext):
        priv, pub = keypair
        ostrakon_seal._set_now_ms_for_testing(1_800_000_000_000)
        try:
            env = ostrakon_seal.encrypt(small_plaintext, pub)
            assert ostrakon_seal.validate_min_timestamp(env, 1_700_000_000_000)
            assert not ostrakon_seal.validate_min_timestamp(env, 1_900_000_000_000)
        finally:
            ostrakon_seal._set_now_ms_for_testing(None)


# ---------------------------------------------------------------------------
# Structural AD peek (TSEAL-00047 / TP-081) — unauthenticated until decrypt
# ---------------------------------------------------------------------------


class TestPeekAD:
    def test_peek_ad_roundtrip(self, keypair, small_plaintext, ostrakon_id_like_ad):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(
            small_plaintext, pub, associated_data=ostrakon_id_like_ad
        )
        assert ostrakon_seal.peek_ad(env) == ostrakon_id_like_ad

    def test_peek_ad_empty_ad(self, keypair, small_plaintext):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(small_plaintext, pub)
        assert ostrakon_seal.peek_ad(env) == b""

    def test_peek_ad_truncated(self, keypair, small_plaintext, ostrakon_id_like_ad):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(
            small_plaintext, pub, associated_data=ostrakon_id_like_ad
        )
        h = ostrakon_seal.peek_header(env)
        # Cut one byte into the declared AD region.
        trunc = HEADER_BYTES + h.kem_ct_len + h.ad_len - 1
        with pytest.raises(InvalidLength):
            ostrakon_seal.peek_ad(env[:trunc])
        # Shorter than a header.
        with pytest.raises(InvalidLength):
            ostrakon_seal.peek_ad(env[: HEADER_BYTES - 1])

    def test_peek_ad_unknown_variant_and_suite(
        self, keypair, small_plaintext, ostrakon_id_like_ad
    ):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(
            small_plaintext, pub, associated_data=ostrakon_id_like_ad
        )
        bad = bytearray(env)
        bad[6] = 0x03
        with pytest.raises(UnknownVariant):
            ostrakon_seal.peek_ad(bytes(bad))
        bad = bytearray(env)
        bad[7] = 0x07
        with pytest.raises(UnknownSuite):
            ostrakon_seal.peek_ad(bytes(bad))

    def test_peek_ad_kat_ad_binding(self):
        """peek_ad returns the on-wire OstrakonID-as-AD bytes from the shared
        KAT envelopes without any key material. Negative records carry a
        deliberately wrong expected_ad, so AD equality is asserted only for
        positive records; structural success is asserted for all."""
        path = os.path.join(
            os.path.dirname(__file__), "..", "conformance", "vectors",
            "ad_binding.json",
        )
        with open(path) as f:
            recs = json.load(f)
        assert recs, "no ad_binding records"
        for r in recs:
            env = bytes.fromhex(r["envelope_hex"])
            got = ostrakon_seal.peek_ad(env)
            if r["op"] == "decrypt":
                assert got == bytes.fromhex(r["expected_ad_hex"]), r["name"]
            if got:
                h = ostrakon_seal.peek_header(env)
                trunc = HEADER_BYTES + h.kem_ct_len + h.ad_len - 1
                with pytest.raises(InvalidLength):
                    ostrakon_seal.peek_ad(env[:trunc])


# ---------------------------------------------------------------------------
# Sender context (parallels OstrakonID HLCGenerator)
# ---------------------------------------------------------------------------


class TestSenderContext:
    def test_monotonic_counter(self, keypair, small_plaintext):
        priv, pub = keypair
        ctx = ostrakon_seal.SenderContext()
        ostrakon_seal._set_now_ms_for_testing(1_700_000_000_000)
        try:
            envs = [
                ctx.encrypt(small_plaintext, pub, associated_data=b"x")
                for _ in range(5)
            ]
            counters = [ostrakon_seal.peek_header(e).counter for e in envs]
            # First envelope of a new ts has counter 0; subsequent within
            # the same frozen ts increment.
            assert counters == [0, 1, 2, 3, 4]
        finally:
            ostrakon_seal._set_now_ms_for_testing(None)

    def test_counter_wraps_to_next_ms(self, keypair, small_plaintext):
        priv, pub = keypair
        ctx = ostrakon_seal.SenderContext()
        ostrakon_seal._set_now_ms_for_testing(1_700_000_000_000)
        try:
            # Force the counter to 0xFFFF, then issue one more — should
            # wrap to counter 0 and ts+1.
            ctx._last_ts = 1_700_000_000_000
            ctx._counter = 0xFFFE
            e1 = ctx.encrypt(small_plaintext, pub)
            e2 = ctx.encrypt(small_plaintext, pub)
            h1 = ostrakon_seal.peek_header(e1)
            h2 = ostrakon_seal.peek_header(e2)
            assert h1.counter == 0xFFFF and h1.timestamp_ms == 1_700_000_000_000
            assert h2.counter == 0 and h2.timestamp_ms == 1_700_000_000_001
        finally:
            ostrakon_seal._set_now_ms_for_testing(None)


# ---------------------------------------------------------------------------
# Cross-suite interop (a keypair generated for AES-GCM also works under ChaCha)
# ---------------------------------------------------------------------------


class TestCrossSuiteInterop:
    def test_keypair_works_across_suites(self, small_plaintext):
        priv, pub = ostrakon_seal.generate_keypair(suite=SUITE_MLKEM1024_AESGCM)
        env_a = ostrakon_seal.encrypt(
            small_plaintext, pub, suite=SUITE_MLKEM1024_AESGCM
        )
        # Wrap the same raw private key for ChaCha decode.
        priv_c = ostrakon_seal.PrivateKey(priv.to_bytes(), suite=SUITE_MLKEM1024_CHACHA)
        pub_c = ostrakon_seal.PublicKey(pub.to_bytes(), suite=SUITE_MLKEM1024_CHACHA)
        env_c = ostrakon_seal.encrypt(
            small_plaintext, pub_c, suite=SUITE_MLKEM1024_CHACHA
        )
        assert ostrakon_seal.decrypt(env_a, priv, expected_ad=b"") == small_plaintext
        assert (
            ostrakon_seal.decrypt(env_c, priv_c, expected_ad=b"") == small_plaintext
        )


class TestSuiteKeyConsistency:
    """Whitepaper §2/§9 BadKey: a suite/key mismatch is a *structural* error,
    distinguishable from — and never collapsed into — DecryptionError.
    Go/Rust enforced this from v1.0; Python/C added it in PQCK-00035."""

    def test_encrypt_rejects_mismatched_pub_suite(self, small_plaintext):
        _, pub = ostrakon_seal.generate_keypair(suite=SUITE_MLKEM1024_AESGCM)
        # pub is tagged 0x01; requesting 0x02 must reject before any KEM work.
        with pytest.raises(BadKey):
            ostrakon_seal.encrypt(small_plaintext, pub, suite=SUITE_MLKEM1024_CHACHA)

    def test_decrypt_rejects_mismatched_priv_suite(self, small_plaintext):
        priv, pub = ostrakon_seal.generate_keypair(suite=SUITE_MLKEM1024_CHACHA)
        env = ostrakon_seal.encrypt(small_plaintext, pub, suite=SUITE_MLKEM1024_CHACHA)
        # Re-tag the same raw key as 0x01; the envelope header is 0x02.
        priv_mismatch = ostrakon_seal.PrivateKey(
            priv.to_bytes(), suite=SUITE_MLKEM1024_AESGCM
        )
        with pytest.raises(BadKey):
            ostrakon_seal.decrypt(env, priv_mismatch, expected_ad=b"")

    def test_badkey_is_distinguishable_not_auth_class(self):
        # Must NOT be a DecryptionError subclass (no distinguishing-oracle risk:
        # the check is on the public suite byte, not secret-correlated bytes).
        assert not issubclass(BadKey, ostrakon_seal.DecryptionError)
        assert issubclass(BadKey, OstrakonSealError)


# ---------------------------------------------------------------------------
# Key wrapper validation
# ---------------------------------------------------------------------------


class TestHybridSuite:
    """Hybrid (X25519 + ML-KEM-1024) suite 0x06 tests (PQCK-00021)."""

    SUITE = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM

    def test_keypair_sizes(self):
        priv, pub = ostrakon_seal.generate_keypair(suite=self.SUITE)
        # TSEAL-00055: the private key is held and exported as its 96-byte seed.
        assert len(priv.to_bytes()) == ostrakon_seal.HYBRID_SEED_BYTES == 96
        assert len(pub.to_bytes()) == ostrakon_seal.HYBRID_PK_BYTES == 1600

    def test_seed_form_roundtrip(self):
        seed = bytes(range(ostrakon_seal.HYBRID_SEED_BYTES))
        priv1, pub1 = ostrakon_seal.generate_keypair_from_seed(seed, suite=self.SUITE)
        priv2, pub2 = ostrakon_seal.generate_keypair_from_seed(seed, suite=self.SUITE)
        # Deterministic: same seed -> same keypair bytes.
        assert priv1.to_bytes() == priv2.to_bytes()
        assert pub1.to_bytes() == pub2.to_bytes()

    def test_encrypt_decrypt(self):
        priv, pub = ostrakon_seal.generate_keypair(suite=self.SUITE)
        pt = b"hybrid-suite payload"
        env = ostrakon_seal.encrypt(pt, pub, suite=self.SUITE)
        assert ostrakon_seal.decrypt(env, priv, expected_ad=b"") == pt

    def test_kem_ct_len_in_header(self):
        priv, pub = ostrakon_seal.generate_keypair(suite=self.SUITE)
        env = ostrakon_seal.encrypt(b"x", pub, suite=self.SUITE)
        h = ostrakon_seal.peek_header(env)
        assert h.suite == 0x06
        assert h.kem_ct_len == ostrakon_seal.HYBRID_CT_BYTES == 1600

    def test_ad_binding(self):
        priv, pub = ostrakon_seal.generate_keypair(suite=self.SUITE)
        ad = bytes(range(41))
        env = ostrakon_seal.encrypt(b"with ad", pub, suite=self.SUITE, associated_data=ad)
        assert ostrakon_seal.decrypt(env, priv, expected_ad=ad) == b"with ad"
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt(env, priv, expected_ad=ad[:-1])

    def test_tamper_x25519_ephemeral(self):
        """Flip a byte in the X25519 half of KEM_CT; decrypt MUST fail."""
        priv, pub = ostrakon_seal.generate_keypair(suite=self.SUITE)
        env = ostrakon_seal.encrypt(b"x", pub, suite=self.SUITE, associated_data=b"a")
        # X25519 ephemeral pk lives at offset HEADER + MLKEM1024_CT_BYTES.
        idx = ostrakon_seal.HEADER_BYTES + ostrakon_seal.MLKEM1024_CT_BYTES + 5
        tampered = bytearray(env)
        tampered[idx] ^= 0x01
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt(bytes(tampered), priv, expected_ad=b"a")

    def test_low_order_x25519_recipient_is_bad_key(self):
        """TESS-00053: a low-order X25519 half (Wycheproof x25519 tcId 32,
        the zero point) gives the all-zero shared secret; encrypt refuses it
        as BadKey instead of leaking the backend's ValueError."""
        # Since TSEAL-00092 the key is refused at import already.
        _, pub = ostrakon_seal.generate_keypair(suite=self.SUITE)
        with pytest.raises(BadKey):
            ostrakon_seal.PublicKey(
                pub.to_bytes()[: ostrakon_seal.MLKEM1024_PK_BYTES] + bytes(32), suite=self.SUITE
            )

    def test_flip_commit_tag(self):
        """TESS-00052 / T7.6: a hybrid envelope whose last commit-tag byte is
        flipped fails with exactly DecryptionError (commitment checked on the
        hybrid path; single error class)."""
        priv, pub = ostrakon_seal.generate_keypair(suite=self.SUITE)
        env = ostrakon_seal.encrypt(b"x", pub, suite=self.SUITE, associated_data=b"a")
        tampered = bytearray(env)
        tampered[-1] ^= 0x01
        with pytest.raises(DecryptionError) as exc:
            ostrakon_seal.decrypt(bytes(tampered), priv, expected_ad=b"a")
        assert type(exc.value) is DecryptionError


class TestKeyWrappers:
    def test_public_key_size(self):
        with pytest.raises(OstrakonSealError):
            ostrakon_seal.PublicKey(b"\x00" * 100)

    def test_public_key_wrong_length_is_bad_key(self):
        # TESS-00053 (Wycheproof mlkem_1024_encaps "too short/too long").
        with pytest.raises(BadKey):
            ostrakon_seal.PublicKey(b"\x00" * 1567)

    def test_private_key_size(self):
        with pytest.raises(OstrakonSealError):
            ostrakon_seal.PrivateKey(b"\x00" * 100)

    def test_unknown_suite_in_keypair(self):
        with pytest.raises(UnknownSuite):
            ostrakon_seal.generate_keypair(suite=0xFF)


# ---------------------------------------------------------------------------
# TSEAL-00055: ML-KEM-1024 from `cryptography`, seed-only private keys, no
# public derandomisation hook, no runtime kyber-py.
# ---------------------------------------------------------------------------

_VECTORS = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "conformance", "vectors"
)


class TestMlKemBackend:
    def test_private_key_is_seed(self):
        priv, pub = ostrakon_seal.generate_keypair()
        assert len(priv.to_bytes()) == ostrakon_seal.KEYPAIR_SEED_BYTES == 64
        priv2, pub2 = ostrakon_seal.generate_keypair_from_seed(priv.to_bytes())
        assert pub2.to_bytes() == pub.to_bytes()
        assert priv.public_key().to_bytes() == pub.to_bytes()

    @pytest.mark.parametrize("suite", [
        SUITE_MLKEM1024_AESGCM,
        ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
    ])
    def test_expanded_private_key_rejected_as_badkey(self, suite):
        n = (ostrakon_seal.HYBRID_SK_BYTES
             if suite == ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
             else MLKEM1024_SK_BYTES)
        with pytest.raises(BadKey, match="expanded"):
            ostrakon_seal.PrivateKey(b"\x00" * n, suite=suite)

    def test_wrong_length_seed_is_badkey(self):
        with pytest.raises(BadKey):
            ostrakon_seal.generate_keypair_from_seed(b"\x00" * 63)
        with pytest.raises(BadKey):
            ostrakon_seal.PrivateKey(
                b"\x00" * 64, suite=ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
            )

    def test_no_public_derandomisation_hook(self):
        # seed_seal-10: the process-global set_drbg_seed hook was reachable as
        # ostrakon_seal.MLKem1024.set_drbg_seed. Nothing public may expose an
        # ML-KEM object or a seeding entry point.
        assert not hasattr(ostrakon_seal, "MLKem1024")
        public = [n for n in dir(ostrakon_seal) if not n.startswith("_")]
        assert not [n for n in public if "drbg" in n.lower()]
        assert not [n for n in public if "kyber" in n.lower()]

    def test_invalid_public_key_is_badkey(self):
        # All-0xFF coefficients fail the FIPS 203 encapsulation-key check.
        # Refused at import since TSEAL-00092 (one stage across ports).
        with pytest.raises(BadKey):
            ostrakon_seal.PublicKey(b"\xff" * MLKEM1024_PK_BYTES)

    @pytest.mark.parametrize("x25519_pk", [bytes(32), (1).to_bytes(32, "little")])
    def test_hybrid_low_order_x25519_recipient_is_badkey(self, x25519_pk):
        # TSEAL-00063: a low-order X25519 half (all-zero shared secret) is a
        # bad recipient key, not an internal error and not a valid envelope.
        hyb = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
        _, pub = ostrakon_seal.generate_keypair(suite=hyb)
        with pytest.raises(BadKey):
            ostrakon_seal.PublicKey(
                pub.to_bytes()[:MLKEM1024_PK_BYTES] + x25519_pk, suite=hyb
            )

    def test_encrypt_draws_fresh_kem_randomness(self):
        # TSEAL-00063: no public way to fix the KEM randomness; two envelopes
        # of the same inputs never share a KEM ciphertext.
        for suite in (SUITE_MLKEM1024_AESGCM, ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM):
            _, pub = ostrakon_seal.generate_keypair(suite=suite)
            a = ostrakon_seal.encrypt(b"same", pub, suite=suite, sender_counter=0)
            b = ostrakon_seal.encrypt(b"same", pub, suite=suite, sender_counter=0)
            h = ostrakon_seal.HEADER_BYTES
            assert a[h:h + MLKEM1024_CT_BYTES] != b[h:h + MLKEM1024_CT_BYTES]
        public = [n for n in dir(ostrakon_seal) if not n.startswith("_")]
        assert not [n for n in public if "ephemeral" in n.lower() or "encaps" in n.lower()]

    def test_frozen_vectors_without_kyber_py(self):
        """Every keyed frozen seal record decrypts (or fails as recorded) in a
        fresh interpreter where importing kyber_py is impossible."""
        import subprocess
        import sys

        script = r'''
import json, os, sys
sys.modules["kyber_py"] = None
sys.modules["kyber_py.ml_kem"] = None
import ostrakon_seal
vec = sys.argv[1]
n = 0
for name in sorted(n for n in os.listdir(vec) if n.endswith(".json")):  # unit/ is a subdir
    for rec in json.load(open(os.path.join(vec, name))):
        if "private_key_seed_hex" not in rec or "envelope_hex" not in rec:
            continue  # key_interchange.json key-only records carry no envelope
        suite = rec.get("suite", ostrakon_seal.SUITE_MLKEM1024_AESGCM)
        priv, _ = ostrakon_seal.generate_keypair_from_seed(
            bytes.fromhex(rec["private_key_seed_hex"]), suite=suite)
        env = bytes.fromhex(rec["envelope_hex"])
        ad = bytes.fromhex(rec.get("expected_ad_hex", ""))
        if rec["op"] in ("decrypt", "key_id_route"):
            pt = ostrakon_seal.decrypt(env, priv, expected_ad=ad)
            assert pt == bytes.fromhex(rec["expected_plaintext_hex"]), rec["name"]
        else:
            try:
                ostrakon_seal.decrypt(env, priv, expected_ad=ad)
            except ostrakon_seal.OstrakonSealError:
                pass
            else:
                raise AssertionError("expected failure: " + rec["name"])
        n += 1
assert not any(m.startswith("kyber_py") and sys.modules[m] is not None
               for m in sys.modules)
print(n)
'''
        here = os.path.dirname(os.path.abspath(__file__))
        out = subprocess.run(
            [sys.executable, "-B", "-c", script, _VECTORS],
            cwd=here, capture_output=True, text=True, check=True,
            env={**os.environ, "PYTHONPATH": here},
        )
        # 9 decrypt + 6 ad_binding + 11 invalid + 1 kyberslash + 4 + 4 hybrid
        # + 1 seed-only envelope in key_interchange.json (TSEAL-00056)
        # + 1 routing-hint envelope in key_id.json (TSEAL-00058)
        # + 14 low-order X25519 ephemeral envelopes in upstream_import.json
        # (TESS-00053)
        # + 12 invalid.json + 11 hybrid_ad_binding.json tamper / tampered-seed
        # negatives (TSEAL-00067)
        # + 2 hybrid_ad_binding.json envelopes built over the all-zero X25519
        # secret (TSEAL-00087).
        # + 1 invalid.json double-fault record (TSEAL-00092).
        # + 1 invalid.json v2 envelope decrypted with a v1 key (TSEAL-00103).
        assert int(out.stdout.strip()) == 78


# ---------------------------------------------------------------------------
# Key identifier and routing recipe (TSEAL-00058, remediation T6.4).
# ---------------------------------------------------------------------------


class TestKeyId:
    def test_definition(self):
        import hashlib
        _, pub = ostrakon_seal.generate_keypair()
        kid = ostrakon_seal.key_id(pub)
        assert len(kid) == ostrakon_seal.KEY_ID_BYTES == 48
        want = hashlib.sha384(
            b"ostrakon key id v1" + bytes([pub.suite]) + pub.to_bytes()
        ).digest()
        assert kid == want

    def test_suite_is_bound(self):
        _, pub = ostrakon_seal.generate_keypair()
        other = ostrakon_seal.PublicKey(pub.to_bytes(), suite=SUITE_MLKEM1024_CHACHA)
        assert ostrakon_seal.key_id(pub) != ostrakon_seal.key_id(other)

    def test_hybrid_covers_x25519_half(self):
        suite = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM
        _, pub = ostrakon_seal.generate_keypair(suite)
        pk = bytearray(pub.to_bytes())
        pk[-1] ^= 0x01
        flipped = ostrakon_seal.PublicKey(bytes(pk), suite=suite)
        assert ostrakon_seal.key_id(pub) != ostrakon_seal.key_id(flipped)

    def test_not_a_public_key(self):
        with pytest.raises(BadKey):
            ostrakon_seal.key_id(b"\x00" * MLKEM1024_PK_BYTES)

    def test_routing_recipe(self, small_plaintext):
        keys = [ostrakon_seal.generate_keypair() for _ in range(3)]
        table = {
            ostrakon_seal.key_id(pub)[:ostrakon_seal.KEY_ID_HINT_BYTES]: priv
            for priv, pub in keys
        }
        assert len(table) == 3
        _, pub = keys[1]
        hint = ostrakon_seal.key_id(pub)[:ostrakon_seal.KEY_ID_HINT_BYTES]
        ad = hint + b"record-42"
        env = ostrakon_seal.encrypt(small_plaintext, pub, associated_data=ad)
        got = ostrakon_seal.peek_ad(env)
        priv = table[got[:ostrakon_seal.KEY_ID_HINT_BYTES]]
        assert priv is keys[1][0]
        assert ostrakon_seal.decrypt(env, priv, expected_ad=got) == small_plaintext

    def test_kat(self):
        with open(os.path.join(_VECTORS, "key_id.json")) as f:
            records = json.load(f)
        assert len(records) == 5
        for rec in records:
            if rec["op"] == "key_id_should_fail":
                with pytest.raises(ostrakon_seal.UnknownSuite):
                    ostrakon_seal.key_id(ostrakon_seal.PublicKey(
                        bytes.fromhex(rec["public_key_hex"]), suite=rec["suite"]))
                continue
            pub = ostrakon_seal.PublicKey(
                bytes.fromhex(rec["public_key_hex"]), suite=rec["suite"])
            assert ostrakon_seal.key_id(pub).hex() == rec["expected_key_id_hex"], rec["name"]


# ---------------------------------------------------------------------------
# TSEAL-00059: decapsulator interface (remediation T6.5).
# ---------------------------------------------------------------------------

from cryptography.hazmat.primitives.asymmetric.mlkem import (  # noqa: E402
    MLKEM1024PrivateKey as _ExternalMLKEM,
)

_ERROR_KIND = {
    "DECRYPT_FAILED": DecryptionError,
    "INVALID_LEN": InvalidLength,
    "UNKNOWN_VARIANT": UnknownVariant,
    "UNKNOWN_SUITE": UnknownSuite,
    "BAD_KEY": BadKey,
}


def _decaps_only(seed_hex: str):
    """A decapsulate-only shim: an ML-KEM-1024 key object outside
    ostrakon_seal, reachable only through `kem_ct -> shared_secret`."""
    key = _ExternalMLKEM.from_seed_bytes(bytes.fromhex(seed_hex)[:64])
    calls = []

    def decapsulate(kem_ct: bytes) -> bytes:
        calls.append(len(kem_ct))
        return key.decapsulate(kem_ct)

    return decapsulate, calls


def _never_called(kem_ct: bytes) -> bytes:
    raise AssertionError("decapsulator reached on a keyless record")


def _frozen_decrypt_records():
    for name in sorted(n for n in os.listdir(_VECTORS) if n.endswith(".json")):
        with open(os.path.join(_VECTORS, name)) as f:
            records = json.load(f)
        for rec in records:
            if rec["op"] in ("decrypt", "decrypt_should_fail"):
                yield name, rec


class TestDecapsulator:
    def test_every_frozen_decrypt_vector_through_decapsulator(self):
        """CI shim: every frozen decrypt / decrypt_should_fail record runs
        through decrypt_with_decapsulator with a decapsulate-only key and
        gets the recorded outcome; hybrid 0x06 records are refused as
        BadKey (the interface covers suites 0x01/0x02 only)."""
        n = 0
        for fname, rec in _frozen_decrypt_records():
            suite = rec.get("suite", SUITE_MLKEM1024_AESGCM)
            env = bytes.fromhex(rec["envelope_hex"])
            ad = bytes.fromhex(rec.get("expected_ad_hex", ""))
            if "private_key_seed_hex" in rec:
                decaps, calls = _decaps_only(rec["private_key_seed_hex"])
            else:
                decaps, calls = _never_called, []
            label = f"{fname}:{rec['name']}"
            if suite == ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM:
                with pytest.raises(BadKey):
                    ostrakon_seal.decrypt_with_decapsulator(
                        env, decaps, suite, expected_ad=ad)
                assert calls == [], label
            elif rec["op"] == "decrypt":
                pt = ostrakon_seal.decrypt_with_decapsulator(
                    env, decaps, suite, expected_ad=ad)
                assert pt == bytes.fromhex(rec["expected_plaintext_hex"]), label
                assert calls == [MLKEM1024_CT_BYTES], label
            else:
                kind = _ERROR_KIND[rec.get("error_kind", "DECRYPT_FAILED")]
                with pytest.raises(OstrakonSealError) as ei:
                    ostrakon_seal.decrypt_with_decapsulator(
                        env, decaps, suite, expected_ad=ad)
                assert type(ei.value) is kind, label
                if kind is not DecryptionError:
                    # Structural rejects never reach the custodian.
                    assert calls == [], label
            n += 1
        # Every decrypt-class record in the frozen seal vectors.
        assert n >= 39  # frozen decrypt-class records at TSEAL-00059 (append-only)

    @pytest.mark.parametrize("suite", [SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA])
    def test_roundtrip(self, suite, ostrakon_id_like_ad):
        priv, pub = ostrakon_seal.generate_keypair(suite=suite)
        env = ostrakon_seal.encrypt(
            b"custody", pub, suite=suite, associated_data=ostrakon_id_like_ad)
        decaps, _ = _decaps_only(priv.to_bytes().hex())
        assert ostrakon_seal.decrypt_with_decapsulator(
            env, decaps, suite, expected_ad=ostrakon_id_like_ad) == b"custody"
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt_with_decapsulator(
                env, decaps, suite, expected_ad=b"other")

    def test_custody_failure_is_its_own_class(self, keypair):
        _, pub = keypair
        env = ostrakon_seal.encrypt(b"x", pub)

        def down(kem_ct):
            raise ConnectionError("kms unreachable")

        with pytest.raises(ostrakon_seal.CustodyError) as ei:
            ostrakon_seal.decrypt_with_decapsulator(
                env, down, SUITE_MLKEM1024_AESGCM, expected_ad=b"")
        assert isinstance(ei.value.__cause__, ConnectionError)
        assert not isinstance(ei.value, (DecryptionError, BadKey))
        assert issubclass(ostrakon_seal.CustodyError, OstrakonSealError)

    @pytest.mark.parametrize("bad", [b"", b"\x00" * 31, b"\x00" * 33, None, "x" * 32])
    def test_wrong_shared_secret_shape_is_custody_error(self, keypair, bad):
        _, pub = keypair
        env = ostrakon_seal.encrypt(b"x", pub)
        with pytest.raises(ostrakon_seal.CustodyError):
            ostrakon_seal.decrypt_with_decapsulator(
                env, lambda ct: bad, SUITE_MLKEM1024_AESGCM, expected_ad=b"")

    def test_wrong_key_is_decryption_error(self, keypair):
        _, pub = keypair
        other, _ = ostrakon_seal.generate_keypair()
        env = ostrakon_seal.encrypt(b"x", pub)
        decaps, _ = _decaps_only(other.to_bytes().hex())
        with pytest.raises(DecryptionError):
            ostrakon_seal.decrypt_with_decapsulator(
                env, decaps, SUITE_MLKEM1024_AESGCM, expected_ad=b"")

    def test_suite_mismatch_and_hybrid_are_badkey(self, keypair):
        priv, pub = keypair
        env = ostrakon_seal.encrypt(b"x", pub)
        decaps, calls = _decaps_only(priv.to_bytes().hex())
        with pytest.raises(BadKey):
            ostrakon_seal.decrypt_with_decapsulator(
                env, decaps, SUITE_MLKEM1024_CHACHA, expected_ad=b"")
        with pytest.raises(BadKey):
            ostrakon_seal.decrypt_with_decapsulator(
                env, decaps, ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM,
                expected_ad=b"")
        with pytest.raises(UnknownSuite):
            ostrakon_seal.decrypt_with_decapsulator(
                env, decaps, 0x03, expected_ad=b"")
        with pytest.raises(BadKey):
            ostrakon_seal.decrypt_with_decapsulator(
                env, None, SUITE_MLKEM1024_AESGCM, expected_ad=b"")
        assert calls == []


# ---------------------------------------------------------------------------
# Cross-port API and error consistency (TSEAL-00092, remediation T9.7)
# ---------------------------------------------------------------------------

# Low-order X25519 encodings: the 7 of the C reference's list (little-endian
# u), plus non-canonical forms and forms with the ignored top bit set.
_LOW_ORDER_X25519 = [
    bytes(32),
    (1).to_bytes(32, "little"),
    bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    (2**255 - 19 - 1).to_bytes(32, "little"),
    (2**255 - 19).to_bytes(32, "little"),
    (2**255 - 19 + 1).to_bytes(32, "little"),
    (2**255).to_bytes(32, "little"),
    (2**255 + 1).to_bytes(32, "little"),
]


class TestCrossPortConsistency:
    """Behaviour shared by the Tier 1 ports (Go `consistency_test.go`, Rust
    `tests/consistency.rs`): read-only key suites, recipient keys judged at
    import, the double-fault order of whitepaper §9 and the decode-side
    plaintext cap."""

    HYB = ostrakon_seal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM

    def test_key_suite_is_read_only(self):
        priv, pub = ostrakon_seal.generate_keypair(suite=self.HYB)
        with pytest.raises(AttributeError):
            pub.suite = SUITE_MLKEM1024_AESGCM
        with pytest.raises(AttributeError):
            priv.suite = SUITE_MLKEM1024_AESGCM
        assert pub.suite == priv.suite == self.HYB

    @pytest.mark.parametrize("suite", [SUITE_MLKEM1024_AESGCM, SUITE_MLKEM1024_CHACHA, 0x06])
    def test_malformed_public_keys_are_badkey_at_import(self, suite):
        _, pub = ostrakon_seal.generate_keypair(suite=suite)
        pk = pub.to_bytes()
        assert ostrakon_seal.PublicKey(pk, suite=suite).to_bytes() == pk
        bad = [pk[:-1], pk + b"\x00", b"\xff" * len(pk)]
        if suite == self.HYB:
            bad += [pk[:MLKEM1024_PK_BYTES] + u for u in _LOW_ORDER_X25519]
        for b in bad:
            with pytest.raises(BadKey):
                ostrakon_seal.PublicKey(b, suite=suite)

    def test_no_library_exception_escapes_import(self):
        for junk in (None, "x" * 1568, 1568, bytearray(1567)):
            with pytest.raises(BadKey):
                ostrakon_seal.PublicKey(junk)

    def test_double_fault_truncated_and_key_suite_mismatch_is_badkey(self):
        # Whitepaper §9 order: the key-suite check (5) precedes the envelope
        # length check (6). seal-interop-matrix-11: Rust answered INVALID_LEN.
        _, pub = ostrakon_seal.generate_keypair(suite=SUITE_MLKEM1024_CHACHA)
        priv_aes, _ = ostrakon_seal.generate_keypair(suite=SUITE_MLKEM1024_AESGCM)
        env = ostrakon_seal.encrypt(b"x", pub, suite=SUITE_MLKEM1024_CHACHA)
        for cut in (900, len(env) - 1):
            with pytest.raises(BadKey):
                ostrakon_seal.decrypt(env[:cut], priv_aes, expected_ad=b"")

    def test_decode_side_plaintext_cap(self):
        # RS-7/GO-9: an AEAD ciphertext longer than the 4 GiB plaintext cap is
        # InvalidLength before any KEM work. A real 4 GiB envelope is too
        # large for a unit test; the helper is the check decrypt() runs.
        ostrakon_seal._check_aead_ct_len(ostrakon_seal.MAX_PLAINTEXT)
        with pytest.raises(InvalidLength):
            ostrakon_seal._check_aead_ct_len(ostrakon_seal.MAX_PLAINTEXT + 1)

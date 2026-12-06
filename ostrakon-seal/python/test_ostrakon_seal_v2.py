# SPDX-License-Identifier: Apache-2.0

"""Tests for the OstrakonSeal v2 DRAFT Python reference (TSEAL-00065, remediation V2.2).

Acceptance criteria of V2.2 (docs/remediation-plan-2026-12-04.md):
  * a tamper matrix of at least 27 cases is rejected   -> TestTamperMatrix
  * an equivocating sender is rejected with zero plaintext released
                                                         -> TestEquivocatingSender
  * re-wrap leaves the payload bytes identical           -> TestRewrap
  * a 256 MiB round trip runs in constant memory         -> TestConstantMemory
    (set OSTRAKON_SEAL_V2_SKIP_SLOW=1 to skip it)
plus the payload layer checked against Wycheproof's Cobblestone-256 file
(tools/upstream-vectors/data/wycheproof-c2sp-chunked-aes-256-gcm.txt).

Run: python3 -m pytest test_ostrakon_seal_v2.py -v
"""
from __future__ import annotations

import hashlib
import io
import math
import os
import tracemalloc
import zlib
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature

import ostrakon_seal as v1
import ostrakon_seal_v2 as v

REPO = Path(__file__).resolve().parents[2]
WYCHEPROOF_CHUNKED = REPO / "tools" / "upstream-vectors" / "data" / "wycheproof-c2sp-chunked-aes-256-gcm.txt"
CHUNK = v.CHUNK_SIZE
E = CHUNK + v.AEAD_TAG_LEN
AD = b"record-0001"


@pytest.fixture(scope="module")
def ids():
    return {
        "A": v.Identity.generate(), "B": v.Identity.generate(), "C": v.Identity.generate(),
        "H": v.Identity.generate(v.PROFILE_MLKEM1024_P384),
        "H2": v.Identity.generate(v.PROFILE_MLKEM1024_P384),
    }


@pytest.fixture(scope="module")
def signer():
    return v.SignerKey.generate()


class Counting(io.BytesIO):
    """A source that records how far the opener read."""

    def __init__(self, b: bytes) -> None:
        super().__init__(b)
        self.maxpos = 0

    def read(self, n=-1):
        r = super().read(n)
        self.maxpos = max(self.maxpos, self.tell())
        return r


def try_open(env, identities, ad=AD, **kw):
    """Return (outcome, plaintext bytes released to the stream, bytes read)."""
    src, out = Counting(env), io.BytesIO()
    try:
        r = v.open_stream(src, out, identities, ad, **kw)
        return "OK", out.getvalue(), src.maxpos, r
    except v.SealV2Error as e:
        return type(e).__name__, out.getvalue(), src.maxpos, None


def raw_envelope(payload_plaintext, recipients, ad=b"", flags=0, profile=v.PROFILE_MLKEM1024,
                 file_keys=None, ts=0):
    """Build an envelope from the module's private parts, in the given stanza
    order and with a caller-chosen payload plaintext P (padding / trailer
    framing included by the caller). `file_keys` gives each recipient its own
    file key (an equivocating sender); the MAC and payload use the first."""
    fixed = v._fixed(ts, profile, flags, len(ad), len(recipients))
    fks = file_keys or [os.urandom(32)] * len(recipients)
    stanzas = [v._make_stanza(fk, r, fixed, bool(flags & v.FLAG_ANONYMOUS))
               for fk, r in zip(fks, recipients)]
    out = io.BytesIO()
    out.write(fixed + b"".join(stanzas) + v._header_mac(fks[0], fixed, stanzas, ad) + ad)
    salt = os.urandom(24)
    key, base, commitment = v._cobblestone_keys(fks[0], salt, v._payload_context(fixed[:14], ad))
    out.write(salt + commitment)
    w = v._ChunkWriter(out, key, base)
    w.write(payload_plaintext)
    w.finish()
    return out.getvalue()


# ---------------------------------------------------------------------------
# Constants, sizes, key identifiers, Padmé
# ---------------------------------------------------------------------------


class TestConstants:
    def test_sizes(self):
        assert v._PROFILES[1].stanza_len == 1620
        assert v._PROFILES[2].stanza_len == 1717
        assert v.TRAILER_MAX_LEN == 53_829
        assert v.TRAILER_MIN_LEN == 4_725

    def test_spec_example_size(self, ids):
        # SPEC-v2.md 4.6: profile 0x01, one recipient, empty AD and message.
        env = v.seal(b"", [ids["A"].public_key], b"")
        assert len(env) == 1772

    @pytest.mark.parametrize("n", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 100_000])
    def test_size_formula(self, ids, n):
        env = v.seal(os.urandom(n), [ids["A"].public_key, ids["B"].public_key], AD)
        assert len(env) == v.envelope_size(1, 2, len(AD), n)

    def test_largest_header_bound(self):
        # SPEC-v2.md 16: largest possible header 1 823 824 bytes (profile 0x02).
        assert 16 + 1024 * 1717 + 64 + 65_536 == 1_823_824 <= 2 << 20

    def test_key_id(self, ids, signer):
        pk = ids["A"].public_key
        assert v.key_id(pk) == hashlib.sha384(b"ostrakon key id v1" + b"\x06\x01" + pk.to_bytes()).digest()
        hp = ids["H"].public_key
        assert v.key_id(hp) == hashlib.sha384(b"ostrakon key id v1" + b"\x06\x02" + hp.to_bytes()).digest()
        spk = signer.public_key
        assert v.key_id(spk) == hashlib.sha384(b"ostrakon key id v1" + b"\x06\x81" + spk.to_bytes()).digest()
        # Distinct from the v1 key id of the same ML-KEM-1024 key (SPEC-v2.md 5).
        assert v.key_id(pk) != v1.key_id(v1.PublicKey(pk.to_bytes(), suite=0x01))

    def test_padme(self):
        # Worked values of the PURBs definition (E = floor(log2 L),
        # S = floor(log2 E) + 1, round L up to a multiple of 2^(E - S)).
        assert [v.padme(x) for x in (0, 1, 2, 3, 4, 5, 9, 100, 1000, 1025)] == \
            [0, 1, 2, 3, 4, 5, 10, 104, 1024, 1088]

        def padme_float(L):
            if L <= 2:
                return L
            e = math.floor(math.log2(L))
            z = e - (math.floor(math.log2(e)) + 1)
            return -(-L // (1 << z)) << z

        for L in list(range(0, 5000)) + [2**k + d for k in range(13, 40) for d in (-1, 0, 1)]:
            p = v.padme(L)
            assert p == padme_float(L)
            assert L <= p <= L * 1.12 + 2

    def test_profile_02_sizes(self, ids):
        assert len(ids["H"].public_key.to_bytes()) == 1665
        assert ids["H"].public_key.to_bytes()[1568] == 0x04


# ---------------------------------------------------------------------------
# Payload layer against Wycheproof (c2sp.org/chunked-encryption, Cobblestone-256)
# ---------------------------------------------------------------------------


def _wycheproof_records():
    for ln in WYCHEPROOF_CHUNKED.read_text(encoding="ascii").splitlines():
        if ln and not ln.startswith("#"):
            tc, result, flags, key, ctx, n, sha, ct = ln.split()
            unh = lambda s: b"" if s == "-" else bytes.fromhex(s)  # noqa: E731
            yield (int(tc), result, [] if flags == "-" else flags.split(","), unh(key), unh(ctx),
                   None if n == "-" else int(n), unh(sha), zlib.decompress(unh(ct)))


WYCHEPROOF = list(_wycheproof_records())


class TestWycheproofChunked:
    def test_file_present(self):
        assert len(WYCHEPROOF) == 35

    @pytest.mark.parametrize("rec", WYCHEPROOF, ids=lambda r: f"tc{r[0]}")
    def test_decrypt(self, rec):
        tc, result, flags, key, ctx, n, sha, ct = rec
        out = bytearray()
        src = io.BytesIO(ct)
        if result == "valid":
            v._chunked_open(src, out.extend, key, ctx)
            assert len(out) == n and hashlib.sha512(out).digest() == sha
            return
        with pytest.raises(v.DecryptionError):
            v._chunked_open(src, out.extend, key, ctx)
        if "PartialPlaintext" in flags:
            assert len(out) <= n
            if len(out) == n:
                assert hashlib.sha512(out).digest() == sha
        else:
            assert out == b""
        # Errors keep failing (no clean end-of-message on retry).
        with pytest.raises(v.DecryptionError):
            v._chunked_open(io.BytesIO(ct), bytearray().extend, key, ctx)

    @pytest.mark.parametrize("rec", [r for r in WYCHEPROOF if r[1] == "valid"], ids=lambda r: f"tc{r[0]}")
    def test_raw_mode_encrypt(self, rec):
        # Wycheproof "Encryption", way 1: re-encrypt with the derived key and
        # base nonce and compare with the ciphertext minus its 56-byte header.
        tc, result, flags, key, ctx, n, sha, ct = rec
        msg = bytearray()
        v._chunked_open(io.BytesIO(ct), msg.extend, key, ctx)
        aead_key, base, commitment = v._cobblestone_keys(key, ct[:24], ctx)
        assert commitment == ct[24:56]
        out = io.BytesIO()
        w = v._ChunkWriter(out, aead_key, base)
        w.write(bytes(msg))
        w.finish()
        assert out.getvalue() == ct[56:]


# ---------------------------------------------------------------------------
# Round trips
# ---------------------------------------------------------------------------


class TestRoundTrip:
    @pytest.mark.parametrize("profile", [1, 2])
    @pytest.mark.parametrize("n", [0, 1, CHUNK, 2 * CHUNK + 5])
    def test_profiles(self, ids, profile, n):
        a, b = (ids["A"], ids["B"]) if profile == 1 else (ids["H"], ids["H2"])
        m = os.urandom(n)
        env = v.seal(m, [a.public_key, b.public_key], AD, profile)
        for ident in (a, b):
            pt, r = v.open_envelope(env, ident, AD)
            assert pt == m
            assert r.signer == "unsigned" and r.profile == profile and r.nrecip == 2
            assert r.recipient_kid == v.key_id(ident.public_key)

    @pytest.mark.parametrize("flags", [dict(anonymous=True), dict(pad=True),
                                       dict(anonymous=True, pad=True)])
    @pytest.mark.parametrize("n", [0, 7, CHUNK, 70_000])
    def test_flags(self, ids, flags, n):
        m = os.urandom(n)
        env = v.seal(m, [ids["A"].public_key, ids["B"].public_key], AD, **flags)
        info = v.inspect(env)
        assert info.anonymous == flags.get("anonymous", False)
        assert info.padded == flags.get("pad", False)
        if info.anonymous:
            assert info.tags == (bytes(4), bytes(4))
        if info.padded:
            assert info.payload_length == v.padme(8 + n) + 56 + 16 * (v.padme(8 + n) // CHUNK + 1)
        assert v.open_envelope(env, ids["B"], AD)[0] == m

    def test_identity_list_and_other_profiles(self, ids):
        env = v.seal(b"m", [ids["B"].public_key], AD)
        assert v.open_envelope(env, [ids["H"], ids["A"], ids["B"]], AD)[0] == b"m"

    def test_ts(self, ids):
        env = v.seal(b"m", [ids["A"].public_key], AD, ts_ms=0)
        assert env[:6] == bytes(6)
        assert v.open_envelope(env, ids["A"], AD)[1].ts_ms == 0
        env = v.seal(b"m", [ids["A"].public_key], AD, ts_ms=(1 << 48) - 1)
        assert v.inspect(env).ts_ms == (1 << 48) - 1

    def test_stanza_order_random(self, ids):
        pks = [ids["A"].public_key, ids["B"].public_key, ids["C"].public_key]
        orders = set()
        for _ in range(24):
            env = v.seal(b"", pks, b"")
            orders.add(v.inspect(env, pks).matching_stanzas)
        assert len(orders) > 1

    def test_seed_identity(self, ids):
        seed = ids["A"].seed()
        assert len(seed) == 64
        again = v.Identity.from_seed(1, seed)
        assert again.public_key == ids["A"].public_key
        # Profile 0x02 (TSEAL-00098): the 32-byte draft-ietf-hpke-pq seed.
        hseed = ids["H"].seed()
        assert len(hseed) == v.HYBRID_SEED_LEN == 32
        assert v.Identity.from_seed(2, hseed).public_key == ids["H"].public_key

    def test_streams(self, ids, tmp_path):
        m = os.urandom(3 * CHUNK + 10)
        src, env = tmp_path / "m", tmp_path / "m.ts2"
        src.write_bytes(m)
        with open(src, "rb") as i, open(env, "wb") as o:
            v.seal_stream(i, o, [ids["A"].public_key], AD, pad=True)   # length from seek
        r = v.open_file(env, tmp_path / "out", ids["A"], AD)
        assert (tmp_path / "out").read_bytes() == m and r.message_length == len(m)

    def test_v1_decoders_reject_v2(self, ids):
        env = v.seal(b"m", [ids["A"].public_key], AD)
        with pytest.raises(v1.UnknownVariant):
            v1.peek_header(env)


# ---------------------------------------------------------------------------
# Tamper matrix (V2.2 acceptance: at least 27 cases rejected)
# ---------------------------------------------------------------------------


def _flip(env, off, mask=0x01):
    t = bytearray(env)
    t[off] ^= mask
    return bytes(t)


def _set(env, off, data):
    t = bytearray(env)
    t[off: off + len(data)] = data
    return bytes(t)


def _tamper_cases(ids):
    A, B, C = ids["A"], ids["B"], ids["C"]
    P = os.urandom(3 * CHUNK + 777)
    env = raw_envelope(P, [A.public_key, B.public_key], AD)
    other = raw_envelope(os.urandom(len(P)), [A.public_key, B.public_key], AD)
    S = 1620
    sa, sb = 16, 16 + S
    mac = 16 + 2 * S
    ad = mac + 64
    salt = ad + len(AD)
    com = salt + 24
    c0 = com + 32
    ch = [env[c0 + i * E: c0 + (i + 1) * E] for i in range(3)]
    fin = env[c0 + 3 * E:]
    encA = env[sa + 4: sa + 4 + 1568]
    no = 0
    cases = [
        # (name, envelope, identity, expected_ad, expected outcome, plaintext bytes released)
        ("fixed: TS bit", _flip(env, 5), A, AD, "DecryptionError", no),
        ("fixed: variant byte", _flip(env, 6), A, AD, "InvalidFormat", no),
        ("fixed: profile -> 0x03", _set(env, 7, b"\x03"), A, AD, "InvalidFormat", no),
        ("fixed: reserved FLAGS bit", _flip(env, 8, 0x80), A, AD, "InvalidFormat", no),
        ("fixed: ANONYMOUS set with tags", _flip(env, 9, 0x02), A, AD, "InvalidFormat", no),
        ("fixed: PADDED set", _flip(env, 9, 0x04), A, AD, "DecryptionError", no),
        ("fixed: SIGNED set", _flip(env, 9, 0x01), A, AD, "DecryptionError", no),
        ("fixed: AD_LEN + 1", _flip(env, 13), A, AD, "DecryptionError", no),
        ("fixed: AD_LEN > 65 536", _set(env, 10, (65_537).to_bytes(4, "big")), A, AD, "InvalidFormat", no),
        ("fixed: NRECIP 2 -> 1", _set(env, 14, b"\x00\x01"), A, AD, "DecryptionError", no),
        ("fixed: NRECIP 0", _set(env, 14, b"\x00\x00"), A, AD, "InvalidFormat", no),
        ("stanza A: tag", _flip(env, sa), A, AD, "NoMatchingRecipient", no),
        ("stanza A: HPKE enc (tag no longer matches)", _flip(env, sa + 4 + 9), A, AD, "NoMatchingRecipient", no),
        ("stanza A: HPKE ct", _flip(env, sa + 4 + 1568 + 3), A, AD, "DecryptionError", no),
        ("stanza B (other recipient): HPKE enc", _flip(env, sb + 4 + 9), A, AD, "DecryptionError", no),
        ("stanza A replaced by a stanza from another envelope",
         env[:sa] + other[sa: sa + S] + env[sa + S:], A, AD, "DecryptionError", no),
        ("outsider drops stanza B and decrements NRECIP",
         _set(env, 14, b"\x00\x01")[:sb] + env[sb + S:], A, AD, "DecryptionError", no),
        ("header MAC", _flip(env, mac + 1), A, AD, "DecryptionError", no),
        ("AD byte", _flip(env, ad), A, AD, "DecryptionError", no),
        ("wrong expected AD", env, A, b"record-0002", "DecryptionError", no),
        ("payload salt", _flip(env, salt), A, AD, "DecryptionError", no),
        ("payload commitment", _flip(env, com), A, AD, "DecryptionError", no),
        ("chunk 0 body", _flip(env, c0 + 10), A, AD, "DecryptionError", no),
        ("chunk 2 tag", _flip(env, c0 + 3 * E - 1), A, AD, "DecryptionError", 2 * CHUNK),
        ("final chunk body", _flip(env, len(env) - 20), A, AD, "DecryptionError", 3 * CHUNK),
        ("reorder: swap chunks 0 and 1", env[:c0] + ch[1] + ch[0] + ch[2] + fin, A, AD, "DecryptionError", no),
        ("duplicate chunk 1", env[:c0] + ch[0] + ch[1] + ch[1] + ch[2] + fin, A, AD, "DecryptionError", 2 * CHUNK),
        ("delete chunk 1", env[:c0] + ch[0] + ch[2] + fin, A, AD, "DecryptionError", CHUNK),
        ("splice chunk 1 from another envelope", env[:c0] + ch[0] + other[c0 + E: c0 + 2 * E] + ch[2] + fin,
         A, AD, "DecryptionError", CHUNK),
        ("truncation: drop the final chunk", env[:c0] + ch[0] + ch[1] + ch[2], A, AD, "DecryptionError", 3 * CHUNK),
        ("truncation: inside chunk 2", env[: c0 + 2 * E + 100], A, AD, "DecryptionError", 2 * CHUNK),
        ("truncation: header only", env[:c0], A, AD, "DecryptionError", no),
        ("truncation: inside the commitment", env[: com + 10], A, AD, "DecryptionError", no),
        ("truncation: inside stanza B", env[: sb + 100], A, AD, "InvalidFormat", no),
        ("extension: 16 trailing bytes", env + bytes(16), A, AD, "DecryptionError", 3 * CHUNK),
        ("extension: final chunk repeated", env + fin, A, AD, "DecryptionError", 3 * CHUNK),
        ("wrong identity (no tag matches)", env, C, AD, "NoMatchingRecipient", no),
        ("wrong identity with a forged matching tag",
         _set(env, sa, v._stanza_tag(C.public_key.to_bytes(), encA)), C, AD, "DecryptionError", no),
        ("identity of another profile", env, ids["H"], AD, "BadKey", no),
    ]
    return env, P, cases


class TestTamperMatrix:
    def test_baseline_opens(self, ids):
        env, P, _ = _tamper_cases(ids)
        outcome, released, _, _ = try_open(env, ids["A"])
        assert outcome == "OK" and released == P

    def test_matrix(self, ids):
        _, _, cases = _tamper_cases(ids)
        assert len(cases) >= 27
        bad = []
        for name, env, ident, ad, expected, n_released in cases:
            outcome, released, _, _ = try_open(env, ident, ad)
            if outcome != expected or len(released) != n_released:
                bad.append((name, outcome, len(released), expected, n_released))
            # The one-shot API never returns plaintext on failure.
            with pytest.raises(v.SealV2Error):
                v.open_envelope(env, ident, ad)
        assert not bad, bad

    def test_decryption_error_message_is_uniform(self, ids):
        _, _, cases = _tamper_cases(ids)
        messages = set()
        for name, env, ident, ad, expected, _ in cases:
            if expected == "DecryptionError":
                with pytest.raises(v.DecryptionError) as ei:
                    v.open_envelope(env, ident, ad)
                messages.add(str(ei.value))
        assert messages == {"envelope failed authentication"}

    def test_every_header_byte(self, ids):
        # Any single-bit flip anywhere in the header is rejected.
        env = raw_envelope(b"x" * 100, [ids["A"].public_key], AD)
        hlen = v.inspect(env).header_length
        for off in range(0, hlen, 37):
            assert try_open(_flip(env, off), ids["A"])[0] != "OK", off


# ---------------------------------------------------------------------------
# Equivocating sender (V2.2 acceptance)
# ---------------------------------------------------------------------------


class TestEquivocatingSender:
    def test_rejected_with_zero_plaintext(self, ids):
        A, B = ids["A"], ids["B"]
        P = os.urandom(2 * CHUNK + 3)
        fk_a, fk_b = os.urandom(32), os.urandom(32)
        env = raw_envelope(P, [A.public_key, B.public_key], AD, file_keys=[fk_a, fk_b])
        hlen = v.inspect(env).header_length
        outcome, released, _, _ = try_open(env, A)
        assert outcome == "OK" and released == P
        outcome, released, read, _ = try_open(env, B)
        assert outcome == "DecryptionError"
        assert released == b""
        assert read == hlen        # nothing past the header was read
        # A re-wrap through B is refused too.
        with pytest.raises(v.DecryptionError):
            v.rewrap(env, B, [ids["C"].public_key])

    def test_payload_under_other_key(self, ids):
        # The sender gives B a consistent header MAC for B's key but the
        # payload is under A's key: B fails at the payload commitment.
        A, B = ids["A"], ids["B"]
        fixed = v._fixed(0, 1, 0, len(AD), 1)
        fk_hdr, fk_payload = os.urandom(32), os.urandom(32)
        st = [v._make_stanza(fk_hdr, B.public_key, fixed, False)]
        out = io.BytesIO()
        out.write(fixed + st[0] + v._header_mac(fk_hdr, fixed, st, AD) + AD)
        salt = os.urandom(24)
        key, base, c = v._cobblestone_keys(fk_payload, salt, v._payload_context(fixed[:14], AD))
        out.write(salt + c)
        w = v._ChunkWriter(out, key, base)
        w.write(b"secret")
        w.finish()
        outcome, released, _, _ = try_open(out.getvalue(), B)
        assert outcome == "DecryptionError" and released == b""


# ---------------------------------------------------------------------------
# Re-wrap (V2.2 acceptance: payload bytes identical)
# ---------------------------------------------------------------------------


class TestRewrap:
    @pytest.mark.parametrize("flags", [{}, dict(anonymous=True), dict(pad=True)])
    def test_payload_identical(self, ids, flags):
        A, B, C = ids["A"], ids["B"], ids["C"]
        m = os.urandom(2 * CHUNK + 99)
        env = v.seal(m, [A.public_key, B.public_key], AD, **flags)
        new = v.rewrap(env, A, [A.public_key, C.public_key])
        h_old, h_new = v.inspect(env), v.inspect(new)
        assert env[h_old.header_length:] == new[h_new.header_length:]
        assert env[:14] == new[:14]                     # PREFIX unchanged
        assert h_new.nrecip == 2 and h_new.anonymous == h_old.anonymous
        assert v.open_envelope(new, C, AD)[0] == m
        assert v.open_envelope(new, A, AD)[0] == m
        outcome = try_open(new, B)[0]
        assert outcome == ("DecryptionError" if h_old.anonymous else "NoMatchingRecipient")
        assert v.open_envelope(env, B, AD)[0] == m      # the old envelope is unchanged

    def test_change_recipient_count(self, ids):
        env = v.seal(b"m", [ids["A"].public_key], AD)
        new = v.rewrap(env, ids["A"], [ids["B"].public_key, ids["C"].public_key, ids["A"].public_key])
        assert v.inspect(new).nrecip == 3
        assert v.open_envelope(new, ids["C"], AD)[0] == b"m"

    def test_profile_02(self, ids):
        env = v.seal(b"hybrid", [ids["H"].public_key], AD, 2)
        new = v.rewrap(env, ids["H"], [ids["H2"].public_key])
        assert v.open_envelope(new, ids["H2"], AD)[0] == b"hybrid"
        with pytest.raises(v.BadKey):
            v.rewrap(env, ids["H"], [ids["A"].public_key])

    def test_commitment_checked(self, ids):
        env = v.seal(b"m" * 100, [ids["A"].public_key], AD)
        hlen = v.inspect(env).header_length
        with pytest.raises(v.DecryptionError):
            v.rewrap(_flip(env, hlen + 30), ids["A"], [ids["B"].public_key])

    def test_signed_envelope_after_rewrap(self, ids, signer):
        A, B, C = ids["A"], ids["B"], ids["C"]
        env = v.seal(b"signed", [A.public_key, B.public_key], AD, signer=signer)
        new = v.rewrap(env, A, [C.public_key])
        trusted = [signer.public_key]
        # C is not on the signer's list ...
        assert try_open(new, C, trusted_signers=trusted)[0] == "SignerError"
        # ... and opens with the archive-recorded original recipient kid.
        pt, r = v.open_envelope(new, C, AD, trusted_signers=trusted, recipient_kid=v.key_id(A.public_key))
        assert pt == b"signed" and r.signer == "verified"


# ---------------------------------------------------------------------------
# Structural errors, keys, precedence
# ---------------------------------------------------------------------------


class TestErrors:
    def test_seal_arguments(self, ids):
        A = ids["A"]
        with pytest.raises(v.InvalidFormat):
            v.seal(b"", [A.public_key], b"", 3)
        with pytest.raises(v.InvalidFormat):
            v.seal(b"", [], b"")
        with pytest.raises(v.InvalidFormat):
            v.seal(b"", [A.public_key], bytes(65_537))
        with pytest.raises(v.BadKey):
            v.seal(b"", [A.public_key, A.public_key], b"")
        with pytest.raises(v.BadKey):
            v.seal(b"", [ids["H"].public_key], b"", 1)
        with pytest.raises(v.InvalidFormat):
            v.seal(b"", [A.public_key], b"", ts_ms=1 << 48)
        v.seal(b"", [A.public_key], bytes(65_536))       # the limit itself is fine

    def test_pad_needs_known_length(self, ids):
        class Pipe(io.RawIOBase):
            def readable(self):
                return True

            def seekable(self):
                return False

            def readinto(self, b):
                return 0

        with pytest.raises(v.InvalidFormat):
            v.seal_stream(Pipe(), io.BytesIO(), [ids["A"].public_key], b"", pad=True)
        with pytest.raises(v.InvalidFormat):
            v.seal_stream(io.BytesIO(b"abc"), io.BytesIO(), [ids["A"].public_key], b"", length=2)
        with pytest.raises(v.InvalidFormat):
            v.seal_stream(io.BytesIO(b"abc"), io.BytesIO(), [ids["A"].public_key], b"", length=4)

    def test_recipient_key_validation(self):
        data = (REPO / "tools/upstream-vectors/data/wycheproof-mlkem-1024-encaps-invalid.txt").read_text()
        rows = [ln.split() for ln in data.splitlines() if ln and not ln.startswith("#")]
        assert rows
        for _tc, _reason, ek in rows:
            with pytest.raises(v.BadKey):
                v.RecipientPublicKey.from_bytes(1, bytes.fromhex(ek))

    def test_profile_02_key_validation(self, ids):
        pk = ids["H"].public_key.to_bytes()
        with pytest.raises(v.BadKey):
            v.RecipientPublicKey.from_bytes(2, pk[:-1])
        with pytest.raises(v.BadKey):           # point not on the curve
            v.RecipientPublicKey.from_bytes(2, pk[:-1] + bytes([pk[-1] ^ 1]))
        with pytest.raises(v.BadKey):           # compressed point form
            v.RecipientPublicKey.from_bytes(2, pk[:1568] + b"\x02" + pk[1569:])
        assert v.RecipientPublicKey.from_bytes(2, pk) == ids["H"].public_key

    @pytest.mark.parametrize("anonymous", [False, True])
    def test_invalid_p384_point_is_failed_candidate(self, ids, monkeypatch, anonymous):
        # SPEC-v2.md 11 step 4 / 14, security-argument issue I2 (TSEAL-00072):
        # an invalid P-384 point in a profile 0x02 HPKE_ENC is a failed
        # candidate decided before the KEM step (no Decap call, so never
        # CustodyError); with no other candidate the result is DecryptionError.
        H = ids["H"]
        env = v.seal(b"m", [H.public_key], AD, v.PROFILE_MLKEM1024_P384, anonymous=anonymous)
        enc_off = v.FIXED_LEN + v.TAG_LEN
        pt_off = enc_off + v.MLKEM1024_CT_LEN
        real = v._PROFILES[v.PROFILE_MLKEM1024_P384]
        calls = []

        class _Counting:
            def decrypt(self, *a, **kw):
                calls.append(1)
                return real.suite.decrypt(*a, **kw)

        monkeypatch.setitem(v._PROFILES, v.PROFILE_MLKEM1024_P384,
                            v._Profile(real.value, real.npk, real.nenc, _Counting()))
        assert try_open(env, H)[0] == "OK" and calls == [1]
        point = env[pt_off: pt_off + v.P384_POINT_LEN]
        for bad_point in (point[:60] + bytes([point[60] ^ 1]) + point[61:],   # off the curve
                          b"\x02" + point[1:],                                 # compressed form
                          bytes(v.P384_POINT_LEN)):                            # identity encoding
            bad = env[:pt_off] + bad_point + env[pt_off + v.P384_POINT_LEN:]
            if not anonymous:                   # keep the tag matching, so the point is reached
                enc = bad[enc_off: enc_off + real.nenc]
                bad = bad[:v.FIXED_LEN] + v._stanza_tag(H.public_key.to_bytes(), enc) + bad[enc_off:]
            calls.clear()
            assert not v._valid_p384_enc(bad[enc_off: enc_off + real.nenc])
            assert try_open(bad, H)[0] == "DecryptionError"
            assert calls == []

    def test_private_key_is_seed_only(self):
        with pytest.raises(v.BadKey):
            v.Identity.from_seed(1, bytes(3168))

    def test_anonymous_bound(self, ids):
        pks = [ids["A"].public_key, ids["B"].public_key, ids["C"].public_key]
        env = v.seal(b"m", pks, AD, anonymous=True)
        assert try_open(env, ids["C"], max_anonymous_stanzas=2)[0] == "InvalidFormat"
        assert try_open(env, ids["C"], max_anonymous_stanzas=3)[0] == "OK"

    def test_anonymous_nonzero_tag(self, ids):
        env = v.seal(b"m", [ids["A"].public_key], AD, anonymous=True)
        assert try_open(_flip(env, 16), ids["A"])[0] == "InvalidFormat"

    def test_short_fixed(self):
        for n in (0, 5, 15):
            assert try_open(b"\x00" * 6 + b"\x06\x01" + bytes(8)[: max(0, n - 8)], [])[0] == "InvalidFormat"

    def test_precedence_invalid_format_before_bad_key(self, ids):
        env = v.seal(b"m", [ids["A"].public_key], AD)
        assert try_open(_flip(env, 6), ids["H"])[0] == "InvalidFormat"

    def test_nrecip_limit(self, ids):
        env = v.seal(b"m", [ids["A"].public_key], AD)
        assert try_open(_set(env, 14, (1025).to_bytes(2, "big")), ids["A"])[0] == "InvalidFormat"

    def test_open_file_leaves_nothing_on_failure(self, ids, tmp_path):
        env = v.seal(os.urandom(3 * CHUNK), [ids["A"].public_key], AD)
        p = tmp_path / "e"
        p.write_bytes(_flip(env, len(env) - 3))
        with pytest.raises(v.DecryptionError):
            v.open_file(p, tmp_path / "out", ids["A"], AD)
        assert sorted(x.name for x in tmp_path.iterdir()) == ["e"]


# ---------------------------------------------------------------------------
# Padding framing (SPEC-v2.md 9.2)
# ---------------------------------------------------------------------------


class TestPadding:
    def _padded(self, body, total=None, pad_byte=0):
        total = v.padme(8 + len(body)) if total is None else total
        return len(body).to_bytes(8, "big") + body + bytes([pad_byte]) * (total - 8 - len(body))

    def test_valid(self, ids):
        P = self._padded(b"hello" * 50)
        env = raw_envelope(P, [ids["A"].public_key], AD, flags=v.FLAG_PADDED)
        assert v.open_envelope(env, ids["A"], AD)[0] == b"hello" * 50

    @pytest.mark.parametrize("case", ["short", "len_too_big", "not_padme", "nonzero_pad"])
    def test_invalid(self, ids, case):
        body = b"x" * 1000
        P = {
            "short": b"\x00" * 7,
            "len_too_big": (2000).to_bytes(8, "big") + body + bytes(v.padme(1008) - 1008),
            "not_padme": self._padded(body, total=v.padme(1008) + 1),
            "nonzero_pad": self._padded(body, pad_byte=1),
        }[case]
        if case == "nonzero_pad":
            assert v.padme(1008) > 1008
        env = raw_envelope(P, [ids["A"].public_key], AD, flags=v.FLAG_PADDED)
        assert try_open(env, ids["A"])[0] == "DecryptionError"

    def test_hostile_length_prefix(self, ids):
        # SPEC-v2.md 9.2 (TSEAL-00102): LEN = 2^64 - 1 must fail cleanly.
        P = (2 ** 64 - 1).to_bytes(8, "big") + bytes(100)
        env = raw_envelope(P, [ids["A"].public_key], AD, flags=v.FLAG_PADDED)
        assert try_open(env, ids["A"])[0] == "DecryptionError"


# ---------------------------------------------------------------------------
# TSEAL-00102: fixes from an internal AI adversarial review of the v2 draft
# (not the external review). Epoch and decapsulator fixes are tested in
# test_ostrakon_seal_v2_epoch.py and test_ostrakon_seal_v2_decapsulator.py.
# ---------------------------------------------------------------------------


def bounded_envelope(pk, n_bad, extra=(), m=b"tagged bound"):
    """n_bad stanzas whose tags match `pk` with a corrupted HPKE_CT, then the
    real stanza for `pk`, then real stanzas for `extra` (one file key, valid
    header MAC)."""
    recips = [pk] * (n_bad + 1) + list(extra)
    fixed = v._fixed(0, 1, 0, len(AD), len(recips))
    fk = os.urandom(32)
    stanzas = [v._make_stanza(fk, r, fixed, False) for r in recips]
    for k in range(n_bad):
        s = bytearray(stanzas[k])
        s[v.TAG_LEN + 1568 + 3] ^= 1
        stanzas[k] = bytes(s)
    out = io.BytesIO()
    out.write(fixed + b"".join(stanzas) + v._header_mac(fk, fixed, stanzas, AD) + AD)
    salt = os.urandom(24)
    key, base, com = v._cobblestone_keys(fk, salt, v._payload_context(fixed[:14], AD))
    out.write(salt + com)
    w = v._ChunkWriter(out, key, base)
    w.write(m)
    w.finish()
    return out.getvalue()


class TestTaggedBound:
    """SPEC-v2.md 6.5: at most MAX_TAGGED_CANDIDATES tag-matching stanzas per identity."""

    def test_constant(self):
        assert v.MAX_TAGGED_CANDIDATES == 4

    def test_fourth_opens_fifth_not_attempted(self, ids):
        A = ids["A"]
        assert v.open_envelope(bounded_envelope(A.public_key, 3), A, AD)[0] == b"tagged bound"
        assert try_open(bounded_envelope(A.public_key, 4), A)[0] == "DecryptionError"

    def test_bound_is_per_identity(self, ids):
        A, B = ids["A"], ids["B"]
        env = bounded_envelope(A.public_key, 4, extra=[B.public_key])
        # A's four attempts fail and A's real stanza is skipped; B's own
        # candidate is still attempted and opens.
        assert v.open_envelope(env, [A, B], AD)[0] == b"tagged bound"
        assert try_open(env, [A])[0] == "DecryptionError"

    def test_every_opener_path(self, ids):
        A = ids["A"]
        env = bounded_envelope(A.public_key, 4)
        with pytest.raises(v.DecryptionError):
            v.rewrap(env, A, [ids["B"].public_key])
        with pytest.raises(v.DecryptionError):
            v.open_random_access(env, A, AD)
        assert v.open_random_access(bounded_envelope(A.public_key, 3), A, AD).read_at(0, 100) == b"tagged bound"


class TestAnonymousBound:
    """SPEC-v2.md 6.3: one meaning for max_anonymous_stanzas."""

    def test_values(self, ids):
        env = v.seal(b"anon", [ids["A"].public_key, ids["B"].public_key], AD, anonymous=True)
        for bound in (None, 2, 1024):
            assert v.open_envelope(env, ids["B"], AD, max_anonymous_stanzas=bound)[0] == b"anon"
        for bound in (1, 0):
            assert try_open(env, ids["B"], max_anonymous_stanzas=bound)[0] == "InvalidFormat"
        assert try_open(env, ids["B"], max_anonymous_stanzas=-1)[0] == "InvalidFormat"
        for bad in ("3", 2.0, True):
            with pytest.raises(TypeError):
                v.open_envelope(env, ids["B"], AD, max_anonymous_stanzas=bad)
        for fn in (lambda b: v.rewrap(env, ids["B"], [ids["C"].public_key], max_anonymous_stanzas=b),
                   lambda b: v.open_random_access(env, ids["B"], AD, max_anonymous_stanzas=b)):
            with pytest.raises(v.InvalidFormat):
                fn(0)

    def test_zero_leaves_tagged_envelopes_alone(self, ids):
        env = v.seal(b"tagged", [ids["A"].public_key], AD)
        assert v.open_envelope(env, ids["A"], AD, max_anonymous_stanzas=0)[0] == b"tagged"


class TestSuppliedRecipientKid:
    """SPEC-v2.md 9.3 step 3: a supplied kid is 48 bytes, bytes-like, and
    goes with exactly one identity; checked before any secret is used."""

    def test_rules(self, ids, signer):
        A, B, C = ids["A"], ids["B"], ids["C"]
        env = v.seal(b"m", [A.public_key, B.public_key], AD, signer=signer)
        new = v.rewrap(env, A, [C.public_key])
        kid = v.key_id(A.public_key)
        tr = [signer.public_key]
        for k in (kid, bytearray(kid), memoryview(kid)):
            assert v.open_envelope(new, C, AD, trusted_signers=tr, recipient_kid=k)[1].signer == "verified"
        assert try_open(new, [C, B], trusted_signers=tr, recipient_kid=kid)[0] == "InvalidFormat"
        assert try_open(new, [], trusted_signers=tr, recipient_kid=kid)[0] == "InvalidFormat"
        assert try_open(new, C, trusted_signers=tr, recipient_kid=kid[:47])[0] == "InvalidFormat"
        with pytest.raises(TypeError):
            v.open_envelope(new, C, AD, trusted_signers=tr, recipient_kid=kid.hex())
        # Before step 1: even an unparsable envelope reports the kid error.
        assert try_open(b"", [C, B], recipient_kid=kid)[0] == "InvalidFormat"
        src = Counting(new)
        with pytest.raises(v.InvalidFormat):
            v.open_stream(src, io.BytesIO(), [C, B], AD, recipient_kid=kid)
        assert src.maxpos == 0


class TestEndOfInputBeforeFinalChunk:
    """SPEC-v2.md 11 step 8 (review B3): trailing data releases nothing of
    the final chunk."""

    @pytest.mark.parametrize("n", [0, 5, CHUNK + 5])
    def test_trailing_byte(self, ids, n):
        m = os.urandom(n)
        env = v.seal(m, [ids["A"].public_key], AD)
        outcome, released, _, _ = try_open(env + b"\x00", ids["A"])
        assert outcome == "DecryptionError"
        assert released == m[: (n // CHUNK) * CHUNK]


class TestDeclaredLength:
    """SPEC-v2.md 10 step 1 (review B7): declared-length limits before any byte."""

    def test_limits(self, ids, signer):
        pk = ids["A"].public_key
        limit = (v.MAX_CHUNKS - 1) * v.CHUNK_SIZE
        for kw in ({"length": limit + 1}, {"length": limit, "signer": signer},
                   {"length": limit - 8, "pad": True}, {"length": 2 ** 64}):
            dst = io.BytesIO()
            with pytest.raises(v.InvalidFormat):
                v.seal_stream(io.BytesIO(b""), dst, pk, AD, **kw)
            assert dst.getvalue() == b""
        with pytest.raises(TypeError):
            v.seal_stream(io.BytesIO(b""), io.BytesIO(), pk, AD, length=1.5)


class TestOpenFileTempFile:
    """SPEC-v2.md 11 "Release of plaintext" (review B2)."""

    @pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
    def test_mode_0600_and_fsync_before_rename(self, ids, tmp_path, monkeypatch):
        import stat
        env = v.seal(b"file api", [ids["A"].public_key], AD)
        src = tmp_path / "env.bin"
        src.write_bytes(env)
        dst = tmp_path / "out.bin"
        events = []
        real_fsync, real_replace = os.fsync, os.replace

        def fsync(fd):
            events.append(("fsync", stat.S_IMODE(os.fstat(fd).st_mode)))
            return real_fsync(fd)

        def replace(a, b):
            events.append(("replace", stat.S_IMODE(os.stat(a).st_mode)))
            return real_replace(a, b)

        monkeypatch.setattr(v.os, "fsync", fsync)
        monkeypatch.setattr(v.os, "replace", replace)
        v.open_file(src, dst, ids["A"], AD)
        assert events == [("fsync", 0o600), ("replace", 0o600)]
        assert dst.read_bytes() == b"file api"
        assert stat.S_IMODE(dst.stat().st_mode) == 0o600
        assert sorted(p.name for p in tmp_path.iterdir()) == ["env.bin", "out.bin"]

    def test_missing_source_leaks_no_descriptor(self, ids, tmp_path, monkeypatch):
        # TSEAL-00102 round 2: the mkstemp descriptor is closed when the
        # source cannot be opened, and the temporary file is removed.
        import tempfile
        made = []
        real_mkstemp = tempfile.mkstemp

        def mkstemp(*a, **kw):
            fd, path = real_mkstemp(*a, **kw)
            made.append(fd)
            return fd, path

        monkeypatch.setattr(v.tempfile, "mkstemp", mkstemp)
        with pytest.raises(FileNotFoundError):
            v.open_file(tmp_path / "missing.bin", tmp_path / "out.bin", ids["A"], AD)
        assert len(made) == 1
        with pytest.raises(OSError):
            os.fstat(made[0])                      # closed (EBADF), not leaked
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.skipif(os.name != "posix", reason="POSIX symbolic links")
    def test_existing_link_at_temp_name_is_not_followed(self, ids, tmp_path, monkeypatch):
        # mkstemp opens with O_CREAT | O_EXCL: a name that already exists
        # (here a symbolic link to a victim file) is never opened.
        import tempfile
        env = v.seal(b"x", [ids["A"].public_key], AD)
        (tmp_path / "env.bin").write_bytes(env)
        victim = tmp_path / "victim"
        victim.write_bytes(b"keep")
        names = iter(["planted", "fresh"])
        monkeypatch.setattr(tempfile, "_RandomNameSequence", lambda: names)
        (tmp_path / ".out.bin.planted.partial").symlink_to(victim)
        tempfile._name_sequence = None
        try:
            v.open_file(tmp_path / "env.bin", tmp_path / "out.bin", ids["A"], AD)
        finally:
            tempfile._name_sequence = None
        assert next(names, None) is None          # the planted name was tried, then "fresh"
        assert victim.read_bytes() == b"keep"
        assert (tmp_path / "out.bin").read_bytes() == b"x"


# ---------------------------------------------------------------------------
# Signer trailer (SPEC-v2.md 9.3)
# ---------------------------------------------------------------------------


class TestSigner:
    def test_verified_unverified_required(self, ids, signer):
        A, B = ids["A"], ids["B"]
        m = os.urandom(60_000)
        for pad in (False, True):
            env = v.seal(m, [A.public_key, B.public_key], AD, signer=signer, pad=pad)
            assert v.inspect(env).signed
            pt, r = v.open_envelope(env, B, AD, trusted_signers=[signer.public_key])
            assert pt == m and r.signer == "verified" and r.signer_kid == v.key_id(signer.public_key)
            assert r.message_length == len(m)
            pt, r = v.open_envelope(env, B, AD)
            assert pt == m and r.signer == "unverified"
            assert try_open(env, B, require_signer=True)[0] == "SignerError"
            other = v.SignerKey.generate()
            assert try_open(env, B, trusted_signers=[other.public_key], require_signer=True)[0] == "SignerError"
            pt, r = v.open_envelope(env, B, AD, trusted_signers={v.key_id(signer.public_key): signer.public_key},
                                    require_signer=True)
            assert r.signer == "verified"

    def test_unsigned_with_require_signer(self, ids):
        env = v.seal(b"m", [ids["A"].public_key], AD)
        assert try_open(env, ids["A"], require_signer=True)[0] == "SignerError"

    def test_holdback(self, ids, signer):
        # A streaming opener releases nothing of the last 53 829 message bytes
        # before the signature verified.
        m = os.urandom(100_000)
        env = v.seal(m, [ids["A"].public_key], AD, signer=signer)
        P_end = len(env)

        class Watch(io.BytesIO):
            pass

        out = Watch()
        # Tamper the last chunk: everything before it is released, but the
        # held-back tail of the message never is.
        outcome = None
        try:
            v.open_stream(io.BytesIO(_flip(env, P_end - 20)), out, ids["A"], AD)
        except v.DecryptionError:
            outcome = "DecryptionError"
        assert outcome == "DecryptionError"
        trailer = v.TRAILER_FIXED_LEN + 48
        assert len(out.getvalue()) <= len(m) + trailer - v.TRAILER_MAX_LEN

    def _signed_raw(self, ids, signer, m, kids, ad=AD, sig_m=None, recipients=None, flags=v.FLAG_SIGNED,
                    tweak=None):
        recipients = recipients or [ids["A"].public_key]
        kids = sorted(kids)
        skid = v.key_id(signer.public_key)
        sig_m = m if sig_m is None else sig_m
        sig = signer._sign(v._sigmsg(1, skid, ad, kids, hashlib.sha512(sig_m).digest(), len(sig_m)))
        trailer = skid + b"".join(kids) + len(kids).to_bytes(2, "big") + sig
        if tweak:
            trailer = tweak(trailer)
        return raw_envelope(m + trailer, recipients, ad, flags=flags)

    def test_swapped_message_fails(self, ids, signer):
        # A co-recipient that knows the file key swaps the message.
        kid = v.key_id(ids["A"].public_key)
        env = self._signed_raw(ids, signer, b"forged", [kid], sig_m=b"original")
        assert try_open(env, ids["A"], trusted_signers=[signer.public_key])[0] == "SignerError"
        # Without the signer key it is reported unverified, never verified.
        assert v.open_envelope(env, ids["A"], AD)[1].signer == "unverified"

    def test_forwarded_to_unlisted_recipient(self, ids, signer):
        # B re-encrypts M and the trailer (listing only B) to C.
        env = self._signed_raw(ids, signer, b"m", [v.key_id(ids["B"].public_key)],
                               recipients=[ids["C"].public_key])
        assert try_open(env, ids["C"], trusted_signers=[signer.public_key])[0] == "SignerError"
        # TSEAL-00102 (SPEC-v2.md 9.3 step 3): without the signer key the
        # trailer is unauthenticated, binding is skipped, result unverified.
        outcome, pt, _, r = try_open(env, ids["C"])
        assert outcome == "OK" and pt == b"m" and r.signer == "unverified"
        assert try_open(env, ids["C"], require_signer=True)[0] == "SignerError"

    def test_reencrypt_to_listed_recipient_is_accepted(self, ids, signer):
        kids = [v.key_id(ids["A"].public_key), v.key_id(ids["B"].public_key)]
        env = self._signed_raw(ids, signer, b"m", kids, recipients=[ids["B"].public_key])
        assert v.open_envelope(env, ids["B"], AD, trusted_signers=[signer.public_key])[1].signer == "verified"

    @pytest.mark.parametrize("tweak", ["n0", "n_big", "unsorted", "sig", "signer_kid", "short"])
    def test_malformed_trailer(self, ids, signer, tweak):
        kA = v.key_id(ids["A"].public_key)
        kids = [kA, v.key_id(ids["B"].public_key)]
        hi, lo = max(kids), min(kids)
        sig_off = -v.MLDSA87_SIG_LEN
        tweaks = {
            "n0": lambda t: t[: sig_off - 2] + b"\x00\x00" + t[sig_off:],
            "n_big": lambda t: t[: sig_off - 2] + (1025).to_bytes(2, "big") + t[sig_off:],
            "unsorted": lambda t: t[:48] + hi + lo + t[48 + 96:],
            "sig": lambda t: t[:-1] + bytes([t[-1] ^ 1]),
            "signer_kid": lambda t: bytes([t[0] ^ 1]) + t[1:],
            "short": lambda t: t[-4700:],
        }
        if tweak == "short":
            env = raw_envelope(b"\x01" * 4700, [ids["A"].public_key], AD, flags=v.FLAG_SIGNED)
        else:
            env = self._signed_raw(ids, signer, b"payload", kids, tweak=tweaks[tweak])
        trusted = [signer.public_key]
        outcome = try_open(env, ids["A"], trusted_signers=trusted, require_signer=True)[0]
        assert outcome == "SignerError"

    def test_flag_without_trailer_is_signer_error_after_payload(self, ids):
        # SIGNED set, payload authenticates, trailer garbage: SignerError
        # (not DecryptionError), and only after every chunk verified.
        env = raw_envelope(os.urandom(10), [ids["A"].public_key], AD, flags=v.FLAG_SIGNED)
        assert try_open(env, ids["A"])[0] == "SignerError"
        assert try_open(_flip(env, len(env) - 1), ids["A"])[0] == "DecryptionError"

    def test_signer_kids_argument(self, ids, signer):
        with pytest.raises(v.InvalidFormat):
            v.seal(b"m", [ids["A"].public_key], AD, signer=signer, signer_recipient_kids=[])
        with pytest.raises(v.InvalidFormat):
            v.seal(b"m", [ids["A"].public_key], AD, signer_recipient_kids=[bytes(48)])
        k = v.key_id(ids["A"].public_key)
        with pytest.raises(v.InvalidFormat):
            v.seal(b"m", [ids["A"].public_key], AD, signer=signer, signer_recipient_kids=[k, k])

    def test_signatures_are_hedged(self, ids, signer):
        a = v.seal(b"m", [ids["A"].public_key], AD, signer=signer)
        b = v.seal(b"m", [ids["A"].public_key], AD, signer=signer)
        assert v.open_envelope(a, ids["A"], AD)[0] == v.open_envelope(b, ids["A"], AD)[0] == b"m"


# ---------------------------------------------------------------------------
# 256 MiB round trip in constant memory (V2.2 acceptance)
# ---------------------------------------------------------------------------


class _PatternSource(io.RawIOBase):
    """A deterministic source of `size` bytes that never holds more than one read in memory."""

    def __init__(self, size: int) -> None:
        self.left = size
        self.block = bytes(range(256)) * 256

    def readable(self):
        return True

    def read(self, n=-1):
        n = self.left if n is None or n < 0 else min(n, self.left)
        if n <= 0:
            return b""
        self.left -= n
        reps, rem = divmod(n, len(self.block))
        return self.block * reps + self.block[:rem]


class _HashSink(io.RawIOBase):
    def __init__(self) -> None:
        self.h = hashlib.sha256()
        self.n = 0

    def writable(self):
        return True

    def write(self, b):
        self.h.update(b)
        self.n += len(b)
        return len(b)


@pytest.mark.skipif(os.environ.get("OSTRAKON_SEAL_V2_SKIP_SLOW") == "1", reason="slow test skipped")
class TestConstantMemory:
    SIZE = 256 << 20

    def test_256_mib_round_trip(self, ids, tmp_path):
        expected = hashlib.sha256()
        src = _PatternSource(self.SIZE)
        while True:
            b = src.read(1 << 20)
            if not b:
                break
            expected.update(b)
        env_path = tmp_path / "big.ts2"
        tracemalloc.start()
        try:
            with open(env_path, "wb") as o:
                v.seal_stream(_PatternSource(self.SIZE), o, [ids["A"].public_key], AD, length=self.SIZE)
            _, seal_peak = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            sink = _HashSink()
            with open(env_path, "rb") as i:
                v.open_stream(i, sink, ids["A"], AD)
            _, open_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert env_path.stat().st_size == v.envelope_size(1, 1, len(AD), self.SIZE)
        assert sink.n == self.SIZE and sink.h.digest() == expected.digest()
        # Constant memory: peaks are a few blocks, not a fraction of 256 MiB.
        assert seal_peak < 2 << 20, seal_peak
        assert open_peak < 2 << 20, open_peak
        env_path.unlink()


# ---------------------------------------------------------------------------
# HPKE layer against Wycheproof hpke_mlkem1024_* (TSEAL-00070, remediation V2.3)
# ---------------------------------------------------------------------------
#
# Profile 0x01 is HPKE (RFC 9180) base mode with KEM 0x0042 ML-KEM-1024, KDF
# 0x0002 HKDF-SHA384, AEAD 0x0002 AES-256-GCM: exactly the Wycheproof suite.
# The reference wraps the file key with `cryptography`'s single-shot
# Suite.encrypt/decrypt, which takes no AAD, so the library path consumes
# only the records with an empty aad. Every record (any aad) also runs
# through a 30-line RFC 9180 key schedule written here over the library's
# ML-KEM-1024 decapsulation and AES-256-GCM; that schedule is checked against
# the library on fresh encryptions, so it is a validated oracle for the
# parameters the profile claims and for ML-KEM implicit rejection inside
# HPKE (ImplicitRejection, Strcmp, MalleableCiphertext, ModifiedEnc).
# hpke_mlkem1024_sequence_test.json is not consumed: v2 opens exactly one
# message per HPKE context (sequence number 0).

UPSTREAM_DATA = REPO / "tools" / "upstream-vectors" / "data"


def _rows(name):
    unh = lambda s: b"" if s == "-" else bytes.fromhex(s)  # noqa: E731
    out = []
    for ln in (UPSTREAM_DATA / name).read_text(encoding="ascii").splitlines():
        if ln and not ln.startswith("#"):
            f = ln.split()
            out.append([int(f[0]), f[1], [] if f[2] == "-" else f[2].split(",")] + [unh(x) for x in f[3:]])
    return out


HPKE_DECRYPT = _rows("wycheproof-hpke-mlkem1024-decrypt.txt")
HPKE_ENCAP = _rows("wycheproof-hpke-mlkem1024-encap.txt")
_SUITE_ID = b"HPKE" + (0x0042).to_bytes(2, "big") + (0x0002).to_bytes(2, "big") + (0x0002).to_bytes(2, "big")


def _labeled_extract(salt, label, ikm):
    import hmac as _hmac
    return _hmac.new(salt or bytes(48), b"HPKE-v1" + _SUITE_ID + label + ikm, hashlib.sha384).digest()


def _labeled_expand(prk, label, info, n):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    return HKDFExpand(hashes.SHA384(), n, n.to_bytes(2, "big") + b"HPKE-v1" + _SUITE_ID + label + info).derive(prk)


def _hpke_open_base(seed, enc, info, aad, ct):
    """RFC 9180 SetupBaseR + Open (sequence 0), ML-KEM-1024 per draft-ietf-hpke-pq."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric import mlkem
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(enc) != 1568:
        raise ValueError("enc length")
    ss = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed).decapsulate(enc)
    ctx = (b"\x00" + _labeled_extract(b"", b"psk_id_hash", b"")
           + _labeled_extract(b"", b"info_hash", info))
    secret = _labeled_extract(ss, b"secret", b"")
    key = _labeled_expand(secret, b"key", ctx, 32)
    nonce = _labeled_expand(secret, b"base_nonce", ctx, 12)
    try:
        return AESGCM(key).decrypt(nonce, ct, aad)
    except InvalidTag:
        raise ValueError("tag") from None


class TestWycheproofHPKE:
    def test_files_present(self):
        assert len(HPKE_DECRYPT) == 45 and len(HPKE_ENCAP) == 22

    def test_key_schedule_matches_library(self, ids):
        suite = v._PROFILES[1].suite
        A = ids["A"]
        for info in (b"", b"x", v._WRAP_INFO + bytes(16)):
            out = suite.encrypt(b"file key " * 4, A.public_key._obj, info=info)
            assert _hpke_open_base(A.seed(), out[:1568], info, b"", out[1568:]) == b"file key " * 4

    @pytest.mark.parametrize("rec", HPKE_DECRYPT, ids=lambda r: f"tc{r[0]}")
    def test_open_rfc9180(self, rec):
        tc, result, flags, seed, info, aad, enc, ct, pt = rec
        if result in ("valid", "acceptable"):
            assert _hpke_open_base(seed, enc, info, aad, ct) == pt
        else:
            with pytest.raises(ValueError):
                _hpke_open_base(seed, enc, info, aad, ct)

    @pytest.mark.parametrize("rec", [r for r in HPKE_DECRYPT if r[5] == b""], ids=lambda r: f"tc{r[0]}")
    def test_open_library_single_shot(self, rec):
        # The exact call the reference makes in opening step 4.
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.asymmetric import mlkem
        tc, result, flags, seed, info, aad, enc, ct, pt = rec
        sk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
        if result == "valid":
            assert v._PROFILES[1].suite.decrypt(enc + ct, sk, info=info) == pt
        else:
            with pytest.raises((InvalidTag, ValueError)):
                v._PROFILES[1].suite.decrypt(enc + ct, sk, info=info)

    @pytest.mark.parametrize("rec", HPKE_ENCAP, ids=lambda r: f"tc{r[0]}")
    def test_recipient_key(self, rec):
        tc, result, flags, pk = rec[:4]  # the encap rows also carry ikmE/info/aad/pt/enc/ct (Rust SealBase)
        if result == "valid":
            r = v.RecipientPublicKey.from_bytes(1, pk)
            # A valid key can be sealed to (the all-zero key included).
            assert v.inspect(v.seal(b"m", [r], b"")).nrecip == 1
        else:
            with pytest.raises(v.BadKey):
                v.RecipientPublicKey.from_bytes(1, pk)


# ---------------------------------------------------------------------------
# Byte-exact sealing KATs through the private seams (TSEAL-00070, V2.3)
# ---------------------------------------------------------------------------
#
# conformance/vectors-v2-draft/unit/seal_kat.json fixes the file key, salt,
# stanza order, the stanzas themselves (HPKE encapsulation randomness cannot
# be fixed through `cryptography`) and the ML-DSA-87 signature (hedged), and
# pins every other byte of the envelope. The seams are module-private names
# swapped here only; the conformance runner cannot reach them.

SEAL_KAT = REPO / "ostrakon-seal" / "conformance" / "vectors-v2-draft" / "unit" / "seal_kat.json"


def _gen_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "generate_v2_draft", REPO / "ostrakon-seal" / "conformance" / "scripts" / "generate_v2_draft.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.v is v
    return mod


def _seal_kats():
    import json
    return [r for r in json.loads(SEAL_KAT.read_text()) if r.get("op") == "v2_seal_kat"]


class TestSealKAT:
    @pytest.mark.parametrize("rec", [r for r in _seal_kats() if "message_hex" in r], ids=lambda r: r["name"])
    def test_replay(self, rec):
        g = _gen_module()
        ids_ = [v.Identity.from_seed(i["profile"], bytes.fromhex(i["seed_hex"])) for i in rec["recipients"]]
        signer = v.SignerKey.from_seed(bytes.fromhex(rec["signer_seed_hex"])) if "signer_seed_hex" in rec else None
        sig = bytes.fromhex(rec["signature_hex"]) if "signature_hex" in rec else None
        m, ad = bytes.fromhex(rec["message_hex"]), bytes.fromhex(rec["ad_hex"])
        with g._Seams(bytes.fromhex(rec["file_key_hex"]), bytes.fromhex(rec["salt_hex"]), rec["order"],
                      stanzas=[bytes.fromhex(s) for s in rec["stanzas_hex"]], signature=sig):
            env = v.seal(m, [i.public_key for i in ids_], ad, rec["profile"], ts_ms=rec["ts_ms"],
                         pad=rec["pad"], anonymous=rec["anonymous"], signer=signer)
        assert env.hex() == rec["expected_envelope_hex"]
        # The recorded stanzas and signature are genuine: every recipient opens,
        # and the signature verifies.
        for i in ids_:
            pt, r = v.open_envelope(env, i, ad, trusted_signers=[signer.public_key] if signer else None)
            assert pt == m and r.signer == ("verified" if signer else "unsigned")

    def test_seams_restored(self):
        g = _gen_module()
        before = (v._random_file_key, v._random_salt, v._shuffle, v._make_stanza, v.SignerKey._sign)
        with g._Seams(bytes(32), bytes(24), [0], stanzas=[b""]):
            pass
        assert (v._random_file_key, v._random_salt, v._shuffle, v._make_stanza, v.SignerKey._sign) == before
        assert v._random_file_key() != v._random_file_key()

    @pytest.mark.skipif(os.environ.get("OSTRAKON_SEAL_V2_SLOW") != "1",
                        reason="2^32 + 17-byte stream; set OSTRAKON_SEAL_V2_SLOW=1")
    def test_synthetic_over_4_gib(self):
        g = _gen_module()
        (rec,) = [r for r in _seal_kats() if r.get("message_generator")]
        A = v.Identity.from_seed(1, bytes.fromhex(rec["recipients"][0]["seed_hex"]))
        seams = g._Seams(bytes.fromhex(rec["file_key_hex"]), bytes.fromhex(rec["salt_hex"]), rec["order"],
                         stanzas=[bytes.fromhex(s) for s in rec["stanzas_hex"]])
        eh, en, mh, mn = g.synthetic_round_trip(rec, A, seams)
        assert mn == rec["message_length"] > 1 << 32
        assert mh == rec["expected_message_sha512"]
        assert en == rec["expected_envelope_length"] and eh == rec["expected_envelope_sha512"]


# ---------------------------------------------------------------------------
# Interop with the Rust port (TSEAL-00069)
# ---------------------------------------------------------------------------


RUST_INTEROP = REPO / "ostrakon-seal" / "rust" / "tests" / "v2_interop.py"
RUST_FIXTURE = REPO / "ostrakon-seal" / "rust" / "tests" / "data" / "v2_interop_rust.json"


class TestRustInterop:
    def test_rust_sealed_envelopes_open(self):
        # Envelopes sealed by ostrakon-seal/rust (examples/v2_interop.rs),
        # opened here with keys derived from the same labels; also checks key
        # ids, rewrap payload identity, tag matching and the error classes of
        # tampered copies. Live round trip: bash ostrakon-seal/rust/tests/v2_interop.sh
        import importlib.util

        spec = importlib.util.spec_from_file_location("v2_interop", RUST_INTEROP)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert '"sealed_by": "rust"' in RUST_FIXTURE.read_text(encoding="ascii")
        assert mod.check(RUST_FIXTURE) >= 21


# ---------------------------------------------------------------------------
# Deterministic signed-envelope KATs (TSEAL-00077, V2.7)
# ---------------------------------------------------------------------------
#
# conformance/vectors-v2-draft/signed_kat.json is written by the Rust port's
# cfg(test) seam with ML-DSA-87 rnd = 0^32 (FIPS 204 deterministic) and
# recomputed byte for byte by go/v2/signed_kat_test.go. `cryptography` signs
# hedged only, so Python consumes it verify-only: the harness opens every
# record, and this test checks each recorded signature against this module's
# own SIGMSG construction.

SIGNED_KAT = REPO / "ostrakon-seal" / "conformance" / "vectors-v2-draft" / "signed_kat.json"


def _signed_kats():
    import json
    return [r for r in json.loads(SIGNED_KAT.read_text()) if "signature_kat" in r]


class TestSignedKAT:
    def test_present(self):
        assert len(_signed_kats()) >= 5

    @pytest.mark.parametrize("rec", _signed_kats(), ids=lambda r: r["name"])
    def test_signature_verifies_over_python_sigmsg(self, rec):
        s = rec["signature_kat"]
        k = v.SignerKey.from_seed(bytes.fromhex(s["signer_seed_hex"]))
        assert k.public_key.to_bytes().hex() == s["signer_public_key_hex"]
        kids = [bytes.fromhex(h) for h in s["recipient_kids_hex"]]
        assert kids == v._normalise_kids(kids)
        m = v._sigmsg(v.PROFILE_MLKEM1024, v.key_id(k.public_key), bytes.fromhex(s["ad_hex"]), kids,
                      bytes.fromhex(s["message_sha512_hex"]), s["message_length"])
        sig = bytes.fromhex(s["signature_hex"])
        assert len(sig) == v.MLDSA87_SIG_LEN
        k.public_key._obj.verify(sig, m)
        with pytest.raises(InvalidSignature):
            k.public_key._obj.verify(sig, m[:-1] + bytes([m[-1] ^ 1]))


# ---------------------------------------------------------------------------
# Profile 0x02 seed import and export (TSEAL-00098)
# ---------------------------------------------------------------------------
#
# `cryptography` 51 has no MLKEM1024-P384 DeriveKeyPair, so the module expands
# the 32-byte seed itself the way Go's crypto/hpke does. Three checks: the
# draft-ietf-hpke-pq test vector (skRm -> pkRm, and its shared secret through
# the imported halves), a byte-for-byte comparison with Go's
# sealv2.NewIdentityFromSeed over many seeds (go/v2/testdata/seedpk, skipped
# without a Go toolchain unless OSTRAKON_SEAL_V2_INTEROP=require), and the
# rejection-sampling rule for P-384 scalar candidates.

HPKE_PQ_P384 = Path(__file__).resolve().parent / "testdata" / "hpke_pq_mlkem1024_p384.json"
GO_SEAL_DIR = REPO / "ostrakon-seal" / "go"


def _go_seed_public_keys(lines):
    """Run go/v2/testdata/seedpk over '<profile> <seed hex>' lines."""
    import shutil
    import subprocess

    go = shutil.which("go")
    if go is None:
        if os.environ.get("OSTRAKON_SEAL_V2_INTEROP") == "require":
            pytest.fail("Go toolchain not found (OSTRAKON_SEAL_V2_INTEROP=require)")
        pytest.skip("Go toolchain not found; set OSTRAKON_SEAL_V2_INTEROP=require to fail instead")
    out = subprocess.run(
        [go, "run", "./v2/testdata/seedpk"], cwd=GO_SEAL_DIR, input="".join(l + "\n" for l in lines),
        capture_output=True, text=True, timeout=600, check=True,
    )
    res = out.stdout.split("\n")[:-1]
    assert len(res) == len(lines), out.stderr
    return res


class TestProfile2Seed:
    def test_hpke_pq_vector(self):
        import json

        from cryptography.hazmat.primitives.asymmetric import ec

        rec = json.loads(HPKE_PQ_P384.read_text(encoding="ascii"))
        assert rec["kem_id"] == 0x0051
        ident = v.Identity.from_seed(v.PROFILE_MLKEM1024_P384, bytes.fromhex(rec["skRm"]))
        assert ident.public_key.to_bytes().hex() == rec["pkRm"]
        assert ident.seed().hex() == rec["skRm"]
        # The imported halves decapsulate the vector's enc to its shared secret.
        enc = bytes.fromhex(rec["enc"])
        ct_pq, ct_t = enc[: v.MLKEM1024_CT_LEN], enc[v.MLKEM1024_CT_LEN:]
        mk, ek = v._mlkem1024_p384_from_seed(bytes.fromhex(rec["skRm"]))
        ss_pq = mk.decapsulate(ct_pq)
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ct_t)
        ss_t = ek.exchange(ec.ECDH(), peer)
        ek_t = bytes.fromhex(rec["pkRm"])[v.MLKEM1024_PK_LEN:]
        ss = hashlib.sha3_256(ss_pq + ss_t + ct_t + ek_t + b"MLKEM1024-P384").digest()
        assert ss.hex() == rec["shared_secret"]

    def test_round_trip_through_seed(self):
        a = v.Identity.generate(v.PROFILE_MLKEM1024_P384)
        b = v.Identity.from_seed(v.PROFILE_MLKEM1024_P384, a.seed())
        assert b.public_key == a.public_key and b.seed() == a.seed()
        env = v.seal(b"hybrid seed", [a.public_key], AD, v.PROFILE_MLKEM1024_P384)
        assert v.open_envelope(env, b, AD)[0] == b"hybrid seed"
        env = v.seal(b"other way", [b.public_key], AD, v.PROFILE_MLKEM1024_P384)
        assert v.open_envelope(env, a, AD)[0] == b"other way"

    def test_deterministic_and_distinct(self):
        s = bytes(range(32))
        assert v.Identity.from_seed(2, s).public_key == v.Identity.from_seed(2, bytearray(s)).public_key
        assert v.Identity.from_seed(2, s).public_key != v.Identity.from_seed(2, bytes(32)).public_key

    @pytest.mark.parametrize("n", [0, 31, 33, 64, 96])
    def test_wrong_seed_length_is_bad_key(self, n):
        with pytest.raises(v.BadKey):
            v.Identity.from_seed(v.PROFILE_MLKEM1024_P384, bytes(n))

    def test_p384_rejection_sampling(self):
        # A zero candidate and one equal to the group order are skipped (never
        # reduced), as in Go's crypto/hpke P-384 key import; the next one is taken.
        n = v._P384_ORDER
        cands = [bytes(48), n.to_bytes(48, "big"), (n + 1).to_bytes(48, "big"), b"\xff" * 48,
                 (n - 1).to_bytes(48, "big"), (5).to_bytes(48, "big")]
        it = iter(cands)
        assert v._p384_scalar_from_stream(lambda k: next(it)) == n - 1
        it = iter([bytes(48), (1).to_bytes(48, "big")])
        assert v._p384_scalar_from_stream(lambda k: next(it)) == 1

    def test_shake_stream_is_sequential(self):
        s = v._ShakeStream(b"seed")
        parts = s.read(64) + s.read(48) + s.read(48) + s.read(1)
        assert parts == hashlib.shake_256(b"seed").digest(161)

    def test_matches_go_for_many_seeds(self):
        # 512 seeds from a fixed stream, 64 fresh ones, and edge patterns.
        seeds = [hashlib.shake_256(b"TSEAL-00098 seed %d" % i).digest(32) for i in range(512)]
        seeds += [os.urandom(32) for _ in range(64)]
        seeds += [bytes(32), b"\xff" * 32, bytes(range(32))]
        p1 = [hashlib.shake_256(b"TSEAL-00098 p1 %d" % i).digest(64) for i in range(16)]
        bad = [(2, bytes(31)), (2, bytes(64)), (1, bytes(32))]
        lines = ([f"2 {s.hex()}" for s in seeds] + [f"1 {s.hex()}" for s in p1]
                 + [f"{p} {s.hex()}" for p, s in bad])
        go = _go_seed_public_keys(lines)
        want = ([v.Identity.from_seed(2, s).public_key.to_bytes().hex() for s in seeds]
                + [v.Identity.from_seed(1, s).public_key.to_bytes().hex() for s in p1])
        for p, s in bad:
            with pytest.raises(v.BadKey):
                v.Identity.from_seed(p, s)
            want.append("ERR BadKey")
        mism = [i for i, (g, w) in enumerate(zip(go, want)) if g != w]
        assert not mism, f"{len(mism)} of {len(want)} seeds differ from Go, first at index {mism[0]}"

    def test_epoch_identity_profile2_from_seed(self):
        S = v.SignerKey.generate()
        e, b = v.issue_epoch_key(S, v.PROFILE_MLKEM1024_P384, seq=1)
        assert len(e.seed()) == v.HYBRID_SEED_LEN
        e2 = v.Identity.from_epoch_seed(e.seed(), b.to_bytes(), S.public_key)
        assert e2.public_key == e.public_key and e2.epoch_identity_kid == e.epoch_identity_kid


# ---------------------------------------------------------------------------
# draft-ietf-hpke-pq-05 test vector for KEM 0x0051 (TSEAL-00113)
# ---------------------------------------------------------------------------
#
# The KEM 0x0051 MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM record of the
# IETF HPKE working group's test-vectors.json at tag draft-ietf-hpke-pq-05,
# pinned by commit and SHA-256 in tools/upstream-vectors/manifest.json
# (data/hpke-pq-mlkem1024-p384.txt). The vector set was regenerated for -05,
# so this is a different key pair and encapsulation from the older copy of
# Go's testdata used by TestProfile2Seed. Checked here: seed -> public key,
# the two KEM halves and the combiner -> shared_secret, the deterministic
# encapsulation (P-384 half from ikmE[32:]; ML-KEM half through kyber-py's
# _encaps_internal when that generator dependency is installed), the RFC 9180
# key schedule, the ten sequential AES-256-GCM records, and a single-shot
# open through the decapsulator path. DeriveKeyPair(ikmR) -> skRm is not
# checked here: the seed is the interchange form and this module has no
# DeriveKeyPair (Go's unit test checks it through crypto/hpke).


def _hpke_pq_rows():
    rows = {"seal": [], "export": []}
    for ln in (UPSTREAM_DATA / "hpke-pq-mlkem1024-p384.txt").read_text(encoding="ascii").splitlines():
        if not ln or ln.startswith("#"):
            continue
        kind, *f = ln.split()
        if kind == "seal":
            rows["seal"].append([int(f[0])] + [b"" if x == "-" else bytes.fromhex(x) for x in f[1:]])
        elif kind == "export":
            rows["export"].append([bytes.fromhex(f[0]), int(f[1]), bytes.fromhex(f[2])])
        else:
            rows[kind] = [b"" if x == "-" else bytes.fromhex(x) for x in f]
    return rows


HPKE_PQ_05 = _hpke_pq_rows()


class TestHpkePqDraft05:
    def test_seed_to_public_key(self):
        _ikm_r, sk_rm, pk_rm = HPKE_PQ_05["key"]
        ident = v.Identity.from_seed(v.PROFILE_MLKEM1024_P384, sk_rm)
        assert ident.public_key.to_bytes() == pk_rm
        assert ident.seed() == sk_rm
        assert v.RecipientPublicKey.from_bytes(v.PROFILE_MLKEM1024_P384, pk_rm) == ident.public_key

    def test_decap_and_combiner(self):
        from cryptography.hazmat.primitives.asymmetric import ec

        _ikm_r, sk_rm, pk_rm = HPKE_PQ_05["key"]
        _ikm_e, enc, ss = HPKE_PQ_05["encap"]
        assert len(enc) == v.MLKEM1024_CT_LEN + 97
        mk, ek = v._mlkem1024_p384_from_seed(sk_rm)
        ct_pq, ct_t = enc[: v.MLKEM1024_CT_LEN], enc[v.MLKEM1024_CT_LEN:]
        ss_pq = mk.decapsulate(ct_pq)
        ss_t = ek.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ct_t))
        got = hashlib.sha3_256(ss_pq + ss_t + ct_t + pk_rm[v.MLKEM1024_PK_LEN:] + b"MLKEM1024-P384").digest()
        assert got == ss

    def test_deterministic_encapsulation(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        _ikm_r, _sk_rm, pk_rm = HPKE_PQ_05["key"]
        ikm_e, enc, _ss = HPKE_PQ_05["encap"]
        assert len(ikm_e) == 32 + 48
        # P-384 half: the ephemeral scalar is ikmE[32:80] (a valid scalar here).
        d = int.from_bytes(ikm_e[32:], "big")
        assert 0 < d < v._P384_ORDER
        eph = ec.derive_private_key(d, ec.SECP384R1())
        pub = eph.public_key().public_bytes(serialization.Encoding.X962,
                                            serialization.PublicFormat.UncompressedPoint)
        assert pub == enc[v.MLKEM1024_CT_LEN:]
        # ML-KEM-1024 half: Encaps with m = ikmE[:32]. cryptography has no
        # derandomised Encaps; kyber-py is a generator-only dependency.
        kyber = pytest.importorskip("kyber_py.ml_kem")
        _k, ct = kyber.ML_KEM_1024._encaps_internal(pk_rm[: v.MLKEM1024_PK_LEN], ikm_e[:32])
        assert ct == enc[: v.MLKEM1024_CT_LEN]

    def test_key_schedule_and_sequence(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        _ikm_e, _enc, ss = HPKE_PQ_05["encap"]
        info, key, base_nonce, exp_secret = HPKE_PQ_05["schedule"]
        sid = v._hpke_suite_id(v.PROFILE_MLKEM1024_P384)
        ctx = (b"\x00" + v._hpke_labeled_extract(sid, b"", b"psk_id_hash", b"")
               + v._hpke_labeled_extract(sid, b"", b"info_hash", info))
        secret = v._hpke_labeled_extract(sid, ss, b"secret", b"")
        assert v._hpke_labeled_expand(sid, secret, b"key", ctx, 32) == key
        assert v._hpke_labeled_expand(sid, secret, b"base_nonce", ctx, 12) == base_nonce
        assert v._hpke_labeled_expand(sid, secret, b"exp", ctx, 48) == exp_secret
        assert len(HPKE_PQ_05["seal"]) == 10
        for seq, aad, nonce, pt, ct in HPKE_PQ_05["seal"]:
            assert nonce == (int.from_bytes(base_nonce, "big") ^ seq).to_bytes(12, "big")
            assert AESGCM(key).encrypt(nonce, pt, aad) == ct
            assert AESGCM(key).decrypt(nonce, ct, aad) == pt
        for ctx_e, n, val in HPKE_PQ_05["export"]:
            assert v._hpke_labeled_expand(sid, exp_secret, b"sec", ctx_e, n) == val

    def test_open_through_decapsulator_path(self):
        # A v2 stanza is sequence 0 with aad "". The vector's first record has
        # aad "Count-0", so sequence 0 is rebuilt with an empty aad under the
        # vector's key and base_nonce and opened through the module's
        # custodian path (the code that opens a profile-0x02 stanza): vector
        # enc -> custodian halves -> combiner -> key schedule -> AES-256-GCM.
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        _ikm_r, sk_rm, pk_rm = HPKE_PQ_05["key"]
        _ikm_e, enc, _ss = HPKE_PQ_05["encap"]
        info, key, base_nonce, _exp = HPKE_PQ_05["schedule"]
        mk, ek = v._mlkem1024_p384_from_seed(sk_rm)

        def exchange(point):
            return ek.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point))

        pub = v.RecipientPublicKey.from_bytes(v.PROFILE_MLKEM1024_P384, pk_rm)
        ident = v.Identity.from_decapsulator(pub, mk.decapsulate, exchange)
        pt = HPKE_PQ_05["seal"][0][3]
        ct = AESGCM(key).encrypt(base_nonce, pt, b"")
        p = v._PROFILES[v.PROFILE_MLKEM1024_P384]
        assert v._open_stanza_with_custodian(p, ident, enc + ct, info) == pt
        bad = bytearray(enc)
        bad[10] ^= 1
        assert v._open_stanza_with_custodian(p, ident, bytes(bad) + ct, info) is None

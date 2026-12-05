# SPDX-License-Identifier: Apache-2.0

"""Tests for OstrakonSeal v2 DRAFT random-access opening (SPEC-v2.md 11,
"Random access"; TSEAL-00099). Mirrored by ../go/v2/random_access_test.go
and ../rust/src/v2/random_access_tests.rs.

Run: python3 -m pytest test_ostrakon_seal_v2_random_access.py -q
"""
from __future__ import annotations

import hashlib
import io
import os

import pytest

import ostrakon_seal_v2 as v

AD = b"record-0001"
CHUNK = v.CHUNK_SIZE
E = CHUNK + v.AEAD_TAG_LEN


@pytest.fixture(scope="module")
def keys():
    return {"A": v.Identity.generate(), "B": v.Identity.generate(), "H": v.Identity.generate(2),
            "S": v.SignerKey.generate()}


def raw_envelope(p: bytes, recipients, ad: bytes = AD, flags: int = 0) -> bytes:
    fixed = v._fixed(0, 1, flags, len(ad), len(recipients))
    fk = os.urandom(32)
    stanzas = [v._make_stanza(fk, r, fixed, False) for r in recipients]
    out = io.BytesIO()
    out.write(fixed + b"".join(stanzas) + v._header_mac(fk, fixed, stanzas, ad) + ad)
    salt = os.urandom(v.SALT_LEN)
    key, base, com = v._cobblestone_keys(fk, salt, v._payload_context(fixed[:14], ad))
    out.write(salt + com)
    w = v._ChunkWriter(out, key, base)
    w.write(p)
    w.finish()
    return out.getvalue()


def padded(body: bytes, pad_byte: int = 0) -> bytes:
    total = v.padme(8 + len(body))
    return len(body).to_bytes(8, "big") + body + bytes([pad_byte]) * (total - 8 - len(body))


def signed_raw(S, m: bytes, kids, recipient, sig_m=None, n_override=None) -> bytes:
    kids = sorted(kids)
    skid = v.key_id(S.public_key)
    sig_m = m if sig_m is None else sig_m
    sig = S._sign(v._sigmsg(1, skid, AD, kids, hashlib.sha512(sig_m).digest(), len(sig_m)))
    n = len(kids) if n_override is None else n_override
    return raw_envelope(m + skid + b"".join(kids) + n.to_bytes(2, "big") + sig, [recipient], AD, v.FLAG_SIGNED)


@pytest.mark.parametrize("n", [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 100])
def test_round_trip(keys, n):
    A, B, S = keys["A"], keys["B"], keys["S"]
    m = os.urandom(n)
    for kw in ({}, {"pad": True}, {"signer": S}, {"pad": True, "signer": S}, {"anonymous": True}):
        env = v.seal(m, [B.public_key, A.public_key], AD, **kw)
        for src in (env, io.BytesIO(env)):
            r = v.open_random_access(src, A, AD)
            assert r.message_length == n
            assert r.signed == ("signer" in kw)
            assert (r.nrecip, r.ad, r.profile) == (2, AD, 1)
            assert r.recipient_kid == v.key_id(A.public_key)
            assert not hasattr(r, "signer")
            for off, ln in ((0, n), (0, 5), (n // 2, CHUNK + 7), (max(n - 3, 0), 10), (CHUNK - 2, 4), (n + 5, 3)):
                assert r.read_at(off, ln) == m[off:off + ln], (kw, off, ln)
        full, _ = v.open_envelope(env, A, AD)
        assert v.open_random_access(env, A, AD).read_at(0, n + 1) == full


def test_open_failures(keys):
    A, B, H = keys["A"], keys["B"], keys["H"]
    m = os.urandom(2 * CHUNK + 10)
    env = v.seal(m, [A.public_key], AD)
    hl = v.inspect(env).header_length
    pay = hl + v.SALT_LEN + v.COMMITMENT_LEN

    def flip(i):
        t = bytearray(env)
        t[i] ^= 1
        return bytes(t)

    cases = [
        ("header MAC", flip(hl - len(AD) - 1), A, AD, v.DecryptionError),
        ("AD", env, A, b"record-0002", v.DecryptionError),
        ("salt", flip(hl), A, AD, v.DecryptionError),
        ("commitment", flip(hl + v.SALT_LEN), A, AD, v.DecryptionError),
        ("final chunk", flip(len(env) - 1), A, AD, v.DecryptionError),
        ("truncated 1", env[:-1], A, AD, v.DecryptionError),
        ("cut at boundary", env[:pay + 2 * E], A, AD, v.DecryptionError),
        ("cut to 15", env[:pay + 2 * E + 15], A, AD, v.DecryptionError),
        ("no chunks", env[:pay], A, AD, v.DecryptionError),
        ("no payload", env[:hl + 10], A, AD, v.DecryptionError),
        ("extended 1", env + b"\x00", A, AD, v.DecryptionError),
        ("extended chunk", env + bytes(E), A, AD, v.DecryptionError),
        ("wrong identity", env, B, AD, v.NoMatchingRecipient),
        ("wrong profile", env, H, AD, v.BadKey),
        ("bad variant", env[:6] + b"\x04" + env[7:], A, AD, v.InvalidFormat),
        ("truncated header", env[:v.FIXED_LEN + 5], A, AD, v.InvalidFormat),
    ]
    for name, e, ident, ad, exc in cases:
        with pytest.raises(exc):
            v.open_random_access(e, ident, ad)
            pytest.fail(name)


def test_chunk_tamper_spends_reader(keys):
    A = keys["A"]
    m = os.urandom(3 * CHUNK + 10)
    env = v.seal(m, [A.public_key], AD)
    pay = len(env) - (len(m) + 16 * 4)
    bad = bytearray(env)
    bad[pay + E + 5] ^= 0x80                       # chunk 1
    r = v.open_random_access(bytes(bad), A, AD)    # chunk 1 is not read at open
    assert r.read_at(0, 100) == m[:100]
    with pytest.raises(v.DecryptionError):
        r.read_at(CHUNK + 1, 10)
    with pytest.raises(v.DecryptionError):
        r.read_at(0, 10)                           # spent after a failure
    sw = bytearray(env)
    sw[pay:pay + E], sw[pay + E:pay + 2 * E] = env[pay + E:pay + 2 * E], env[pay:pay + E]
    r = v.open_random_access(bytes(sw), A, AD)
    with pytest.raises(v.DecryptionError):
        r.read_at(0, 1)                            # reordered chunks


def test_source_that_shrinks(keys, tmp_path):
    A = keys["A"]
    m = os.urandom(3 * CHUNK + 10)
    env = v.seal(m, [A.public_key], AD)
    path = tmp_path / "env"
    path.write_bytes(env)
    with open(path, "rb", buffering=0) as f:
        r = v.open_random_access(f, A, AD)
        assert r.read_at(CHUNK + 3, 4) == m[CHUNK + 3: CHUNK + 7]
        os.truncate(path, len(env) - 2 * E)
        with pytest.raises(v.DecryptionError):
            r.read_at(CHUNK + 3, 4)


def test_padding(keys):
    A = keys["A"]
    body = os.urandom(3 * CHUNK + 500)
    with pytest.raises(v.DecryptionError):          # non-zero padding in the final chunk
        v.open_random_access(raw_envelope(padded(body, 1), [A.public_key], flags=v.FLAG_PADDED), A, AD)
    for ln in (len(body) + (1 << 20), 0):           # 8 + LEN > len(P); Padme rule broken
        p = ln.to_bytes(8, "big") + padded(body)[8:]
        with pytest.raises(v.DecryptionError):
            v.open_random_access(raw_envelope(p, [A.public_key], flags=v.FLAG_PADDED), A, AD)
    with pytest.raises(v.DecryptionError):          # P shorter than the prefix
        v.open_random_access(raw_envelope(b"\x00" * 3, [A.public_key], flags=v.FLAG_PADDED), A, AD)
    # 8 + LEN = 2^21 + 1: Padme pads to 2^21 + 65 536, so chunks 129-131 are
    # all padding. Non-zero padding there: random access opens (that chunk is
    # never read), a full open rejects.
    blen = (1 << 21) - 7
    p = bytearray(padded(bytes(blen)))
    mid = ((8 + blen) // CHUNK + 1) * CHUNK
    p[mid + 3] = 7
    env = raw_envelope(bytes(p), [A.public_key], flags=v.FLAG_PADDED)
    r = v.open_random_access(env, A, AD)
    assert r.message_length == blen
    assert r.read_at(0, 16) == bytes(16)
    assert r.read_at(blen - 1, 1) == b"\x00"
    with pytest.raises(v.DecryptionError):
        v.open_envelope(env, A, AD)


def test_signed_reports_no_signer_and_checks_structure_only(keys):
    A, B, S = keys["A"], keys["B"], keys["S"]
    m = os.urandom(CHUNK + 77)
    ka = [v.key_id(A.public_key)]
    for name, env in (("not listed", signed_raw(S, m, [v.key_id(B.public_key)], A.public_key)),
                      ("bad sig", signed_raw(S, m, ka, A.public_key, sig_m=b"other"))):
        r = v.open_random_access(env, A, AD)
        assert r.signed and r.message_length == len(m), name
        assert r.read_at(0, len(m) + 100) == m, name
    for name, env in (("N=0", signed_raw(S, m, ka, A.public_key, n_override=0)),
                      ("N=1025", signed_raw(S, m, ka, A.public_key, n_override=1025)),
                      ("N too big", signed_raw(S, b"", ka, A.public_key, n_override=2)),
                      ("short", raw_envelope(os.urandom(v.TRAILER_MIN_LEN - 1), [A.public_key],
                                             flags=v.FLAG_SIGNED))):
        with pytest.raises(v.SignerError):
            v.open_random_access(env, A, AD)
            pytest.fail(name)


def test_arguments(keys):
    A = keys["A"]
    r = v.open_random_access(v.seal(b"hello", [A.public_key], AD), A, AD)
    with pytest.raises(v.InvalidFormat):
        r.read_at(-1, 1)
    with pytest.raises(v.InvalidFormat):
        r.read_at(0, -1)
    assert r.read_at(5, 3) == b"" and r.read_at(10**20, 3) == b""
    with pytest.raises(TypeError):
        v.open_random_access(v.seal(b"x", [A.public_key], AD), A, AD, trusted_signers=[])  # no signer options
    with pytest.raises(TypeError):
        v.open_random_access(v.seal(b"x", [A.public_key], AD), A, AD, recipient_kid=bytes(48))


def test_concurrent_reads(keys):
    # TSEAL-00102 (internal AI review B12): read_at serialises seek + read
    # on the shared source, so concurrent readers see correct bytes.
    import threading
    A = keys["A"]
    m = os.urandom(5 * CHUNK + 123)
    r = v.open_random_access(v.seal(m, [A.public_key], AD), A, AD)
    errors = []

    def worker(seed):
        rng = __import__("random").Random(seed)
        for _ in range(60):
            off = rng.randrange(len(m))
            n = rng.randrange(1, 3 * CHUNK)
            if r.read_at(off, n) != m[off: off + n]:
                errors.append((off, n))

    threads = [threading.Thread(target=worker, args=(s,)) for s in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors


def test_rust_sealed_envelopes():
    # Interop: random access over the envelopes the Rust port sealed
    # (rust/tests/data/v2_interop_rust.json); the Rust test does the same over
    # Python's fixture, and go/v2/interop_test.go covers Go <-> Python live.
    import importlib.util
    import json
    from pathlib import Path

    rust = Path(__file__).resolve().parents[1] / "rust" / "tests"
    spec = importlib.util.spec_from_file_location("v2_interop", rust / "v2_interop.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    ids, _signer = mod.keys()
    doc = json.loads((rust / "data" / "v2_interop_rust.json").read_text(encoding="ascii"))
    assert doc["sealed_by"] == "rust"
    for c in doc["cases"]:
        r = v.open_random_access(bytes.fromhex(c["envelope"]), ids[c["opener"]], bytes.fromhex(c["ad"]))
        assert r.message_length == c["message_len"], c["name"]
        msg = r.read_at(0, r.message_length + 1)
        assert hashlib.sha512(msg).hexdigest() == c["message_sha512"], c["name"]
        mid = len(msg) // 2
        assert r.read_at(mid, CHUNK + 5) == msg[mid: mid + CHUNK + 5], c["name"]

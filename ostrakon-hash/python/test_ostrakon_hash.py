# SPDX-License-Identifier: Apache-2.0

"""
Correctness tests for the OstrakonHash Python reference.

Run: python3 test_ostrakon_hash.py
"""
from __future__ import annotations

import os
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.normpath(os.path.join(_HERE, "..", "..", "ostrakon-id", "python")))

import ostrakon_hash
import ostrakon_id  # to verify OstrakonHash and OstrakonID don't accidentally cross-decode


def test_size():
    g = ostrakon_hash.Generator()
    h = g.new(b"hello")
    assert len(h) == 73, f"OstrakonHash must be 73 bytes, got {len(h)}"
    print("✓ size: 73 bytes")


def test_variant_byte():
    g = ostrakon_hash.Generator()
    h = g.new(b"hello")
    assert h[6] == 0x03, f"variant must be 0x03, got 0x{h[6]:02x}"
    print("✓ variant byte = 0x03")


def test_ostrakon_id_rejects_ostrakon_hash():
    """An OstrakonHash buffer must not accidentally decode as an OstrakonID."""
    g = ostrakon_hash.Generator()
    h = g.new(b"content")
    # OstrakonID is 41 bytes. OstrakonHash is 73. OstrakonID's decoder should reject on length.
    try:
        ostrakon_id.decode(h)
        raise AssertionError("OstrakonID.decode accepted a 73-byte OstrakonHash buffer")
    except ostrakon_id.InvalidEncoding:
        pass

    # Even trimming to 41 bytes, the variant byte 0x03 belongs to OstrakonHash
    # and OstrakonID's decoder must reject it.
    try:
        ostrakon_id.decode(h[:41])
        raise AssertionError("OstrakonID.decode accepted a 41-byte OstrakonHash prefix")
    except ostrakon_id.UnknownVariant:
        pass
    print("✓ OstrakonID decoder rejects OstrakonHash buffers (length AND variant)")


def test_ostrakon_hash_rejects_ostrakon_id():
    """An OstrakonID buffer must not accidentally decode as an OstrakonHash."""
    p = ostrakon_id.new()  # 41-byte Standard OstrakonID
    try:
        ostrakon_hash.decode(p)
        raise AssertionError("OstrakonHash.decode accepted a 41-byte OstrakonID buffer")
    except ostrakon_hash.InvalidEncoding:
        pass
    print("✓ OstrakonHash decoder rejects OstrakonID buffers (length)")


def test_determinism():
    """Same content → same tail (different generators, different times)."""
    g1 = ostrakon_hash.Generator()
    g2 = ostrakon_hash.Generator()
    h1 = g1.new(b"hello, world")
    h2 = g2.new(b"hello, world")
    # Headers may differ (different ms / counter), but tails MUST match.
    assert h1[9:73] == h2[9:73], "same content must produce same tail"
    # And via the stateless helper:
    assert ostrakon_hash.hash_only(b"hello, world") == h1[9:73]
    print("✓ determinism: same content → same tail across generators")


def test_different_content_different_tail():
    t1 = ostrakon_hash.hash_only(b"a")
    t2 = ostrakon_hash.hash_only(b"b")
    assert t1 != t2
    # Empty input is well-defined.
    t_empty = ostrakon_hash.hash_only(b"")
    assert t_empty != t1
    assert len(t_empty) == 64
    print("✓ distinct content → distinct tails")


def test_monotonic_within_generator():
    """Consecutive IDs from one generator must sort monotonically."""
    g = ostrakon_hash.Generator()
    ids = []
    for i in range(10_000):
        content = b"same" if i % 2 == 0 else f"diff-{i}".encode()
        ids.append(g.new(content))
    for i in range(1, len(ids)):
        assert ids[i] > ids[i - 1], f"not monotonic at index {i}"
    print(f"✓ monotonic within a generator over {len(ids)} mixed-content calls")


def test_encoding_roundtrip():
    g = ostrakon_hash.Generator()
    h = g.new(b"roundtrip test")
    s64 = ostrakon_hash.encode_b64(h)
    assert len(s64) == 98, f"Base64URL length: {len(s64)}"
    assert ostrakon_hash.decode_b64(s64) == h
    s32 = ostrakon_hash.encode_b32(h)
    assert len(s32) == 117, f"Crockford Base32 length: {len(s32)}"
    assert ostrakon_hash.decode_b32(s32) == h
    # Case-insensitive.
    assert ostrakon_hash.decode_b32(s32.lower()) == h
    print(f"✓ Base64URL (98 chars) and Crockford Base32 (117 chars) roundtrip")


def test_decode_fields():
    h = ostrakon_hash.hash_at(b"content", timestamp_ms=1_700_000_000_000, counter=42)
    d = ostrakon_hash.decode(h)
    assert d.variant == 0x03
    assert d.timestamp_ms == 1_700_000_000_000
    assert d.counter == 42
    assert d.tail == ostrakon_hash.hash_only(b"content")
    assert d.raw == h
    print("✓ decode recovers all fields")


def test_decode_unknown_variant():
    h = ostrakon_hash.hash_at(b"x", timestamp_ms=1_700_000_000_000)
    bad = h[:6] + bytes([0xFF]) + h[7:]
    try:
        ostrakon_hash.decode(bad)
        raise AssertionError("should have raised UnknownVariant")
    except ostrakon_hash.UnknownVariant:
        pass
    print("✓ unknown variant byte rejected")


def test_verify():
    g = ostrakon_hash.Generator()
    h = g.new(b"verify me")
    assert ostrakon_hash.verify(h, b"verify me")
    assert not ostrakon_hash.verify(h, b"verify mE")
    assert not ostrakon_hash.verify(h, b"")
    assert not ostrakon_hash.verify(b"too short", b"anything")
    assert not ostrakon_hash.verify(h[:6] + bytes([0x01]) + h[7:], b"verify me")
    print("✓ verify() recognizes correct content and rejects mismatches")


def test_generator_clock_regression_clamps():
    """A backward clock jump must clamp to last_ts, never emit a regressed ts."""
    T = 1_750_000_000_000
    real = ostrakon_hash._now_ms
    ostrakon_hash._now_ms = lambda: T - 10
    try:
        g = ostrakon_hash.Generator()
        g._last_ts = T
        g._counter = 7
        h = g.new(b"regressed clock")
        d = ostrakon_hash.decode(h)
        assert d.timestamp_ms == T, f"ts must clamp to last_ts, got {d.timestamp_ms}"
        assert d.counter == 8, f"counter must advance, got {d.counter}"
    finally:
        ostrakon_hash._now_ms = real
    print("✓ clock regression clamps to last_ts")


def test_generator_clock_regression_counter_exhaust_borrows():
    """Counter exhaustion during a backward clock jump borrows last_ts + 1
    with one clock read and no wait (TESS-00054); the emitted ID never sorts
    before its predecessor."""
    T = 1_750_000_000_000
    reads = {"n": 0}

    def fake_now():
        reads["n"] += 1
        return T - 5  # frozen behind last_ts: the old spin rule never exits

    real = ostrakon_hash._now_ms
    ostrakon_hash._now_ms = fake_now
    try:
        g = ostrakon_hash.Generator()
        g._last_ts = T
        g._counter = ostrakon_hash.MAX_COUNTER
        h = g.new(b"exhausted during regression")
        d = ostrakon_hash.decode(h)
        assert d.timestamp_ms == T + 1, f"expected borrow to T+1, got {d.timestamp_ms}"
        assert d.counter == 0
        assert g._last_ts == T + 1
        assert reads["n"] == 1, f"clock read {reads['n']} times in one call"
        assert g.lead_ms() == 6
    finally:
        ostrakon_hash._now_ms = real
    print("✓ counter exhaust during clock regression borrows last_ts+1, one clock read")


def test_generator_frozen_clock_never_stalls():
    """A frozen clock never stalls the generator; order stays strict."""
    T = 1_750_000_000_000
    real = ostrakon_hash._now_ms
    ostrakon_hash._now_ms = lambda: T
    try:
        g = ostrakon_hash.Generator()
        prev = g.new(b"x")
        for _ in range(70_000):  # > 2^16: at least one exhaustion
            cur = g.new(b"x")
            assert cur[:9] > prev[:9]
            prev = cur
        assert ostrakon_hash.decode(prev).timestamp_ms == T + 1
    finally:
        ostrakon_hash._now_ms = real
    print("✓ frozen clock: generator borrows the next ms and never stalls")


def test_generator_clock_range_error():
    """Readings outside [0, 2^48-1] raise ClockRangeError and leave state
    unchanged; a pre-1970 reading does not poison the generator; exhaustion
    at 2^48-1 raises (TESS-00054)."""
    T = 1_750_000_000_000
    real = ostrakon_hash._now_ms
    try:
        g = ostrakon_hash.Generator()
        ostrakon_hash._now_ms = lambda: T
        g.new(b"a")
        state = (g._last_ts, g._counter)
        for bad in (-1, -86_400_000, 1 << 48):
            ostrakon_hash._now_ms = lambda bad=bad: bad
            try:
                g.new(b"a")
                raise AssertionError(f"accepted clock reading {bad}")
            except ostrakon_hash.ClockRangeError:
                pass
            assert (g._last_ts, g._counter) == state
        ostrakon_hash._now_ms = lambda: T
        assert ostrakon_hash.decode(g.new(b"a")).timestamp_ms == T
        top = ostrakon_hash.MAX_TIMESTAMP_MS
        g2 = ostrakon_hash.Generator()
        ostrakon_hash._now_ms = lambda: top
        assert ostrakon_hash.decode(g2.new(b"a")).timestamp_ms == top
        g2._counter = ostrakon_hash.MAX_COUNTER
        try:
            g2.new(b"a")
            raise AssertionError("borrowed past 2^48-1")
        except ostrakon_hash.ClockRangeError:
            pass
        assert (g2._last_ts, g2._counter) == (top, ostrakon_hash.MAX_COUNTER)
    finally:
        ostrakon_hash._now_ms = real
    print("✓ out-of-range clock -> ClockRangeError, state unchanged")


def test_text_decode_unknown_variant_rejected():
    """Text decoders (Base64URL and Crockford) must reject non-0x03 variants."""
    h = ostrakon_hash.hash_at(b"variant probe", timestamp_ms=1_700_000_000_000)
    for bad_variant in (0x00, 0x01, 0x02, 0x04, 0x05, 0xFF):
        bad = h[:6] + bytes([bad_variant]) + h[7:]
        s64 = ostrakon_hash.encode_b64(bad)
        try:
            ostrakon_hash.decode_b64(s64)
            raise AssertionError(f"decode_b64 accepted variant 0x{bad_variant:02x}")
        except ostrakon_hash.UnknownVariant:
            pass
        s32 = ostrakon_hash.encode_b32(bad)
        try:
            ostrakon_hash.decode_b32(s32)
            raise AssertionError(f"decode_b32 accepted variant 0x{bad_variant:02x}")
        except ostrakon_hash.UnknownVariant:
            pass
    print("✓ text decoders (b64 + crockford) reject unknown variants")


def test_hash_at_validation():
    try:
        ostrakon_hash.hash_at(b"x", timestamp_ms=-1)
        raise AssertionError("negative ts should fail")
    except ValueError:
        pass
    try:
        ostrakon_hash.hash_at(b"x", timestamp_ms=ostrakon_hash.MAX_TIMESTAMP_MS + 1)
        raise AssertionError("ts > 48-bit max should fail (never mask)")
    except ValueError:
        pass
    try:
        ostrakon_hash.hash_at(b"x", timestamp_ms=0, counter=0x10000)
        raise AssertionError("counter overflow should fail")
    except ValueError:
        pass
    # THASH-00015: the range error is ValueError, never InvalidEncoding, and a
    # non-int is a TypeError rather than an AttributeError from to_bytes.
    try:
        ostrakon_hash.hash_at(b"x", timestamp_ms=ostrakon_hash.MAX_TIMESTAMP_MS + 1)
    except ostrakon_hash.OstrakonHashError:
        raise AssertionError("range error must not be an OstrakonHashError")
    except ValueError:
        pass
    for ts, ctr in ((1.5, 0), (float("nan"), 0), (0, 7.9)):
        try:
            ostrakon_hash.hash_at(b"x", timestamp_ms=ts, counter=ctr)
            raise AssertionError(f"hash_at({ts!r}, {ctr!r}) should fail")
        except TypeError:
            pass
    print("✓ hash_at validates ts and counter ranges")


def test_b64_non_canonical_rejected():
    """Final char with non-zero pad bits must be rejected."""
    g = ostrakon_hash.Generator()
    h = g.new(b"canonical")
    s = ostrakon_hash.encode_b64(h)
    bad = s[:-1] + "B"
    try:
        ostrakon_hash.decode_b64(bad)
        raise AssertionError("non-canonical b64 should be rejected")
    except ostrakon_hash.InvalidEncoding:
        pass
    print("✓ non-canonical Base64URL padding rejected")


def test_crockford_non_canonical_rejected():
    g = ostrakon_hash.Generator()
    h = g.new(b"canonical")
    s = ostrakon_hash.encode_b32(h)
    final_val = ostrakon_hash._CROCKFORD_DECODE[s[-1]]
    bad_final = ostrakon_hash._CROCKFORD_ALPHABET[final_val ^ 0x01]
    bad = s[:-1] + bad_final
    try:
        ostrakon_hash.decode_b32(bad)
        raise AssertionError("non-canonical crockford should be rejected")
    except ostrakon_hash.InvalidEncoding:
        pass
    print("✓ non-canonical Crockford padding rejected")


def test_crockford_non_ascii_rejected():
    """THASH-00009: Unicode case folding must not reach the Crockford table.

    U+0131 -> "I", U+017F -> "S", U+00DF -> "SS" under str.upper(); each
    must be rejected as InvalidEncoding (never accepted, never IndexError).
    """
    h = ostrakon_hash.hash_at(b"valid", timestamp_ms=1_700_000_000_000, counter=1)
    s = ostrakon_hash.encode_b32(h)
    assert "1" in s and "S" in s
    cases = [
        s.replace("1", "ı", 1),        # would fold back to s itself
        s.replace("S", "ſ", 1),        # would fold back to s itself
        s[:1] + "ß" + s[2:],           # folds to 118 chars
        s[:1] + "ßß" + s[3:],     # folds to 119 chars (old IndexError)
        "ı" * 117,
    ]
    for bad in cases:
        assert len(bad) == ostrakon_hash.ENCODED_LEN_B32
        try:
            ostrakon_hash.decode_b32(bad)
            raise AssertionError(f"non-ASCII Crockford accepted: {bad!r}")
        except ostrakon_hash.InvalidEncoding:
            pass
    print("✓ non-ASCII Crockford input rejected")


def test_validate_min_timestamp():
    old = ostrakon_hash.hash_at(b"x", timestamp_ms=0)
    new = ostrakon_hash.hash_at(b"x", timestamp_ms=ostrakon_hash.MIN_TIMESTAMP_MS)
    assert not ostrakon_hash.validate_min_timestamp(old)
    assert ostrakon_hash.validate_min_timestamp(new)
    print("✓ validate_min_timestamp helper")


def test_same_content():
    """THASH-00010: identity is the tail; the header is a receipt."""
    a = ostrakon_hash.hash_at(b"payload", 1_700_000_000_000, 0)
    b = ostrakon_hash.hash_at(b"payload", 1_800_000_000_000, 7)
    c = ostrakon_hash.hash_at(b"payload!", 1_700_000_000_000, 0)
    assert a != b, "same content at different times must differ on the wire"
    assert ostrakon_hash.same_content(a, b)
    assert ostrakon_hash.same_content(b, a)
    assert ostrakon_hash.same_content(a, a)
    assert ostrakon_hash.same_content(bytearray(a), memoryview(b))
    assert not ostrakon_hash.same_content(a, c), "header-equal, tail-different"
    # A one-bit change in the tail is a different content identity.
    flipped = bytearray(a)
    flipped[72] ^= 0x01
    assert not ostrakon_hash.same_content(a, bytes(flipped))
    # Invalid inputs raise the decode errors, on either side.
    for bad, exc in (
        (a[:72], ostrakon_hash.InvalidEncoding),
        (a + b"\x00", ostrakon_hash.InvalidEncoding),
        (a[:6] + b"\x01" + a[7:], ostrakon_hash.UnknownVariant),
    ):
        for args in ((bad, a), (a, bad)):
            try:
                ostrakon_hash.same_content(*args)
            except exc:
                pass
            else:
                raise AssertionError(f"same_content accepted invalid input {args!r}")
    # Multihash form of the tail (documented, sec03): 0x19 0x40 || tail.
    mh = b"\x19\x40" + ostrakon_hash.decode(a).tail
    assert len(mh) == 66 and mh[2:] == ostrakon_hash.hash_only(b"payload")
    print("✓ same_content compares tails only and validates both inputs")


def test_concurrent_safety():
    import threading
    g = ostrakon_hash.Generator()
    results = []
    lock = threading.Lock()

    def worker():
        for i in range(1_000):
            h = g.new(f"thread-{threading.current_thread().name}-{i}".encode())
            with lock:
                results.append(h)

    threads = [threading.Thread(target=worker, name=f"T{i}") for i in range(4)]
    for t in threads: t.start()
    for t in threads: t.join()

    assert len(set(results)) == len(results), "concurrent generator produced duplicates"
    for h in results:
        d = ostrakon_hash.decode(h)
        assert d.variant == 0x03
    print(f"✓ concurrent generator: {len(results)} distinct OstrakonHashes from 4 threads")


if __name__ == "__main__":
    test_size()
    test_variant_byte()
    test_ostrakon_id_rejects_ostrakon_hash()
    test_ostrakon_hash_rejects_ostrakon_id()
    test_determinism()
    test_different_content_different_tail()
    test_monotonic_within_generator()
    test_encoding_roundtrip()
    test_decode_fields()
    test_decode_unknown_variant()
    test_verify()
    test_generator_clock_regression_clamps()
    test_generator_clock_regression_counter_exhaust_borrows()
    test_generator_frozen_clock_never_stalls()
    test_generator_clock_range_error()
    test_text_decode_unknown_variant_rejected()
    test_hash_at_validation()
    test_b64_non_canonical_rejected()
    test_crockford_non_canonical_rejected()
    test_crockford_non_ascii_rejected()
    test_validate_min_timestamp()
    test_same_content()
    test_concurrent_safety()
    print("\nAll OstrakonHash tests passed.")

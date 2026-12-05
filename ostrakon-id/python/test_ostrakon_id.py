# SPDX-License-Identifier: Apache-2.0

"""
Correctness tests for OstrakonID reference implementations.

Run: python test_ostrakon_id.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ostrakon_id
import ostrakon_id_fast


def test_size():
    assert len(ostrakon_id.new()) == 41, "Standard OstrakonID must be 41 bytes"
    assert len(ostrakon_id_fast.new()) == 41, "Fast Standard OstrakonID must be 41 bytes"
    assert len(ostrakon_id.new_hlc()) == 41, "HLC OstrakonID must be 41 bytes"
    assert len(ostrakon_id_fast.new_hlc()) == 41, "Fast HLC OstrakonID must be 41 bytes"
    print("✓ size: 41 bytes for all variants")


def test_variant_byte():
    assert ostrakon_id.new()[6] == 0x01, "Standard variant byte must be 0x01"
    assert ostrakon_id.new_hlc()[6] == 0x02, "HLC variant byte must be 0x02"
    assert ostrakon_id_fast.new()[6] == 0x01
    assert ostrakon_id_fast.new_hlc()[6] == 0x02
    print("✓ variant byte correct")


def test_uniqueness():
    n = 100_000
    ids = {ostrakon_id.new() for _ in range(n)}
    assert len(ids) == n, f"Standard collision: {n - len(ids)} dupes"
    ids = {ostrakon_id_fast.new() for _ in range(n)}
    assert len(ids) == n, f"Fast Standard collision: {n - len(ids)} dupes"
    ids = {ostrakon_id.new_hlc() for _ in range(n)}
    assert len(ids) == n, f"HLC collision: {n - len(ids)} dupes"
    print(f"✓ uniqueness: {n} IDs all distinct in all variants")


def test_two_ids_have_different_tails():
    """TESS-00052 / T7.6: the 32-byte random tail changes between two IDs.

    Uniqueness above passes with a constant random source (the counter moves);
    this fails. It does not show the bytes come from the OS CSPRNG
    (tools/invariants/check-csprng-apis.sh bans userspace PRNG imports).
    """
    for mod in (ostrakon_id, ostrakon_id_fast):
        g = mod.StandardGenerator()
        a, b = g.new(), g.new()
        assert a[9:] != b[9:], f"{mod.__name__} StandardGenerator repeated its random tail"
        h = mod.HLCGenerator()
        a, b = h.new(), h.new()
        assert a[9:] != b[9:], f"{mod.__name__} HLCGenerator repeated its random tail"
        assert len(a[9:]) == 32


def test_monotonic_within_generator():
    """IDs from a single Standard generator should sort monotonically."""
    g = ostrakon_id.StandardGenerator()
    ids = [g.new() for _ in range(10_000)]
    for i in range(1, len(ids)):
        assert ids[i] > ids[i-1], f"Standard not monotonic at index {i}"

    g = ostrakon_id_fast.StandardGenerator()
    ids = [g.new() for _ in range(10_000)]
    for i in range(1, len(ids)):
        assert ids[i] > ids[i-1], f"Fast Standard not monotonic at index {i}"

    g = ostrakon_id.HLCGenerator()
    ids = [g.new() for _ in range(10_000)]
    for i in range(1, len(ids)):
        assert ids[i] > ids[i-1], f"HLC not monotonic at index {i}"
    print("✓ monotonic within a generator (Standard, Fast, HLC)")


def test_timestamp_recoverable():
    before = int(time.time() * 1000)
    raw = ostrakon_id.new()
    after = int(time.time() * 1000)
    decoded = ostrakon_id.decode(raw)
    assert before <= decoded.timestamp_ms <= after + 1, \
        f"timestamp {decoded.timestamp_ms} not in [{before}, {after}]"
    print(f"✓ timestamp recoverable: {decoded.timestamp_ms}")


def test_encoding_roundtrip():
    raw = ostrakon_id.new()
    s64 = ostrakon_id.encode_b64(raw)
    assert len(s64) == 55, f"Base64URL length: {len(s64)}"
    assert ostrakon_id.decode_b64(s64) == raw

    s32 = ostrakon_id.encode_b32(raw)
    assert len(s32) == 66, f"Crockford Base32 length: {len(s32)}"
    assert ostrakon_id.decode_b32(s32) == raw

    # Crockford case-insensitivity
    assert ostrakon_id.decode_b32(s32.lower()) == raw
    print(f"✓ Base64URL ({len(s64)} chars) and Crockford Base32 ({len(s32)} chars) roundtrip")


def test_hlc_observation():
    """HLC merging from observed peer values."""
    g = ostrakon_id.HLCGenerator()
    a = g.new()
    # Synthesize a "peer" OstrakonID with HLC time 1 second ahead.
    peer_ts = ostrakon_id.decode(a).timestamp_ms + 1000
    peer = peer_ts.to_bytes(6, "big") + bytes([0x02]) + (5).to_bytes(2, "big") + b"\x00" * 32
    b = g.new(observe=peer)
    decoded_b = ostrakon_id.decode(b)
    assert decoded_b.timestamp_ms >= peer_ts, "HLC should advance to peer's time"
    print(f"✓ HLC observation merges peer state")


def test_hlc_drift_bound():
    """Reject HLC observations far in the future."""
    g = ostrakon_id.HLCGenerator()
    bad_ts = int(time.time() * 1000) + 120_000  # 2 minutes ahead
    bad = bad_ts.to_bytes(6, "big") + bytes([0x02]) + (0).to_bytes(2, "big") + b"\x00" * 32
    try:
        g.new(observe=bad)
        assert False, "should have raised HLCDriftError"
    except ostrakon_id.HLCDriftError:
        pass
    print("✓ HLC rejects out-of-bound drift")


def test_hlc_observe_rejects_non_hlc_variant():
    """observe() accepts only variant 0x02 (TID-00032, seed_id-8).

    A Standard ID's counter is a random-step per-ms counter, not an HLC
    counter, and 0x00 / 0x03-0xFF are not OstrakonIDs. Each is rejected with
    UnknownVariant before it touches the (l, c) state, in both the canonical
    and the fast module.
    """
    for module in (ostrakon_id, ostrakon_id_fast):
        g = module.HLCGenerator()
        first = ostrakon_id.decode(g.new())
        # 30 s ahead: inside the drift bound, so only the variant check fires.
        l_msg = first.timestamp_ms + 30_000
        for variant in (0x00, 0x01, 0x03, 0x04, 0x05, 0x7F, 0xFE, 0xFF):
            peer = l_msg.to_bytes(6, "big") + bytes([variant]) + (0x1234).to_bytes(2, "big") + b"\x00" * 32
            try:
                g.new(observe=peer)
                assert False, f"{module.__name__}: variant 0x{variant:02x} observation accepted"
            except ostrakon_id.UnknownVariant:
                pass
        after = ostrakon_id.decode(g.new())
        assert after.timestamp_ms < l_msg, "rejected observation must not move the HLC state"
        ok = l_msg.to_bytes(6, "big") + bytes([0x02]) + (0x1234).to_bytes(2, "big") + b"\x00" * 32
        merged = ostrakon_id.decode(g.new(observe=ok))
        assert (merged.timestamp_ms, merged.counter) == (l_msg, 0x1235)
    print("✓ HLC observe rejects every variant but 0x02, state unchanged")


def test_decode_unknown_variant():
    raw = ostrakon_id.new()
    bad = raw[:6] + bytes([0xFF]) + raw[7:]
    try:
        ostrakon_id.decode(bad)
        assert False, "should have raised UnknownVariant"
    except ostrakon_id.UnknownVariant:
        pass
    print("✓ unknown variant byte rejected")


def test_clock_clamp():
    """Clock regression should not break monotonicity."""
    g = ostrakon_id.StandardGenerator()
    a = g.new()
    # Force the generator into a "future" state, then call new() and confirm
    # the clamp produces an ID >= a.
    g._last_ts = ostrakon_id.decode(a).timestamp_ms + 1000  # pretend ts was 1s ahead
    b = g.new()
    assert b > a, "clock clamp must preserve local monotonicity"
    print("✓ clock regression handled by clamp rule")


class _FakeClock:
    """Deterministic _now_ms replacement: returns queued values in order,
    repeating the final value once the queue is drained."""

    def __init__(self, values):
        self._values = list(values)

    def __call__(self):
        if len(self._values) > 1:
            return self._values.pop(0)
        return self._values[0]


class _CountingClock:
    """Constant clock that counts how often it is read."""

    def __init__(self, value):
        self.value = value
        self.reads = 0

    def __call__(self):
        self.reads += 1
        return self.value


def _exhaust_during_regression_case(module):
    """Clock regression + counter exhaust borrows last_ts + 1 without waiting
    for the clock (TESS-00054): no regressed timestamp, strict byte order."""
    t0 = 1_800_000_000_000
    real_now = module._now_ms
    try:
        # First call at t0 sets last_ts = t0. Then the clock regresses by
        # 500 ms and stays there while the counter is exhausted; the old
        # spin rule would wait ~500 ms (forever with this frozen fake clock).
        module._now_ms = _FakeClock([t0, t0 - 500])
        g = module.StandardGenerator()
        a = g.new()
        assert int.from_bytes(a[0:6], "big") == t0
        g._counter = module.MAX_COUNTER  # force exhaust on the next step
        b = g.new()
        assert g.lead_ms() == 501, g.lead_ms()
    finally:
        module._now_ms = real_now
    ts_b = int.from_bytes(b[0:6], "big")
    assert ts_b == t0 + 1, \
        f"{module.__name__}: expected exhaustion to borrow t0+1, got ts {ts_b}"
    assert b > a, f"{module.__name__}: strict monotonic byte order violated"
    assert g._last_ts == t0 + 1, f"{module.__name__}: last_ts moved backward"


def _never_stall_case(module):
    """A frozen clock never stalls the generator; the clock is read exactly
    once per call; timestamps advance by borrowing and order stays strict."""
    t0 = 1_800_000_000_000
    real_now = module._now_ms
    clock = _CountingClock(t0)
    try:
        module._now_ms = clock
        g = module.StandardGenerator()
        prev = g.new()
        n = 20_000  # > 65536 / 16: at least one exhaustion guaranteed
        for _ in range(n):
            cur = g.new()
            assert cur > prev
            assert int.from_bytes(cur[0:6], "big") >= t0
            prev = cur
        assert clock.reads == n + 1, f"{module.__name__}: {clock.reads} clock reads"
        assert g._last_ts > t0, f"{module.__name__}: never borrowed a millisecond"
        assert g.lead_ms() == g._last_ts - t0
    finally:
        module._now_ms = real_now


def _clock_range_case(module):
    """Readings outside [0, 2^48-1] raise ClockRangeError and leave state
    unchanged; exhaustion at 2^48-1 raises too (TESS-00054)."""
    t0 = 1_800_000_000_000
    real_now = module._now_ms
    try:
        g = module.StandardGenerator()
        module._now_ms = lambda: t0
        g.new()
        state = (g._last_ts, g._counter)
        for bad in (-1, -1_000_000, 1 << 48, (1 << 49) + 7):
            module._now_ms = lambda bad=bad: bad
            try:
                g.new()
                assert False, f"{module.__name__}: accepted clock reading {bad}"
            except ostrakon_id.ClockRangeError:
                pass
            assert (g._last_ts, g._counter) == state, "state changed on error"
        # A fresh generator is not poisoned by a pre-1970 reading.
        g2 = module.StandardGenerator()
        module._now_ms = lambda: -5
        try:
            g2.new()
            assert False
        except ostrakon_id.ClockRangeError:
            pass
        module._now_ms = lambda: t0
        assert int.from_bytes(g2.new()[0:6], "big") == t0
        # The 2^48-1 edge: emits at the maximum, then refuses to borrow.
        top = (1 << 48) - 1
        g3 = module.StandardGenerator()
        module._now_ms = lambda: top
        assert int.from_bytes(g3.new()[0:6], "big") == top
        g3._counter = module.MAX_COUNTER
        state = (g3._last_ts, g3._counter)
        try:
            g3.new()
            assert False, "borrowed past 2^48-1"
        except ostrakon_id.ClockRangeError:
            pass
        assert (g3._last_ts, g3._counter) == state
    finally:
        module._now_ms = real_now


def test_spin_clock_regression_counter_exhaust():
    _exhaust_during_regression_case(ostrakon_id)
    _exhaust_during_regression_case(ostrakon_id_fast)
    print("✓ counter exhaust during clock regression borrows last_ts+1 (canonical + fast)")


def test_generator_never_stalls():
    _never_stall_case(ostrakon_id)
    _never_stall_case(ostrakon_id_fast)
    print("✓ frozen clock: no stall, one clock read per call (canonical + fast)")


def test_clock_range_error():
    _clock_range_case(ostrakon_id)
    _clock_range_case(ostrakon_id_fast)
    assert ostrakon_id_fast.ClockRangeError is ostrakon_id.ClockRangeError
    print("✓ out-of-range clock -> ClockRangeError, state unchanged (canonical + fast)")


def test_decode_text_unknown_variant():
    """decode_b64 / decode_b32 must validate the variant byte at decode time."""
    raw = ostrakon_id.new()
    for bad_variant in (0x00, 0x05, 0xFF):
        bad = raw[:6] + bytes([bad_variant]) + raw[7:]
        s64 = ostrakon_id.encode_b64(bad)
        s32 = ostrakon_id.encode_b32(bad)
        for decoder, s in ((ostrakon_id.decode_b64, s64), (ostrakon_id.decode_b32, s32)):
            try:
                decoder(s)
                assert False, \
                    f"{decoder.__name__} accepted variant 0x{bad_variant:02x}"
            except ostrakon_id.UnknownVariant:
                pass
    # Known variants still decode fine through both text forms.
    assert ostrakon_id.decode_b64(ostrakon_id.encode_b64(raw)) == raw
    assert ostrakon_id.decode_b32(ostrakon_id.encode_b32(raw)) == raw
    print("✓ text decoders reject unknown variants (0x00/0x05/0xFF, b64 + crockford)")


def test_decode_b32_rejects_non_ascii():
    """TID-00024: non-ASCII input is InvalidEncoding, never an alias or IndexError.

    str.upper() folds U+0131 -> "I", U+017F -> "S" and U+00DF -> "SS"; the
    decoder must reject before folding.
    """
    raw = bytes.fromhex("018bcfe5680001000100") + bytes(31)
    s = ostrakon_id.encode_b32(raw)
    assert s[5] == "S"
    cases = [
        "ı" + s[1:],                       # dotless i, folds to "I" -> "1"
        s[:5] + "ſ" + s[6:],               # long s, folds to canonical "S"
        s[:5] + "ß" + s[6:],               # sharp s, folds to "SS"
        s[:5] + "ß" + s[6:64] + "ß" + s[65:],  # used to raise IndexError
        "０" + s[1:],                       # fullwidth digit zero
    ]
    for bad in cases:
        assert len(bad) == 66
        try:
            ostrakon_id.decode_b32(bad)
            assert False, f"decode_b32 accepted non-ASCII input {bad!r}"
        except ostrakon_id.InvalidEncoding:
            pass
    print("✓ decode_b32 rejects non-ASCII input with InvalidEncoding")


def test_fast_exception_parity():
    """ostrakon_id_fast must raise the SAME exception classes as ostrakon_id."""
    assert ostrakon_id_fast.OstrakonIDError is ostrakon_id.OstrakonIDError
    assert ostrakon_id_fast.HLCDriftError is ostrakon_id.HLCDriftError
    assert ostrakon_id_fast.InvalidEncoding is ostrakon_id.InvalidEncoding
    assert ostrakon_id_fast.UnknownVariant is ostrakon_id.UnknownVariant

    bad_ts = int(time.time() * 1000) + 120_000  # 2 minutes ahead
    drifted = bad_ts.to_bytes(6, "big") + bytes([0x02]) + (0).to_bytes(2, "big") + b"\x00" * 32
    g = ostrakon_id_fast.HLCGenerator()
    try:
        g.new(observe=drifted)
        assert False, "fast HLC should have raised HLCDriftError"
    except ostrakon_id.HLCDriftError:
        pass

    try:
        g.new(observe=b"\x00" * 40)  # wrong length
        assert False, "fast HLC should have raised InvalidEncoding"
    except ostrakon_id.InvalidEncoding:
        pass
    print("✓ fast raises the same exception types as the canonical reference")


def test_hlc_threads_global_uniqueness_and_monotonicity():
    """HLC locking contract under threads (TP-098 / TESS-00015).

    N threads share ONE HLCGenerator. The internal lock must guarantee:
      - global uniqueness of every (l, c) pair across all threads, and
      - per-thread strict monotonicity of the (l, c) sequence each thread
        observes (the shared state never moves backward, so each thread's
        own subsequence must be strictly increasing too).
    """
    import threading

    n_threads = 8
    per_thread = 5_000
    gen = ostrakon_id.HLCGenerator()
    results: list[list[tuple]] = [[] for _ in range(n_threads)]
    errors: list[BaseException] = []
    barrier = threading.Barrier(n_threads)

    def worker(idx: int) -> None:
        try:
            barrier.wait()
            mine = results[idx]
            for _ in range(per_thread):
                d = ostrakon_id.decode(gen.new())
                mine.append((d.timestamp_ms, d.counter))
        except BaseException as e:  # noqa: BLE001 — surface to main thread
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, f"worker raised: {errors[0]!r}"

    # Per-thread strict monotonicity of (l, c).
    for idx, seq in enumerate(results):
        assert len(seq) == per_thread
        for i in range(1, len(seq)):
            assert seq[i] > seq[i - 1], (
                f"thread {idx} not monotonic at {i}: {seq[i-1]} -> {seq[i]}"
            )

    # Global uniqueness of (l, c) across every thread.
    everything = [lc for seq in results for lc in seq]
    assert len(set(everything)) == n_threads * per_thread, (
        "duplicate (l, c) pair from a shared HLCGenerator under threads"
    )
    print(f"✓ HLC under threads: {n_threads}x{per_thread} globally unique, per-thread monotonic")


def test_canonical_vs_fast_compatibility():
    """Both implementations produce wire-compatible output."""
    a = ostrakon_id.new()
    b = ostrakon_id_fast.new()
    # Both decode through the canonical decoder.
    da = ostrakon_id.decode(a)
    db = ostrakon_id.decode(b)
    assert da.variant == db.variant == 0x01
    print("✓ canonical and fast implementations are wire-compatible")


if __name__ == "__main__":
    test_size()
    test_variant_byte()
    test_uniqueness()
    test_monotonic_within_generator()
    test_timestamp_recoverable()
    test_encoding_roundtrip()
    test_hlc_observation()
    test_hlc_drift_bound()
    test_hlc_observe_rejects_non_hlc_variant()
    test_decode_unknown_variant()
    test_clock_clamp()
    test_spin_clock_regression_counter_exhaust()
    test_generator_never_stalls()
    test_clock_range_error()
    test_decode_text_unknown_variant()
    test_decode_b32_rejects_non_ascii()
    test_fast_exception_parity()
    test_hlc_threads_global_uniqueness_and_monotonicity()
    test_canonical_vs_fast_compatibility()
    print("\nAll tests passed.")

# SPDX-License-Identifier: Apache-2.0

"""Test driver for the ostrakon_id_ext CPython extension.

Mirrors the test suite of the pure-Python, Go, Rust, TypeScript, C, and C++
reference implementations: size, variant, uniqueness, monotonic, encoding
round-trips, HLC observation, HLC drift, unknown-variant rejection.
"""
import hashlib
import json
import os
import struct
import time

import ostrakon_id_ext


passes = 0
failures = 0
def check(cond, msg):
    global passes, failures
    if cond:
        print(f"  ok  {msg}")
        passes += 1
    else:
        print(f"  FAIL {msg}")
        failures += 1


def main():
    print("OstrakonID CPython extension test suite")
    print("--------------------------------------")

    # size & variant
    p = ostrakon_id_ext.new()
    check(isinstance(p, bytes), "new() returns bytes")
    check(len(p) == ostrakon_id_ext.SIZE_BYTES == 41, "OstrakonID is 41 bytes")
    check(p[6] == ostrakon_id_ext.VARIANT_STANDARD == 0x01, "Standard variant byte = 0x01")

    h = ostrakon_id_ext.new_hlc()
    check(len(h) == 41, "HLC OstrakonID is 41 bytes")
    check(h[6] == ostrakon_id_ext.VARIANT_HLC == 0x02, "HLC variant byte = 0x02")

    # 100k unique
    seen = set()
    for _ in range(100_000):
        seen.add(ostrakon_id_ext.new())
    check(len(seen) == 100_000, "100,000 Standard OstrakonIDs are unique")

    # monotonic within a generator (module-level singleton)
    prev = ostrakon_id_ext.new()
    mono = True
    for _ in range(10_000):
        cur = ostrakon_id_ext.new()
        if not (cur > prev):
            mono = False
            break
        prev = cur
    check(mono, "10,000 consecutive Standard OstrakonIDs are strictly monotonic")

    # B64URL round-trip
    b64_ok = True
    for _ in range(100):
        x = ostrakon_id_ext.new()
        if ostrakon_id_ext.decode_b64(ostrakon_id_ext.encode_b64(x)) != x:
            b64_ok = False
            break
    check(b64_ok, "Base64URL round-trip on 100 fresh IDs")

    # B32 round-trip
    b32_ok = True
    for _ in range(100):
        x = ostrakon_id_ext.new()
        if ostrakon_id_ext.decode_b32(ostrakon_id_ext.encode_b32(x)) != x:
            b32_ok = False
            break
    check(b32_ok, "Crockford round-trip on 100 fresh IDs")

    # Crockford ASCII sort matches generation order
    sort_ok = True
    prev_b32 = None
    for _ in range(200):
        cur = ostrakon_id_ext.encode_b32(ostrakon_id_ext.new())
        if prev_b32 is not None and not (cur > prev_b32):
            sort_ok = False
            break
        prev_b32 = cur
    check(sort_ok, "Crockford ASCII sort matches generation order")

    # Field accessors
    p = ostrakon_id_ext.new()
    ts = ostrakon_id_ext.timestamp_ms(p)
    now = int(time.time() * 1000)
    check(abs(ts - now) < 5000, "timestamp_ms reads back current time within 5s")
    check(ostrakon_id_ext.variant(p) == 0x01, "variant accessor matches Standard")
    check(0 <= ostrakon_id_ext.counter(p) <= 0xFFFF, "counter accessor in valid range")

    # HLC observation
    now = int(time.time() * 1000)
    peer_ts = now + 100
    peer9 = peer_ts.to_bytes(6, "big") + bytes([ostrakon_id_ext.VARIANT_HLC, 0, 0])
    p = ostrakon_id_ext.new_hlc(observe=peer9)
    check(ostrakon_id_ext.timestamp_ms(p) >= peer_ts, "HLC adopts in-bound peer time")

    # HLC drift rejection — typed as HLCDriftError (TID-00020)
    peer_ts = now + 120_000  # 2 minutes ahead
    peer9 = peer_ts.to_bytes(6, "big") + bytes([ostrakon_id_ext.VARIANT_HLC, 0, 0])
    threw = False
    try:
        ostrakon_id_ext.new_hlc(observe=peer9)
    except ostrakon_id_ext.HLCDriftError:
        threw = True
    check(threw, "HLC rejects out-of-drift peer with HLCDriftError")

    # HLC observe accepts only variant 0x02 (TID-00032, seed_id-8)
    check(ostrakon_id_ext.HLC_MAX_DRIFT_MS == 60_000, "HLC_MAX_DRIFT_MS exported (60000)")
    before = ostrakon_id_ext.timestamp_ms(ostrakon_id_ext.new_hlc())
    all_rejected = True
    for v in (0x00, 0x01, 0x03, 0x04, 0x05, 0x7F, 0xFE, 0xFF):
        peer9 = (now + 30_000).to_bytes(6, "big") + bytes([v, 0x12, 0x34])
        try:
            ostrakon_id_ext.new_hlc(observe=peer9)
            all_rejected = False
        except ostrakon_id_ext.UnknownVariantError:
            pass
    check(all_rejected, "HLC observe rejects every variant but 0x02 with UnknownVariantError")
    after = ostrakon_id_ext.timestamp_ms(ostrakon_id_ext.new_hlc())
    check(after < now + 30_000 and after >= before,
          "rejected observations leave the module HLC state unmoved")

    # Module generators are process-wide and locked (TID-00032): 8 threads
    # share them and every (l, c) / every Standard ID is unique.
    import threading
    hlc_out: list = []
    std_out: list = []
    out_lock = threading.Lock()

    def worker() -> None:
        hs = [ostrakon_id_ext.new_hlc() for _ in range(2000)]
        ss = [ostrakon_id_ext.new() for _ in range(2000)]
        with out_lock:
            hlc_out.extend((ostrakon_id_ext.timestamp_ms(h), ostrakon_id_ext.counter(h)) for h in hs)
            std_out.extend(ss)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check(len(set(hlc_out)) == len(hlc_out) == 16_000, "shared module HLC: every (l, c) unique")
    check(len(set(std_out)) == len(std_out) == 16_000, "shared module Standard: every ID unique")

    # Decoder rejects malformed input — typed as InvalidEncodingError
    threw = False
    try:
        ostrakon_id_ext.decode_b64("x" * 54)  # wrong length
    except ostrakon_id_ext.InvalidEncodingError:
        threw = True
    check(threw, "decode_b64 rejects wrong-length input with InvalidEncodingError")

    # Exception taxonomy (TID-00020): subclasses of OstrakonIdError
    for name in ("RngError", "InvalidEncodingError", "UnknownVariantError", "HLCDriftError"):
        cls = getattr(ostrakon_id_ext, name)
        check(issubclass(cls, ostrakon_id_ext.OstrakonIdError),
              f"{name} is a subclass of OstrakonIdError")

    # Unknown-variant rejection (TID-00020): raw bytes via validate(),
    # plus both text forms via decode_b64 / decode_b32.
    for bad_variant in (0x00, 0x05, 0xFF):
        raw = bytearray(ostrakon_id_ext.new())
        raw[6] = bad_variant
        raw = bytes(raw)

        threw = False
        try:
            ostrakon_id_ext.validate(raw)
        except ostrakon_id_ext.UnknownVariantError as e:
            threw = "unknown variant" in str(e)
        check(threw, f"validate() rejects raw variant 0x{bad_variant:02x} with UnknownVariantError")

        threw = False
        try:
            ostrakon_id_ext.decode_b64(ostrakon_id_ext.encode_b64(raw))
        except ostrakon_id_ext.UnknownVariantError:
            threw = True
        check(threw, f"decode_b64 rejects variant 0x{bad_variant:02x} with UnknownVariantError")

        threw = False
        try:
            ostrakon_id_ext.decode_b32(ostrakon_id_ext.encode_b32(raw))
        except ostrakon_id_ext.UnknownVariantError:
            threw = True
        check(threw, f"decode_b32 rejects variant 0x{bad_variant:02x} with UnknownVariantError")

    # validate() accepts both known variants
    ok = True
    try:
        ostrakon_id_ext.validate(ostrakon_id_ext.new())
        ostrakon_id_ext.validate(ostrakon_id_ext.new_hlc())
    except Exception:
        ok = False
    check(ok, "validate() accepts Standard and HLC variants")

    # validate() rejects wrong-length input with InvalidEncodingError
    threw = False
    try:
        ostrakon_id_ext.validate(b"\x00" * 40)
    except ostrakon_id_ext.InvalidEncodingError:
        threw = True
    check(threw, "validate() rejects 40-byte input with InvalidEncodingError")

    # ostrakon_hash_hash_at (TID-00023: seed_hash-0, c-family-id-hash-5)
    def expected_hash_at(content, ts, ctr):
        return (ts.to_bytes(6, "big") + b"\x03" + ctr.to_bytes(2, "big")
                + hashlib.shake_256(content).digest(64))

    max_ts = (1 << 48) - 1
    for ts, ctr in [(0, 0), (1700000000000, 1), (max_ts, 0xFFFF)]:
        got = ostrakon_id_ext.ostrakon_hash_hash_at(b"hello", ts, ctr)
        check(got == expected_hash_at(b"hello", ts, ctr),
              f"hash_at(ts={ts}, counter={ctr}) matches the reference layout")

    def raises(exc, *args):
        try:
            ostrakon_id_ext.ostrakon_hash_hash_at(*args)
        except exc:
            return True
        except Exception:
            return False
        return False

    bad_ts = [1 << 48, -1, 1 << 64, (1 << 64) + 5, -(1 << 64)]
    for ts in bad_ts:
        check(raises(ValueError, b"hello", ts, 0),
              f"hash_at rejects timestamp_ms={ts} with ValueError")
    bad_ctr = [0x10000, -1, 1 << 32, (1 << 32) + 1, 1 << 64]
    for ctr in bad_ctr:
        check(raises(ValueError, b"hello", 1700000000000, ctr),
              f"hash_at rejects counter={ctr} with ValueError")
    check(raises(TypeError, b"hello", 1.5, 0), "hash_at rejects float timestamp with TypeError")
    check(raises(TypeError, b"hello", 0, "1"), "hash_at rejects str counter with TypeError")

    # A rejected call must never return bytes from a previous call
    # (seed_hash-0: the unchecked status used to hand back stale stack memory).
    prev = ostrakon_id_ext.ostrakon_hash_hash_at(b"previous", 1234, 7)
    leaked = False
    for _ in range(100):
        for ts in bad_ts:
            try:
                r = ostrakon_id_ext.ostrakon_hash_hash_at(b"previous", ts, 7)
            except (ValueError, TypeError):
                continue
            leaked = True
            if r == prev:
                break
    check(not leaked, "rejected hash_at calls never return a result (no stale buffer)")
    # Repeated valid calls are deterministic and reflect their own arguments.
    a = ostrakon_id_ext.ostrakon_hash_hash_at(b"x", 5, 1)
    b = ostrakon_id_ext.ostrakon_hash_hash_at(b"x", 6, 1)
    check(a != b and a == expected_hash_at(b"x", 5, 1) and b == expected_hash_at(b"x", 6, 1),
          "consecutive hash_at calls return their own results")

    # TESS-00068: OstrakonHash decode failures raise the typed classes, not
    # the bare OstrakonIdError base, so the conformance judge can tell an
    # encoding error from an unknown variant.
    def raises_exactly(exc, fn, *args):
        try:
            fn(*args)
        except Exception as e:  # noqa: BLE001
            return type(e) is exc
        return False

    good = ostrakon_id_ext.ostrakon_hash_hash_at(b"classes", 1700000000000, 0)
    wrong = good[:6] + b"\x01" + good[7:]
    ie, uv = ostrakon_id_ext.InvalidEncodingError, ostrakon_id_ext.UnknownVariantError
    check(raises_exactly(uv, ostrakon_id_ext.ostrakon_hash_validate, wrong),
          "ostrakon_hash_validate wrong variant -> UnknownVariantError")
    check(raises_exactly(ie, ostrakon_id_ext.ostrakon_hash_validate, good[:72]),
          "ostrakon_hash_validate 72 bytes -> InvalidEncodingError")
    check(raises_exactly(uv, ostrakon_id_ext.ostrakon_hash_decode_b64,
                         ostrakon_id_ext.ostrakon_hash_encode_b64(wrong)),
          "ostrakon_hash_decode_b64 wrong variant -> UnknownVariantError")
    check(raises_exactly(uv, ostrakon_id_ext.ostrakon_hash_decode_b32,
                         ostrakon_id_ext.ostrakon_hash_encode_b32(wrong)),
          "ostrakon_hash_decode_b32 wrong variant -> UnknownVariantError")
    check(raises_exactly(ie, ostrakon_id_ext.ostrakon_hash_decode_b64, "!" * 98),
          "ostrakon_hash_decode_b64 bad character -> InvalidEncodingError")
    check(raises_exactly(ie, ostrakon_id_ext.ostrakon_hash_decode_b64, "A" * 97),
          "ostrakon_hash_decode_b64 97 chars -> InvalidEncodingError")
    check(raises_exactly(ie, ostrakon_id_ext.ostrakon_hash_decode_b32, "U" * 117),
          "ostrakon_hash_decode_b32 bad character -> InvalidEncodingError")
    check(raises_exactly(ie, ostrakon_id_ext.ostrakon_hash_encode_b64, good[:72]),
          "ostrakon_hash_encode_b64 72 bytes -> InvalidEncodingError")

    # THASH-00017 (c-family-id-hash-12): every OstrakonHash binding of this
    # extension (hash_only, hash_at, new, encode_b64, decode_b64, encode_b32,
    # decode_b32, verify, validate) replays the frozen OstrakonHash vectors,
    # so a binding bug fails here and not only in the conformance harness.
    ext = ostrakon_id_ext
    vec_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "..", "ostrakon-hash", "conformance", "vectors")

    def records(stem):
        with open(os.path.join(vec_dir, f"tessera_hash_{stem}.json"), encoding="utf-8") as f:
            return [r for r in json.load(f) if r.get("name") != "doc"]

    err_class = {"InvalidEncoding": ext.InvalidEncodingError,
                 "UnknownVariant": ext.UnknownVariantError}

    def all_ok(results):
        results = list(results)
        return len(results) > 0 and all(results)

    hash_only_recs = records("hash_only")
    check(all_ok(ext.ostrakon_hash_hash_only(bytes.fromhex(r["input_hex"]))
                 == bytes.fromhex(r["expected_tail_hex"]) for r in hash_only_recs),
          f"ostrakon_hash_hash_only matches all {len(hash_only_recs)} frozen hash_only records")
    check(all_ok(ext.ostrakon_hash_hash_at(bytes.fromhex(r["input_hex"]), 1700000000000, 9)[9:]
                 == bytes.fromhex(r["expected_tail_hex"]) for r in hash_only_recs),
          "ostrakon_hash_hash_at tail matches every frozen hash_only record")

    # Keccak rate boundaries (rate 136): every length 0..3*136+2 and
    # k*136 - 1 .. k*136 + 1 for k = 10, against hashlib, through hash_only,
    # hash_at and verify.
    lengths = list(range(0, 3 * 136 + 3)) + [1359, 1360, 1361]
    rb_only = rb_at = rb_verify = rb_short = True
    for n in lengths:
        msg = bytes((i + n) & 0xFF for i in range(n))
        want = hashlib.shake_256(msg).digest(64)
        rb_only &= ext.ostrakon_hash_hash_only(msg) == want
        full = ext.ostrakon_hash_hash_at(msg, 1700000000000, n & 0xFFFF)
        rb_at &= full[9:] == want
        rb_verify &= ext.ostrakon_hash_verify(full, msg) is True
        if n:
            rb_short &= ext.ostrakon_hash_verify(full, msg[:-1]) is False
    check(rb_only, f"ostrakon_hash_hash_only matches hashlib at all {len(lengths)} rate-boundary lengths")
    check(rb_at, "ostrakon_hash_hash_at tail matches hashlib at every rate-boundary length")
    check(rb_verify, "ostrakon_hash_verify accepts the content at every rate-boundary length")
    check(rb_short, "ostrakon_hash_verify rejects the content one byte short at every length")
    check(ext.ostrakon_hash_hash_only(bytearray(b"hello")) == ext.ostrakon_hash_hash_only(memoryview(b"hello"))
          == hashlib.shake_256(b"hello").digest(64),
          "ostrakon_hash_hash_only accepts bytearray and memoryview")

    for stem, fn in (("encode_b64", ext.ostrakon_hash_encode_b64),
                     ("encode_crockford", ext.ostrakon_hash_encode_b32)):
        recs = records(stem)
        check(all_ok(fn(bytes.fromhex(r["input_hex"])) == r["expected_str"] for r in recs),
              f"{fn.__name__} matches all {len(recs)} frozen {stem} records")
    for stem, fn in (("decode_b64", ext.ostrakon_hash_decode_b64),
                     ("decode_crockford", ext.ostrakon_hash_decode_b32)):
        recs = records(stem)
        check(all_ok(fn(r["input_str"]) == bytes.fromhex(r["expected_hex"]) for r in recs),
              f"{fn.__name__} matches all {len(recs)} frozen {stem} records")

    decode_recs = records("decode")
    validate_ok = True
    for r in decode_recs:
        raw = bytes.fromhex(r["input_hex"])
        try:
            validate_ok &= ext.ostrakon_hash_validate(raw) is None
        except Exception:  # noqa: BLE001
            validate_ok = False
        validate_ok &= (raw[6] == r["expected"]["variant"]
                        and int.from_bytes(raw[:6], "big") == r["expected"]["timestamp_ms"]
                        and int.from_bytes(raw[7:9], "big") == r["expected"]["counter"])
    check(validate_ok and decode_recs, f"ostrakon_hash_validate accepts all {len(decode_recs)} frozen decode records")

    invalid_fn = {"binary_hex": ext.ostrakon_hash_validate,
                  "b64": ext.ostrakon_hash_decode_b64,
                  "crockford": ext.ostrakon_hash_decode_b32}
    invalid_recs = records("invalid")
    bad = []
    for r in invalid_recs:
        arg = r.get("input_str")
        if r["input_kind"] == "binary_hex":
            arg = bytes.fromhex(r.get("input_hex", arg))
        if not raises_exactly(err_class[r["expected_error"]], invalid_fn[r["input_kind"]], arg):
            bad.append(r["name"])
    check(not bad and invalid_recs,
          f"validate/decode_b64/decode_b32 raise the expected class for all "
          f"{len(invalid_recs)} frozen invalid records {bad or ''}")

    verify_recs = records("verify")
    check(all_ok(ext.ostrakon_hash_verify(bytes.fromhex(r["input_hex"]), bytes.fromhex(r["content_hex"]))
                 is r["expected"] for r in verify_recs),
          f"ostrakon_hash_verify matches all {len(verify_recs)} frozen verify records")
    good73 = ext.ostrakon_hash_hash_at(b"len", 1, 0)
    check(ext.ostrakon_hash_verify(good73[:72], b"len") is False
          and ext.ostrakon_hash_verify(good73 + b"\x00", b"len") is False,
          "ostrakon_hash_verify returns False for a 72- or 74-byte raw value")

    # ostrakon_hash_new: the module-level generator.
    before = int(time.time() * 1000)
    n1 = ext.ostrakon_hash_new(b"generated")
    n2 = ext.ostrakon_hash_new(bytearray(b"generated"))
    after = int(time.time() * 1000)
    check(isinstance(n1, bytes) and len(n1) == 73 and n1[6] == 0x03,
          "ostrakon_hash_new returns 73 bytes with variant 0x03")
    check(n1[9:] == n2[9:] == hashlib.shake_256(b"generated").digest(64),
          "ostrakon_hash_new tail = SHAKE-256(content)")
    check(before - 1000 <= int.from_bytes(n1[:6], "big") <= after + 1000,
          "ostrakon_hash_new timestamp is the current time")
    check(n1[:9] < n2[:9], "consecutive ostrakon_hash_new headers strictly increase")
    check(ext.ostrakon_hash_verify(n1, b"generated") is True
          and ext.ostrakon_hash_validate(n1) is None
          and ext.ostrakon_hash_decode_b64(ext.ostrakon_hash_encode_b64(n1)) == n1
          and ext.ostrakon_hash_decode_b32(ext.ostrakon_hash_encode_b32(n1)) == n1,
          "ostrakon_hash_new output verifies, validates and round-trips both encodings")
    check(raises_exactly(ext.InvalidEncodingError, ext.ostrakon_hash_encode_b32, n1[:72]),
          "ostrakon_hash_encode_b32 72 bytes -> InvalidEncodingError")
    check(raises_exactly(TypeError, ext.ostrakon_hash_decode_b64, n1)
          and raises_exactly(TypeError, ext.ostrakon_hash_decode_b32, n1),
          "ostrakon_hash_decode_b64/b32 reject bytes with TypeError")

    # TESS-00062: the .so exports only PyInit_* (-fvisibility=hidden). The C
    # library symbols, including the test clock hooks and the CSPRNG, must
    # not be reachable through the dynamic symbol table.
    import ctypes
    lib = ctypes.CDLL(ostrakon_id_ext.__file__)
    check(hasattr(lib, "PyInit_ostrakon_id_ext"), "PyInit_ostrakon_id_ext is exported")
    for sym in ("ostrakon_id_set_now_ms_for_testing", "ostrakon_hash_set_now_ms_for_testing",
                "ostrakon_csprng", "ostrakon_id_std_new", "ostrakon_hash_new"):
        check(not hasattr(lib, sym), f"{sym} is not exported")

    print(f"\n{passes} passed, {failures} failed.")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

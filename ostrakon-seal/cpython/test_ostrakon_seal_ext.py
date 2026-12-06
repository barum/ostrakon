# SPDX-License-Identifier: Apache-2.0

"""Tests for ostrakon_seal_ext (CPython C extension).

Every block runs under the same try/except-count-continue discipline as the
KAT loops (TSEAL-00036 / TP-107): one failure never aborts the run, so a
single regression still yields a full report.
"""
from __future__ import annotations
import json, sys
from pathlib import Path
import ostrakon_seal_ext as tseal

HERE = Path(__file__).resolve().parent
VEC = HERE.parent / "conformance" / "vectors"


def _h(s): return bytes.fromhex(s) if s else b""


def assert_eq(a, b, name):
    if a != b:
        print(f"FAIL {name}: {a!r} != {b!r}")
        return 1
    print(f"PASS {name}")
    return 0


def assert_raises(fn, exc, name):
    try:
        fn()
    except exc:
        print(f"PASS {name}")
        return 0
    except Exception as e:
        print(f"FAIL {name}: wrong exception {type(e).__name__}: {e}")
        return 1
    print(f"FAIL {name}: no exception")
    return 1


_KIND = {
    "UNKNOWN_VARIANT": tseal.UnknownVariant,
    "UNKNOWN_SUITE": tseal.UnknownSuite,
    "INVALID_LEN": tseal.InvalidLength,
    "BAD_KEY": tseal.BadKey,
    "DECRYPT_FAILED": tseal.DecryptionError,
}


def assert_exact(fn, exc, name):
    """Like assert_raises, but the exception's class must be exactly `exc`
    (a BadKey where DecryptionError is wanted is a failure, even though both
    subclass OstrakonSealError)."""
    try:
        fn()
    except Exception as e:
        if type(e) is exc:
            print(f"PASS {name}")
            return 0
        print(f"FAIL {name}: got {type(e).__name__}: {e}, want {exc.__name__}")
        return 1
    print(f"FAIL {name}: no exception")
    return 1


class _NoGIL(Exception):
    """The interpreter has no GIL, so the GIL checks do not apply."""


def _t92_checks(sk, pk, env):
    """TSEAL-00084 / remediation T9.2 regressions."""
    import gc, threading, time, tracemalloc
    fails = 0
    H = tseal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM

    # seal-c-family-1: no keygen entry leaks its (seed, pk) objects. A leak
    # was ~1.7 KB (2.2 KB hybrid) per call; 1000 calls would keep >1.5 MB.
    seed64 = bytes(range(64))
    seed96 = bytes(range(96))
    for label, fn in (
        ("generate_keypair", lambda: tseal.generate_keypair()),
        ("generate_keypair_chacha", lambda: tseal.generate_keypair(tseal.SUITE_MLKEM1024_CHACHA)),
        ("generate_keypair_hybrid", tseal.generate_keypair_hybrid),
        ("keypair_from_seed", lambda: tseal.keypair_from_seed(seed64)),
        ("generate_keypair_hybrid_from_seed",
         lambda: tseal.generate_keypair_hybrid_from_seed(seed96)),
    ):
        try:
            fn()
            gc.collect()
            tracemalloc.start()
            base = tracemalloc.get_traced_memory()[0]
            for _ in range(1000):
                fn()
            gc.collect()
            grown = tracemalloc.get_traced_memory()[0] - base
            tracemalloc.stop()
            fails += assert_eq(grown < 256 * 1024, True, f"t92:no_leak:{label} ({grown} B)")
        except Exception as e:
            tracemalloc.stop()
            print(f"FAIL t92:no_leak:{label}: {type(e).__name__}: {e}"); fails += 1

    # seal-c-family-9: zero-length exporter with a NULL pointer passed as AD
    # is released (it used to leak one reference per call).
    try:
        import ctypes
        z = (ctypes.c_char * 0).from_address(0)
        before = sys.getrefcount(z)
        for _ in range(50):
            tseal.encrypt(b"x", pk, ad=z)
        e0 = tseal.encrypt(b"x", pk)
        for _ in range(50):
            tseal.decrypt(e0, sk, expected_ad=z)
        fails += assert_eq(sys.getrefcount(z) - before, 0, "t92:zero_length_ad_released")
    except Exception as e:
        print(f"FAIL t92:zero_length_ad_released: {type(e).__name__}: {e}"); fails += 1

    # seal-c-family-9: argument handling matches the Python reference.
    try:
        fails += assert_exact(lambda: tseal.encrypt(b"x", pk, counter=70000),
                              tseal.InvalidLength, "t92:counter_over_16_bits")
        fails += assert_exact(lambda: tseal.encrypt(b"x", pk, counter=-1),
                              tseal.InvalidLength, "t92:counter_negative")
        fails += assert_exact(lambda: tseal.encrypt(b"x", pk, counter=1 << 70),
                              tseal.InvalidLength, "t92:counter_huge")
        fails += assert_exact(lambda: tseal.encrypt(b"x", pk, counter="1"),
                              TypeError, "t92:counter_not_int")
        e_max = tseal.encrypt(b"x", pk, ts_ms=(1 << 48) - 1, counter=0xFFFF)
        h = tseal.peek_header(e_max)
        fails += assert_eq((h["timestamp_ms"], h["counter"]), ((1 << 48) - 1, 0xFFFF),
                           "t92:ts_counter_max_accepted")
        fails += assert_exact(lambda: tseal.encrypt(b"x", pk, ts_ms=1 << 48),
                              tseal.InvalidLength, "t92:ts_over_48_bits")
        fails += assert_exact(lambda: tseal.encrypt(b"x", pk, ts_ms=-1),
                              tseal.InvalidLength, "t92:ts_negative")
        for bad_suite in (0x00, 0x03, 0x07, 0xFF, 0x101, -1):
            fails += assert_exact(lambda s=bad_suite: tseal.encrypt(b"x", pk, suite=s),
                                  tseal.UnknownSuite, f"t92:encrypt_suite_{bad_suite}")
            fails += assert_exact(lambda s=bad_suite: tseal.generate_keypair(s),
                                  tseal.UnknownSuite, f"t92:keygen_suite_{bad_suite}")
            fails += assert_exact(lambda s=bad_suite: tseal.keypair_from_seed(seed64, s),
                                  tseal.UnknownSuite, f"t92:from_seed_suite_{bad_suite}")
        # Wrong-length recipient keys are BadKey, not the base class.
        fails += assert_exact(lambda: tseal.encrypt(b"x", pk[:-1]),
                              tseal.BadKey, "t92:short_pk_badkey")
        _, pkh = tseal.generate_keypair_hybrid()
        fails += assert_exact(lambda: tseal.encrypt(b"x", pkh), tseal.BadKey,
                              "t92:hybrid_pk_under_0x01_badkey")
        fails += assert_exact(lambda: tseal.encrypt(b"x", pk, suite=H), tseal.BadKey,
                              "t92:pk_under_0x06_badkey")
    except Exception as e:
        print(f"FAIL t92:arguments: {type(e).__name__}: {e}"); fails += 1

    # seal-kem-input-validation-6: with a 96-byte hybrid seed, a structurally
    # broken envelope reports its structural error, not a key-length error.
    try:
        skh, pkh = tseal.generate_keypair_hybrid()
        env_h = tseal.encrypt(b"structural", pkh, suite=H)

        def mut(off, val):
            b = bytearray(env_h); b[off] = val; return bytes(b)

        def mut16(off, val):
            b = bytearray(env_h); b[off:off + 2] = val.to_bytes(2, "big"); return bytes(b)

        def mut32(off, val):
            b = bytearray(env_h); b[off:off + 4] = val.to_bytes(4, "big"); return bytes(b)

        cases = [
            ("variant_0x05", mut(6, 0x05), tseal.UnknownVariant),
            ("variant_0x00", mut(6, 0x00), tseal.UnknownVariant),
            ("suite_0x07", mut(7, 0x07), tseal.UnknownSuite),
            ("suite_0x03", mut(7, 0x03), tseal.UnknownSuite),
            ("empty", b"", tseal.InvalidLength),
            ("trunc_10", env_h[:10], tseal.InvalidLength),
            ("trunc_15", env_h[:15], tseal.InvalidLength),
            ("kem_ct_len_1599", mut16(10, 1599), tseal.InvalidLength),
            ("kem_ct_len_1568", mut16(10, 1568), tseal.InvalidLength),
            ("kem_ct_len_0", mut16(10, 0), tseal.InvalidLength),
            ("ad_len_65537", mut32(12, 65537), tseal.InvalidLength),
            # A 0x06 envelope re-tagged 0x01 (KEM_CT_LEN still 1600).
            ("suite_0x06_to_0x01", mut(7, 0x01), tseal.InvalidLength),
        ]
        for label, e_b, want in cases:
            fails += assert_exact(lambda e_b=e_b: tseal.decrypt(e_b, skh), want,
                                  f"t92:hybrid_key_structural:{label}")
    except Exception as e:
        print(f"FAIL t92:hybrid_structural: {type(e).__name__}: {e}"); fails += 1

    # seal-interop-matrix-4: suite= tags the raw key; a mismatch is BadKey,
    # checked after the header and before any KEM work.
    try:
        A, C = tseal.SUITE_MLKEM1024_AESGCM, tseal.SUITE_MLKEM1024_CHACHA
        env_c = tseal.encrypt(b"chacha", pk, suite=C)
        fails += assert_eq(tseal.decrypt(env, sk, suite=A), b"hello from CPython ext",
                           "t92:suite_tag_match_0x01")
        fails += assert_eq(tseal.decrypt(env_c, sk, suite=C), b"chacha",
                           "t92:suite_tag_match_0x02")
        fails += assert_exact(lambda: tseal.decrypt(env, sk, suite=C), tseal.BadKey,
                              "t92:suite_tag_mismatch_0x02_key_0x01_env")
        fails += assert_exact(lambda: tseal.decrypt(env_c, sk, suite=A), tseal.BadKey,
                              "t92:suite_tag_mismatch_0x01_key_0x02_env")
        # Suite-swap mutant: a 0x01 envelope re-tagged 0x02 is BadKey for a
        # 0x01 key (it used to be DecryptionError through this binding).
        swap = bytearray(env); swap[7] = C
        fails += assert_exact(lambda: tseal.decrypt(bytes(swap), sk, suite=A), tseal.BadKey,
                              "t92:suite_swap_badkey")
        fails += assert_exact(lambda: tseal.decrypt(bytes(swap), sk), tseal.DecryptionError,
                              "t92:suite_swap_untagged_is_auth_class")
        skh, pkh = tseal.generate_keypair_hybrid()
        env_h = tseal.encrypt(b"h", pkh, suite=H)
        fails += assert_exact(lambda: tseal.decrypt(env_h, skh, suite=A), tseal.BadKey,
                              "t92:suite_tag_mismatch_hybrid_env")
        fails += assert_exact(lambda: tseal.decrypt(env, skh, suite=H), tseal.BadKey,
                              "t92:suite_tag_mismatch_hybrid_key")
        fails += assert_exact(lambda: tseal.decrypt(env_h, sk), tseal.BadKey,
                              "t92:untagged_64B_seed_on_hybrid_env")
        fails += assert_exact(lambda: tseal.decrypt(env, skh), tseal.BadKey,
                              "t92:untagged_96B_seed_on_0x01_env")
        fails += assert_exact(lambda: tseal.decrypt(env, sk, suite=0x07), tseal.UnknownSuite,
                              "t92:decrypt_suite_unallocated")
        # Structural errors still win over the suite tag.
        badv = bytearray(env); badv[6] = 0x03
        fails += assert_exact(lambda: tseal.decrypt(bytes(badv), sk, suite=C),
                              tseal.UnknownVariant, "t92:structural_before_suite_tag")
    except Exception as e:
        print(f"FAIL t92:suite_key: {type(e).__name__}: {e}"); fails += 1

    # seal-c-family-9: encrypt and decrypt release the GIL when every input
    # is an exact `bytes` object, so a Python thread keeps running during a
    # long operation, and keep it for every other buffer (TSEAL-00110).
    #
    # A ticker thread loops in Python, which needs the GIL. On every
    # iteration it stamps time.perf_counter() and its own CPU time
    # (time.thread_time()), and records each gap between two consecutive
    # stamps longer than 1 ms as an interval. measure() runs one call and
    # waits, yielding the GIL, until the ticker has stamped both before and
    # after it, so the reading never depends on when the ticker happens to
    # be scheduled. (The old test read the gap straight after the call; when
    # the ticker had not yet re-taken the GIL it saw nothing: macOS run
    # 47596544737, "stall 0.0 ms of 44.3 ms".)
    #
    # Keeps the GIL: while the extension holds the GIL the ticker cannot
    # stamp, so one recorded gap covers the whole C section. That gap is at
    # least the section's wall time, which is at least its CPU time, which is
    # about the call's CPU time on the main thread. So "longest gap
    # overlapping the call >= half the call's CPU time" holds whatever the
    # load, the scheduler or the GIL switch interval. This is the only
    # keeps-GIL condition. A GIL-releasing call on a contended core shows
    # scheduler-timeslice gaps (about 50 ms with 8 copies on one core).
    # The calls are 64 MiB, a few hundred ms of CPU, so such gaps stay far
    # below the bound.
    #
    # Releases the GIL: the ticker must accrue CPU time of its own during the
    # call, at least a quarter of the call's CPU time. Wall-clock gaps are no
    # use here: under CPU contention they grow while the main thread's CPU
    # time does not. A ticker sharing a busy core with the main thread still
    # gets its fair share. A ticker blocked on the GIL accrues CPU only in
    # the hand-off around the call. When the call returns, the main thread
    # gives the GIL up at its next eval-breaker check, and the ticker runs
    # until the main thread's timed GIL wait fires: one switch interval on
    # Linux (5 ms), about 20-25 ms on macOS, whose timed waits wake late
    # (run 47628118868). That slice does not grow with the call. At 64 MiB
    # it stays well under a quarter of the call's CPU time. The check is
    # retried, and a retry cannot make a GIL-holding call pass, because the
    # slice is the same on every attempt. The switch interval is pinned to
    # CPython's 5 ms default for the block and restored after, so the slice
    # does not depend on what the caller configured.
    saved_switch = sys.getswitchinterval()
    try:
        if hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled():
            raise _NoGIL("the interpreter runs without a GIL (for example "
                         "PYTHON_GIL=0), so holding it does not protect a "
                         "mutable buffer; the extension's guarantee does not "
                         "hold here")
        sys.setswitchinterval(0.005)
        big = bytes(64 * 1024 * 1024)
        gaps = []                       # (start, end) of ticker gaps > 1 ms
        # "stamp": the ticker's latest (perf_counter, thread_time); once
        # "t1" is set, its first stamp after t1 goes to "after".
        state = {"stamp": (0.0, 0.0), "t1": None, "after": None}
        stop = threading.Event()

        def ticker():
            last = time.perf_counter()
            while not stop.is_set():
                now = time.perf_counter()
                cpu = time.thread_time()
                if now - last > 0.001:
                    gaps.append((last, now))
                last = now
                state["stamp"] = (now, cpu)
                t1 = state["t1"]
                if t1 is not None and now > t1 and state["after"] is None:
                    state["after"] = (now, cpu)

        def wait_for(cond, what):
            deadline = time.perf_counter() + 30.0
            while not cond():
                if time.perf_counter() > deadline:
                    raise RuntimeError(f"ticker made no progress for 30 s ({what})")
                time.sleep(0.001)       # yields the GIL to the ticker

        def measure(fn):
            """Run fn(); return (result, longest ticker gap overlapping the
            call, ticker CPU time across the call, the call's CPU time on
            this thread)."""
            mark = time.perf_counter()
            wait_for(lambda: state["stamp"][0] > mark, "before the call")
            state["t1"] = None
            state["after"] = None
            gaps.clear()
            s0 = state["stamp"]         # a ticker stamp taken before t0
            t0 = time.perf_counter()
            c0 = time.thread_time()
            out = fn()
            c1 = time.thread_time()
            t1 = time.perf_counter()
            state["t1"] = t1
            # The ticker's first stamp after the call closes the gap that
            # covers it and gives its CPU time at the end of the call.
            wait_for(lambda: state["after"] is not None, "after the call")
            longest = max((b - a for a, b in list(gaps) if b > t0 and a < t1),
                          default=0.0)
            ticker_cpu = state["after"][1] - s0[1]
            return out, longest, ticker_cpu, c1 - c0

        def released(fn):
            """True if, in some attempt, the ticker ran during the call."""
            for _ in range(5):
                out, gap, tcpu, cpu = measure(fn)
                msg = (f"ticker CPU {tcpu*1e3:.1f} ms during a call of "
                       f"CPU {cpu*1e3:.1f} ms, gap {gap*1e3:.1f} ms")
                if tcpu >= cpu / 4:
                    return out, True, msg
            return out, False, msg + " (5 attempts)"

        def kept(fn):
            out, gap, tcpu, cpu = measure(fn)
            return out, gap >= cpu / 2, (f"gap {gap*1e3:.1f} ms, call CPU "
                                         f"{cpu*1e3:.1f} ms, ticker CPU {tcpu*1e3:.1f} ms")

        t = threading.Thread(target=ticker, daemon=True)
        t.start()
        try:
            # 64 MiB inputs: each result is compared and dropped at once, so
            # only a few 64 MiB buffers are alive at a time.
            e_big, ok_enc, m_enc = released(lambda: tseal.encrypt(big, pk))
            pt, ok_dec, m_dec = released(lambda: tseal.decrypt(e_big, sk))
            rt_big = pt == big
            del pt
            # A read-only memoryview over a bytearray has readonly=1, but the
            # bytearray can still be changed in place by another thread: the
            # call must keep the GIL for it (the gap covers the whole call).
            ba_env = bytearray(e_big)
            ro_view = memoryview(ba_env).toreadonly()
            pt, ok_ro, m_ro = kept(lambda: tseal.decrypt(ro_view, sk))
            rt_ro = pt == big
            del pt
            ro_view.release()
            # A writable bytearray keeps the GIL too.
            pt, ok_ba, m_ba = kept(lambda: tseal.decrypt(ba_env, sk))
            rt_ba = pt == big
            del pt, ba_env
            ba_pt = bytearray(big)
            ro_pt = memoryview(ba_pt).toreadonly()
            env_ro, ok_roe, m_roe = kept(lambda: tseal.encrypt(ro_pt, pk))
            ro_pt.release()
            del ba_pt, env_ro
        finally:
            stop.set()
            t.join()
        fails += assert_eq(rt_big, True, "t92:gil_roundtrip")
        fails += assert_eq(ok_enc, True, f"t92:gil_released_encrypt ({m_enc})")
        fails += assert_eq(ok_dec, True, f"t92:gil_released_decrypt ({m_dec})")
        fails += assert_eq(rt_ro, True, "t92:readonly_view_roundtrip")
        fails += assert_eq(ok_ro, True, f"t92:readonly_view_keeps_gil_decrypt ({m_ro})")
        fails += assert_eq(ok_roe, True, f"t92:readonly_view_keeps_gil_encrypt ({m_roe})")
        fails += assert_eq(ok_ba, True, f"t92:bytearray_keeps_gil_decrypt ({m_ba})")
        # A writable input keeps the GIL (no mid-call mutation) but works.
        fails += assert_eq(rt_ba, True, "t92:writable_input_roundtrip")
    except _NoGIL as e:
        print(f"SKIP t92:gil: {e}")
    except Exception as e:
        print(f"FAIL t92:gil: {type(e).__name__}: {e}"); fails += 1
    finally:
        sys.setswitchinterval(saved_switch)

    return fails


def main():
    fails = 0
    sk = pk = env = env4 = None

    # --- keygen ------------------------------------------------------------
    try:
        sk, pk = tseal.generate_keypair()
        # TSEAL-00056: the private key this binding hands out is the 64-byte seed.
        fails += assert_eq(len(sk), tseal.MLKEM1024_SEED_BYTES, "keygen_sk_is_seed")
        fails += assert_eq(len(pk), tseal.MLKEM1024_PK_BYTES, "keygen_pk_size")
    except Exception as e:
        print(f"FAIL keygen: {type(e).__name__}: {e}"); fails += 1

    # --- suite 0x01 (AES-256-GCM) roundtrip ----------------------------------
    try:
        env = tseal.encrypt(b"hello from CPython ext", pk)
        pt = tseal.decrypt(env, sk)
        fails += assert_eq(pt, b"hello from CPython ext", "roundtrip_aesgcm")
    except Exception as e:
        print(f"FAIL roundtrip_aesgcm: {type(e).__name__}: {e}"); fails += 1

    # --- suite 0x02 (ChaCha20-Poly1305) roundtrip (TSEAL-00036 regression) ---
    try:
        sk2, pk2 = tseal.generate_keypair(suite=tseal.SUITE_MLKEM1024_CHACHA)
        env2 = tseal.encrypt(b"chacha", pk2, suite=tseal.SUITE_MLKEM1024_CHACHA)
        pt2 = tseal.decrypt(env2, sk2)
        fails += assert_eq(pt2, b"chacha", "roundtrip_chacha")
    except Exception as e:
        print(f"FAIL roundtrip_chacha: {type(e).__name__}: {e}"); fails += 1

    # --- AD binding ----------------------------------------------------------
    try:
        ad = bytes(range(41))
        env3 = tseal.encrypt(b"with AD", pk, ad=ad)
        pt3 = tseal.decrypt(env3, sk, expected_ad=ad)
        fails += assert_eq(pt3, b"with AD", "ad_binding_positive")
        fails += assert_raises(lambda: tseal.decrypt(env3, sk, expected_ad=ad[:-1]),
                               tseal.DecryptionError, "ad_binding_wrong_length")
    except Exception as e:
        print(f"FAIL ad_binding: {type(e).__name__}: {e}"); fails += 1

    # --- structural rejection: variant / suite bytes -------------------------
    try:
        bad = bytearray(env); bad[6] = 0x03
        fails += assert_raises(lambda: tseal.decrypt(bytes(bad), sk),
                               tseal.UnknownVariant, "variant_rejection_0x03")
        bad2 = bytearray(env); bad2[7] = 0x10
        fails += assert_raises(lambda: tseal.decrypt(bytes(bad2), sk),
                               tseal.UnknownSuite, "suite_rejection")
    except Exception as e:
        print(f"FAIL structural_rejection: {type(e).__name__}: {e}"); fails += 1

    # --- suite 0x06 (hybrid) support — TSEAL-00034 ---------------------------
    # The CPython ext now routes suite 0x06 to the C reference's hybrid entry
    # points (ostrakon_seal_*_hybrid), landed in TSEAL-00030. peek_header pins
    # KEM_CT_LEN to the 1600 B hybrid size, so 0x06 is a KNOWN suite: a 0x06
    # header peeks cleanly, and a non-hybrid 0x01 envelope merely re-tagged
    # 0x06 (KEM_CT_LEN still 1568, not 1600) is rejected as InvalidLength —
    # NOT UnknownSuite — because the declared length no longer matches the
    # suite's fixed KEM-ciphertext size.
    skh = pkh = env_h = None
    try:
        skh, pkh = tseal.generate_keypair_hybrid()
        fails += assert_eq(len(skh), tseal.HYBRID_SEED_BYTES, "hybrid_keygen_sk_is_seed")
        fails += assert_eq(len(pkh), tseal.HYBRID_PK_BYTES, "hybrid_keygen_pk_size")

        # Hybrid roundtrip (suite 0x06).
        env_h = tseal.encrypt(b"hello hybrid from CPython ext", pkh,
                              suite=tseal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
        h_hdr = tseal.peek_header(env_h)
        fails += assert_eq(h_hdr["suite"], 0x06, "hybrid_peek_suite")
        fails += assert_eq(h_hdr["kem_ct_len"], tseal.HYBRID_CT_BYTES, "hybrid_peek_kem_ct_len")
        pt_h = tseal.decrypt(env_h, skh)
        fails += assert_eq(pt_h, b"hello hybrid from CPython ext", "hybrid_roundtrip")

        # Hybrid envelope is exactly 32 B larger than a non-hybrid one for the
        # same plaintext (the X25519 ephemeral pk in KEM_CT).
        env_n = tseal.encrypt(b"hello hybrid from CPython ext", pk)
        fails += assert_eq(len(env_h) - len(env_n), 32, "hybrid_envelope_size_delta")

        # from-seed determinism (96-byte seed: ML-KEM 64 || X25519 32).
        seed = bytes((i * 3 + 11) & 0xFF for i in range(tseal.HYBRID_SEED_BYTES))
        sk_s1, pk_s1 = tseal.generate_keypair_hybrid_from_seed(seed)
        sk_s2, pk_s2 = tseal.generate_keypair_hybrid_from_seed(seed)
        fails += assert_eq((sk_s1, pk_s1), (sk_s2, pk_s2), "hybrid_from_seed_determinism")
        env_s = tseal.encrypt(b"seed roundtrip", pk_s1,
                              suite=tseal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM)
        fails += assert_eq(tseal.decrypt(env_s, sk_s1), b"seed roundtrip", "hybrid_from_seed_roundtrip")

        # X25519-half tamper: flip a byte in the trailing 32 B of KEM_CT (the
        # X25519 ephemeral pk). The combiner output diverges -> the single
        # auth-class DecryptionError (never BadKey, never a distinguishing
        # oracle). This is the hybrid-specific failure mode.
        tampered = bytearray(env_h)
        x_off = tseal.HEADER_BYTES + tseal.MLKEM1024_CT_BYTES + 5
        tampered[x_off] ^= 0x40
        fails += assert_raises(lambda: tseal.decrypt(bytes(tampered), skh),
                               tseal.DecryptionError, "hybrid_x25519_tamper")

        # Hybrid AD binding: matching AD decrypts; any AD bit-flip -> DecryptionError.
        ad_h = bytes(range(41))
        env_ah = tseal.encrypt(b"bound", pkh,
                               suite=tseal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM, ad=ad_h)
        fails += assert_eq(tseal.decrypt(env_ah, skh, expected_ad=ad_h), b"bound",
                           "hybrid_ad_binding_positive")
        fails += assert_raises(lambda: tseal.decrypt(env_ah, skh, expected_ad=ad_h[:-1]),
                               tseal.DecryptionError, "hybrid_ad_binding_negative")

        # A wrong (but correctly-sized) hybrid key -> auth-class DecryptionError.
        sk_other, _ = tseal.generate_keypair_hybrid()
        fails += assert_raises(lambda: tseal.decrypt(env_h, sk_other),
                               tseal.DecryptionError, "hybrid_wrong_key")

        # Size guards: a hybrid pk under a non-hybrid suite, or a non-hybrid pk
        # under suite 0x06, is rejected structurally (suite is inferred from
        # key length in this binding, so the lengths must agree).
        fails += assert_raises(lambda: tseal.encrypt(b"x", pkh),
                               tseal.OstrakonSealError, "hybrid_pk_under_nonhybrid_suite")
        fails += assert_raises(
            lambda: tseal.encrypt(b"x", pk, suite=tseal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM),
            tseal.OstrakonSealError, "nonhybrid_pk_under_hybrid_suite")

        # A well-formed 0x01 envelope re-tagged 0x06 carries KEM_CT_LEN=1568,
        # not the 1600 that suite 0x06 fixes -> InvalidLength (the KEM_CT_LEN
        # pin, TSEAL-00049), not UnknownSuite.
        retag = bytearray(env); retag[7] = 0x06
        fails += assert_raises(lambda: tseal.peek_header(bytes(retag)),
                               tseal.InvalidLength, "suite_0x06_retag_peek_invalid_len")
        fails += assert_raises(lambda: tseal.decrypt(bytes(retag), sk),
                               tseal.InvalidLength, "suite_0x06_retag_decrypt_invalid_len")
    except Exception as e:
        print(f"FAIL hybrid_0x06: {type(e).__name__}: {e}"); fails += 1

    # --- exception taxonomy (TSEAL-00036) ------------------------------------
    try:
        fails += assert_eq(issubclass(tseal.BadKey, tseal.OstrakonSealError), True,
                           "badkey_exception_class")
    except Exception as e:
        print(f"FAIL badkey_exception_class: {type(e).__name__}: {e}"); fails += 1

    # --- peek_header ----------------------------------------------------------
    try:
        env4 = tseal.encrypt(b"x", pk, ts_ms=1_700_000_000_000, counter=7)
        h = tseal.peek_header(env4)
        fails += assert_eq(h["timestamp_ms"], 1_700_000_000_000, "peek_ts")
        fails += assert_eq(h["variant"], 0x04, "peek_variant")
        fails += assert_eq(h["counter"], 7, "peek_counter")
        fails += assert_eq(h["kem_ct_len"], 1568, "peek_kem_ct_len")
    except Exception as e:
        print(f"FAIL peek_header: {type(e).__name__}: {e}"); fails += 1

    # --- export surface (TESS-00062) -----------------------------------------
    # No clock hook on the module; the .so exports only PyInit_* (built with
    # -fvisibility=hidden), so no C library symbol is reachable via dlsym.
    try:
        import ctypes
        fails += assert_eq(hasattr(tseal, "set_now_ms_for_testing"), False, "no_clock_hook_method")
        lib = ctypes.CDLL(tseal.__file__)
        fails += assert_eq(hasattr(lib, "PyInit_ostrakon_seal_ext"), True, "pyinit_exported")
        for sym in ("ostrakon_seal_set_now_ms_for_testing", "ostrakon_seal_encrypt",
                    "ostrakon_seal_decrypt"):
            fails += assert_eq(hasattr(lib, sym), False, f"{sym}_not_exported")
    except Exception as e:
        print(f"FAIL export_surface: {type(e).__name__}: {e}"); fails += 1

    # --- peek_ad (TSEAL-00047 / TP-081) ---------------------------------------
    # Structural AD peek: unauthenticated until decrypt; every returned byte
    # is attacker-controlled. Routing/lookup only.
    try:
        ad5 = bytes(range(41))
        env5 = tseal.encrypt(b"peek me", pk, ad=ad5)
        fails += assert_eq(tseal.peek_ad(env5), ad5, "peek_ad_roundtrip")
        fails += assert_eq(tseal.peek_ad(env4), b"", "peek_ad_empty_ad")
        # Truncated mid-AD: declared AD region extends past the envelope.
        trunc = tseal.HEADER_BYTES + tseal.MLKEM1024_CT_BYTES + len(ad5) - 1
        fails += assert_raises(lambda: tseal.peek_ad(env5[:trunc]),
                               tseal.InvalidLength, "peek_ad_truncated")
        fails += assert_raises(lambda: tseal.peek_ad(env5[:tseal.HEADER_BYTES - 1]),
                               tseal.InvalidLength, "peek_ad_short_header")
        # Unknown variant / suite: rejected exactly like peek_header.
        badv = bytearray(env5); badv[6] = 0x03
        fails += assert_raises(lambda: tseal.peek_ad(bytes(badv)),
                               tseal.UnknownVariant, "peek_ad_unknown_variant")
        # 0x06 is a KNOWN suite now (hybrid, TSEAL-00030/TSEAL-00034); a 0x01
        # envelope re-tagged 0x06 carries KEM_CT_LEN=1568 != the 1600 suite
        # 0x06 pins, so peek_ad inherits peek_header's InvalidLength rejection
        # rather than UnknownSuite. A genuinely unknown suite (e.g. 0x10) is
        # still UnknownSuite.
        bads = bytearray(env5); bads[7] = 0x06
        fails += assert_raises(lambda: tseal.peek_ad(bytes(bads)),
                               tseal.InvalidLength, "peek_ad_retag_0x06_invalid_len")
        badsu = bytearray(env5); badsu[7] = 0x10
        fails += assert_raises(lambda: tseal.peek_ad(bytes(badsu)),
                               tseal.UnknownSuite, "peek_ad_unknown_suite_0x10")
    except Exception as e:
        print(f"FAIL peek_ad: {type(e).__name__}: {e}"); fails += 1

    # --- validate -------------------------------------------------------------
    try:
        fails += assert_eq(tseal.validate(env4), True, "validate_ok")
        fails += assert_eq(tseal.validate(b""), False, "validate_empty")
        fails += assert_eq(tseal.validate_min_timestamp(env4, 1_699_000_000_000), True, "min_ts_pass")
        fails += assert_eq(tseal.validate_min_timestamp(env4, 1_800_000_000_000), False, "min_ts_fail")
    except Exception as e:
        print(f"FAIL validate: {type(e).__name__}: {e}"); fails += 1

    # --- KAT consumption --------------------------------------------------------
    try:
        decrypt_recs = json.loads((VEC / "decrypt.json").read_text())
    except Exception as e:
        print(f"FAIL kat:decrypt.json load: {type(e).__name__}: {e}"); fails += 1
        decrypt_recs = []
    for r in decrypt_recs:
        sk_b = _h(r["private_key_seed_hex"])
        env_b = _h(r["envelope_hex"])
        ad_b = _h(r.get("expected_ad_hex", ""))
        want = _h(r["expected_plaintext_hex"])
        try:
            # TSEAL-00084: the key is tagged with the record's suite.
            got = tseal.decrypt(env_b, sk_b, expected_ad=ad_b, suite=r["suite"])
            if got != want:
                print(f"FAIL kat:{r['name']}: plaintext mismatch"); fails += 1
            else:
                print(f"PASS kat:{r['name']}")
        except Exception as e:
            print(f"FAIL kat:{r['name']}: {type(e).__name__}: {e}"); fails += 1

    # --- seed-only key interchange (TSEAL-00056) -------------------------------
    # Expanded keys are refused by default (BadKey); legacy_expanded=True is the
    # explicit entry for keys issued before TSEAL-00056.
    try:
        r0 = decrypt_recs[0]
        env_b = _h(r0["envelope_hex"])
        ad_b = _h(r0.get("expected_ad_hex", ""))
        want = _h(r0["expected_plaintext_hex"])
        fails += assert_raises(lambda: tseal.decrypt(env_b, _h(r0["private_key_hex"]), expected_ad=ad_b),
                               tseal.BadKey, "expanded_key_rejected_by_default")
        fails += assert_eq(tseal.decrypt(env_b, _h(r0["private_key_hex"]), expected_ad=ad_b,
                                         legacy_expanded=True), want, "legacy_expanded_entry")
        fails += assert_raises(lambda: tseal.decrypt(env_b, _h(r0["private_key_seed_hex"]),
                                                     expected_ad=ad_b, legacy_expanded=True),
                               tseal.BadKey, "legacy_entry_rejects_seed")
        fails += assert_raises(lambda: tseal.decrypt(env_b, b"\x00" * 63, expected_ad=ad_b),
                               tseal.BadKey, "short_seed_rejected")
        fails += assert_raises(lambda: tseal.keypair_from_seed(_h(r0["private_key_hex"])),
                               tseal.BadKey, "keypair_from_seed_rejects_expanded")
    except Exception as e:
        print(f"FAIL seed_only: {type(e).__name__}: {e}"); fails += 1

    # key_interchange.json: the same record semantics as the C/Go/Rust/Python
    # conformance runners (this binding has no ostrakon-seal runner).
    try:
        ki_recs = json.loads((VEC / "key_interchange.json").read_text())
    except Exception as e:
        print(f"FAIL kat-ki:key_interchange.json load: {type(e).__name__}: {e}"); fails += 1
        ki_recs = []
    for r in ki_recs:
        name = f"kat-ki:{r['name']}"
        suite = r.get("suite", tseal.SUITE_MLKEM1024_AESGCM)
        op = r["op"]
        try:
            if op == "keypair_from_seed":
                _, pk_b = tseal.keypair_from_seed(_h(r["private_key_seed_hex"]), suite)
                fails += assert_eq(pk_b, _h(r["expected_public_key_hex"]), name)
            elif op == "decrypt":
                got = tseal.decrypt(_h(r["envelope_hex"]), _h(r["private_key_seed_hex"]),
                                    expected_ad=_h(r["expected_ad_hex"]))
                fails += assert_eq(got, _h(r["expected_plaintext_hex"]), name)
            elif op == "private_key_import_should_fail":
                fails += assert_raises(lambda r=r, suite=suite:
                                       tseal.keypair_from_seed(_h(r["private_key_hex"]), suite),
                                       tseal.BadKey, name)
            elif op == "keypair_import_should_fail":
                _, pk_b = tseal.keypair_from_seed(_h(r["private_key_seed_hex"]), suite)
                fails += assert_eq(pk_b != _h(r["public_key_hex"]), True, name)
            elif op == "pkcs8_seed_only":
                seed = _h(r["private_key_seed_hex"])
                prefix = _h(r["pkcs8_prefix_hex"])
                der = _h(r["pkcs8_hex"])
                _, pk_b = tseal.keypair_from_seed(der[len(prefix):], suite)
                fails += assert_eq((len(prefix), len(der), der == prefix + seed, pk_b),
                                   (22, 86, True, _h(r["expected_public_key_hex"])), name)
            else:
                print(f"FAIL {name}: unknown op {op}"); fails += 1
        except Exception as e:
            print(f"FAIL {name}: {type(e).__name__}: {e}"); fails += 1

    # --- KyberSlash regression KAT (kyberslash_regression.json) ----------------
    # A single suite-0x01 (pure ML-KEM-1024 + AES-256-GCM + UtC) record whose
    # envelope has ML-KEM ciphertext byte 768 corrupted. Decapsulation yields the
    # wrong shared secret -> the derived AEAD key is wrong -> AEAD auth fails. The
    # ext MUST raise the single auth-class DecryptionError (NOT BadKey, NOT
    # UnknownSuite — this is a genuine decapsulation failure, error_kind
    # DECRYPT_FAILED). The secret key is the record's 64-byte seed
    # (TSEAL-00056: the seed is the only private-key form decrypt() accepts by
    # default) — the same idiom as the decrypt.json / ad_binding.json loops.
    try:
        ks_recs = json.loads((VEC / "kyberslash_regression.json").read_text())
    except Exception as e:
        print(f"FAIL kat-ks:kyberslash_regression.json load: {type(e).__name__}: {e}"); fails += 1
        ks_recs = []
    for r in ks_recs:
        sk_b = _h(r["private_key_seed_hex"])
        env_b = _h(r["envelope_hex"])
        ad_b = _h(r.get("expected_ad_hex", ""))
        fails += assert_exact(lambda env_b=env_b, sk_b=sk_b, ad_b=ad_b, s=r["suite"]:
                              tseal.decrypt(env_b, sk_b, expected_ad=ad_b, suite=s),
                              tseal.DecryptionError, f"kat-ks:{r['name']}")

    try:
        ab_recs = json.loads((VEC / "ad_binding.json").read_text())
    except Exception as e:
        print(f"FAIL kat-ab:ad_binding.json load: {type(e).__name__}: {e}"); fails += 1
        ab_recs = []
    for r in ab_recs:
        sk_b = _h(r["private_key_seed_hex"])
        env_b = _h(r["envelope_hex"])
        ad_b = _h(r["expected_ad_hex"])
        if r["op"] == "decrypt":
            try:
                got = tseal.decrypt(env_b, sk_b, expected_ad=ad_b)
                want = _h(r["expected_plaintext_hex"])
                if got != want: print(f"FAIL kat-ab:{r['name']}"); fails += 1
                else: print(f"PASS kat-ab:{r['name']}")
            except Exception as e:
                print(f"FAIL kat-ab:{r['name']}: {e}"); fails += 1
        else:
            try:
                tseal.decrypt(env_b, sk_b, expected_ad=ad_b)
                print(f"FAIL kat-ab:{r['name']}: expected failure"); fails += 1
            except tseal.OstrakonSealError:
                print(f"PASS kat-ab:{r['name']}")

    # ad_binding.json through peek_ad (TSEAL-00047): positive records bind a
    # 41-byte OstrakonID-style AD; peek_ad must return exactly those bytes
    # without decrypting (no key material needed) and must reject truncated
    # input. Negative records carry a deliberately wrong expected_ad, so only
    # structural success is asserted for them.
    for r in ab_recs:
        env_b = _h(r["envelope_hex"])
        try:
            got = tseal.peek_ad(env_b)
            if r["op"] == "decrypt" and got != _h(r["expected_ad_hex"]):
                print(f"FAIL kat-pad:{r['name']}: AD mismatch"); fails += 1
                continue
            if got:
                h = tseal.peek_header(env_b)
                trunc = tseal.HEADER_BYTES + h["kem_ct_len"] + h["ad_len"] - 1
                try:
                    tseal.peek_ad(env_b[:trunc])
                    print(f"FAIL kat-pad:{r['name']}: truncated accepted"); fails += 1
                    continue
                except tseal.InvalidLength:
                    pass
            print(f"PASS kat-pad:{r['name']}")
        except Exception as e:
            print(f"FAIL kat-pad:{r['name']}: {type(e).__name__}: {e}"); fails += 1

    # --- hybrid suite 0x06 KAT consumption (TSEAL-00034) -----------------------
    # THE BYTE-IDENTITY ORACLE: hybrid_decrypt.json and hybrid_ad_binding.json
    # were generated by the Python reference. The CPython ext port is correct
    # iff it decrypts these exact Python-built 0x06 envelopes to the recorded
    # plaintexts (positive records) and rejects the negative records with the
    # single auth-class DecryptionError. This is the cross-language correctness
    # proof for hybrid even without a conformance runner.
    try:
        h_dec_recs = json.loads((VEC / "hybrid_decrypt.json").read_text())
    except Exception as e:
        print(f"FAIL kat-h:hybrid_decrypt.json load: {type(e).__name__}: {e}"); fails += 1
        h_dec_recs = []
    for r in h_dec_recs:
        sk_b = _h(r["private_key_seed_hex"])
        env_b = _h(r["envelope_hex"])
        ad_b = _h(r.get("expected_ad_hex", ""))
        want = _h(r["expected_plaintext_hex"])
        try:
            got = tseal.decrypt(env_b, sk_b, expected_ad=ad_b, suite=r["suite"])
            if got != want:
                print(f"FAIL kat-h:{r['name']}: plaintext mismatch"); fails += 1
            else:
                # also verify the wire is a real 0x06 envelope (KEM_CT_LEN=1600).
                hh = tseal.peek_header(env_b)
                if hh["suite"] != 0x06 or hh["kem_ct_len"] != tseal.HYBRID_CT_BYTES:
                    print(f"FAIL kat-h:{r['name']}: not a 0x06/1600 envelope"); fails += 1
                else:
                    print(f"PASS kat-h:{r['name']}")
        except Exception as e:
            print(f"FAIL kat-h:{r['name']}: {type(e).__name__}: {e}"); fails += 1

    try:
        h_ab_recs = json.loads((VEC / "hybrid_ad_binding.json").read_text())
    except Exception as e:
        print(f"FAIL kat-hab:hybrid_ad_binding.json load: {type(e).__name__}: {e}"); fails += 1
        h_ab_recs = []
    for r in h_ab_recs:
        sk_b = _h(r["private_key_seed_hex"])
        env_b = _h(r["envelope_hex"])
        ad_b = _h(r["expected_ad_hex"])
        if r["op"] == "decrypt":
            try:
                got = tseal.decrypt(env_b, sk_b, expected_ad=ad_b, suite=r["suite"])
                want = _h(r["expected_plaintext_hex"])
                if got != want:
                    print(f"FAIL kat-hab:{r['name']}: plaintext mismatch"); fails += 1
                else:
                    print(f"PASS kat-hab:{r['name']}")
            except Exception as e:
                print(f"FAIL kat-hab:{r['name']}: {type(e).__name__}: {e}"); fails += 1
        else:
            # decrypt_should_fail: wrong AD or flipped X25519 ephemeral ->
            # the single auth-class DecryptionError (never BadKey, never a
            # distinguishing oracle).
            fails += assert_exact(lambda env_b=env_b, sk_b=sk_b, ad_b=ad_b, s=r["suite"]:
                                  tseal.decrypt(env_b, sk_b, expected_ad=ad_b, suite=s),
                                  tseal.DecryptionError, f"kat-hab:{r['name']}")

    # hybrid_peek_header.json: structural header peek over a 0x06 header.
    try:
        h_ph_recs = json.loads((VEC / "hybrid_peek_header.json").read_text())
    except Exception as e:
        print(f"FAIL kat-hph:hybrid_peek_header.json load: {type(e).__name__}: {e}"); fails += 1
        h_ph_recs = []
    for r in h_ph_recs:
        # The peek_header vector carries only the 16-byte header; pad to the
        # declared structural size so peek_header parses it (it pins 1600 for
        # 0x06 and rejects a body shorter than the declared KEM_CT region).
        hdr_bytes = _h(r["header_hex"])
        exp = r["expected"]
        env_b = hdr_bytes + bytes(exp["kem_ct_len"] + exp["ad_len"]
                                  + tseal.AEAD_NONCE_BYTES + tseal.AEAD_TAG_BYTES
                                  + tseal.COMMIT_BYTES)
        try:
            h = tseal.peek_header(env_b)
            ok = all(h[k] == exp[k] for k in
                     ("timestamp_ms", "variant", "suite", "counter", "kem_ct_len", "ad_len"))
            if ok:
                print(f"PASS kat-hph:{r['name']}")
            else:
                print(f"FAIL kat-hph:{r['name']}: {h} != {exp}"); fails += 1
        except Exception as e:
            print(f"FAIL kat-hph:{r['name']}: {type(e).__name__}: {e}"); fails += 1

    # --- invalid.json (TSEAL-00084) -------------------------------------------
    # Same record semantics as the Python seal runner: a record with a key
    # decrypts under a key tagged with the record's suite (default 0x01) and
    # must fail with exactly its error_kind; a record without a key goes
    # through peek_header. bad_key_suite_mismatch needs suite= (the binding's
    # only way to tag raw key bytes, seal-interop-matrix-4).
    try:
        inv_recs = json.loads((VEC / "invalid.json").read_text())
    except Exception as e:
        print(f"FAIL kat-inv:invalid.json load: {type(e).__name__}: {e}"); fails += 1
        inv_recs = []
    for r in inv_recs:
        name = f"kat-inv:{r['name']}"
        env_b = _h(r["envelope_hex"])
        want = _KIND[r["error_kind"]]
        if "private_key_seed_hex" in r:
            fails += assert_exact(lambda r=r, env_b=env_b:
                                  tseal.decrypt(env_b, _h(r["private_key_seed_hex"]),
                                                expected_ad=_h(r.get("expected_ad_hex", "")),
                                                suite=r.get("suite", tseal.SUITE_MLKEM1024_AESGCM)),
                                  want, name)
        else:
            fails += assert_exact(lambda env_b=env_b: tseal.peek_header(env_b), want, name)

    # --- TSEAL-00084 (T9.2): keygen leak, GIL, arguments, errors, suite/key ---
    fails += _t92_checks(sk, pk, env)

    # --- length handling (TSEAL-00051) ---------------------------------------
    # Oversized inputs are anonymous mmaps: lazily committed, so describing a
    # 4 GiB + 1 buffer costs no memory. Each must raise InvalidLength before
    # the binding allocates an output or does any KEM/AEAD work (the 4 GiB
    # case used to return an envelope whose ciphertext was never written).
    try:
        fails += assert_eq(tseal.MAX_PLAINTEXT, 1 << 32, "len:max_plaintext")
        fails += assert_eq(tseal.MAX_ENVELOPE_LEN > tseal.MAX_PLAINTEXT, True,
                           "len:max_envelope_len")
    except Exception as e:
        print(f"FAIL len:constants: {type(e).__name__}: {e}"); fails += 1
    if sys.maxsize > (1 << 33):
        import mmap
        try:
            big = mmap.mmap(-1, tseal.MAX_PLAINTEXT + 1)
            try:
                hsk, hpk = tseal.generate_keypair_hybrid()
                fails += assert_raises(lambda: tseal.encrypt(big, pk), tseal.InvalidLength,
                                       "len:encrypt_over_max")
                fails += assert_raises(
                    lambda: tseal.encrypt(big, hpk, suite=tseal.SUITE_HYBRID_X25519_MLKEM1024_AESGCM),
                    tseal.InvalidLength, "len:encrypt_hybrid_over_max")
            finally:
                big.close()
            # Envelope whose AEAD ciphertext is 2^32 + 1 bytes, with a real
            # header (only the first page is written): the C library rejects
            # it structurally as InvalidLength, never DecryptionError.
            small = tseal.encrypt(b"", pk)
            fixed = (tseal.HEADER_BYTES + tseal.MLKEM1024_CT_BYTES + tseal.AEAD_NONCE_BYTES
                     + tseal.AEAD_TAG_BYTES + tseal.COMMIT_BYTES)
            env_big = mmap.mmap(-1, fixed + tseal.MAX_PLAINTEXT + 1)
            try:
                env_big[:tseal.HEADER_BYTES] = small[:tseal.HEADER_BYTES]
                fails += assert_raises(lambda: tseal.decrypt(env_big, sk), tseal.InvalidLength,
                                       "len:decrypt_over_max")
            finally:
                env_big.close()
            env_huge = mmap.mmap(-1, tseal.MAX_ENVELOPE_LEN + 1)
            try:
                env_huge[:tseal.HEADER_BYTES] = small[:tseal.HEADER_BYTES]
                fails += assert_raises(lambda: tseal.decrypt(env_huge, sk), tseal.InvalidLength,
                                       "len:decrypt_over_envelope_bound")
            finally:
                env_huge.close()
        except Exception as e:
            print(f"FAIL len:oversized: {type(e).__name__}: {e}"); fails += 1
    else:
        print("SKIP len:oversized (32-bit interpreter)")

    print()
    print(f"{'OK' if fails == 0 else 'FAILED'}: {fails} failure(s)")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

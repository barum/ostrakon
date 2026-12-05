# TSEAL-00084 — CPython extension and C++ wrapper hardening (remediation T9.2 + T9.3)

**Date:** 2026-12-05 · **Type:** sec · **Ticket:** TSEAL-00084
**Scope:** `ostrakon-seal/cpython/` (extension, `setup.py`, tests, README), `ostrakon-seal/cpp/`
(wrapper, test, README), `ostrakon-seal/latex/sec02_threat_model.tex` and `sec09_failure_modes.tex`
(PDF rebuild pending).
**Remediation plan tasks:** T9.2 (CPython seal extension), T9.3 (C++ wrapper).
**Findings closed:** `seal-c-family-1`, `seal-c-family-9`, `seal-interop-matrix-4`,
`seal-kem-input-validation-6` (and its duplicate `seal-interop-matrix-5`), `seal-interop-matrix-8`.

## Summary

Both are conformance-only ports (D4) over the C reference; neither gains wire behaviour.

**CPython extension (T9.2)**

- **Keygen leak (`seal-c-family-1`).** Already fixed in code when the seed-only key work (TSEAL-00056)
  rewrote the keygen paths: every path now drops its own references to the seed and public-key objects.
  This change adds the regression test the audit noted was missing: 1000 discarded calls of each of the
  five keygen entries must leave traced memory flat (a leak was ~1.7 KB per call).
- **GIL released (`seal-c-family-9`).** Keygen, `encrypt()` and `decrypt()` run the C library with the GIL
  released, so other Python threads keep running (the audit measured a 6 s stall of a 1 ms ticker during
  a 96 MiB encrypt). The GIL is released only when every input is an exact `bytes` object (checked with
  `PyBytes_CheckExact` on the buffer's exporter). `Py_buffer.readonly` is not used as the test: a read-only
  `memoryview` over a `bytearray` reports read-only, yet another thread can still change the `bytearray`
  in place during the call. Every other exporter (`bytearray`, `mmap`, `bytes` subclasses, any
  `memoryview`) keeps the GIL, so no Python thread can change the bytes while the C library reads them
  more than once (commitment pass and AEAD passes see the same bytes); the Python
  reference gets the same guarantee by copying with `bytes()`, which this binding avoids for multi-GiB
  inputs. The C library keeps no shared mutable state on these paths.
- **Argument handling (`seal-c-family-9`), as in the Python reference.** `counter` outside `0..0xFFFF` and
  `ts_ms` outside `0..2^48-1` are `InvalidLength` (the counter used to wrap silently: 70000 became 4464,
  -1 became 65535; a negative `ts_ms` was `OverflowError`). Every `suite` argument outside `0x01`,
  `0x02`, `0x06` is `UnknownSuite` (values above 255 or below 0 were `OverflowError`). A recipient
  public key of the wrong length for the suite is `BadKey` (was the base `OstrakonSealError`). The check
  order of `encrypt()` follows `_encrypt`: suite, key, lengths, timestamp/counter.
- **Error messages (`seal-c-family-9`, `seal-kem-input-validation-6`).** `E_INTERNAL` reads "internal
  error" (was "unknown error"); `BadKey` reads "bad key" (was "bad key (suite/key mismatch)", also for
  malformed keys).
- **Zero-length AD exporter (`seal-c-family-9`).** An optional buffer is recognised by its exporter, not by
  a non-NULL pointer, so a zero-length exporter whose pointer is NULL is released (it leaked one
  reference per call).
- **Structural errors before key errors (`seal-kem-input-validation-6`).** `decrypt()` now parses the
  header first, as the Python reference and the C library do. With a 96-byte hybrid seed, every
  structurally broken envelope (unknown variant or suite, truncated, wrong `KEM_CT_LEN`, oversized
  `AD_LEN`) raised `OstrakonSealError: sk must be 3168 bytes` before; it now raises `UnknownVariant`,
  `UnknownSuite` or `InvalidLength`.
- **Suite/key consistency (`seal-interop-matrix-4`).** New keyword `decrypt(..., suite=None)` names the
  key's suite, standing in for the suite tag the Python reference's `PrivateKey` carries: an envelope of
  any other suite is `BadKey`, after the header parse and before any KEM work. Without it the key adopts
  the header suite as before (TSEAL-00036); hybrid and non-hybrid seeds differ in length, so those
  mismatches are `BadKey` either way, but `0x01` and `0x02` can only be told apart with `suite=`. The
  in-suite KAT loops now pass the record's suite, and the extension now consumes `invalid.json` (all
  records, exact error class, including `bad_key_suite_mismatch`). The whitepaper's "enforced in all
  eight reference implementations" now states this condition.
- **Build.** `setup.py` no longer compiles `common/c/hkdf_sha3.c` separately: `ostrakon_seal.c` includes it
  with internal linkage since TSEAL-00075, so the second copy was dead. OpenSSL discovery (`pkg-config`,
  rpath) and `-fvisibility=hidden` were already done by TSEAL-00075 and TESS-00062.

**C++ wrapper (T9.3, `seal-interop-matrix-8`)**

- `decrypt()` and `decrypt_hybrid()` reject an envelope shorter than the 16-byte header with
  `InvalidLength` in the wrapper, before the C library sees the pointer. An empty `std::vector` (whose
  `data()` is `nullptr`) used to surface as the generic `Error` "internal error at decrypt". The C
  library has also checked the length before the pointer since TSEAL-00075; the wrapper is now right on
  its own. New test: lengths 0, 1 and 15 on `decrypt` (suites `0x01`, `0x02`), `decrypt_hybrid`,
  `peek_header` and `peek_ad` all throw `InvalidLength`.

## Wire/API changes

No wire change; no conformance vector added or changed; `expected.json` unchanged (neither port has a seal
runner).

CPython API:

- New keyword `decrypt(..., suite=None)`.
- Changed exception classes: wrong-length `pk_bytes` → `BadKey` (subclass of `OstrakonSealError`, so
  `except OstrakonSealError` still catches it); out-of-range `counter`/`ts_ms` → `InvalidLength` (was a
  silent wrap or `OverflowError`); out-of-range `suite` → `UnknownSuite` (was `OverflowError`); a
  structurally broken envelope with a hybrid seed → its structural class (was base `OstrakonSealError`).
- `encrypt()` now raises `TypeError` for a non-int `counter`/`ts_ms` (as before for `ts_ms`).

C++ API: unchanged signatures; an envelope shorter than 16 bytes throws `InvalidLength` from the wrapper.

## Migration guidance

- Callers that track which suite a seed was issued for should pass it: `decrypt(env, seed, ad,
  suite=s)`. Nothing breaks without it.
- Code that relied on `counter` wrapping modulo 65536 must reduce it itself; such headers were never the
  value the caller passed.
- Code catching `OverflowError` from `encrypt()`/`generate_keypair()` should catch `InvalidLength` /
  `UnknownSuite` (or `OstrakonSealError`).
- Multithreaded callers get parallelism only when every input is an exact `bytes` object; pass `bytes`
  rather than `bytearray` or a `memoryview` (read-only views included).

## Test plan

- `cd ostrakon-seal/cpython && python3 setup.py build_ext --inplace && python3 test_ostrakon_seal_ext.py`
  — all PASS (count in the PR description). Run against the extension from `origin/main`, the new test
  file fails every new `t92:*` group except the keygen leak (already fixed), plus every KAT loop that
  passes `suite=`. With the GIL release disabled, `t92:gil_released_encrypt` and
  `t92:gil_released_decrypt` fail (stall ≈ the whole call). With the release keyed on
  `Py_buffer.readonly` instead of exact `bytes`, `t92:readonly_view_keeps_gil_decrypt` and
  `t92:readonly_view_keeps_gil_encrypt` fail.
- `make -C ostrakon-seal/cpp test` — all PASS, including `empty_and_short_envelope_invalid_length`.
- `make -C ostrakon-seal/c test` — unchanged, PASS.
- `bash tools/check/all.sh lint validators`, `tools/scripts/check-vector-freeze.sh origin/main`.

## Rollback

Revert the commit. The extension returns to holding the GIL, wrapping counters and reporting the old
error classes; the C++ wrapper falls back on the C library's own length check (still `InvalidLength`).
No data or key format is affected.

## Security considerations

- The GIL release must not let input bytes change under the C library: it is released only when every
  input is an exact, immutable `bytes` object. A read-only flag is not immutability: a read-only
  `memoryview` can still be changed through its base object (e.g. a `bytearray`) by any Python thread, so
  such views keep the GIL. Callers must not mutate inputs during a call from native code that does not
  hold the GIL; that is out of scope, as for every CPython extension.
- No new error class reaches the authentication path: `DecryptionError` stays the single class for
  every authentication failure; the new `BadKey` on a suite mismatch is decided on the public suite byte
  before decapsulation, as in the Python reference and the C library.
- Constant-time evidence for the C decrypt path (`tools/ct/memcheck.sh`) is unaffected: no C library code
  changed.
- The extension still takes untagged key bytes; without `suite=` a `0x01` envelope re-tagged `0x02` fails
  as `DecryptionError` rather than `BadKey`. That is a weaker error, not a weaker guarantee: the header
  suite is authenticated, so the envelope never opens.

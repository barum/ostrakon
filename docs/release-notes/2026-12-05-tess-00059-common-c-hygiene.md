# 2026-12-05 — TESS-00059 — `common/c` hygiene: HKDF length check before arithmetic, `NULL, 0` defined, key material wiped

Date: 2026-12-05 · Type: `sec` · Branch: `sec/tess-00059-common-c-hygiene` · Remediation task: T8.4

## Summary

Three defects in `common/c/hkdf_sha3.{h,c}`, the HMAC-SHA3-256 / HKDF-SHA3-256 code that
OstrakonSeal's C reference (and therefore its C++ port and CPython extension) uses for the KDF
schedule and the UtC commitment:

- **`c-family-id-hash-6`, HKDF length wrap.** `ostrakon_hkdf_sha3_256_expand` computed
  `N = (out_len + 31) / 32` before checking the RFC 5869 limit. For `out_len` in
  `[SIZE_MAX - 30, SIZE_MAX]` the addition wrapped, `N` became 0, and the function returned 0
  (success) without writing a byte. It now rejects `out_len > 255 × 32` before any arithmetic,
  and also rejects `prk == NULL` and a `NULL` `out` / `info` with a non-zero length. Every
  rejected call returns -1 and leaves `out` untouched.
- **`c-family-id-hash-6`, `ostrakon_sha3_256(NULL, 0)` was UB.** The sponge called
  `memcpy(block, NULL, 0)`, which is undefined behaviour (UBSan reports it). The copy is now
  skipped for an empty input, and the header defines the contract: any `(ptr, len)` input may be
  `NULL` when `len == 0` and means the empty input.
- **`c-family-id-hash-7`, key material left on the stack.** HMAC left the padded key, ipad/opad,
  the inner digest, the outer-hash buffer and the sponge state (which absorbs ipad/opad) on the
  stack; HKDF-Expand left `T(i)` and its scratch buffer. All of them are now zeroed before
  return with a wipe the compiler cannot elide: `memset` through a `volatile` function pointer
  plus, on GCC/Clang, an empty `asm volatile` with a memory clobber (the BoringSSL
  `OPENSSL_cleanse` technique; no dependency on `explicit_bzero`, `memset_s` or
  `SecureZeroMemory`). Checked at `-O3` with GCC and Clang: every wipe call survives in the
  generated code.

`make -C common/c test` (the `unit:c:common` check) now also builds and runs the self-tests under
AddressSanitizer + UBSan (`make sanitize`), so the `NULL, 0` case is caught as UB rather than
passing by luck.

## Wire/API changes

No wire change: every output for a valid input is byte-identical (upstream ACVP / Wycheproof KATs
and every consuming project's conformance vectors pass unchanged).

API (C, `common/c/hkdf_sha3.h`):

- New macros `OSTRAKON_HKDF_SHA3_256_MAX_OUT` (`255 * 32`) and `OSTRAKON_HKDF_SHA3_256_MAX_INFO`
  (`4096`, the existing stack cap, now named and documented).
- `ostrakon_hkdf_sha3_256_expand` returns -1 for `out_len` near `SIZE_MAX` (previously 0 with no
  output), for `prk == NULL`, and for `out` / `info` `NULL` with a non-zero length (previously a
  crash).
- `ostrakon_sha3_256(NULL, 0, out)` and `ostrakon_hmac_sha3_256(NULL, 0, NULL, 0, out)` are
  defined (empty input).

## Migration guidance

None for in-repo consumers (OstrakonSeal C, C++ and CPython ext): they always pass fixed, small
lengths. An out-of-tree caller that relied on a huge `out_len` "succeeding" was reading
uninitialised output and must check the return value.

## Security considerations

Before: a caller passing an attacker-influenced or miscomputed `out_len` near `SIZE_MAX` got a
success return with its output buffer untouched, so it could go on to use uninitialised (or
stale) bytes as key material; and every HMAC / HKDF call left key-derived bytes (`K ⊕ ipad`,
`K ⊕ opad`, the sponge state, `T(i)`) in dead stack frames, where a later memory disclosure (core
dump, swap, an unrelated over-read) could recover them. After: the length is rejected before any
arithmetic and the function writes nothing; all of those stack copies are zeroed before return.
The caller's own key, PRK and output buffers remain the caller's to wipe. OstrakonSeal's C
reference `OPENSSL_cleanse`s the `K_aead` / `K_commit` outputs and `ss_mlkem`, but **not** the
PRK: `derive_session_keys` in `ostrakon-seal/c/ostrakon_seal.c` keeps `prk[32]` on
its stack and returns on both the success and error paths without wiping it. That gap is outside
this common/c change and is recorded as an OstrakonSeal follow-up (a `TSEAL` ticket: cleanse
`prk` on every return path of `derive_session_keys`). The wipe adds the same work on every call, so it does
not change the OstrakonSeal constant-time decrypt profile (`tools/ct/memcheck.sh`); that evidence
needs Valgrind, which this PR's author machine lacks, so the manual `ct-evidence` job should be
dispatched once on this branch.

## Test plan

- `make -C common/c test`: upstream KATs (ACVP SHA3-256 241, SHAKE-256 304, local rate boundary
  42, Wycheproof HMAC-SHA3-256 174, all pass) and `test_common` with 13 new checks:
  `sha3_256(NULL, 0)`, expand rejecting `SIZE_MAX`, `SIZE_MAX - 30` (the old wrap to `N = 0`),
  `SIZE_MAX - 31` and `255 × 32 + 1` with the output untouched, `255 × 32` accepted and fully
  written, the pointer/length contract, prefix consistency, HMAC at 16384 / 16385 / 20000-byte
  messages (stack and streaming paths) and with a 200-byte key against Python
  `hmac` + `hashlib.sha3_256`, and `hmac(NULL, 0, NULL, 0)`. The same binary under ASan + UBSan
  passes; the pre-change `hkdf_sha3.c` fails it (UBSan `null pointer passed as argument 2` and a
  SEGV).
- `bash tools/check/all.sh --langs "c cpp cpython" unit`: every consuming project's C, C++ and
  CPython suite green (`common`, `ostrakon-id`, `ostrakon-hash`, `ostrakon-seal`).
- `OSTRAKON_CONFORMANCE_SKIP="python go rust typescript java" bash tools/conformance/run.sh`:
  c 501 / cpp 346 / cpython 301 PASS, 0 FAIL, pinned totals match.
- `bash tools/check/all.sh lint validators`: green apart from `lint:actionlint` (not installed on
  the author machine; no workflow changed).

## Rollback

Revert the commit. The previous behaviour returns, including the wrap and the un-wiped stack.

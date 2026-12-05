# TSEAL-00075 — C reference: error classes, secret hygiene, cached decryption key, build plumbing (remediation T9.1)

**Date:** 2026-12-05 · **Type:** sec · **Ticket:** TSEAL-00075

## Summary

The OstrakonSeal C library (`ostrakon-seal/c`, conformance-only) gets the fixes from remediation task T9.1. No wire
change and no vector change: every frozen record decodes as before.

- **Error classes (`seal-c-family-4`).** A library failure is `OSTRAKON_SEAL_E_INTERNAL`. Before, a failed private-key
  import or decapsulation, a failed commitment allocation or a failed combiner allocation made decrypt report a valid
  envelope as tampered (`DECRYPT_FAILED`); encrypt reported every encapsulation failure as `E_RNG` and every public-key
  import failure as `E_BAD_KEY`; keygen reported every failure as `E_RNG`. Now:
  - `DECRYPT_FAILED` only for an envelope that fails authentication;
  - `BAD_KEY` for a key OpenSSL refuses (FIPS 203 modulus check on a public key, a low-order X25519 half), an expanded
    private key that fails the FIPS 203 hash check, or a key struct whose suite tag does not fit the call;
  - `RNG` for a direct `RAND_bytes` failure, or an ML-KEM keygen/encapsulation failure after which a one-byte probe of
    OpenSSL's generator also fails;
  - `INTERNAL` for everything else. Allocation failures inside OpenSSL are recognised by the
    `ERR_R_MALLOC_FAILURE` entry OpenSSL records.
  OpenSSL 3.5.9 returns *success* with the implicit-rejection secret when an allocation inside its ML-KEM
  re-encryption check fails; the library now checks the error queue after decapsulation too, so that case is
  `INTERNAL`, not `DECRYPT_FAILED`. The X25519 small-order test now runs on the public peer bytes before OpenSSL
  (same 7-entry list as libsodium, checked against OpenSSL and `cryptography`), so an OpenSSL failure in the hybrid
  path can no longer pass for a low-order ephemeral.
  A new unit test replaces OpenSSL's allocator (`CRYPTO_set_mem_functions`) and fails each allocation in turn across
  ten operations (one-shot and context decrypt for `0x01` and `0x06`, encrypt for both, keygen for both, keypair from
  seed, context creation): every result is `OK` or `INTERNAL`, on OpenSSL 3.5.9 and 4.1.0 (351 and 356 injection
  points). The audit's own fault injection had found 30 of 39 decrypt points reporting `DECRYPT_FAILED` and every
  keygen point reporting `RNG`.
- **Secret hygiene and API edges (`seed_seal-11`, merged `seal-c-family-5`, `-6`, `-7`).**
  - The HKDF PRK is wiped in `derive_session_keys`; the session keys, nonce and expected commitment are wiped on
    every return path of encrypt and decrypt (encrypt used to skip the `K_commit` wipe on two error paths). The HMAC
    pads, sponge state and HKDF blocks in `common/c/hkdf_sha3.c` were already wiped by TESS-00059.
  - Decrypt no longer writes unauthenticated plaintext into the caller's buffer. The AEAD runs first into a wiped
    4 KiB scratch buffer (tag check only), the single verdict is taken, and only an authentic envelope is decrypted
    again into `out`. On any failure `out` is untouched and `*out_len` is 0.
  - A non-hybrid key struct tagged `0x06` is `BAD_KEY`. It used to reach decapsulation on a `0x06` envelope, and an
    envelope keyed from the ML-KEM secret alone (no X25519 half) decrypted OK.
  - `expected_ad == NULL` with a non-zero length is `INTERNAL` (it was dereferenced). An empty input
    (`env == NULL`, `env_len == 0`, e.g. an empty C++ vector) is `INVALID_LEN`, as in `peek_header`, not `INTERNAL`.
    `out == NULL` with a capacity was already `INTERNAL`.
  - The hybrid combiner no longer copies both shared secrets into a heap buffer; it absorbs the pieces in place.
  - Compile-time guard: OpenSSL headers older than 3.5 stop the build with a clear `#error`.
- **Decryption context (`benchmarks-perf-3`).** `ostrakon_seal_decrypt_ctx_new()` /
  `ostrakon_seal_decrypt_ctx_new_hybrid()` import the private key into OpenSSL once;
  `ostrakon_seal_decrypt_with_ctx()` decrypts with the same contract as the one-shot entries; the context is read-only
  and may be shared across threads; `ostrakon_seal_decrypt_ctx_free()` has OpenSSL wipe it. The one-shot entries
  still import per call. On this machine decrypt of 1 KiB went from about 268 µs to 107 µs with a context (the
  import, with OpenSSL's key checks, was about 60 % of the call, as the audit measured). Every frozen decrypt and AD
  binding record is also run through a context in `make test`.
- **Memory (`benchmarks-perf-10`).** The UtC commitment is MACed in place with a new streaming HMAC-SHA3-256
  (`ostrakon_hmac_sha3_256_init/update/final` in `common/c/hkdf_sha3`), and the AEAD reads its AAD in place from the
  envelope, so neither encrypt nor decrypt copies the envelope. A 256 MiB encrypt + decrypt round trip peaked at
  531 MB RSS, down from 793 MB (plaintext + envelope, no third copy). The second AEAD pass costs time on the
  authentic path: decrypt of 256 MiB took 2.39 s against 2.07 s before (one run, shared machine); encrypt was
  unchanged.
- **Packaging (`packaging-api-2`, `seal-c-family-12`).**
  - `ostrakon-seal.pc` names `Requires: libcrypto >= 3.5`, so `pkg-config --cflags --libs ostrakon-seal` emits
    OpenSSL's `-I`, `-L` and `-lcrypto` from OpenSSL's own `.pc`; verified with a staged install linking against
    OpenSSL 4.1.0 in a non-default prefix, with and without `--static`.
  - `ostrakon_seal.c` compiles `common/c/hkdf_sha3.c` into itself with internal linkage (a new
    `OSTRAKON_HKDF_SHA3_LINKAGE` macro in `hkdf_sha3.h`, empty by default). `libostrakon_seal.a` is now one object
    and exports only the 26 `ostrakon_seal_*` functions of `ostrakon_seal.h`; the hash and KDF primitives are no
    longer exported. The clock test hook was already confined to test builds by TESS-00062.
  - Version macros `OSTRAKON_SEAL_VERSION_MAJOR/MINOR/PATCH/STRING/NUMBER` (1.3.1) and the feature macro
    `OSTRAKON_SEAL_HAS_DECRYPT_CTX`. The Makefile's `VERSION` (and so the `.pc` file) is read from the header.
- **Build plumbing (`seal-c-family-3`, merged `ci-release-supply-11` (rpath part), `harness-seal-scripts-12`,
  `seal-interop-matrix-10`; `benchmarks-perf-5`).**
  - `make test`, `make bench` and `make fuzz_decrypt` in `c/`, `make test` in `cpp/` and the C conformance runner
    link with an rpath to the OpenSSL library directory found (from `OPENSSL_PREFIX`, `pkg-config` or Homebrew), so
    they start without `LD_LIBRARY_PATH`. `OPENSSL_RPATH=` (empty) turns it off.
  - `make bench` compiles on Linux (`_POSIX_C_SOURCE` for `clock_gettime`), and gains two cached-key decrypt rows.
  - `cpython/setup.py` asks `pkg-config` for OpenSSL after `OPENSSL_INCLUDE`/`OPENSSL_LIB` and before the Homebrew
    paths, and sets an rpath for a non-system library directory: the extension builds and imports with no
    environment variables.

Findings closed: `seal-c-family-4`, `seed_seal-11` (with its duplicates `seal-c-family-5`, `seal-c-family-6`,
`seal-c-family-7`), `seal-c-family-12`, `packaging-api-2`, `seal-c-family-3` (with `harness-seal-scripts-12`,
`seal-interop-matrix-10`, and the rpath/setup.py part of `ci-release-supply-11`), `benchmarks-perf-3`,
`benchmarks-perf-10`, and the C half of `benchmarks-perf-5` (T11.1 owns the documented reproduce commands and
captures).

Not done here: `seal-c-family-13` asks whether OpenSSL's DRBG satisfies "OS CSPRNG only"; that is an owner decision
(see Security considerations). The `ci-release-supply-11` OpenSSL pinning and version-assertion parts belong to the
CI tasks.

## Wire/API changes

- **Wire:** none. No vector record changed or was added.
- **ABI:** additive. New: `ostrakon_seal_decrypt_ctx_t` (opaque), `ostrakon_seal_decrypt_ctx_new`,
  `ostrakon_seal_decrypt_ctx_new_hybrid`, `ostrakon_seal_decrypt_with_ctx`, `ostrakon_seal_decrypt_ctx_free`, the
  version and feature macros. Struct layouts are unchanged; the C++ and CPython wrappers needed no change.
- **Behaviour:** return codes on failure paths change as listed in the Summary: allocation and OpenSSL failures that
  used to be `DECRYPT_FAILED`, `BAD_KEY` or `RNG` are `INTERNAL`; a non-hybrid struct tagged `0x06`, and an expanded
  key that fails the FIPS 203 hash check, are `BAD_KEY` at decrypt (the latter was `DECRYPT_FAILED`); a seed-derived
  keypair failure is `INTERNAL` (it was `BAD_KEY`, but every seed is valid); empty decrypt input is `INVALID_LEN`;
  `*out_len` is 0 after a failed encrypt or decrypt (except `BUF_TOO_SMALL`). `out` is never written before the
  decrypt verdict.
- **`common/c`:** `hkdf_sha3.h` gains the streaming HMAC API and the `OSTRAKON_HKDF_SHA3_LINKAGE` macro; the one-shot
  `ostrakon_hmac_sha3_256` is now built on the streaming one (no 16 KiB stack copy of the message). Same outputs;
  `make -C common/c test` (self-tests, ASan+UBSan, NIST ACVP and Wycheproof KATs) passes, with a new test that every
  two- and three-way split of the message equals the one-shot tag and that `final` wipes the context.
- **pkg-config:** `Libs.private: -lcrypto` replaced by `Requires: libcrypto >= 3.5`.

## Migration guidance

- Callers that treat `OSTRAKON_SEAL_E_DECRYPT_FAILED` as "tampered" can keep doing so; it no longer fires on
  out-of-memory. Treat `OSTRAKON_SEAL_E_INTERNAL` as retryable.
- Callers that decrypt many envelopes with one key: create a context once with `ostrakon_seal_decrypt_ctx_new()`
  (or `_hybrid`), use `ostrakon_seal_decrypt_with_ctx()`, free it when done. Detect support with
  `#ifdef OSTRAKON_SEAL_HAS_DECRYPT_CTX`.
- Code that read `out` after a failed decrypt (it held zeros) now finds its own previous contents.
- Link with `$(pkg-config --cflags --libs ostrakon-seal)`; the extra `-lcrypto` the old README asked for is no
  longer needed (and harmless).
- Builds that link `hkdf_sha3.o` next to `ostrakon_seal.o` keep working (the copy inside `ostrakon_seal.o` is
  static); it is no longer needed unless the caller uses the primitives itself.

## Security considerations

- **Before:** an attacker who can make the host short of memory (or a host simply under memory pressure) could make
  valid envelopes report `DECRYPT_FAILED`, and a caller that quarantines or deletes on authentication failure would
  discard good data. A caller with a non-hybrid key struct tagged `0x06` would accept a hybrid-suite envelope built
  from the ML-KEM secret alone, without the X25519 half. Unauthenticated plaintext was visible in the caller's buffer
  during a failing decrypt (matters for shared or mapped buffers). The PRK and `K_commit` were left on the stack.
- **After:** `DECRYPT_FAILED` means authentication failure only; the non-hybrid struct cannot open `0x06`; `out` sees
  plaintext only after the verdict; the PRK and session keys are wiped on every path.
- **Constant-time rule (TSEAL-00064) kept.** The new branches are on public facts only: whether OpenSSL recorded an
  allocation failure, whether an OpenSSL context could be set up, and the small-order test on the public X25519
  ephemeral. All five authentication checks still run on every call that reaches decapsulation and still feed one
  bitwise verdict; the commitment line `tools/ct/memcheck.sh` anchors on is unchanged; the second AEAD pass runs only
  after the verdict, so every failure class does the same work. The scratch-buffer pass decrypts in fixed 4 KiB
  chunks (lengths are public). Valgrind is not installed on this machine: the CT harness, its two planted-leak
  variants and its `callgrind` mode were built and run natively with stub Valgrind headers (all decrypts returned the
  expected status), but the Memcheck and callgrind evidence itself must come from the manual `ct-evidence` job
  (`ostrakon-seal.yml`) before merge.
- **Randomness source unchanged (owner decision pending, `seal-c-family-13`).** The library still takes all
  randomness from OpenSSL (`RAND_bytes`, and the ML-KEM provider's keygen and encapsulation), i.e. OpenSSL's DRBG
  seeded from the OS, not directly from `getrandom`. The options, for the owner: (a) record the OpenSSL DRBG as an
  allowed CSPRNG for the C family in invariant 1 (it is a NIST SP 800-90A DRBG seeded from the OS; FIPS deployments
  require it); (b) keep invariant 1 literal and seed or replace the C library's randomness from `getrandom` (possible
  for `RAND_bytes` call sites and the X25519 scalar, but ML-KEM encapsulation randomness inside OpenSSL can only be
  replaced through `OSSL_KEM_PARAM_IKME`, which TSEAL-00063 deliberately keeps out of every production path);
  (c) configure OpenSSL's seed source only (`RAND_set_seed_source_type`), leaving the DRBG in place. This PR changes
  none of it; the new `E_RNG` classification only reports a DRBG failure more accurately.
- **New `common/c` API.** The streaming HMAC has no secret-dependent branches (lengths only) and wipes its context in
  `final`; a caller that abandons a context must wipe it (documented).

## Test plan

- `make -C ostrakon-seal/c test` — 86 pass, 0 fail, no `LD_LIBRARY_PATH` (new: version macros, `0x06`-tagged
  non-hybrid struct, decrypt API edges, `out` untouched on three failure classes × two paths, malformed key is
  `BAD_KEY`, context vs one-shot on all suites × seven cases, every decrypt/AD-binding KAT through a context,
  allocation-failure injection). Same suite on OpenSSL 3.5.9 (`OPENSSL_PREFIX`) — 86 pass; and under
  ASan+UBSan+LeakSanitizer — 86 pass.
- `make -C common/c test` — ALL PASS (self-tests, sanitizers, upstream KATs).
- `make -C ostrakon-seal/cpp test` — 35 pass, no `LD_LIBRARY_PATH`.
- `cpython`: `python3 setup.py build_ext --inplace` with no OpenSSL variables, then `test_ostrakon_seal_ext.py` with no
  `LD_LIBRARY_PATH` — OK, 0 failures.
- C conformance runner: `OSTRAKON_CONFORMANCE_SKIP="python cpp go rust typescript java cpython"
  bash tools/conformance/run.sh` — C 532 PASS / 0 FAIL / 12 SKIP, pinned totals match `expected.json` (encrypt
  records judged by the Python reference).
- `make -C ostrakon-seal/c fuzz` (libFuzzer + ASan + UBSan, 20 s + 20 000 runs) — no crash.
- `make -C ostrakon-seal/c bench` builds and runs on Linux; `make check-ilp32` passes (`build-ilp32` needs 32-bit libc
  headers this machine lacks).
- Staged `make install` + `pkg-config --cflags --libs ostrakon-seal` (and `--static`) link and run a consumer;
  `nm` on `libostrakon_seal.a` lists only the `ostrakon_seal_*` API.
- `bash tools/check/all.sh lint validators`.
- Pending: the `ct-evidence` job (`tools/ct/memcheck.sh`, needs Valgrind).

## Rollback

Revert the PR. No vector, wire or stored-key format is involved; callers that adopted the decryption context API
must go back to `ostrakon_seal_decrypt()` / `ostrakon_seal_decrypt_hybrid()`.

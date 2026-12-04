# 2026-12-04 — TSEAL-00051 — C-family length handling: no size_t→int casts, caps before any work, 32-bit-safe cap

**Type:** `sec(TSEAL-00051)` — security fix to the canonical C reference and the two bindings built on it.
**Scope:** `tessera-seal/c/` (library, header, tests, Makefile, new `check_ilp32.c`), `tessera-seal/cpp/`
(wrapper + tests), `tessera-seal/cpython/` (extension + tests), whitepaper §3 "Length limits" (LaTeX
only, PDF rebuild pending), `tessera-seal/CLAUDE.md`, the `tessera-seal-impl` skill,
`.github/workflows/tessera-seal.yml` (ILP32 compile step).
**Severity:** HIGH. Closes audit findings `seed_seal-1` (and its duplicates `seal-c-family-0`,
`seal-interop-matrix-2`, `benchmarks-perf-0`, `seal-plugin-cli-10`, `seal-ts-java-10` as far as the
C family is concerned) and `seal-c-family-8`. Remediation plan task T2.1.

## Summary

`aead_encrypt` and `aead_decrypt` in `tessera-seal/c/tessera_seal.c` passed `(int)pt_len` and
`(int)ct_len` to `EVP_EncryptUpdate` / `EVP_DecryptUpdate`, while the API admitted plaintexts up to
`TESSERA_SEAL_MAX_PLAINTEXT = 2^32` bytes inclusive and decrypt had no ciphertext-length cap at all.
Executed by the audit on OpenSSL 4.1.0 and 3.5.9:

- **Exactly 2^32 bytes:** the cast is 0. Encrypt returned `TESSERA_SEAL_OK` with a full-length envelope
  whose ciphertext region was never written (the caller's stale buffer bytes went out as "ciphertext";
  the tag covered an empty message), and decrypt of that envelope returned `OK` with
  `out_len = 2^32` without writing the output buffer.
- **2^31 to 2^32 − 1 bytes:** the cast is negative. OpenSSL ≥ 3.5.6 / 4.x reject it (encrypt
  `E_INTERNAL`; a valid Go/Rust envelope was reported as `E_DECRYPT_FAILED`). OpenSSL 3.5.0–3.5.5, inside
  the documented "OpenSSL 3.5+" floor, lack that guard: the negative length widens to ~16 EiB inside the
  GCM provider — an out-of-bounds read reachable on decrypt from an unauthenticated > 2 GiB envelope.
- **32-bit targets:** `((size_t)4 * 1024 * 1024 * 1024)` wrapped to 0, so every non-empty plaintext
  was rejected; the envelope-size arithmetic could also wrap.

The C++ wrapper and the CPython extension route every call to the same C functions and inherited all of
it (through the extension the unwritten region surfaced as fresh zero pages).

The fix:

1. **No narrowing.** A new `evp_update_chunked()` feeds AAD and plaintext/ciphertext to OpenSSL in
   chunks of at most 1 GiB (`_Static_assert`ed ≤ `INT_MAX`). Both AEAD helpers now also require that
   exactly `len` output bytes were produced and that `Final` produced none; success with an unwritten
   region is impossible. 2–4 GiB inputs, including exactly 2^32, now round-trip correctly on every
   OpenSSL version — they are no longer reliant on OpenSSL's negative-length guard.
2. **Caps before any work.** `tessera_seal_encrypt{,_hybrid}_output_size()` are overflow-checked and
   return 0 for `pt_len > 2^32`, `ad_len > 65536`, or a size that does not fit in `size_t`.
   `tessera_seal_encrypt{,_hybrid}` call it first and return `TESSERA_SEAL_E_INVALID_LEN` for exactly
   those inputs — before the KEM, before `out`/`*out_len` are touched, and before the NULL-buffer
   checks. `tessera_seal_decrypt{,_hybrid}` return structural `TESSERA_SEAL_E_INVALID_LEN` for an
   envelope whose AEAD ciphertext exceeds 2^32 bytes, before any KEM/AEAD work and before `*out_len`
   is written. They also return `E_INTERNAL` for a NULL `out` with a non-empty ciphertext (previously
   that reached `OPENSSL_cleanse(NULL, n)` on the failure path).
3. **32-bit-safe constant.** `TESSERA_SEAL_MAX_PLAINTEXT` is now `((uint64_t)4294967296ULL)` and is
   `_Static_assert`ed to equal 2^32. A new `TESSERA_SEAL_MAX_ENVELOPE_LEN` (uint64) is a loose upper
   bound on any well-formed envelope, for bindings that need to refuse input before allocating.
4. **Bindings.** The C++ wrapper gains `kMaxPlaintext` / `kMaxEnvelopeLen` and throws `InvalidLength`
   before allocating its output vector for an oversized plaintext/AD/envelope. The CPython extension
   raises `InvalidLength` before allocating the output `bytes` (and exposes `MAX_PLAINTEXT` /
   `MAX_ENVELOPE_LEN`).

## Wire/API changes

No change to any conformant envelope or to any shipped conformance record; every KAT still decrypts
byte-identically. API-visible changes (C ABI unchanged — no struct or signature changed):

- `TESSERA_SEAL_MAX_PLAINTEXT` changes type from `size_t` to `uint64_t` (same value, 2^32, on 64-bit
  targets; was 0 on 32-bit targets). Code that assigned it to a `size_t` on a 32-bit target now gets
  a truncation warning instead of a silent 0.
- New macro `TESSERA_SEAL_MAX_ENVELOPE_LEN` (uint64).
- `tessera_seal_encrypt_output_size()` / `tessera_seal_encrypt_hybrid_output_size()` return **0** for
  inputs encrypt rejects (previously a number — possibly wrapped — that encrypt then rejected or, at
  exactly 2^32, accepted).
- C encrypt of 2^31 … 2^32 bytes: was `E_INTERNAL` (or a crash on OpenSSL 3.5.0–3.5.5) and `OK`
  without encrypting at exactly 2^32; now a correct envelope.
- C decrypt of an AEAD ciphertext 2^31 … 2^32 bytes: was `E_DECRYPT_FAILED` for valid envelopes; now
  decrypts. Above 2^32: was `E_DECRYPT_FAILED`; now structural `E_INVALID_LEN`.
- Whitepaper §3: the 2^32 cap is stated as inclusive; encoders MUST reject longer plaintexts before
  any KEM/AEAD work; decoders MAY reject a longer AEAD ciphertext as invalid-length before
  decapsulation; implementations MUST NOT narrow a length for a narrower AEAD length type.
- C++: `kMaxPlaintext`, `kMaxEnvelopeLen`; `encrypt*`/`decrypt*` throw `InvalidLength` for oversized
  input before allocating. `envelope_size*()` return 0 for rejected input.
- CPython ext: `MAX_PLAINTEXT`, `MAX_ENVELOPE_LEN`; `encrypt`/`decrypt` raise `InvalidLength` for
  oversized input before allocating.

## Migration guidance

None for callers within the limits. Callers that size buffers with
`tessera_seal_encrypt_output_size()` should treat a 0 return as "input rejected" (encrypt returns
`TESSERA_SEAL_E_INVALID_LEN` for the same input, so passing the 0-sized buffer through is also safe).
Callers comparing a length against `TESSERA_SEAL_MAX_PLAINTEXT` should compare in `uint64_t`.
Anyone who sealed exactly 2^32 bytes with the C library, C++ wrapper or CPython extension before this
change holds an envelope that does **not** contain their data (its ciphertext region is whatever the
output buffer held); re-seal from the source.

## Test plan

Executed 2026-12-04, Linux x86_64, OpenSSL 4.1.0 (Homebrew), gcc 13 / clang 23:

- `make -C tessera-seal/c test` → **46 pass, 0 fail** (was 41). New: `len:max_plaintext_constant`,
  `len:output_size_caps`, `len:encrypt_over_max_rejected_first` (2^32 + 1, `SIZE_MAX − 2000`,
  `SIZE_MAX`; 1-byte stand-in buffer is never read, `out`/`*out_len` untouched, non-hybrid and
  hybrid), `len:decrypt_over_max_rejected_first` and `len:decrypt_hybrid_over_max_rejected_first`
  (sparse-mapped envelopes with AEAD ciphertext 2^32 + 1 → `INVALID_LEN`, exactly 2^32 → passes the
  cap and stops at `BUF_TOO_SMALL`).
- `make -C tessera-seal/c test-large` (opt-in, sparse mappings): round trips with marker bytes at
  every chunk/int boundary and full `memcmp` of the recovered plaintext at INT_MAX − 1, INT_MAX,
  INT_MAX + 1, UINT32_MAX − 1, UINT32_MAX and 2^32 (suite `0x01`), INT_MAX + 1 and 2^32 (suite `0x02`),
  2^32 (hybrid `0x06`) → **55 pass, 0 fail** (46 + 9 large), 9 min wall, 8.4 GB peak RSS.
- Cross-language (throwaway harness, not committed), hybrid `0x06`, patterned plaintext, full
  comparison: C-sealed 2^32 bytes opened by Go (0 mismatches); Go-sealed 2^31 + 1 and 2^32 bytes
  opened by C (0 mismatches). Before this change C could not do either.
- `make -C tessera-seal/c check-ilp32` (gcc and clang, `-m32 -ffreestanding`): passes; the same
  assertion against the pre-fix header fails with `((unsigned int)4 * 1024 * 1024 * 1024) != 0`.
  `-m32 -fsyntax-only -Werror` of `tessera_seal.c` and `test_tessera_seal.c` is clean with gcc and
  clang (locally with borrowed glibc headers; CI installs `gcc-multilib` and runs `make build-ilp32`).
- `make -C tessera-seal/cpp test` → **32 pass, 0 fail** (+2: `len:envelope_size_caps`,
  `len:oversized_inputs_throw_invalid_length`).
- `python -B tessera-seal/cpython/test_tessera_seal_ext.py` → **OK: 0 failure(s)** (+6 `len:*`
  checks, using lazily committed anonymous `mmap` buffers of 2^32 + 1 bytes and above).
- C tessera-seal conformance runner (`tools/conformance/c/tessera_seal_runner`) over every shipped
  `tessera-seal/conformance/vectors/*.json` → **69 PASS, 0 FAIL** (unchanged);
  `tools/scripts/check-vector-freeze.sh origin/main` → OK, no vector changed.

## Rollback

Revert the commit. No vector, keyfile or wire byte changes, so a revert is mechanical; it reintroduces
the HIGH finding (OK-without-encrypting at 2^32, OOB read on OpenSSL 3.5.0–3.5.5 for 2–4 GiB inputs,
cap of 0 on 32-bit targets).

## Security considerations

- Closes a silent-confidentiality failure (encrypt returned OK and emitted the output buffer's prior
  contents as ciphertext at exactly 2^32 bytes) and an integrity failure (decrypt returned OK with
  unwritten output), plus an unauthenticated out-of-bounds read on OpenSSL 3.5.0–3.5.5 reachable from
  any > 2 GiB envelope.
- The new decrypt rejection (`AEAD_CT > 2^32` → `INVALID_LEN`) is structural: it depends only on the
  public envelope length, is taken before any secret-dependent work, and does not split the
  single `DecryptionError` class. The constant-time auth path is unchanged.
- Chunking does not change AEAD semantics: GCM and ChaCha20-Poly1305 are processed incrementally by
  OpenSSL, and the output is byte-identical to a single-call update (all KAT vectors still match).
- **Not covered here** (other ports, other tasks): the Python reference caps at 2^31 − 1 through
  `cryptography`'s AESGCM and panics on larger envelopes; Java cannot hold > 2 GiB arrays; no managed
  port caps decrypt ciphertext length at 2^32. Go and Rust interoperate with C at these sizes.

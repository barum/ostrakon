# TID-00027 — C text decoders: bounded reads, all-or-nothing output, length-checked `_n` entry points

**Date:** 2026-12-04
**Scope:** `sec` — OstrakonID C reference (`ostrakon-id/c/ostrakon_id.{c,h}`, its unit suite and
Makefile). Remediation plan task T8.3, OstrakonID half; closes finding `c-family-id-hash-4` for
OstrakonID and the OstrakonID analogue of `seed_hash-4` (alias `c-family-id-hash-2`). The
OstrakonHash half ships in a separate THASH PR.
**Status:** released

## Summary

`ostrakon_id_decode_b64url` and `ostrakon_id_decode_crockford` take a fixed-size array
(`const char in[55]` / `in[66]`) and had two defects:

1. **Read past the terminator of a short string.** The Base64URL decoder loaded four characters
   before checking any of them, the Crockford decoder eight per group, and both loaded the trailing
   group unconditionally. A caller that passed a NUL-terminated string shorter than the encoded
   length (for example `"A"` in a 2-byte heap buffer) got a heap-buffer over-read: AddressSanitizer
   reports `heap-buffer-overflow` against the pre-change code.
2. **Attacker-chosen bytes in `out` on error.** Both decoders wrote each decoded group into the
   caller's buffer as they went and returned an error later (bad character in a later group, non-zero
   pad bits, unknown variant byte). The header said "the contents of out are unspecified", so a
   caller that ignored the status, or logged/compared the buffer, saw a partial or fully decoded
   attacker payload — including the full 41 bytes of an ID whose variant was rejected.

Now:

- Both decoders map characters strictly left to right and stop at the first byte outside the
  alphabet. NUL is outside both alphabets, so a short NUL-terminated string is never read past its
  terminator; it is rejected with `OSTRAKON_ID_E_INVALID_LEN`.
- Decoding goes into a local buffer. `out` is written only after every character, the pad bits and
  the variant byte have validated; **on any error `out` is zero-filled**. The scratch buffers are
  wiped with volatile stores.
- New length-checked entry points `ostrakon_id_decode_b64url_n(const char *in, size_t len, out)`
  and `ostrakon_id_decode_crockford_n(...)` reject `len != 55 / 66` with
  `OSTRAKON_ID_E_INVALID_LEN` before reading any byte and never read more than `len` bytes (an
  embedded NUL inside a counted buffer is `OSTRAKON_ID_E_INVALID_CHAR`). Prefer them for input that
  is not NUL-terminated.
- A NULL `in` is `OSTRAKON_ID_E_INVALID_LEN` (previously a crash).
- The **Crockford 2-bit guard is unchanged**: the low 2 bits of the final character must be zero
  (`OSTRAKON_ID_E_PADDING_BITS`); the Base64URL pad guard likewise checks the low 2 bits of the final
  character.
- Error precedence is documented in the header: length, then characters (left to right), then pad
  bits, then variant byte — the same order as before.

## Wire / API changes

- **Wire format:** unchanged. Every valid encoding decodes to the same 41 bytes; every invalid
  55/66-character encoding without an embedded NUL is rejected with the same status as before (an
  embedded NUL, previously `OSTRAKON_ID_E_INVALID_CHAR`, is now `OSTRAKON_ID_E_INVALID_LEN` in the
  fixed-array API: it marks a short C string).
- **C API (additive):** `ostrakon_id_decode_b64url_n`, `ostrakon_id_decode_crockford_n`.
- **C API (contract tightened):** on error the existing decoders now zero-fill `out` (was:
  unspecified); a short NUL-terminated input returns `OSTRAKON_ID_E_INVALID_LEN` (was: undefined
  behaviour); `in == NULL` returns `OSTRAKON_ID_E_INVALID_LEN` (was: crash).
- **Build:** `make test` now also builds and runs the suite under AddressSanitizer + UBSan
  (`make asan-test`); `make test-plain` runs only the optimised build, for toolchains without
  sanitizer runtimes.
- **Other ports:** unaffected. The C++ port is an independent header-only implementation; the
  CPython extension already checks the string length before calling the C decoder.
- **Conformance vectors:** none added. The frozen `invalid.json` records `b64_short`,
  `crockford_short`, `b64_nonzero_pad_bits`, `crockford_overflow`, the variant and bad-character
  records already pin the observable reject set; what changed is memory safety and the content of
  `out` on error, which only a C-level test can see.

## Security considerations

- **Before:** a C caller handing a short NUL-terminated string (any length below 55 / 66) to a text
  decoder caused an out-of-bounds read of up to 54 / 65 bytes past the terminator — a crash or an
  information leak into the decode result, depending on adjacent memory. On error, `out` held
  attacker-chosen bytes (up to the full 41-byte payload of a rejected ID), which a caller that
  skipped the status check would treat as a decoded ID.
- **After:** reads are bounded by the terminator (fixed-array API) or by `len` (`_n` API); `out`
  is all-or-nothing and zero on every error. A zero-filled buffer carries variant `0x00`, which is
  permanently reserved, so `ostrakon_id_validate(out)` rejects it even if a caller ignores the status.
- Unchanged: Crockford 2-bit pad guard on the final character, ASCII-only lookup tables (TID-00024),
  variant-byte rejection (TID-00020), CSPRNG and HLC drift handling. OstrakonID values carry no
  secret, so the decoders keep their early exit on the first invalid character (required for the
  bounded read).

## Migration guidance

None required for callers that pass full-length buffers and check the status. Callers that decode
text from a counted buffer (network frame, `std::string_view`, Rust/Go FFI) should switch to the
`_n` functions. Callers that relied on reading partial output after an error get zeros instead.

## Test plan

- `make -C ostrakon-id/c test` — 35 passed, 0 failed, in both the `-O3` build and the
  ASan + UBSan build (14 new checks: short NUL-terminated strings in exactly-sized heap buffers,
  valid encodings cut one character short, invalid final character, non-ASCII byte, final-character
  pad bits `01`/`10`/`11` for both encodings, unknown variant, NULL input, every wrong length for
  the `_n` functions, unterminated exact-length heap buffers round-trip through `_n`, embedded NUL;
  each error case also asserts `out` is zero-filled).
- The pre-change `ostrakon_id.c` under ASan with a 2-byte heap string `"A"`:
  `heap-buffer-overflow ... READ of size 1`. The new code passes the same input cleanly.
- `make -C ostrakon-id/c fuzz` — 600000 ops OK.
- `OSTRAKON_CONFORMANCE_SKIP="python cpp go rust typescript java" bash tools/conformance/run.sh`
  — c and cpython green, pinned totals match `tools/conformance/expected.json`.
- `ostrakon-id/cpython`: `python setup.py build_ext --inplace && python test_ostrakon_id_ext.py` —
  48 passed (the extension compiles the C reference).
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.

## Rollback

Revert the commit. The `_n` functions disappear (any caller that adopted them must move back to
the fixed-array functions and check lengths itself); the over-read and the partial-output
behaviour return. No vector or wire change to undo.

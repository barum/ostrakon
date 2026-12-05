# TSEAL-00104 — OstrakonSeal v2 random-access opening in the C port

**Date:** 2026-12-05 · **Type:** `sec` · **Spec:** SPEC-v2.md §11 "Random access" ·
**Status:** v2 is a draft; nothing here is frozen.

## Summary

TSEAL-00099 implemented random-access opening (SPEC-v2 §11) in Python, Go and Rust; the C v2 port
(TSEAL-00094, profile `0x01`) opened the payload front to back only, and the C seal runner SKIPped all
34 `range.json` records. This change adds the same API to the C port with the same semantics, and the
C runner now passes every `range.json` record.

New in `ostrakon-seal/c/ostrakon_seal_v2.h`:

- `ostrakon_seal_v2_open_random_access(rd, rd_ctx, envelope_len, identities, n, expected_ad, ad_len,
  opts, &ra)` over a caller-supplied read-at callback `ostrakon_seal_v2_read_at_fn` (offset, buffer,
  length; short reads retried; a non-zero return is `E_IO`), and
  `ostrakon_seal_v2_open_random_access_buffer(envelope, len, …)` over a **borrowed** buffer that must
  outlive the reader.
- `ostrakon_seal_v2_random_access_read(ra, offset, buf, len, &got)`: message bytes
  `[offset, offset + len)`, clamped to the end of the message (an offset at or past the end, including
  `2^64 − 1`, gives `got = 0`).
- `ostrakon_seal_v2_random_access_get_info` (profile, flags, `ts_ms`, `nrecip`, the opener's recipient
  kid — unchecked, as in Go and Rust —, `message_length`, `is_signed`, and the AD borrowed from the
  reader) and `ostrakon_seal_v2_random_access_free`.
- `ostrakon_seal_v2_random_access_options` with one field, `max_anonymous_stanzas` (`const size_t *`:
  `NULL` = 1 024, `0` refuses every anonymous envelope), as for the full open. There is deliberately no
  `trusted_signers`, `require_signer` or recipient-kid option (SPEC-v2 §11 "No signer").
- `OSTRAKON_SEAL_V2_RANDOM_ACCESS_MAX_READ` = 16 MiB, the documented read bound SPEC-v2 §11 step 4
  allows (the same value as Rust's `MAX_RANDOM_ACCESS_READ`).

What happens at open, before any plaintext, step for step as Go's `OpenRandomAccess`: opening steps 1–5
through the existing `open_header` (structure, tagged-candidate cap, stanza, the header MAC compared in
constant time before any payload byte, no retry after a MAC failure), step 6 (AD, constant time), step 7
(payload commitment, constant time); the payload length is fixed from the envelope length
(`k = ⌊C / 16 400⌋`, `r = C mod 16 400`, `r < 16` or `k ≥ 2^38` → `DECRYPT_FAILED`) and the final chunk
is verified at that position (truncation, a cut at a chunk boundary, extension → `DECRYPT_FAILED`); with
`PADDED`, `len(P) < 8`, chunk 0, the length prefix (`LEN ≤ len(P) − 8`, written without overflow) and
`len(P) = padme(8 + LEN)` are checked, and the padding bytes in the chunks read so far must be zero; with
`SIGNED`, the trailer's `N` is read from authenticated chunks (`SIGNER` if the body is too short, `N` is
outside 1..1 024, or the trailer does not fit). Each read then verifies and decrypts only the chunks it
touches (nonce = chunk index; padding bytes in them must be zero) and copies only verified bytes. A
`DECRYPT_FAILED` read wipes what it had copied into the caller's buffer and **spends** the reader; an
`E_IO` from the callback or an `INVALID_FORMAT` for a read above the bound does not.

## Wire/API changes

- **Wire:** none. The C port reads envelopes every port already seals.
- **C API (draft, additive):** the functions, types and the constant above in `ostrakon_seal_v2.h`; the
  header comment no longer says random access is missing. The v1 ABI (`ostrakon_seal.h`) is unchanged;
  C++ and the CPython extension do not bind v2.
- **Harness:** the C seal runner (`tools/conformance/c/seal_v2_ops.c`) implements `v2_open_range` and
  `v2_open_range_should_fail` (same rules as the Python and Go runners: reader fields, reads, a
  `fail_read` that must fail with the record's class and leave the reader spent). The C pin for
  `vectors-v2-draft/range.json` in the `"_draft"` section of `tools/conformance/expected.json` moves
  from 0 PASS / 35 SKIP to 34 PASS / 1 SKIP (`doc`); no other pin changes.

## Migration guidance

None; nothing existing changes. A C caller that needs part of a large envelope can use the random-access
API instead of a full open. It must not use it where it needs sender authentication or forwarding
detection (a signed envelope read this way is equivalent to an unsigned one) or a guarantee that the
whole envelope is well-formed (padding in unread chunks and the trailer signature are not checked; a
later read can still fail). The source must stay unchanged while the reader is used, the buffer
variant's buffer must outlive the reader, and a reader must not be used from two threads at once.

## Test plan

- `make -C ostrakon-seal/c test` — `test_ostrakon_seal_v2` gains section 6: every one of the 34
  `range.json` records replayed through `ostrakon_seal_v2_open_random_access_buffer` with the runners'
  rules (record count asserted), and behaviour tests: agreement with a full open for message sizes
  0, 1, 16 383, 16 384, 16 385 and 40 000 under all eight flag combinations from both recipients (whole
  message and windows across chunk boundaries), the 16 MiB read bound (`INVALID_FORMAT`, reader still
  usable, a read at the bound succeeds), a clamped read at offset `2^64 − 1`, a tampered middle chunk
  (open and chunk-0 reads succeed, the read touching it fails, leaves no plaintext in the buffer and
  spends the reader), an `E_IO` callback error that does not spend the reader, a source that shrinks
  after open (`DECRYPT_FAILED`), an `envelope_len` that cuts at a chunk boundary, a flipped header MAC
  and a wrong AD (nothing past the header is read), the anonymous bound (`0`, `1`, `2`, default), and
  argument checks. Review follow-up: crafted payloads through the new test seam
  `ostrakon_seal_v2_test_seal_payload` (genuine header, stanza, MAC and commitment over a raw payload
  plaintext; `OSTRAKON_SEAL_TEST_SEAMS` only) pin non-zero padding in a middle chunk that open does not
  read (the read touching it fails), padding in chunk 0 when the final chunk is empty, unread non-zero
  padding left unchecked, trailer `N = 1025`, `4 725 ≤ len(BODY) < 4 677 + 48·N`, bodies below
  `TRAILER_MIN`, `N = 0` and two accepted trailers, the Padmé rule on its own, `PADDED` with
  `len(P) < 8`, `k ≥ 2^38` through a read-at source claiming 2^38 chunks (nothing past the commitment
  is read), and a source that shrinks after the scratch buffer already holds the genuine chunk (so only
  the length check can catch it). Result: 1 896 passed, 0 failed.
- Mutation run (the reviewer's script, 14 mutants of the random-access code): 12 killed — padding check
  in a read, padding of chunk 0 at open, `N > 1024`, `len(BODY) < tlen`, spending the reader, wiping a
  failed read's output, the shrunk-source check, padding of the final chunk at open, the Padmé rule,
  `TRAILER_MIN`, the commitment check and the `2^38` chunk bound. Two survive and are equivalent at the
  API: removing the `len(P) < 8` check (the scratch plaintext buffer is zero-initialised, so the length
  prefix then read can never satisfy the Padmé rule, and the envelope still fails `DECRYPT_FAILED`; the
  check stays so no byte past a short chunk is ever read), and removing the wipe of the scratch
  plaintext after a read (memory hygiene, not observable through the API).
- `make -C ostrakon-seal/c build-ilp32`: `check-ilp32` passes; the `-m32` compile needs 32-bit libc
  headers that the local machine lacks, so the same `-fsyntax-only` lines were run without `-m32`
  (`-Wall -Wextra -Wpedantic -Wshadow -Werror`, with and without `OSTRAKON_SEAL_TEST_SEAMS`, library
  and test file; gcc and clang): clean. CI runs the `-m32` lines.
- The C runner also checks that the reader's AD equals the record's AD and that a failed read reports
  `got = 0` and leaves no plaintext in the caller's buffer.
- `OSTRAKON_CONFORMANCE_SKIP="cpp go rust typescript java cpython" OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1
  bash tools/conformance/run.sh`: Python and C green; the pin diff touches only C's `range.json`.
- `bash tools/check/all.sh --langs "c python" unit harness` and `bash tools/check/all.sh lint
  validators` (actionlint is not installed locally; every other check green), including
  `check-expected-growth.sh` (SKIP → PASS only).

## Rollback

Revert the PR. It removes the C random-access API, its unit tests and the runner ops, and restores the
C `range.json` pin to 0 PASS / 35 SKIP. No envelope, key or vector changes.

## Security considerations

- **Authentication before release.** No plaintext is released before the header MAC, AD, payload
  commitment and the final chunk verify; every released byte comes from a chunk whose AES-256-GCM tag
  verified under the committed payload key with its index in the nonce. The final chunk's position comes
  from the envelope length, so truncation (including at a chunk boundary) and extension fail at open.
  Steps 1–5 reuse the full open's `open_header`, so the tagged-candidate cap, the anonymous bound and the
  no-retry-after-MAC-failure rule are the same code.
- **Constant time and one error class.** The header MAC, AD and payload commitment are compared with
  the same `ct_eq` as the full open, and the chunk-tag verdict is the only secret-derived value the read
  branches on before the chunk authenticates (marked with `OSTRAKON_CT_DECLASSIFY` like the full open).
  After a tag verifies, the chunk's plaintext is declassified as authenticated message data, and the
  padding check, the length prefix and the trailer count branch on it, as the full open's framer does.
  Every authentication failure, including a source that became shorter, is `DECRYPT_FAILED`; `SIGNER`
  only for the trailer's structure.
- **Known gap, every port: no random-access canaries or constant-time evidence.** `tools/ct/memcheck.sh`
  covers the C full open path, not the random-access path (its anchors are unchanged: the new code does
  not repeat the anchored lines), and `tools/invariants/canaries.toml` has no random-access mutant in
  any port (Python, Go and Rust since TSEAL-00099, TypeScript since TSEAL-00105, C here). The random-access checks are pinned by unit
  tests and `range.json` only; the review's mutation run for this PR is recorded in the test plan.
- **Signer.** Random access never verifies or reports a signer and takes no signer options, so a caller
  cannot believe a signature or recipient binding was checked (open question Q19). The reported
  recipient kid is the opener's own, unchecked.
- **Partial checking.** Padding in chunks never read is not checked. A failed read spends the reader;
  the caller must treat the envelope as invalid.
- **Key hygiene.** The file key is wiped with `OPENSSL_cleanse` once the payload keys are derived;
  `ostrakon_seal_v2_random_access_free` wipes the payload key, base nonce and scratch plaintext
  (`OPENSSL_clear_free`); each read wipes the chunk plaintext after copying, and a failed read wipes
  what it had copied into the caller's buffer.
- **Bounded reads and what a reader keeps.** One read is at most 16 MiB of caller buffer. A reader
  holds the payload key and base nonce, a copy of the header's AD (at most 64 KiB, authenticated by the
  header MAC, returned borrowed by `_get_info`) and two 16 KiB scratch buffers (the plaintext one
  zero-initialised); open allocates a third 16 KiB buffer for chunk 0 of a padded envelope.
- No new dependency (OpenSSL 3.5+ EVP only); no randomness is drawn by random-access opening.

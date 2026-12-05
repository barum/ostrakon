# TSEAL-00099 — OstrakonSeal v2 random-access opening in Python, Go and Rust

**Date:** 2026-12-05 · **Type:** `sec` · **Spec:** SPEC-v2.md §11 "Random access" ·
**Status:** v2 is a draft; nothing here is frozen.

## Summary

SPEC-v2.md §11 allowed an opener to read part of the payload without reading all of it, in two
sentences: complete steps 1–7, verify the final chunk, then chunk `i`; never report a signer. No port
implemented it. This change implements it in all three Tier 1 ports with one API shape, makes the spec
paragraph precise, and adds draft vectors.

- **Python** (`python/ostrakon_seal_v2.py`): `open_random_access(src, identities, expected_ad, *,
  max_anonymous_stanzas)` → `RandomAccessReader` with `read_at(offset, length)`, `message_length`,
  `signed`, `profile`, `flags`, `ts_ms`, `ad`, `nrecip`, `recipient_kid`. `src` is bytes or a seekable
  binary file.
- **Go** (`go/v2/random_access.go`): `OpenRandomAccess(src io.ReaderAt, size int64, identities,
  expectedAD, *RandomAccessOptions)` → `*RandomAccessReader`, an `io.ReaderAt` over the message (safe
  for concurrent use; `Close` wipes the payload key), with `MessageLength()`, `Signed()`, `Profile()`,
  `Flags()`, `TimestampMS()`, `AD()`, `NRecip()`, `RecipientKID()`.
- **Rust** (`rust/src/v2/random_access.rs`): `open_random_access(src: impl Read + Seek, identities,
  expected_ad, &RandomAccessOptions)` → `RandomAccessReader<R>` with `read_at(offset, len)` and the
  same accessors. The base nonce is wiped on drop and the AES key schedule by `aes-gcm`'s `zeroize`
  feature. Profile `0x02` envelopes are `BadKey`, as for every Rust open. The new code is a separate
  file; `mod.rs` only gains the module lines and a doc paragraph (TSEAL-00097 edits the same module
  for profile `0x02`).

What every port does at open, before releasing any byte: opening steps 1–7 (structure, stanza, header
MAC, AD, payload commitment); the final chunk's index and length are derived from the envelope length
(`k = ⌊C / 16 400⌋`, `r = C mod 16 400`, `r < 16` is `DecryptionError`) and that chunk is verified,
which rejects truncation and extension; with `PADDED`, chunk 0 is verified and the length prefix must
satisfy `8 + LEN ≤ len(P)` and `len(P) = padme(8 + LEN)`, and the padding bytes of every chunk read so
far must be zero; with `SIGNED`, the trailer's recipient count `N` is read from the end of the body
(`SignerError` if it is out of range or does not fit) so the message length excludes the trailer. Each
read then verifies and decrypts only the chunks it touches, checks the padding bytes in them, and
releases only verified bytes. A failed read spends the reader (every later read is `DecryptionError`).

### Spec changes (SPEC-v2.md, recorded in §24)

The §11 paragraph is rewritten as a four-step procedure plus the limits. Four gaps were closed: where
the final chunk is (derived from the envelope length); how a range of `M` maps onto `P` with padding
(prefix and Padmé rule verified, padding checked in chunks read only); how the trailer length is found
for a signed envelope (structure of §9.3 step 1 only, `SignerError`) and that a random-access API MUST
NOT accept `trusted_signers`, `require_signer` or a supplied recipient kid; and what happens after a
failed read (SHOULD refuse further reads; MUST treat the envelope as invalid). The §15 error table
lists `SignerError` for the random-access trailer check. New open question **Q19** asks the reviewer
whether random access should instead be refused for signed envelopes (or the format should carry a
commitment a reader could check without the whole payload) and whether unchecked padding in unread
chunks is acceptable. The status banner now says all three ports implement random access.

### Vectors and runners

`conformance/vectors-v2-draft/range.json` (draft, unfrozen; written by
`generate_v2_draft.py --write --only range.json`, the other files untouched): 24 records, ops
`v2_open_range` and `v2_open_range_should_fail`, consumed by new handlers in the Python
(`tools/conformance/python/seal_v2_range_ops.py`), Go (`tools/conformance/go/ostrakon_seal_runner/v2_range.go`)
and Rust (`tools/conformance/rust/src/seal_v2.rs`) seal runners. Pins added to the `"_draft"` section
of `tools/conformance/expected.json` for Python, Go and Rust (24 PASS, 1 SKIP `doc` each).

## Wire/API changes

- **Wire:** none. Random access reads envelopes every port already seals.
- **APIs (draft, additive):** the three entry points and reader types above; Go
  `RandomAccessOptions{MaxAnonymousStanzas}`, Rust `RandomAccessOptions { max_anonymous_stanzas }`.
- **Harness:** two new draft ops, one new draft vector file; `tools/check/all.sh` runs the new Python
  test file in `unit:python:ostrakon-seal`.

## Migration guidance

None; nothing existing changes. A caller that needs part of a large envelope can use the random-access
API instead of a full open. It must not use it where it needs sender authentication or forwarding
detection (a signed envelope read this way is equivalent to an unsigned one) or a guarantee that the
whole envelope is well-formed (padding in unread chunks is not checked; a later read can still fail).
The source must stay unchanged while a reader is open; Python callers that truncate or rewrite the file
underneath should open it unbuffered (`buffering=0`), since a buffered reader can return bytes it had
already read (those bytes were authenticated when they were first decrypted, but the reader will not
notice the change).

## Test plan

- Python: `python3 -m pytest test_ostrakon_seal_v2_random_access.py` (13 tests: every flag combination
  at sizes around the chunk boundary, bytes and file sources, agreement with `open_envelope`,
  16 open-time failure cases, middle-chunk tamper and reorder, a source that shrinks, padding cases
  including non-zero padding in an unread chunk that random access opens and a full open rejects, the
  signed-trailer structure checks, argument errors, and the Rust-sealed interop fixture); the full
  `unit:python:ostrakon-seal` set: 402 passed, 1 skipped.
- Go: `go test ./...` in `ostrakon-seal/go` (8 new tests in `random_access_test.go`); the Go ↔ Python
  interop test now does random access both ways (Go on Python's envelopes, Python on Go's, both
  profiles, every flag set) and passed with `OSTRAKON_SEAL_V2_INTEROP=require`.
- Rust: `cargo test --release` in `ostrakon-seal/rust` (6 new unit tests in
  `src/v2/random_access_tests.rs`; `tests/v2_interop.rs` reads Python's fixture through random access
  too); `cargo clippy -p ostrakon-seal --all-targets --all-features --locked -- -D warnings` clean.
- Vectors: `generate_v2_draft.py --check` (all files, Python runner all PASS); the Go and Rust runners
  pass all 24 `range.json` records; `OSTRAKON_CONFORMANCE_SKIP="c cpp cpython java typescript"
  OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh` green for Python, Go and Rust
  (the other languages do not read the v2 draft directory; CI confirms them).
- `bash tools/check/all.sh lint validators` green; `tools/scripts/check-vector-freeze.sh origin/main`
  passes (no frozen vector touched).

## Rollback

Revert the PR. It removes the three random-access APIs, `range.json`, its runner handlers and pins,
and the SPEC-v2 §11 text, restoring the draft-00 paragraph. No envelope or key changes.

## Security considerations

- **Authentication before release.** No plaintext is released before the header MAC, AD, payload
  commitment and final chunk verify; every released byte comes from a chunk whose AES-GCM tag verified
  under the committed payload key with its index in the nonce. The final chunk's position comes from
  the envelope length, so truncation (including at a chunk boundary) and extension fail at open, as in
  a full open (security argument claim C6).
- **Uniform failure.** Every authentication failure is the single `DecryptionError` class, including
  a source that shrinks after opening; comparisons of secret-derived values (header MAC, AD, commitment)
  are the same constant-time comparisons the full open uses. `SignerError` is raised only for the
  trailer's structure, read from authenticated chunks.
- **Signer.** Random access never verifies or reports a signer and offers no signer options, so a
  caller cannot believe a signature or recipient binding was checked. This is a documented limit (open
  question Q19), not a property: forwarding detection exists only on a full open.
- **Partial checking.** Padding in chunks never read is not checked; such bytes can only come from a
  non-conforming sender holding the file key. A failed read spends the reader; the caller must treat
  the envelope as invalid.
- **Key hygiene.** Go wipes the payload key and base nonce on `Close`; Rust on drop; Python holds them
  in the `AESGCM` object for the reader's lifetime (Python is not verified constant-time and gives no
  wiping guarantee). None of the ports is measured for constant time; the side-channel disclaimer
  applies unchanged.
- No new dependency in any port.

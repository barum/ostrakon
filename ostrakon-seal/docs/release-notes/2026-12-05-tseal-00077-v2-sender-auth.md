# TSEAL-00077 — OstrakonSeal v2 draft: deterministic signed-envelope vectors (V2.7)

## Summary

Remediation task V2.7 (post-quantum sender authentication). The ML-DSA-87 signer trailer of
SPEC-v2.md §9.3 was already implemented in all three Tier 1 ports (Python TSEAL-00065, Go
TSEAL-00068, Rust TSEAL-00069, `ml-dsa` =0.1.2), so no signer or verify code was missing. What V2.7
still lacked was vectors whose signatures are reproducible: every signed envelope in the draft
vectors was sealed once with hedged signing and recorded.

This change adds:

- **`conformance/vectors-v2-draft/signed_kat.json`** (harness input, 21 records, ops `v2_open` /
  `v2_open_should_fail`): byte-exact signed envelopes plus forwarded-, stripped- and swapped-signature
  rejects. Opens: verified (with `require_signer`), unverified, padded multi-chunk, anonymous,
  forwarded to a listed recipient (accepted), archive re-wrap with `recipient_kid`, stripped and
  re-sealed unsigned (reported unsigned), re-signed by a co-recipient (verified under the
  co-recipient's kid). Rejects (`SIGNER_ERROR` unless noted): forwarded to an unlisted recipient
  (S trusted, nothing trusted, `require_signer`), recipient list extended under the original
  signature, re-wrap without `recipient_kid`, stripped re-seal with `require_signer`, trailer removed
  with `FLAGS.SIGNED` kept, only the signature removed, `FLAGS.SIGNED` cleared on the wire
  (`DECRYPT_FAILED`, header MAC), swapped AD, swapped message, substituted signer kid.
- **A private Rust derandomisation seam** `v2::derand`, compiled only into the crate's own
  unit-test binary (`#[cfg(test)]`, no feature flag, unreachable from integration tests, the
  conformance runner or any library build). While installed on the current thread, `fill_random`
  draws from `SHA-512("ostrakon-seal v2 test derand" ‖ seed ‖ call ‖ block)` and ML-DSA-87 signs with
  `rnd = 0^32` (the FIPS 204 deterministic variant). `rust/src/v2/signed_kat_tests.rs` builds the file
  through it and fails if the committed file differs; `OSTRAKON_SEAL_V2_WRITE_SIGNED_KAT=1` rewrites it.
- **Cross-port checks.** `go/v2/signed_kat_test.go` recomputes every recorded signature with
  `crypto/mldsa` `SignDeterministic` over Go's own `sigMsg` and requires byte equality, and opens
  every `v2_open` record; `python/test_ostrakon_seal_v2.py::TestSignedKAT` verifies each signature
  over the Python `_sigmsg` with `cryptography`. The Python, Go and Rust seal runners open every
  record through their public APIs.
- **Spec and argument.** SPEC-v2.md §9.3 states three limits that were implicit (strip by unsigned
  re-seal is caught only by `require_signer`; a re-signed result verifies under the re-signer's kid
  and callers MUST act on the reported kid; archival re-wrap keeps the trailer but needs the original
  kid from the archive record), plus a §24 change-log entry. `docs/v2-security-argument.md` §10 adds
  the same limits and names the vectors as test evidence for C9–C11.

## Wire/API changes

None. No byte of the v2 draft format changes, no public API changes, no v1 change. The new vector
file is draft and unfrozen (outside the freeze glob; pins in the `"_draft"` section of
`tools/conformance/expected.json`). `generate_v2_draft.py --check` now also requires
`signed_kat.json` and runs the Python runner over it; `--write` leaves it alone.

## Migration guidance

None for users (v2 is a draft). Vector maintainers: regenerate `signed_kat.json` only from the Rust
test (`cd ostrakon-seal/rust && OSTRAKON_SEAL_V2_WRITE_SIGNED_KAT=1 cargo test --lib signed_kat`),
never by hand; `generate_v2_draft.py --write` does not touch it.

## Test plan

- `cargo test --lib` in `ostrakon-seal/rust` (includes `signed_kat_file_is_reproducible` and
  `derand_seam_is_thread_local_and_scoped`; regenerating twice gives identical bytes).
- `go test ./...` in `ostrakon-seal/go` (`TestSignedKATDeterministicSignatures`, `TestSignedKATOpens`,
  `TestSignerStaysHedged`).
- `python -m pytest ostrakon-seal/python/test_ostrakon_seal_v2.py` (`TestSignedKAT`).
- Python, Go and Rust seal runners over `signed_kat.json`: 21 PASS, 1 SKIP (`doc`) each; pins added
  by hand to `expected.json` `_draft` for those three languages (the full harness is left to CI).
- `python3 ostrakon-seal/conformance/scripts/generate_v2_draft.py --check`;
  `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.

## Rollback

Revert the PR. Delete `signed_kat.json` together with its `expected.json` pins and the
`EXTERNAL` entry in `generate_v2_draft.py`, or `--check` and the harness fail.

## Security considerations

- The seam fixes all sealing randomness, which in production would let two messages share a file
  key and salt (the TSEAL-00063 rule). It is therefore `#[cfg(test)]` only: it is absent from every
  library, runner and integration-test build, it is thread-local, and its guard removes it on drop.
  `derand_seam_is_thread_local_and_scoped` (Rust) and `TestSignerStaysHedged` (Go) check that
  production signing stays hedged. Never put the seam behind a Cargo feature or the `test-hooks`
  feature.
- FIPS 204 deterministic signing is used only for the vectors. Production signing stays hedged
  (`rnd` from the OS CSPRNG) in every port, as SPEC-v2.md §9.3 requires.
- The newly stated limits are not new weaknesses; they were consequences of §9.3 that the spec did
  not spell out: an insider can strip the signature (re-seal unsigned) or re-sign as itself, and the
  archive-key path depends on a trusted, caller-supplied kid (I7).
- No new dependency. Owner-only items untouched: counsel's export determination and the trademark
  search are not affected by this change.

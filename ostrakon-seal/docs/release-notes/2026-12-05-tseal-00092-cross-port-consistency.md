# TSEAL-00092 — Cross-port API and error consistency (2026-12-05)

Remediation task T9.7 and the remaining follow-ups of the TSEAL-00080 line-by-line reviews of the Go
and Rust v1 ports ([go](../reviews/2026-12-05-go.md), [rust](../reviews/2026-12-05-rust.md)): RS-6,
RS-7, RS-8, GO-4, GO-5, GO-8, GO-9 and GO-13. v1 code only; the v2 draft is unchanged. Tier 1 ports
(Python, Go, Rust) change; the conformance-only ports gain no behaviour (D4).

Audit findings closed: `packaging-api-8` (seal part), `seal-kem-input-validation-5` (and its duplicate
`seal-interop-matrix-9`), `seal-interop-matrix-7`, `seal-interop-matrix-11`,
`seal-kem-input-validation-12`.

## Summary

- **One stage and one class for malformed recipient public keys (`seal-kem-input-validation-5`, RS-8,
  GO-5).** A wrong length, an ML-KEM-1024 encoding that fails the FIPS 203 §7.2 modulus check, and (suite
  `0x06`) a low-order X25519 half are `BadKey` **at import** in every Tier 1 port — Python
  `PublicKey(...)`, Go `PublicKeyFromBytes`, Rust `PublicKey::from_bytes` — and `encrypt` checks again.
  The low-order test at import is one X25519 multiplication with a fixed public scalar (a clamped scalar
  is a multiple of the cofactor below the subgroup order, so the result is all-zero exactly for low-order
  points). Before: Go checked both conditions only at `Encrypt`, Rust the modulus at import and the
  X25519 half at `encrypt`, Python both at `encrypt`. No library exception escapes Python's import (a
  non-bytes value is `BadKey` too). Whitepaper §9 "Malformed recipient public keys".
- **Key suites are read-only (RS-6, GO-4).** Python `suite` is a read-only property; Go `Suite` became an
  unexported field read with `Suite()`; Rust `suite` became private, read with `suite()`. A retagged key
  could hash to a key identifier no other port produces (Rust) or turn a key misuse into `ErrDecrypt`
  (Go). A private key that does not fit its own suite (a `0x06` key without its X25519 half) is now
  `BadKey` before decapsulation in every Tier 1 port, as in C.
- **Double-fault order (`seal-interop-matrix-11`).** Rust's `decrypt` checked the envelope length before
  the private-key suite; it now follows whitepaper §9 (steps 1–6) like Python, Go and C, so a truncated
  envelope opened with a key of another suite is `BadKey`. Pinned by the new frozen record
  `double_fault_truncated_key_suite_mismatch` in `invalid.json`. The whitepaper also states the encrypt
  order (suite, key, lengths, timestamp/clock; no KEM or AEAD work before all pass); Go now reads the
  clock after the structural checks, as Python and Rust do.
- **Decode-side plaintext cap (RS-7, GO-9).** An AEAD ciphertext longer than 2^32 bytes cannot come from
  a conforming `encrypt`; whitepaper §9 step 6 makes it `INVALID_LEN` before decapsulation. C has done
  this since TSEAL-00051; Python, Go and Rust now do too.
- **Timestamp sentinel (`seal-interop-matrix-7`, GO-8).** Every `TS` value `0..2^48−1` is writable on
  purpose. Go's `Encrypt` writes `tsMs` as given (0 included); the new constant `TimestampNow`
  (`2^64−1`, outside the field, as the C ABI's `UINT64_MAX`) reads the clock. Rust keeps `None`. New
  frozen record `encrypt_zero_timestamp_aesgcm` (TS = 0) in `encrypt.json`. Whitepaper §3 "Timestamp
  sentinel and the default path".
- **Default encrypt path (`packaging-api-8`).** Go `EncryptDefault(pt, pub, suite, ad)` and Rust
  `encrypt_default(pt, &pub, suite, ad)` draw `(TS, CTR)` from one process-wide sender context, as the
  Python reference's `encrypt()` (and TypeScript's and Java's default path) do, so a caller that does not
  manage the pair never repeats it. The explicit `Encrypt` / `encrypt` stay and write the counter given.
- **Randomness inventory (`seal-kem-input-validation-12`).** Whitepaper §5 "Randomness sources per port"
  and the project CLAUDE.md list, per port, where every random byte comes from and which ports go through
  a library DRBG seeded from the OS (Python's encapsulation and X25519 ephemeral, the C family,
  TypeScript) versus the OS directly (Rust; Go outside FIPS mode; Python's seed). The invariant is worded
  as "the OS directly or a library DRBG seeded from it that fails closed, never a userspace PRNG the port
  seeds itself". `seal-c-family-13` (`RAND_bytes` versus `RAND_priv_bytes` for long-term keys) stays an
  owner question.
- **Go SHA-3 from the standard library (GO-13).** The v1 Go port and the Go seal runner take SHA3-256 and
  SHAKE-256 from `crypto/sha3`; `golang.org/x/crypto` is used only for ChaCha20-Poly1305 (the runner's
  `go.mod` now lists it as indirect). Output unchanged.

## Wire/API changes

- **Wire:** none. Every frozen record decodes as before; two records appended (`invalid.json`
  `double_fault_truncated_key_suite_mismatch`, `encrypt.json` `encrypt_zero_timestamp_aesgcm`).
- **Python:** `PublicKey(...)` raises `BadKey` for an invalid ML-KEM-1024 encoding or a low-order X25519
  half (before: at `encrypt`); `PublicKey.suite` / `PrivateKey.suite` are read-only; `decrypt` raises
  `InvalidLength` for an AEAD ciphertext above `MAX_PLAINTEXT`.
- **Go (breaking):** `PublicKey.Suite` / `PrivateKey.Suite` fields → `Suite()` methods; `Encrypt(..., 0, ...)`
  now writes `TS = 0` (pass `TimestampNow` to read the clock); new `TimestampNow`, `EncryptDefault`;
  `PublicKeyFromBytes` returns `ErrBadKey` for an invalid encoding or a low-order X25519 half; `Decrypt`
  returns `ErrBadKey` (not `ErrDecrypt`) for a hybrid key without its X25519 half and `ErrInvalidLength`
  above the plaintext cap.
- **Rust (breaking):** `PublicKey::suite` / `PrivateKey::suite` fields → `suite()` methods; new
  `encrypt_default`; `PublicKey::from_bytes` returns `BadKey` for a low-order X25519 half; `decrypt`
  returns `BadKey` before `InvalidLength` for a truncated envelope under a key of another suite, and
  `InvalidLength` above the plaintext cap.
- Conformance-only ports: no change.

## Migration guidance

- Go: replace `key.Suite` with `key.Suite()`. Replace `Encrypt(pt, pub, suite, ad, 0, ctr)` meant as
  "now" with `EncryptDefault(pt, pub, suite, ad)` (preferred: the counter is managed) or
  `Encrypt(pt, pub, suite, ad, ostrakonseal.TimestampNow, ctr)`.
- Rust: replace `key.suite` with `key.suite()`; code that retagged a key must build the key under the
  suite it needs (`generate_keypair_from_seed(seed, suite)` / `PublicKey::from_bytes(bytes, suite)`).
  Prefer `encrypt_default` over `encrypt(..., None, 0)`.
- All Tier 1 ports: handle `BadKey` from public-key import; a stored public key that used to import and
  fail only at `encrypt` now fails at import.

## Test plan

- Python: `pytest test_ostrakon_seal.py` (new `TestCrossPortConsistency`; three earlier tests now expect
  `BadKey` at import).
- Go: `go test ./...`, `go vet ./...`, `gofmt -l` (new `consistency_test.go`; tests updated for
  `Suite()`, `TimestampNow` and import-stage `ErrBadKey`).
- Rust: `cargo test --release --locked` (new `src/consistency_tests.rs`), `cargo clippy -p ostrakon-seal
  --all-targets --all-features --locked -- -D warnings`, fuzz smoke `cargo test --lib` in `rust/fuzz`.
- Vectors: `generate.py --check` reproduces every record; `check-vector-freeze.sh origin/main` passes.
- Harness: `OSTRAKON_CONFORMANCE_SKIP="cpp typescript java cpython" OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1
  tools/conformance/run.sh` (Python, C, Go, Rust re-pinned in `expected.json`); the in-suite tests of
  TypeScript, Java and the CPython extension, which read `invalid.json` / `encrypt.json`.
- Whitepaper: `.tex` edited (§3, §5, §9); PDF rebuild pending (no TeX toolchain on the build machine).

## Rollback

Revert the PR. The two appended vector records must then be removed with a `freeze-exceptions.toml`
entry, or kept (they are valid under the old code in Python, C and Rust; Go's runner would write a
wall-clock timestamp for `encrypt_zero_timestamp_aesgcm` and the Rust runner would answer
`INVALID_LEN` for the double-fault record).

## Security considerations

- Import-stage validation narrows what a Tier 1 port accepts as a public key; it adds no new accepted
  input. The low-order probe uses a fixed public scalar on public data; nothing secret is involved.
- Read-only key suites remove a misuse path (retagging) that produced a non-standard key identifier
  (Rust) and an authentication-class answer for a configuration error (Go). `BadKey` stays structural:
  it depends only on the key object and the public header.
- The decode-side cap returns before decapsulation on a public length, so it adds no oracle.
- `TS` is provenance, not authentication; allowing `TS = 0` changes no security property. The default
  path removes a way for one-shot Go and Rust callers to repeat `(TS, CTR)`, which was harmless to
  confidentiality (the KEM randomness is fresh per envelope) but broke the uniqueness the header
  promises.
- Go's SHA-3 moves from `golang.org/x/crypto/sha3` (a wrapper over the same code in v0.59.0) to the
  standard library: no new dependency, one fewer import of an external module on the cryptographic path.
- Owner items untouched: counsel's export determination and the trademark search.

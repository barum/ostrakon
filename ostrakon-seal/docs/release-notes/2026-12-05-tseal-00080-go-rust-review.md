# TSEAL-00080 — Line-by-line review of the Go and Rust v1 ports (T9.8)

## Summary

The OstrakonSeal v1 Go and Rust ports had their first recorded line-by-line review, against the
whitepaper and the Python reference, at commit `bd174d6`:
[docs/reviews/2026-12-05-go.md](../reviews/2026-12-05-go.md) and
[docs/reviews/2026-12-05-rust.md](../reviews/2026-12-05-rust.md). The reviewer was an AI agent
session separate from the code's authors, not a human or external auditor. The support table in
`SECURITY.md` records the reviewed commit for both ports.

Fixed in this change:

- **RS-1 (Rust, medium).** A hybrid `0x06` envelope whose sender built the combiner over the all-zero
  X25519 secret (a low-order ephemeral) decrypted in Rust but failed in Python, Go and C. Rust now
  checks `was_contributory()` at decrypt and folds the result into the one verdict; `open_envelope`
  no longer returns early on an authentication-class failure from the KEM step.
- **GO-2 (Go, medium).** A `PublicKey{...}` composite literal (the all-zero ML-KEM-1024 key, whose
  shared secret anyone can compute) was accepted by `Encrypt` and `KeyID`. Both now return
  `ErrBadKey`.
- **GO-1 (Go, low).** The decrypt verdict was a short-circuit `&&` chain; it is now one bitwise AND
  of `crypto/subtle` results, as the whitepaper §9 rule says.
- **GO-3 (Go, low).** A latent nil dereference if the session-key derivation ever failed.
- **GO-11 (Go, nit).** AES-GCM built with `cipher.NewGCM` instead of `NewGCMWithNonceSize(…, 12)`.
- Whitepaper §10 sentence on `x25519-dalek` corrected (PDF rebuild pending).

Everything else is filed as follow-ups (T9.6, T9.7, T8.1, and two new items) in the review files.

## Wire/API changes

No wire change; every frozen vector decodes as before.

- Rust: `decrypt` returns `Error::DecryptFailed` for a hybrid envelope over a low-order X25519
  ephemeral even when its tags verify against the zero secret (previously `Ok(plaintext)`).
- Go: `Encrypt` and `KeyID` return `ErrBadKey` for a nil or zero-value `*PublicKey` (previously
  `Encrypt` sealed to the all-zero key and `KeyID` hashed it; `Encrypt(nil)` was already
  `ErrBadKey`). `PublicKey` gained an unexported field; outside the package only
  `PublicKey{Suite: …}` could ever be written, and it still compiles but is refused.

## Migration guidance

- Go callers that built `PublicKey` values by hand must use `PublicKeyFromBytes`,
  `GenerateKeypairFromSeed` or `GenerateKeypair`. Such keys were the all-zero key and never
  protected anything.
- Envelopes produced by any port's `encrypt` are unaffected: no honest encryptor emits a low-order
  ephemeral (the X25519 ephemeral comes from the OS CSPRNG).

## Test plan

- `cargo test --release --locked` in `ostrakon-seal/rust` (new `low_order_tests` module: u = 0 and
  u = 1 crafted envelopes are `DecryptFailed`; honest hybrid round trip still opens). Before the fix
  the crafted envelope decrypted in Rust and raised `DecryptionError` in the Python reference.
- `go test ./...`, `go vet ./...`, `gofmt -l` in `ostrakon-seal/go` (new
  `review_tseal00080_test.go`: zero-value key refused on every suite; crafted low-order ephemeral is
  `ErrDecrypt`).
- `tools/invariants/run_canaries.py` for `seal-go-commitment-check`, `seal-go-single-error-class`,
  `seal-rust-commitment-check`, `seal-rust-single-error-class` (anchors moved with the code; all
  four killed).
- `tools/conformance/run.sh` with `OSTRAKON_CONFORMANCE_SKIP="python c cpp typescript java cpython"`
  (Go and Rust only); no vector or pin changed. CI runs the other languages.
- `bash tools/check/all.sh lint validators`; `tools/scripts/check-vector-freeze.sh origin/main`.
- `tools/scripts/check-pq-invariant.sh`: the two new test files name X25519 for the hybrid suite
  `0x06`, so they are allow-listed in `tools/scripts/pq-invariant-allowlist.txt` (one entry each,
  tokens `x25519\w*|ecdh` for Go and `x25519\w*` for Rust), like the other hybrid test files.

## Rollback

Revert the commit. The Rust change only refuses envelopes that no honest encryptor produces; the Go
change only refuses keys that were not built by a constructor. Reverting brings back the cross-port
disagreement (RS-1) and the zero-key acceptance (GO-2).

## Security considerations

- RS-1 closed a validity disagreement between Tier 1 ports, not a confidentiality break: v1 has no
  sender authentication, and only the sender can build such an envelope. It also corrected a
  whitepaper claim (§10) that the Rust combiner "diverges" for a low-order ephemeral, which held only
  for an ephemeral swapped into an honest envelope — the only case the frozen vectors pin. A frozen
  conformance record for the crafted case is a follow-up.
- GO-2 removed a silent misuse path that produced envelopes readable by anyone.
- GO-1 brings Go in line with the §9 rule; Go's timing is still **not measured** (only C has
  constant-time evidence, `tools/ct/memcheck.sh`).
- RS-2 (no zeroization of Rust key material, while `docs/security-audit-v1.2.md` claims "verified
  zeroize") is open under T9.6.
- The review is an AI-session review; an external review of the Tier 1 ports stays open.

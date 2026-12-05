# 2026-12-05 — TESS-00083 — ML-DSA-87 release-signing key provisioned

Date: 2026-12-05 · Type: `sec` · Branch: `sec/tess-00083-release-signing-key`

## Summary

The owner asked for the owner decisions to be acted on. The release-signing key that TPQ.4 /
TESS-00072 left to the owner now exists:

- Generated with `go run ./tools/release/pqsign keygen -pub tools/release/keys/release-mldsa87.pub.pem
  | gh secret set OSTRAKON_RELEASE_MLDSA87_SEED`, exactly as `docs/release-signing.md` prescribes. The
  seed went from the tool's standard output straight into the repository secret; it was never written
  to disk or displayed. No backup of the seed exists: a lost secret means a rotation, not a loss of
  past signatures.
- Public key committed at `tools/release/keys/release-mldsa87.pub.pem`; key id (SHA-256 of the raw
  public key) `634b413a1b2de49dc85cb6b193cde718ca29983643c451fb5f3767b9fa456916`, recorded in
  `tools/release/keys/README.md` and `SECURITY.md`.
- From the next `release.yml` run, every draft release's `SHA256SUMS` carries an ML-DSA-87 signature
  next to the classical GitHub attestations.

## Wire/API changes

None.

## Migration guidance

Verifiers: check release signatures against the key id above (`docs/release-signing.md`,
"Verification").

## Security considerations

Before: release artifacts had only classical (ECDSA) provenance, forgeable by a quantum adversary.
After: each draft release is also signed with ML-DSA-87 (category 5); `SHA256SUMS` itself is the
weakest link (SHA-256, category 2 collision resistance). The seed is held only by GitHub Actions
secrets: anyone who can change workflows on `main` could use it, which branch protection (`verdict`)
and the manual-only workflow rule (TESS-00081) bound. Git tag signatures stay classical.

## Test plan

- `pqsign fingerprint` on the committed key prints the recorded key id.
- The gate (`conformance.yml`, dispatched on this branch) is green.
- On the first release, the draft-release job verifies the fresh signature with `pqsign` and OpenSSL
  before creating the draft.

## Rollback

Delete the secret and revert this commit; `release.yml` then skips the signature again.

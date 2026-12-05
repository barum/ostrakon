# TESS-00072 — Post-quantum release signatures (ML-DSA-87) (sec)

Date: 2026-12-05 · Type: `sec` · Branch: `sec/tess-00072-pq-release-signatures` ·
Remediation plan: TPQ.4 (extends T10.2 / TESS-00069)

## Summary

`release.yml` now signs each draft release's digest manifest `SHA256SUMS` with **ML-DSA-87**
(FIPS 204, pure, context string `ostrakon release SHA256SUMS v1`) next to the classical GitHub
build-provenance attestations, and attaches the raw signature as `SHA256SUMS.mldsa87.sig`.

- **`tools/release/pqsign`** — a new Go module (in `go.work`) using only the standard library
  `crypto/mldsa`: `keygen`, `pubkey`, `sign`, `verify`, `fingerprint`. The private key is the 32-byte
  FIPS 204 seed, read only from an environment variable; `sign` refuses a seed that does not derive
  the committed public key and verifies its own output. Public keys are PEM SubjectPublicKeyInfo
  (RFC 9881, `id-ml-dsa-87`), byte-identical to OpenSSL's encoding, so OpenSSL ≥ 3.5 `pkeyutl`
  verifies the signatures too.
- **`release.yml` `draft-release`** builds `pqsign` before the secret is in scope, then — if the
  repository secret `OSTRAKON_RELEASE_MLDSA87_SEED` is set — signs `SHA256SUMS` against
  `tools/release/keys/release-mldsa87.pub.pem`, verifies with `pqsign` and with OpenSSL (local
  `setup-openssl` action), and names the key id in the draft description. If the secret is absent the
  step emits a `No post-quantum release signature` warning, the draft is created with the classical
  attestations only, and its description says so. Secret present but public key not committed fails
  the job.
- **[docs/release-signing.md](../release-signing.md)** — what is signed, verification (OpenSSL and
  Go), key generation (`pqsign keygen … | gh secret set …`, seed never on disk), rotation and
  compromise handling; [tools/release/keys/README.md](../../tools/release/keys/README.md) — key
  register (empty: no key is provisioned).
- New check `unit:go:release-pqsign` in `tools/check/all.sh` (runs in the `unit (go)` CI job).

No key is created or stored by this change.

## Wire/API changes

None to any format or vector. New release asset `SHA256SUMS.mldsa87.sig` (once the key exists). New
internal tool `tools/release/pqsign` (not published).

## Migration guidance

Consumers: verify `SHA256SUMS.mldsa87.sig` with the repository's public key before `sha256sum -c`
(docs/release-signing.md). Maintainer: generate the key, commit the public key, set the secret and
publish the key id in `SECURITY.md` (owner item below).

## Security considerations

Before: every authenticity statement about a release (Sigstore attestations, any git signature) was
classical; a quantum forger could produce valid-looking provenance for tampered artefacts, including
old releases. After (once the key is provisioned): `SHA256SUMS` — and through it every asset — is
signed with ML-DSA-87 (category 5); forging it requires breaking ML-DSA or the SHA-256 digests
(category 2 collision, chosen before the build). The FIPS 204 context string separates release
signatures from any other use of the key. The seed is a repository secret exposed only to the one
signing step; the signing binary is built from the checked-out commit before that step, from
standard-library code only (no new dependency, CLAUDE.md invariant 7). Signing is hedged (fresh
randomness per signature). Residual: until the owner provisions the key, releases stay classical-only
and say so; git tags stay classical (SSH `mldsa44-ed25519` waits for OpenSSH 10.6); the GitHub
secret store and the Actions runner are trusted with the seed. No classical primitive is added
(`check-pq-invariant.sh` unchanged).

## Test plan

- `cd tools/release/pqsign && OSTRAKON_PQSIGN_OPENSSL=require go test -count=1 -v .` — 6 tests pass:
  round trip; tampered manifest, signature, truncated signature and missing/other context rejected;
  foreign seed refused (no file written); seed parsing; PEM round trip and rejection of a wrong OID,
  trailing data, short key and wrong block type; CLI end to end; **OpenSSL 4.1 interop both ways**
  (OpenSSL verifies a `pqsign` signature with the documented command and rejects another context;
  `pqsign` parses an OpenSSL ML-DSA-87 public key byte-identically and verifies an OpenSSL signature).
- Manual: `keygen` → `sign` → `openssl pkeyutl -verify` prints `Signature Verified Successfully`;
  `pubkey` reproduces the committed PEM (throwaway key, deleted).
- `bash tools/check/all.sh lint validators` — green (actionlint over the edited workflow).
- `release.yml` itself was not dispatched (a dispatch creates a draft release).

## Rollback

Revert the commit. Drafts return to classical attestations only; the `pqsign` module, the check and
the docs disappear. Already published signatures stay verifiable with a saved copy of the tool or
OpenSSL.

## Follow-ups and owner items

- **Owner:** generate the release key (docs/release-signing.md), commit
  `tools/release/keys/release-mldsa87.pub.pem` with its key-register row, set the secret, and publish
  the key id in `SECURITY.md` — then the `SECURITY.md` post-quantum statement row "Release provenance"
  can move from "not post-quantum today" to "ML-DSA-87 manifest signatures".
- Root `CLAUDE.md` (release.yml description, invariant 7 list mentioning `crypto/mldsa` for release
  signing) and `SECURITY.md` are not edited here (merge-conflict discipline); one root-docs pass.
- SSH `mldsa44-ed25519` tag signatures (OpenSSH 10.6) and per-merge signatures of the vector kit and
  source digests wait for the key.
- Counsel's export determination and the trademark search are unchanged by this PR and still
  outstanding before any publication.

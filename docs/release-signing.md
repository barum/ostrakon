# Post-quantum release signatures (ML-DSA-87)

TESS-00072, remediation task TPQ.4. Policy for the ML-DSA-87 signature that the draft-release
workflow ([.github/workflows/release.yml](../.github/workflows/release.yml)) puts next to the
classical GitHub build-provenance attestations.

## Why

The GitHub artifact attestations on a release are Sigstore signatures (ECDSA), and git signatures are
ECDSA, Ed25519 or RSA. A quantum computer running Shor's algorithm could forge any of them, including
retroactively: a forged attestation for an old release would look as valid as the real one. Every
release therefore also carries a **pure ML-DSA-87** (FIPS 204, NIST category 5) signature over its
digest manifest `SHA256SUMS`. `SHA256SUMS` lists the SHA-256 of every asset, so the one signature
covers the crates, sdists, wheels, npm tarballs, jars, the conformance-vector kit and the whitepapers.
The digests are SHA-256 (the format `sha256sum -c` checks): about 128-bit security against quantum
preimage search (Grover) and NIST category 2 collision resistance, so the weakest link of the chain
is the digest, not the category 5 signature. A collision would need the attacker to have chosen both
files before the release was built.

The classical attestations stay: they carry build provenance (workflow, commit), which the ML-DSA
signature does not. Trust the release when both verify; only the ML-DSA signature survives a quantum
forger.

## What is signed, and how

| Item | Value |
|------|-------|
| Algorithm | ML-DSA-87, pure (no pre-hash), hedged signing |
| Context string (FIPS 204 `ctx`) | `ostrakon release SHA256SUMS v1` |
| Message | the exact bytes of the release asset `SHA256SUMS` |
| Signature asset | `SHA256SUMS.mldsa87.sig` — raw 4627-byte signature |
| Public key | [tools/release/keys/release-mldsa87.pub.pem](../tools/release/keys/README.md) — PEM SubjectPublicKeyInfo, OID `id-ml-dsa-87` (2.16.840.1.101.3.4.3.19, RFC 9881) |
| Key id | lowercase hex SHA-256 of the raw 2592-byte public key (`pqsign fingerprint`) |
| Private key | the 32-byte FIPS 204 seed, hex, in the repository secret `OSTRAKON_RELEASE_MLDSA87_SEED` |
| Tool | [tools/release/pqsign](../tools/release/pqsign/main.go) — Go standard library `crypto/mldsa` only |

The context string binds the key to this one purpose: a release-key signature cannot be presented as
a signature over anything else that uses the empty context.

In `release.yml` the `draft-release` job builds `pqsign` before the secret is in scope, then signs
`SHA256SUMS`. `pqsign sign` refuses a seed whose public key is not the committed
`release-mldsa87.pub.pem`, and the job verifies the fresh signature with `pqsign` and again with
OpenSSL ≥ 3.5 before it creates the draft. The draft's description names the key id. If the secret
is **absent**, the step prints a warning (`No post-quantum release signature`), the draft is still
created with the classical attestations only, and its description says so. If the secret is set but
the public key is not committed, the job fails.

## Verifying a release

Download the assets, then check the signature with the key from this repository (not from the
release itself), then the checksums.

With OpenSSL 3.5 or newer:

```bash
openssl pkeyutl -verify -pubin -inkey tools/release/keys/release-mldsa87.pub.pem -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig \
  -pkeyopt "context-string:ostrakon release SHA256SUMS v1"
sha256sum -c SHA256SUMS
```

`Signature Verified Successfully` is the pass line. With Go 1.26 or newer, from a checkout:

```bash
go run ./tools/release/pqsign verify -pub tools/release/keys/release-mldsa87.pub.pem \
  -in SHA256SUMS -sig SHA256SUMS.mldsa87.sig
sha256sum -c SHA256SUMS
```

Then, for build provenance (classical): `gh attestation verify <file> --repo barum/ostrakon`.

Check that the key id printed by `pqsign verify` (or `pqsign fingerprint -pub …`) is the one listed
for the release's date in [tools/release/keys/README.md](../tools/release/keys/README.md).

## Key generation (owner, once)

The current key was generated on 2026-12-05 (TESS-00083) with the commands below; its key id is
`634b413a1b2de49dc85cb6b193cde718ca29983643c451fb5f3767b9fa456916`. Use the same commands to rotate. On a trusted machine with Go ≥ 1.26 and an authenticated `gh`:

```bash
go run ./tools/release/pqsign keygen -pub tools/release/keys/release-mldsa87.pub.pem \
  | gh secret set OSTRAKON_RELEASE_MLDSA87_SEED --repo barum/ostrakon
go run ./tools/release/pqsign fingerprint -pub tools/release/keys/release-mldsa87.pub.pem
```

`keygen` writes the public key to the file and the hex seed to standard output only, so piped into
`gh secret set` the seed never touches disk or the terminal. Then commit the public key, add its key
id and start date to [tools/release/keys/README.md](../tools/release/keys/README.md), and publish the
key id in `SECURITY.md` in the same `sec(TESS-…)` PR. An offline backup of the seed is the owner's
choice; if kept, it is as sensitive as the secret itself. Without a backup, a lost secret means a
rotation, not a loss of past signatures.

To check later that the secret still matches the committed key, without printing it, run in a
workflow or a shell that has it: `pqsign pubkey -seed-env OSTRAKON_RELEASE_MLDSA87_SEED | diff -
tools/release/keys/release-mldsa87.pub.pem`.

## Rotation

Rotate on suspected exposure of the secret, on a change of owner, or at least every two years.

1. Generate the new key as above, writing to `tools/release/keys/release-mldsa87.pub.pem`; the
   `gh secret set` overwrites the old seed.
2. Move the old public key to `tools/release/keys/retired/release-mldsa87-<first 16 hex of key id>.pub.pem`
   — never delete it: old releases stay verifiable against it.
3. In `tools/release/keys/README.md`, close the old key's row (end date, reason) and add the new one.
4. Update the key id in `SECURITY.md`. All in one `sec(TESS-…)` PR.

**Compromise:** additionally mark the old key's row `COMPROMISED since <date>` and re-sign the
`SHA256SUMS` of every release after that date with the new key (dispatch `release.yml` again for the
same version, or sign the downloaded `SHA256SUMS` with `pqsign sign` and replace the
`.mldsa87.sig` asset). Signatures by a compromised key made after the stated date are not trusted.

## Not covered yet

- **Git tags** stay classically signed. TPQ.4 adds SSH `mldsa44-ed25519` hybrid tag signatures once
  OpenSSH 10.6 is on the maintainer's machine; no tags exist yet (T10.7).
- **Per-merge signatures** of the vector kit and source digests (TPQ.4 "from the first gated merge
  on") are not done: every workflow is manual-only (TESS-00081), so they would be a manually
  dispatched signing job on `main`. The key now exists; this is a possible follow-up.
- Registry uploads (crates.io, PyPI) carry the registries' own classical provenance; the ML-DSA
  signature covers the same files through `SHA256SUMS`.

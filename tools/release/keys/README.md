# Release signing keys (ML-DSA-87)

Public keys for the post-quantum release signatures described in
[docs/release-signing.md](../../../docs/release-signing.md) (TESS-00072).

- `release-mldsa87.pub.pem` — the current key (PEM SubjectPublicKeyInfo, `id-ml-dsa-87`), generated
  2026-12-05 with `pqsign keygen` piped straight into the repository secret (TESS-00083); the seed was
  never written to disk or displayed, and no backup exists, so a lost secret means a rotation.
- `retired/` — previous keys, kept so old releases stay verifiable. Never delete one.

No private key, seed or backup of one is ever committed. The seed lives only in the repository secret
`OSTRAKON_RELEASE_MLDSA87_SEED`.

| Key id (SHA-256 of the raw public key) | File | Valid from | Valid until | Status |
|----------------------------------------|------|------------|-------------|--------|
| `634b413a1b2de49dc85cb6b193cde718ca29983643c451fb5f3767b9fa456916` | `release-mldsa87.pub.pem` | 2026-12-05 | until rotated | current |

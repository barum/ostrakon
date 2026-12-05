# Release signing keys (ML-DSA-87)

Public keys for the post-quantum release signatures described in
[docs/release-signing.md](../../../docs/release-signing.md) (TESS-00072).

- `release-mldsa87.pub.pem` — the current key (PEM SubjectPublicKeyInfo, `id-ml-dsa-87`). **Not yet
  present:** the owner generates it (docs/release-signing.md, "Key generation") and commits it here.
  Until then `release.yml` drafts releases without an ML-DSA signature and says so.
- `retired/` — previous keys, kept so old releases stay verifiable. Never delete one.

No private key, seed or backup of one is ever committed. The seed lives only in the repository secret
`OSTRAKON_RELEASE_MLDSA87_SEED`.

| Key id (SHA-256 of the raw public key) | File | Valid from | Valid until | Status |
|----------------------------------------|------|------------|-------------|--------|
| — | — | — | — | no key provisioned yet |

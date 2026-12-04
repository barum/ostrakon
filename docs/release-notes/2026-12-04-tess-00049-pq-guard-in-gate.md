# 2026-12-04 — TESS-00049 — The post-quantum guard runs in the merge gate; `verdict` is the required check

Date: 2026-12-04 · Type: `sec` (changes what the merge gate enforces and widens the post-quantum
allow-list by one entry) · Branch: `sec/tess-00049-pq-guard-in-gate`

## Summary

- `tools/scripts/check-pq-invariant.sh` (TESS-00047) now runs as `validator:pq-invariant` in
  `tools/check/all.sh`, so the `lint` job and therefore `verdict` fail on a violation of security
  invariant 9. Until now nothing ran it, and `main` had drifted red: TSEAL-00055 named X25519 in
  `ostrakon-seal/python/requirements.txt`.
- Allow-list: one new entry, `pk ostrakon-seal/python/requirements.txt x25519`. Since TSEAL-00055
  the Python reference takes X25519 for hybrid suite `0x06` from `cryptography`, beside
  ML-KEM-1024 from the same package; the requirements file documents that. The entry admits only
  the `x25519` token in that one file.
- Branch protection on `main` now requires `verdict` alone (it required `cross-language`).
  `CLAUDE.md` says so, lists the new validator, and no longer lists `mirror.yml`, which TESS-00042
  deleted.

## Wire/API changes

None.

## Migration guidance

None for consumers. Contributors: `bash tools/check/all.sh validators` now includes the
post-quantum guard; a new classical public-key use outside an allow-listed hybrid path fails the
gate.

## Security considerations

Before: invariant 9 was written down but not enforced, and a violation could merge unnoticed (one
had). After: the guard is part of the required check. The new allow-list entry covers a dependency
manifest comment for the existing hybrid suite `0x06` (X25519 + ML-KEM-1024); it adds no classical
code path.

## Test plan

- `bash tools/check/all.sh validators`: all eight validators green, including
  `validator:pq-invariant`.
- `bash tools/scripts/check-pq-invariant.sh` on the pre-change tree fails on the requirements
  file; with the new entry it passes.
- CI `verdict` green on this PR.

## Rollback

Revert the commit. The guard then stops running in the gate; branch protection is a repository
setting and is not reverted by this.

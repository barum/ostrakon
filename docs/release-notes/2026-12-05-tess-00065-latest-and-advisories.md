# TESS-00065 — Always-latest automation and blocking advisory scans (sec)

Date: 2026-12-05 · Type: `sec` (supply chain, root CLAUDE.md security invariant 7) ·
Branch: `sec/tess-00065-latest-and-advisories` · Remediation plan: T10.4, T10.4a

## Summary

The owner rule of 2026-12-04 (every dependency, toolchain and action on its newest stable release,
with lockfiles and exact crypto pins kept for reproducibility) is now automated and checked:

- **Dependabot** (`.github/dependabot.yml`): daily version updates for cargo, gomod, npm, pip,
  maven and github-actions; one grouped PR per ecosystem plus a separate `crypto` group per
  ecosystem for the invariant-7 sources; 3-day cooldown on version updates (security updates are
  not delayed). Every update PR runs `verdict`; nothing auto-merges.
- **Blocking advisory scan**: `tools/scripts/check-advisories.sh` — pip-audit, cargo audit
  (`--deny warnings`: vulnerable, unsound, unmaintained, yanked), govulncheck and npm audit over
  every committed lockfile. New `advisories` stage in `tools/check/all.sh` and a new blocking
  `advisories` job in `conformance.yml`, counted by `verdict`. Accepted advisories go in
  `tools/check/advisory-ignores.txt` with ticket, expiry and reason.
- **`latest` job** (non-blocking): `tools/scripts/check-latest.sh` reports current vs latest for
  every manifest pin, lock, toolchain and action; `tools/scripts/latest-leg.sh` ignores the locks,
  resolves the newest releases the manifests allow, and runs the unit suites and the harness on
  the newest toolchains. Outcome: job summary and `::warning::` annotations; `verdict` does not
  wait for it.
- **Python lockfile for CI**: `tools/check/python/requirements-ci-lock.txt` (hash-pinned, built
  with `uv pip compile` from `requirements-ci.in`) now covers everything the gate installs —
  the seal runtime and generator, the OstrakonMark runtime, pytest/hypothesis/pytest-cov and
  setuptools. Every `conformance.yml` job installs it with `--require-hashes`; the unhashed
  `requirements-dev.txt` installs and the unpinned `pip install --upgrade pip setuptools` are gone
  from the gate.
- **`validator:pins`** (offline, blocking): every `uses:` is a local action or a full 40-hex
  commit SHA with a `# <tag>` comment, and a package pinned in more than one Python lock has the
  same version in each. A new self-test fault (`unpinned-action`) proves it can fail.
- Policy, lock inventory, scanner pins and the provider-version matrix:
  [docs/supply-chain.md](../supply-chain.md).

Closes findings `ci-release-supply-5` (nothing scanned for RustSec advisories), `ci-release-supply-12`
(locked graph vs the invariant-7 list; reconciled — see Security considerations) and the remaining
half of `ci-release-supply-6` (Python test dependencies unlocked in the gate).

## Wire/API changes

None. No library, vector, wire format or public API changed. Contributor-facing:

- `tools/check/all.sh` gains the stage `advisories` (checks `advisories:python`, `advisories:rust`,
  `advisories:go`, `advisories:npm`) and the validator `validator:pins`. A plain
  `bash tools/check/all.sh` now needs `pip-audit`, `cargo-audit`, `govulncheck` and network access
  for the advisory stage.
- `conformance.yml`: new jobs `advisories` (blocking, in `verdict`) and `latest` (non-blocking).

## Migration guidance

- Local runs of the advisory stage: `pip install --require-hashes -r
  tools/check/python/requirements-audit-lock.txt`, `cargo install --locked cargo-audit`,
  `go install golang.org/x/vuln/cmd/govulncheck@v1.10.0`.
- Merging Dependabot PRs: retitle to `chore(<TICKET>) - ...`; a `crypto`-group PR is
  `sec(<TICKET>) - ...`, updates the invariant-7 list in root `CLAUDE.md`, and carries a release
  note with Security considerations.
- New Python test dependency: add it to the project's `requirements-dev.txt` and regenerate
  `tools/check/python/requirements-ci-lock.txt` (command in the `.in` file header).

## Security considerations

- **Advisory state at merge:** every committed lockfile scans clean — pip-audit over the three
  Python locks, cargo audit `--deny warnings` over all eight `Cargo.lock` files (root workspace, the
  three fuzz crates and the four standalone per-crate locks), govulncheck over the eight `go.work`
  modules (with the `ostrakon_testhooks` tag), npm audit over the five `package-lock.json` files.
  The two RustSec advisories and the yanked crate recorded by `ci-release-supply-5` were already
  removed by the TESS-00031 upgrade; this PR adds the scan that keeps it that way.
- **Invariant-7 reconciliation (`ci-release-supply-12`):** the root `Cargo.lock` resolves
  `ml-kem` 0.3.4, `ml-dsa` 0.1.2 (exact), `x25519-dalek` 3.0.0, `aes-gcm` 0.11.1,
  `chacha20poly1305` 0.11.0, `hmac` 0.13.0, `hkdf` 0.13.0, `sha2` 0.11.3, `getrandom` 0.4.3
  (exact), `aes` 0.9.4, `zeroize` 1.9.2, and `sha3` 0.10.9 (OstrakonMark) / 0.11.0 (seal, hash,
  conformance) / 0.12.0 (transitive via `ml-kem`, with `shake` 0.1.0) — each matches the
  invariant-7 list. No pin moved in this PR.
- **Known lag reported by check-latest at merge:** Rust `sha3` 0.11 → 0.12 (a code change: SHAKE
  moved to the `shake` crate; `sec` PR needed; OstrakonMark's 0.10 is exempt because 0.11+ removed
  cSHAKE) and Go `golang.org/x/crypto` v0.59.0 → v0.60.0 (Dependabot's first `crypto` PR will
  propose it; the latest leg ran the Go unit suites green on v0.60.0).
- **Dependabot and crypto pins:** crypto sources get their own group so a primitive-source move
  never hides inside a routine bump. `sha3` minor/major proposals are suppressed in Dependabot
  (they cannot compile without a code change and would break the whole group); check-latest keeps
  reporting the gap.
- **Cooldown:** version updates wait 3 days after an upstream release, a quarantine against
  hijacked or rapidly yanked releases; GitHub security updates bypass it.
- **New CI tools** (CI only, no shipped dependency): `pip-audit` 2.10.1 from a hash-pinned lock;
  `cargo-audit` 0.23.0 prebuilt via `taiki-e/install-action` v2.90.14 (SHA-pinned, checksum
  verified by the action); `govulncheck` v1.10.0 via `go install` (checked against
  `sum.golang.org`). They fetch their advisory databases over the network at run time.
- **`latest` leg isolation:** it works on a scratch copy and never writes the repository's lockfiles;
  it installs unlocked Python packages only into the CI runner.

## Test plan

- `bash tools/check/all.sh lint validators` — GREEN (16 checks incl. the new `validator:pins`),
  with actionlint 1.7.12 + shellcheck.
- `bash tools/check/all.sh advisories` — GREEN (4 checks) locally with pip-audit 2.10.1,
  cargo-audit 0.23.0, govulncheck v1.10.0, npm 11.20.0.
- `check-advisories.sh` failure paths: an expired ignore entry and a malformed entry each exit 1;
  an unexpired entry is honoured.
- `check_latest.py --check-pins` failure paths (scratch copy): an action moved from a SHA to a tag
  and a cryptography pin differing between two locks each exit 1.
- Fresh Python 3.15 venv from `requirements-ci-lock.txt` only: `all.sh --langs "python cpython"
  unit` GREEN and `all.sh validators` GREEN.
- `latest-leg.sh --no-python --langs "rust go typescript" unit` GREEN (Go modules moved to
  `golang.org/x/crypto` v0.60.0, npm locks re-resolved, `cargo update` found nothing newer).
- `check-latest.sh`: 159 rows; 7 outdated (`sha3` 0.11 in 3 manifests, `golang.org/x/crypto` in
  4 modules), 1 exempt (OstrakonMark `sha3` 0.10), 151 ok.
- Not run locally (CI confirms): `tools/check/selftest.sh` (new `unpinned-action` fault), the full
  harness, the `latest` job on GitHub, and Dependabot's first run (the config schema is checked by
  GitHub on push to the default branch).

## Rollback

Revert the squash commit. The gate returns to installing `ostrakon-seal/python/requirements-lock.txt`
plus the unhashed dev requirements; Dependabot stops when `.github/dependabot.yml` is gone (close
any open Dependabot PRs by hand).

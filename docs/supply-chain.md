# Supply chain: lockfiles, always-latest updates and advisory scanning

Status: in force from TESS-00065 (2026-12-05). Remediation plan tasks T10.4 and T10.4a.

## The rule

Owner rule (2026-12-04): every dependency, toolchain, runner image and CI action is kept on its
newest stable release, major versions included. Builds stay reproducible: lockfiles and exact pins
stay committed, and "latest" is delivered by refreshing them continuously, never by building from
unlocked ranges in the gate.

Root `CLAUDE.md` security invariant 7 names one pinned source per cryptographic primitive per
language. **Moving any of those pins is a `sec(...)` change**: the PR updates the invariant-7 list in
root `CLAUDE.md` and carries a release-notes entry with a "Security considerations" section. That
holds whether the PR is written by hand or opened by Dependabot (the `crypto` groups below).

## What is locked, and where

| Ecosystem | Lockfile(s) the gate builds from | Updated by |
|-----------|----------------------------------|------------|
| Rust | `Cargo.lock` (workspace: every project crate and `tools/conformance/rust`), `*/rust/fuzz/Cargo.lock` | Dependabot `cargo` |
| Go | `go.sum` per module listed in `go.work` | Dependabot `gomod` |
| TypeScript | `package-lock.json` per package (`npm ci`) | Dependabot `npm` |
| Python (gate) | `tools/check/python/requirements-ci-lock.txt` (hash-pinned: seal runtime and generator, OstrakonMark runtime, pytest/hypothesis, setuptools) | Dependabot `pip` |
| Python (scanner) | `tools/check/python/requirements-audit-lock.txt` (pip-audit, kept apart from the environment under test) | Dependabot `pip` |
| Python (seal workflows, releases) | `ostrakon-seal/python/requirements-lock.txt` | Dependabot `pip` |
| Java | none needed: no third-party runtime dependency; Maven build plugins pinned by exact version in each `pom.xml` | Dependabot `maven` |
| C / C++ | OpenSSL release built from source by `.github/actions/setup-openssl` (version + SHA-256 in the action) | by hand; reported by `check-latest.sh` |
| GitHub Actions | every `uses:` pinned by full commit SHA with a `# vX.Y.Z` comment | Dependabot `github-actions` |
| Toolchains | `python-version` / `go-version` / `node-version` / `java-version` in the workflows, the `go` directive in `go.work`, actionlint in `conformance.yml` | by hand; reported by `check-latest.sh`, exercised at newest by the `latest` job |

The per-crate `ostrakon-{id,hash,seal}/rust/Cargo.lock` and `tools/conformance/rust/Cargo.lock`
are not used by any build inside the workspace (Cargo resolves members through the root
`Cargo.lock`); they record a standalone resolution for each crate. They are scanned for advisories
like every other lockfile.

Regenerating a Python lock (public PyPI only; review the diff as a dependency change). Dependabot
updates the pins and hashes of these files in place; when it cannot (a new transitive dependency,
say), regenerate by hand. `validator:pins` fails if a package is pinned to different versions in two
locks, so the gate lock and the seal lock move together:

```bash
cd tools/check/python
uv pip compile requirements-ci.in --universal --python-version 3.11 \
  --generate-hashes --emit-index-annotation -o requirements-ci-lock.txt
```

## Automation

- **Dependabot** ([`.github/dependabot.yml`](../.github/dependabot.yml)) opens daily version-update
  PRs for cargo, gomod, npm, pip, maven and github-actions, one grouped PR per ecosystem, plus a
  separate `crypto` group in each ecosystem that has them (cargo, gomod, npm, pip) for the invariant-7 sources. A 3-day cooldown applies to
  version updates (not to security updates). Every update PR runs the `verdict` gate; nothing
  auto-merges. Dependabot titles cannot carry the repo's `<type>(<TICKET>) - ...` form, so
  maintainers retitle on squash merge (`chore(...)`, or `sec(...)` for a crypto group).
- **`sha3` (Rust)** is excluded from Dependabot minor/major proposals: `sha3` 0.12 moved SHAKE into
  the separate `shake` crate and 0.11+ removed cSHAKE (OstrakonMark's KMAC256 needs it). Moving it
  is a code change and a `sec(...)` PR. `check-latest.sh` keeps reporting it.
- **`latest` job** (`conformance.yml`, non-blocking): `tools/scripts/check-latest.sh` prints current
  vs latest for every manifest pin, lock, toolchain and action; `tools/scripts/latest-leg.sh`
  copies the tree to a scratch directory, ignores the lockfiles (`cargo update`, fresh
  `npm install`, `go get -u`, unlocked `pip install --upgrade`), and runs the unit suites and the
  conformance harness on the newest toolchains (Python `3.x`, Go `stable`, Node `latest`, newest
  Temurin, Rust `stable`). The outcome is a job summary plus `::warning::` annotations; `verdict`
  does not wait for it.
- **Exemptions** from the report live in
  [`tools/check/latest-exemptions.txt`](../tools/check/latest-exemptions.txt) with a ticket; an
  exempt row is still printed.

## Advisory scanning (blocking)

`tools/scripts/check-advisories.sh` runs in the `advisories` stage of `tools/check/all.sh` and the
blocking `advisories` job of `conformance.yml`:

| Ecosystem | Scanner | Scope |
|-----------|---------|-------|
| Python | `pip-audit --require-hashes --disable-pip` | every `*requirements*lock*.txt` |
| Rust | `cargo audit --deny warnings` (vulnerable, unsound, unmaintained, yanked) | every committed `Cargo.lock` |
| Go | `govulncheck -tags ostrakon_testhooks ./...` (call-graph reachability, includes the Go standard library) | every `go.work` module |
| npm | `npm audit --package-lock-only --audit-level=low` | every `package-lock.json` |

An advisory that cannot be fixed yet goes in
[`tools/check/advisory-ignores.txt`](../tools/check/advisory-ignores.txt) with a ticket, an expiry
and a reason (unreachable, or no fixed release); expired or malformed entries fail the scan. npm
audit has no per-advisory ignore, so npm findings must be fixed.

The scanners and their pins: `pip-audit` from `requirements-audit-lock.txt`; `cargo-audit` 0.23.0
(prebuilt, via `taiki-e/install-action`, checksum-verified); `govulncheck` from
`golang.org/x/vuln` at `GOVULNCHECK_VERSION` in `conformance.yml` (module checksums verified
against `sum.golang.org`).

## Provider-version matrix

The cryptographic providers and the versions CI exercises today (instead of a CycloneDX file):

| Provider | Gate (`conformance.yml`) | Manual matrices | Floor declared to consumers |
|----------|--------------------------|-----------------|-----------------------------|
| OpenSSL (C, C++, CPython seal) | 4.1.1 built from source | macOS Homebrew `openssl@4` (`ostrakon-seal.yml`) | 3.5 (ML-KEM) — **3.5.x not exercised in CI**, follow-up |
| SunJCE ML-KEM (Java seal) | JDK 27 | JDK 24 and 27 (`ostrakon-seal.yml`); 17, 21, 25, 27 for ID/Hash (`java.yml`) | JDK 24 (seal), 17 (ID/Hash) |
| Go stdlib `crypto/mlkem`, `crypto/ecdh` | Go 1.27 | Go 1.27 (`go.yml`) | `go 1.27.4` (`go.work`); Go 1.26 cannot build the workspace |
| `@noble/*` (TypeScript seal) | Node 26, exact pins | Node 22, 24, 26 (`typescript.yml`) | Node 22 |
| `cryptography`, `kyber-py`, `pycryptodome` (Python) | Python 3.15, locked | Python 3.11–3.15 (`python.yml`, `cpython.yml`, `ostrakon-seal.yml`) | Python 3.11 |
| RustCrypto crates | Rust stable, locked | — | — |

Newest releases of every row are exercised by the `latest` job.

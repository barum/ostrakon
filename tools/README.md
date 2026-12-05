# tools/

Cross-project tooling that exercises more than one `ostrakon` project from a single binary per language. The most important inhabitant is the conformance runner family.

## What belongs here vs. `common/`

- **`common/<lang>/`** — *library code* compiled into shipped projects (e.g., Keccak primitives linked into ostrakon-hash). Subject to spec-level review.
- **`tools/<lang>/`** — *test/harness code* that consumes multiple projects but is **not** part of any project's normative surface. Spec changes don't require updating tools/; tool changes don't require updating any spec.

## Current contents

- `tools/check/all.sh` — the merge verdict (TESS-00040): lint, the `tools/scripts/` validators, every port's unit suite and the full conformance harness. `.github/workflows/conformance.yml` runs it, and its `verdict` job is the one required check. `tools/check/known_red.txt` lists checks allowed to be red (ticket + expiry); `tools/check/selftest.sh` plants faults that must each turn `all.sh` red. `--skip "<check ids>"` (or `CHECK_SKIP`) leaves named checks out. The blocking `platforms` job (TESS-00078) runs the Tier 1 ports' checks on macOS, Linux arm64, Windows (Python, Go, Rust) and their minimum toolchains; `tools/check/c-portability.sh m32|s390x|cc` builds and runs the Tier 1 C unit suites as 32-bit x86, as big-endian s390x under qemu-user, or with any compiler.
- Supply chain (TESS-00065, policy in [../docs/supply-chain.md](../docs/supply-chain.md)): `tools/scripts/check-advisories.sh` scans every committed lockfile with pip-audit, cargo audit, govulncheck and npm audit (`all.sh advisories`, blocking CI job `advisories`; accepted advisories in `tools/check/advisory-ignores.txt` with ticket and expiry). `tools/scripts/check-latest.sh` reports current vs latest for every manifest pin, lock, toolchain and action (exemptions in `tools/check/latest-exemptions.txt`); its offline `--check-pins` mode is `validator:pins` (every action pinned by full SHA, Python locks agree). `tools/scripts/latest-leg.sh` runs the unit suites and harness against the newest releases with the locks ignored (non-blocking CI job `latest`). `tools/check/python/requirements-ci-lock.txt` is the hash-pinned Python environment every gate job installs; `requirements-audit-lock.txt` pins the scanner.
- `tools/release/` — release engineering (TESS-00069; policy in [../docs/versioning.md](../docs/versioning.md)). `versions.toml` is the one version table; `versions.py --check` verifies every manifest, lockfile, header and `__version__` against it and that the LICENSE/NOTICE copies in the Rust, npm and Python package directories match the root (`validator:release-metadata`), `--write` rewrites them, `--tags` prints the path-prefixed tags of a release. `build-artifacts.sh OUTDIR` builds what the hub publishes (verified crates, npm tarballs, jars with tests run, sdists and wheels built from the sdist, the conformance-vector kit) and `lint_artifacts.py OUTDIR` checks LICENSE/NOTICE, versions and the absence of bench/fuzz/test programs, then smoke-tests the artefacts in clean environments. `all.sh packaging` runs both (CI job `packaging`); `.github/workflows/release.yml` runs the same two scripts before drafting a release. `pqsign/` (TESS-00072, Go stdlib `crypto/mldsa` only; own module in `go.work`, `unit:go:release-pqsign`) signs and verifies the release `SHA256SUMS` with ML-DSA-87; `keys/` holds the release public keys. Policy, verification, key generation and rotation: [../docs/release-signing.md](../docs/release-signing.md).
- `tools/ct/memcheck.sh` — constant-time evidence for the OstrakonSeal C decrypt path (TSEAL-00064): Valgrind Memcheck with the decapsulated secrets marked undefined, calibrated by two planted leaks that must be reported, then callgrind instruction counts across failure classes (≤ 0.5 %). Needs Valgrind, so it is not in `all.sh`; the manual `ct-evidence` job in `.github/workflows/ostrakon-seal.yml` runs it, and `make -C ostrakon-seal/c ct` runs it locally.
- `tools/conformance/<lang>/` — one conformance runner per language. Reads vectors from `ostrakon-id/conformance/vectors/` and `ostrakon-hash/conformance/vectors/`, links against both libraries, and reports `ok`/`err <CLASS>`/`unsupported` per record; `tools/conformance/judge.py` decides PASS/FAIL (TESS-00061, TESS-00068). The C, C++ and Java runners read pre-parsed lines from `judge.py feed` instead of JSON.
- `tools/scripts/check-pq-invariant.sh` — guard for security invariant 9 (post-quantum safety): classical public-key APIs only in the files and tokens listed in `tools/scripts/pq-invariant-allowlist.txt` (today OstrakonSeal hybrid suite `0x06`), no symmetric key shorter than 32 bytes. `--self-test` proves it can fail; `tools/check/all.sh` runs it as `validator:pq-invariant`.
- `tools/upstream-vectors/` — pinned subsets of NIST ACVP (SHA3-256, SHAKE-256) and Wycheproof (HMAC-SHA3-256, ML-KEM-1024 key generation and key import, X25519 low-order points), each pinned by upstream commit and SHA-256 in `manifest.json` (TESS-00053). `extract.py --verify` re-checks them offline (`validator:upstream-vectors` in `tools/check/all.sh`). Consumed by `common/c` (`make kat`), `common/java` (`make test`) and the OstrakonSeal generator (`upstream_import.json`). See [upstream-vectors/README.md](upstream-vectors/README.md).
- `tools/invariants/` — canary mutants for the Tier 1 ports (TESS-00052): `canaries.toml` lists one anchored mutant per (project, port, security invariant) with the tests/vectors that must kill it and what a kill does not show; `run_canaries.py` applies each in a scratch copy (`all.sh canaries`, CI job `canaries`; `--check` is `validator:canary-manifest`). `check_csprng_apis.py` bans userspace PRNG APIs in every port (`validator:csprng-apis`). See [invariants/README.md](invariants/README.md).
- `tools/registry/test_variant_registry.py` — sweeps all 256 variant-byte values through every Python decode entry point (OstrakonID, OstrakonHash, OstrakonSeal v1, OstrakonMark) and checks each accept set against [../REGISTRY.md](../REGISTRY.md), plus the OstrakonSeal suite-byte accept set. Run with `python3 -B tools/registry/test_variant_registry.py` (needs `ostrakon-seal/python/requirements.txt`); `tools/check/all.sh` runs it as `validator:variant-registry`.

## Why one runner per language instead of two

The runner is a test harness, not a library. Splitting it per project would force ~185 lines of JSON-parsing/dispatch boilerplate to be duplicated into every project in every language. The cross-language KAT gate is by nature cross-project. Keeping it in `tools/` makes that explicit.

## Build

Each language's runner has its own build file under `tools/conformance/<lang>/`:

```bash
make -C tools/conformance/c
v=ostrakon-id/conformance/vectors/decode.json
python3 tools/conformance/judge.py feed "$v" | tools/conformance/c/conformance_runner - |
    python3 tools/conformance/judge.py records "$v"
```

The CI workflow at `.github/workflows/conformance.yml` runs every language's runner against every vector file from both projects.

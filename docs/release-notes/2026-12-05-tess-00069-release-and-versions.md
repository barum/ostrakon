# TESS-00069 — release.yml builds what the hub publishes, and one version story (fix)

Date: 2026-12-05 · Type: `fix` · Branch: `fix/tess-00069-release-and-versions` ·
Remediation plan: T10.2, T10.3

## Summary

**One version story (T10.3).** [docs/versioning.md](../versioning.md) defines four independent axes:
the wire byte (immutable), the specification (`vMAJOR.MINOR`), the package (semver per language) and
the conformance-vector kit (`kit-N`), plus the path-prefixed hub tags of owner decision D3.
[tools/release/versions.toml](../../tools/release/versions.toml) is the one version table;
`tools/release/versions.py --check` verifies every manifest, lockfile, C header and `__version__`
constant against it (new `validator:release-metadata` in `tools/check/all.sh`), and `--write` rewrites
them. Every OstrakonID, OstrakonHash and OstrakonSeal package — Python, Rust, TypeScript, Java, C
(`Makefile` `VERSION`, `OSTRAKON_SEAL_VERSION_*`), both CPython extensions and `common/c` — is reset
from **1.3.1 to 0.9.0** and stays 0.9.x until an external review. Nothing was ever published to a
registry; the hub has no tags; the only `v1.3.x` tags are on the retired `tessera-*` mirrors (checked
2026-12-05: `tessera-rust`, `tessera-python`, `tessera-typescript` `v1.3.1`; `tessera-vectors`
`v1.3.1`, `v1.3.2`). OstrakonMark stays 0.1.0. The internal conformance runners are `0.0.0`.

**Release artefacts (T10.2).**

- `tools/release/build-artifacts.sh OUTDIR` builds what the hub publishes: the three Rust crates with
  `cargo package` **verified** (no `--no-verify`), the three npm tarballs, the three jars with
  **`mvn package` running the test suite** (no `-DskipTests`; Maven missing is an error, not a silent
  skip), the three Python sdists with each wheel **built from its unpacked sdist** (setuptools from the
  hash-pinned CI lock; the unpinned `pip install --upgrade build` is gone), and the conformance-vector
  kit `ostrakon-vectors-kit-1.tar.gz` (the frozen id/hash/seal vector trees, reproducible tar).
- **LICENSE and NOTICE in every artefact**: byte-identical copies in each Rust, npm and Python package
  directory (checked against the root by `versions.py --check`); the jars take them from the root into
  `META-INF/` through the POM `<resources>`.
- **No bench, fuzz or test programs in production artefacts**: the crates exclude `benches/`,
  `src/bin/`, `fuzz/`, `tests/`, `examples/` and the OstrakonSeal `#[cfg(test)]` modules (including `low_order_tests.rs`, TSEAL-00080, and
  `v2/signed_kat_tests.rs`, TSEAL-00077) (cargo drops
  the `bench`, `fuzz_decode` and `ostrakon-seal-bench` bin targets from the packaged manifest); the npm
  `files` lists only the library modules (for OstrakonID and OstrakonHash these include the internal
  `clock.js` and `testhooks.js`, which the main module imports and the `exports` map does not expose,
  TESS-00062/TESS-00070); the OstrakonID jar excludes `Bench` and `FuzzDecode`; the
  hash and seal jars no longer compile `common/java/test/KeccakUpstreamKatTest` into the jar.
- **`mvn package` runs the tests**: `exec-maven-plugin` 3.8.0 runs each main()-style test class in a
  forked JVM in the `test` phase; a failing test fails the build.
- **`py.typed` claim corrected**: the Python packages are flat modules, which cannot carry a PEP 561
  marker; the three uninstalled `py.typed` files are deleted and the posture record no longer claims
  them. The id and hash wheels gain a README (their long description was empty).
- `tools/release/lint_artifacts.py OUTDIR` checks the exact artefact set and versions, LICENSE/NOTICE
  inside each, and forbidden members, then smoke-tests in clean environments: a new venv installs the
  wheels and runs the `ostrakon-id` / `ostrakon-hash` console scripts and an OstrakonSeal round trip;
  a new npm project installs the tarballs and imports them; each jar's main class loads.
- New `all.sh` stage **`packaging`** runs build + lint; new blocking CI job **`packaging`** in
  `conformance.yml` (counted by `verdict`) runs it on PRs touching a released package,
  LICENSE/NOTICE, `common/java/`, `tools/release/`, the Cargo workspace or `.github/`, and on dispatch.
- **`release.yml` rebuilt**: input `version` (must equal `versions.toml`); a `gate` job requires the
  commit to be on `main` with a successful `verdict` check run; the `artifacts` job runs the same two
  scripts as the merge gate; `draft-release` re-lints the full set with the whitepapers, writes
  SHA256SUMS, adds **GitHub build-provenance attestations** for the Tier 1 artefacts (crates, sdists,
  wheels, vector kit; `actions/attest-build-provenance` pinned by SHA) and creates a **draft**
  release `release/vX.Y.Z` whose body lists the per-unit tags to cut on publication. The old
  conformance re-run with a `continue-on-error` full-8 step is replaced by the `verdict` check. The
  commented registry stanzas now cover the Tier 1 registries only (crates.io, PyPI) through trusted
  publishing, with their actions pinned by SHA. No tag is created and nothing is published.

Closes findings `ci-release-supply-7`, `packaging-api-4`, `packaging-api-6`, `packaging-api-10`,
`packaging-api-12`, `docs-governance-12`.

## Wire/API changes

No wire change; no conformance vector changed. Package versions change from 1.3.1 to 0.9.0 in every
manifest and in `__version__` (`ostrakon_id`, `ostrakon_id_fast`, `ostrakon_hash`, `ostrakon_seal`),
the CLI `--version` output and the C macros `OSTRAKON_SEAL_VERSION_MAJOR/MINOR/PATCH/STRING/NUMBER`
(now `0x000900`). The C `VERSION` of `ostrakon-id`, `ostrakon-hash` and `common/c` (pkg-config `.pc`)
is 0.9.0. Published artefacts no longer contain the bench/fuzz binaries, test modules or the Java
`Bench`/`FuzzDecode` classes; the repository still builds and runs them (`cargo run --bin bench`,
`make bench`, `npm run bench`).

## Migration guidance

- Nothing was published, so no consumer upgrades. A checkout that pinned `version = "1.3.1"` in a
  Cargo git dependency must change it to `0.9.0`. C code comparing `OSTRAKON_SEAL_VERSION_NUMBER`
  against `0x010301` must compare against `0x000900`.
- To bump a version: edit `tools/release/versions.toml`, run
  `python3 -B tools/release/versions.py --write`, review the diff.
- `mvn package` now runs the tests; use `-DskipTests` only for local iteration.
- `cargo package` refuses uncommitted changes; run `bash tools/check/all.sh packaging` on a committed
  tree, or set `ALLOW_DIRTY=1` locally.

## Test plan

- `bash tools/check/all.sh lint validators` — green (actionlint 1.7.12 over the new workflows,
  shellcheck, `validator:release-metadata`, `validator:pins`).
- `bash tools/check/all.sh packaging` on the committed branch — 16 artefacts built, linted and
  smoke-tested; the lint first caught `KeccakUpstreamKatTest.class` in the hash and seal jars, fixed.
- `bash tools/check/all.sh --langs "python c rust typescript java cpython" unit` — green (C
  `version_macros` test with the 0.9.0 macros, Java suites through Make and through `mvn package`).
- A broken test class name in the POM makes `mvn package` exit 1 (checked by hand).
- `OSTRAKON_CONFORMANCE_SKIP="c cpp go java cpython" bash tools/conformance/run.sh` — Python, Rust and
  TypeScript match the pinned totals (the runner manifests changed version only). CI runs the rest.
- `bash tools/scripts/check-vector-freeze.sh origin/main` — no vector touched.
- `release.yml` itself was not dispatched (a dispatch creates a draft release); actionlint only.

## Rollback

Revert the commit. Versions return to 1.3.1, `release.yml` returns to the unverified build, the
`packaging` job and stage disappear. No vector, wire byte or published artefact is affected.

## Follow-ups and owner items

- Root `CLAUDE.md` (CI table: the `packaging` job; the `release.yml` description), `README.md` and the
  skills are not edited in this PR (merge-conflict discipline); one root-docs pass afterwards.
- Registry trusted-publisher configuration (crates.io, PyPI) and a protected `publish` environment
  are owner actions at T10.7; the trademark search for "Ostrakon" (D2) and counsel's export
  determination are still outstanding before any publication.
- Java groupId (`com.ostrakon` vs `io.github.barum`) is T10.6.

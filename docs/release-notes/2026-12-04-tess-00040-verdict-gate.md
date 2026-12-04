# 2026-12-04 — TESS-00040 — One required check, `verdict`; `tools/check/all.sh`; seeded-fault self-test

Remediation tasks T1.3, T1.5 and T1.8 from `docs/remediation-plan-2026-12-04.md`. Closes audit findings
`ci-release-supply-2` (CI half), `harness-core-1`, `ci-release-supply-3` (CI half) and
`ci-release-supply-13`, and design proposal P01 (gate self-test half). Scope: `.github/workflows/`,
`tools/check/`, `CLAUDE.md`, two skills, and the contributor/security docs that described the old gate
(`CONTRIBUTING.md`, `SECURITY.md`, `ostrakon-seal/conformance/README.md`,
`ostrakon-seal/docs/side-channel-disclaimer.md`, `ostrakon-seal/docs/security-audit-v1.2.md`). No library,
vector or wire change.

## Summary

Before this change the only blocking check was the `cross-language` job: the four-language alpha harness
run. The full eight-language run was `continue-on-error`, no port's unit suite ran on a pull request (every
per-language workflow is manual-only), actionlint and shellcheck never ran, three of the `tools/scripts/`
validators (`check-doc-vectors.sh`, `check-lockfile-registry.sh`, `check-md-links.sh`) were never wired in,
and the vector-freeze check did not run in CI at all. A PR could break a unit suite, a workflow or a
documented link and merge green. A timing histogram measured on a shared runner sat on the blocking path.

What changed:

- **`tools/check/all.sh`** is the verdict, runnable locally. Four stages, every check a fresh
  `bash -euo pipefail -c` so nothing inside a check can be masked:
  - `lint` — actionlint (ShellCheck over workflow `run:` blocks) and `shellcheck -S warning` over every
    tracked `*.sh`;
  - `validators` — `check-doc-vectors.sh`, `check-lockfile-registry.sh`, `check-md-links.sh`,
    `check-vector-freeze.sh <merge-base>`, `check-expected-growth.sh <merge-base>` and the OstrakonSeal
    generator's `--check`;
  - `unit` — every port's unit suite: Python (ID, Hash, Seal, seal plugin, Mark), C (`common/c`, ID, Hash,
    Seal), C++ (ID, Hash, Seal), Go (ID and Hash with `-race`, Seal), Rust (the whole workspace, `--locked`),
    TypeScript (ID, Hash, Seal, Mark), Java (ID, Hash, Seal on JDK 27 with no JVM flags) and the CPython
    extensions (ID, Seal);
  - `harness` — the full eight-language `tools/conformance/run.sh`.
  `--langs`, stage arguments and `--list` select subsets; `--base` (or `CHECK_BASE`) sets the ref for the
  freeze and growth checks (default: merge base with `origin/main`). OpenSSL locations are derived from
  `OPENSSL_PREFIX` or `pkg-config` when unset, so a local run builds what CI builds.
- **`tools/check/known_red.txt`.** A check that cannot be green yet is listed with a ticket and an expiry
  date; it is reported `known-red` until the expiry and fails the verdict afterwards. A listed check that is
  green fails the verdict (STALE-KNOWN-RED) so the list cannot rot; a malformed entry or an unknown check id
  fails it too. **The list is empty**: every check, including Java OstrakonSeal on JDK 27 (fixed by
  TSEAL-00052, verified here without `JAVA_TOOL_OPTIONS`) and the CPython seal extension (green once its
  build is pointed at OpenSSL ≥ 3.5), passed on this PR.
- **`conformance.yml`** now has six jobs: `lint` (`all.sh lint validators` against the PR's merge base, or
  the previous `main` commit on push), `unit (<lang>)` (eight matrix legs), `cross-language` (`all.sh
  harness`, all eight languages, no `continue-on-error`; the name is kept so the current branch-protection
  rule stays satisfiable), `timing-histogram` (moved out of the blocking path, job-level
  `continue-on-error`, report still uploaded), `selftest` and **`verdict`** (`if: always()`, `needs:` every
  job; red unless lint, unit, cross-language and selftest all succeeded). The OpenSSL source build moved to a
  local composite action, `.github/actions/setup-openssl`. actionlint is downloaded at a pinned version and
  checked against its SHA-256.
- **`tools/check/selftest.sh`** (T1.5) copies the working tree into a scratch repository, checks that each
  stage/language combination it uses is green there, then plants twelve faults one at a time and requires
  `all.sh` to exit 1 for each: records renamed to `doc`, an emptied vector file, a flipped expected byte
  (caught by the harness, and separately by the freeze validator), a Go syntax error, a C++ OstrakonID
  decoder that accepts everything, a removed `&&` in `run.sh`'s Go build with that build broken, a failing
  unit test, an invalid workflow key, a shellcheck warning, and a malformed and a stale `known_red` entry. It
  runs in the `selftest` job on PRs that touch `tools/**` or `.github/**` (and on manual dispatch), and
  `verdict` counts it.
- **`CLAUDE.md` CI quick reference** (T1.8) rewritten to the workflows as they now are: the job table,
  `known_red`, every non-gating workflow including `release.yml` and `mirror.yml`, no totals in prose. The
  `ostrakon-conformance` and `ostrakon-security` skills and `ostrakon-seal/CLAUDE.md` no longer describe an
  alpha step or a blocking timing gate.
- **Contributor and security docs** updated to the same facts: `CONTRIBUTING.md` now names
  `bash tools/check/all.sh` as the pre-push command and `verdict` as the merge gate (it described the
  four-language alpha run); `SECURITY.md` no longer says the branch-protection gate runs four ports only (it
  runs the harness for all eight; the four with an OstrakonSeal runner remain the full seal KAT surface);
  `ostrakon-seal/conformance/README.md`, `ostrakon-seal/docs/side-channel-disclaimer.md` and
  `ostrakon-seal/docs/security-audit-v1.2.md` describe the timing histogram as an informational,
  non-blocking CI job instead of a merge gate. The disclaimer's threat-model statements are unchanged; only
  the description of how CI runs the measurement moved.

## Wire/API changes

None. No library code, vector or wire byte changed.

## Migration guidance

- **Owner action after merge:** switch branch protection on `main` from `cross-language` to `verdict`
  (`gh api -X PATCH repos/barum/ostrakon/branches/main/protection/required_status_checks -f
  'checks[][context]=verdict'` or the settings page). Until then `cross-language` stays required and keeps
  passing exactly when the full harness passes; `verdict` additionally reflects lint, validators, unit
  suites and the self-test.
- Contributors: run `bash tools/check/all.sh` (or a subset) before pushing. It needs actionlint
  (`go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.12`) and shellcheck for the `lint` stage.
- A check that must stay red for a while goes in `tools/check/known_red.txt` with its ticket and expiry —
  never `continue-on-error` and never an `OSTRAKON_CONFORMANCE_SKIP` in CI.

## Test plan

- `bash tools/check/all.sh` locally (Linux, OpenSSL 4.1, JDK 27, Go 1.27, Rust stable, Node 26,
  Python 3.15): every one of the 34 checks `ok`, `VERDICT: GREEN`.
- `bash tools/check/selftest.sh`: baseline green for all six combinations; all twelve planted faults caught;
  `SELFTEST: GREEN`. The first run also caught a real defect in `all.sh` itself (a comment line ShellCheck
  parsed as a directive).
- `actionlint` clean over every workflow, including the new composite action.
- `bash tools/scripts/check-vector-freeze.sh origin/main`: OK.
- CI: the PR's own `conformance.yml` run, including `verdict` and `selftest` (this PR touches `tools/**` and
  `.github/**`).

## Rollback

Revert the commit. `conformance.yml` returns to the alpha-blocking layout; `tools/check/` disappears. If
branch protection was already switched to `verdict`, switch it back to `cross-language` first, or every PR
will wait for a check that no longer exists.

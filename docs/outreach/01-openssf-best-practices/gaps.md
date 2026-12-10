# OpenSSF Best Practices — gaps, fixes and Silver/Gold readiness

TESS-00086, outreach stage 1, part 1. Every criterion rated Unmet in
[passing-answers.md](passing-answers.md), with the repository change that fixes it, then a
readiness assessment for Silver and Gold. Criteria checked on **2026-12-09** at
<https://www.bestpractices.dev/en/criteria/0>, <https://www.bestpractices.dev/en/criteria/1> and
<https://www.bestpractices.dev/en/criteria/2>; repository facts at `main` `0e66b05`.

Sizes: **XS** under an hour, **S** half a day, **M** one to three days, **L** a week or more, **Owner**
needs the owner's account or a decision, not code. Every fix below is a normal PR through the
`verdict` gate; titles use `TESS-NNNNN` unless the fix is inside one project.

## Passing: Unmet criteria

| # | Criterion | Level | Blocks Passing? | Size |
|---|-----------|-------|-----------------|------|
| G1 | `warnings_fixed` | MUST | yes, until TESS-00088 is merged | XS–S (done) |
| G2 | `version_tags` | SUGGESTED | no | Owner + XS |
| G3 | `crypto_pfs` | SHOULD | no (rationale given) | none (by design) |
| G4 | `test_most` | SUGGESTED | no | S |
| G5 | `tests_documented_added` | SUGGESTED | no | XS |
| G6 | `static_analysis_common_vulnerabilities` | SUGGESTED | no | S–M |
| G7 | `dynamic_analysis_enable_assertions` | SUGGESTED | no | S |
| G8 | `warnings_strict` | SUGGESTED | no | S–M |
| G9 | `dynamic_analysis_unsafe` | SUGGESTED | no | S |

### G1. warnings_fixed (MUST — fixed by TESS-00088)

**Met once TESS-00088 is merged.** Found on 2026-12-09 by building in a scratch copy
(`make -C ostrakon-id/c`, `make -C ostrakon-hash/c`, `cargo clippy -p <crate> --all-targets`,
`cargo build --workspace --all-targets`):

- `ostrakon-id/c/test_ostrakon_id.c` lines 438–440: three `-Wshadow` warnings (`g`, `a`, `b` shadow
  earlier locals). The library sources (`ostrakon_id.c`, `ostrakon_hash.c`) build clean.
- `ostrakon-id/rust/Cargo.toml`: `benches/bench_bin.rs` is in two targets (`bin bench` and
  `bench bench_bin`); cargo warns on every build.
- clippy (default lints): `ostrakon-id` 4 (`collapsible_if` at `src/lib.rs:488`,
  `missing_const_for_thread_local` at `src/lib.rs:549`, a needless index loop in
  `src/bin/fuzz_decode.rs:91`, `manual_is_multiple_of` in `tests/vectors.rs:33`), `ostrakon-hash` 2.
  `ostrakon-mark` and `ostrakon-seal` are clean. The workspace-wide run also found 4 in the Rust
  conformance runners (`tools/conformance/rust`).

TESS-00088 fixed them, with no wire or API change:

1. The shadowing locals in `ostrakon-id/c/test_ostrakon_id.c` are renamed (`sg`, `sa`, `sb`).
2. `ostrakon-id/rust/Cargo.toml` sets `autobenches = false`, so `benches/bench_bin.rs` is only the
   `[[bin]] bench` target (`cargo run --release --bin bench` is unchanged).
3. The ten clippy findings are fixed by hand; the `full-digest-verify` canary anchor for
   `ostrakon-hash/rust` moved with the `verify` loop.
4. The gate holds the line: `unit:rust:clippy-ostrakon-seal` became `unit:rust:clippy`, which runs
   `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`.
   Not done: `-Werror` in the C/C++ `test` targets (optional; tracked under G8).

Then set `warnings_fixed` to Met (text in [passing-answers.md](passing-answers.md#warnings_fixed--met-once-tess-00088-is-merged)).

### G2. version_tags (SUGGESTED)

No tag exists (`gh api repos/barum/ostrakon/tags` returns `[]`); `release.yml` only creates draft
releases and lists the tags to cut. The distribution posture
([docs/decisions/2026-06-10-distribution-posture.md](../../decisions/2026-06-10-distribution-posture.md))
keeps packages unpublished, but a git tag is not a registry publication.

Fix: when the owner decides to cut the first release, follow [docs/versioning.md](../../versioning.md):
dispatch `conformance.yml` on `main`, dispatch `release.yml`, then create the listed `release/vX.Y.Z`
tags (signed, see Silver `version_tags_signed`). **Owner decision**; the tagging itself is XS.
Until then the answer stays Unmet, which does not block Passing.

### G3. crypto_pfs (SHOULD)

Not a fixable gap: OstrakonSeal is a store-and-forward public-key envelope; v1 documents that it
has no forward secrecy ([ostrakon-seal/docs/forward-secrecy.md](../../../ostrakon-seal/docs/forward-secrecy.md)).
The rationale pasted in [passing-answers.md](passing-answers.md#crypto_pfs--unmet-should-rationale)
satisfies the SHOULD rule. Do not change the format for the badge.

### G4. test_most (SUGGESTED)

Coverage is measured only informationally in the manual `python.yml`, `go.yml` and `rust.yml`
workflows and never published.

Fix (S): add a non-blocking `coverage` stage to `tools/check/all.sh` for the Tier 1 ports (pytest-cov,
`go test -cover`, `cargo llvm-cov`, `gcov`/`llvm-cov` for C), write the per-port figures to the job
summary, and record a dated table in each project README or in `docs/`. This is also the
prerequisite for Silver `test_statement_coverage80` and Gold `test_statement_coverage90` /
`test_branch_coverage80`.

### G5. tests_documented_added (SUGGESTED)

Fix (XS): add to [CONTRIBUTING.md](../../../CONTRIBUTING.md) under "The lockstep-port rule" a plain
sentence, for example:

```markdown
**Tests are required.** New functionality lands with tests in every port that gains it: unit tests,
and conformance vectors when the wire output changes. A bug fix lands with a test that fails before
the fix. PRs without tests are not merged.
```

Also a pull-request template `.github/pull_request_template.md` with a "Tests added" checkbox
(also helps Silver `test_policy_mandated`).

### G6. static_analysis_common_vulnerabilities (SUGGESTED)

No general security SAST runs. Note: the OpenSSF Scorecard SAST check scored 0 for the same reason
(see [Scorecard](#openssf-scorecard-relation)).

Fix (S–M), keeping the manual-dispatch rule: add jobs to `conformance.yml` (or a `sast` stage in
`all.sh`) for `gosec` over the Go modules, Bandit over the Python references, and CodeQL for
C/C++, Go, Python, Java and JavaScript/TypeScript (CodeQL needs `security-events: write` for the one
job, as `scorecard.yml` already has). New tools are dependencies of CI only; pin them per
[docs/supply-chain.md](../../supply-chain.md), and triage the first run before making the job
blocking. Required for Silver.

### G7. dynamic_analysis_enable_assertions (SUGGESTED)

`unit:rust:workspace` runs `cargo test --release`, so `debug_assert!` and integer-overflow checks
are off; the C sources contain almost no `assert()`.

Fix (S): add a `cargo test --workspace --locked` (debug profile) run, or set
`[profile.release] debug-assertions = true, overflow-checks = true` for a dedicated test profile;
add `assert()` on internal invariants (buffer lengths, offsets) in the C ports, compiled out in
release builds by the existing `-DNDEBUG`, active in the sanitizer builds.

### G8. warnings_strict (SUGGESTED)

Fix (S–M): after G1, extend `go vet` to every Go module in `all.sh` (today only `ostrakon-mark` and
`tools/release/pqsign`), add `-Werror` to the gate's C/C++ test builds, and add a Python linter
(`ruff check`) and `tsc --noEmit --strict` for the TypeScript ports. Same tools as Silver
`coding_standards_enforced`.

### G9. dynamic_analysis_unsafe (SUGGESTED)

`make test` in `ostrakon-seal/c` and `ostrakon-seal/cpp` (the `unit:c:ostrakon-seal` and
`unit:cpp:ostrakon-seal` checks) builds without any `-fsanitize` flag, unlike `common/c` and the
OstrakonID and OstrakonHash C/C++ ports. The seal C library's Valgrind Memcheck run is in the manual
`ct-evidence` job of `ostrakon-seal.yml`, and its ASan+UBSan libFuzzer target (`make fuzz`) is not
run by any workflow.

Fix (S): add an `asan-test` target to `ostrakon-seal/c/Makefile` and `ostrakon-seal/cpp/Makefile`
(v1 and v2 test programs built with `-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
-fno-omit-frame-pointer`, as `ostrakon-hash/c` does) and make `test` depend on it, so the `verdict`
gate runs them; optionally run `make fuzz` with a short time budget in `ostrakon-seal.yml`. Build
the sanitizer binaries against the same pinned OpenSSL; leak reports from inside OpenSSL may need a
suppression file. Required for Silver (`dynamic_analysis_unsafe` is a MUST there).

### Hygiene found while checking (not criteria, but reviewers will see them)

| Item | Where | Fix | Size |
|------|-------|-----|------|
| README "Contributing" section links `CLAUDE.md` and `AGENTS.md` but not `CONTRIBUTING.md`, `SECURITY.md` or the issue tracker | [README.md](../../../README.md#contributing) | Add the three links; strengthens `interact` and `report_process` | XS |
| `CONTRIBUTING.md` says Python 3.9+, `CLAUDE.md` says 3.11+ | [CONTRIBUTING.md](../../../CONTRIBUTING.md#style-quick-reference) | Make it 3.11+ (Silver `documentation_current`) | XS |
| `scorecard.yml` header still says "Runs weekly" and "publish_results stays false until the repository is public"; the repo is public now | [.github/workflows/scorecard.yml](../../../.github/workflows/scorecard.yml) | Update the comment; decide on `publish_results: true` | XS + Owner |
| Stale Scorecard code-scanning alerts from 2026-06-29 (paths such as `.github/workflows/tessera-seal.yml` that no longer exist) | repository Security tab | Re-run `scorecard.yml` once so the alerts refresh or close | Owner, XS |
| No GitHub Discussions | repository settings | Optional: enable as a Q&A venue; Issues already satisfy `discussion` | Owner, XS |

## OpenSSF Scorecard relation

- `scorecard.yml` exists and is manual-dispatch only (TESS-00081). Its last runs were scheduled runs
  up to 2026-08-24, before the schedule was removed; it has not run since. `publish_results` is
  `false`, so there is **no public Scorecard result**:
  `https://api.securityscorecards.dev/projects/github.com/barum/ostrakon` returned no data on
  2026-12-09. Results exist only as the run artifact and as code-scanning alerts in the Security tab.
- The 27 open alerts (first seen 2026-06-29) are: `PinnedDependenciesID` 22, and one each for
  `CIIBestPracticesID`, `CodeReviewID`, `DependencyUpdateToolID`, `SASTID`, `VulnerabilitiesID`. Most are
  stale (the Go vulnerabilities it listed in June are no longer reported by the blocking `advisories`
  job; the pinned-dependency paths include renamed workflows).
- How they relate: Scorecard's `CII-Best-Practices` check reads this badge, so earning Passing
  raises that check directly. Scorecard `SAST` maps to G6, `Code-Review` (0 of 30 changesets
  approved) maps to Gold `two_person_review`, `Dependency-Update-Tool` is low by design (manual
  refreshes, TESS-00082; `check-latest.sh` is not a tool Scorecard recognises). The badge does not
  require a Scorecard score.
- Recommended order: earn Passing, then re-run `scorecard.yml` (owner dispatch) so the
  `CII-Best-Practices` alert closes and the stale alerts refresh.

## Silver readiness

Prerequisite `achieve_passing`. Rated against the live criteria page
(<https://www.bestpractices.dev/en/criteria/1>, 2026-12-09). "Likely" means the evidence exists but
needs a deliberate write-up or check.

| Criterion | Level | Status today | Evidence or fix |
|-----------|-------|--------------|-----------------|
| `contribution_requirements` | MUST | Met | CONTRIBUTING.md |
| `dco` | SHOULD | Unmet | Add a DCO (`Signed-off-by`) rule to CONTRIBUTING.md and to the `.githooks/commit-msg` hook; XS |
| `governance` | MUST | Unmet | Add `GOVERNANCE.md`: single maintainer (BDFL), decisions as records under `docs/decisions/`, how that changes; S |
| `code_of_conduct` | MUST | Met | CODE_OF_CONDUCT.md (Contributor Covenant 2.1) |
| `roles_responsibilities` | MUST | Unmet | Roles section in `GOVERNANCE.md` (maintainer, security contact, release signer); XS |
| `access_continuity` | MUST | **Unmet** | Single maintainer; needs a second person with admin access and the release-signing secret procedure, or a documented succession; Owner |
| `bus_factor` | SHOULD | Unmet | Bus factor 1; Owner |
| `documentation_roadmap` | MUST | Likely | `docs/remediation-plan-2026-12-04.md` + `docs/NOT-DOING.md`; add a one-page `ROADMAP.md` for the next 12 months; S |
| `documentation_architecture` | MUST | Likely | Whitepapers and per-project CLAUDE.md; add a short `docs/architecture.md` (projects, tiers, common/, harness); S |
| `documentation_security` | MUST | Met | SECURITY.md (support table, what counts, PQ statement), side-channel disclaimer |
| `documentation_quick_start` | MUST | Likely | README "Library usage examples"; a 10-line quick start per project would be clearer; XS |
| `documentation_current` | MUST | Likely | Fix the Python-version mismatch and the scorecard comment (hygiene table) |
| `documentation_achievements` | MUST | Unmet until badge | Add the badge to README within 48 hours (GUIDE step) |
| `accessibility_best_practices` | SHOULD | N/A likely | No website beyond GitHub; libraries have no UI |
| `internationalization` | SHOULD | N/A | Libraries without user-facing text |
| `sites_password_security` | MUST | N/A | No project site storing passwords |
| `maintenance_or_update` | MUST | Likely | Versioning and migration guides (`docs/versioning.md`, `migration-v1-to-v2.md`); no release yet to maintain |
| `report_tracker` | MUST | Met | GitHub Issues |
| `vulnerability_report_credit` | MUST | Met / N/A | SECURITY.md credits reporters; none in 12 months |
| `vulnerability_response_process` | MUST | Met | SECURITY.md "Embargo process" |
| `coding_standards` | MUST | Unmet | Name a style guide per language (PEP 8, Effective Go/gofmt, rustfmt, etc.) in CONTRIBUTING.md; XS |
| `coding_standards_enforced` | MUST | **Unmet** | No `gofmt`/`rustfmt`/`ruff format`/`clang-format` check in the gate; add a `format` stage; M (first run reformats code) |
| `build_standard_variables` | MUST | Likely | Makefiles use `CFLAGS ?=` / `CC`; check `LDFLAGS` and `CPPFLAGS` are honoured; S |
| `build_preserve_debug` | SHOULD | Likely | Same check |
| `build_non_recursive` | MUST | Likely | Per-port Makefiles, no recursive make across dependent dirs; verify |
| `build_repeatable` | MUST | Unknown | Not tested; build twice and diff the crates, wheels and jars in `build-artifacts.sh`; M |
| `installation_common` | MUST | Likely | `pip install`, `cargo`, `go get`, `npm`, `make install` exist; nothing on a registry by posture |
| `installation_standard_variables` | MUST | Likely | Check `make install` honours `DESTDIR`/`PREFIX`; S |
| `installation_development_quick` | MUST | Likely | `tools/check/all.sh`; a "dev setup" list of toolchains would make it Met |
| `external_dependencies` | MUST | Met | Lockfiles (`Cargo.lock`, `go.sum`, `package-lock.json`, hash-pinned requirements locks), `docs/supply-chain.md` |
| `dependency_monitoring` | MUST | Met | Blocking `advisories` job (pip-audit, cargo audit, govulncheck, npm audit), Dependabot alerts on |
| `updateable_reused_components` | MUST | Met | Package managers with pins; vendored Keccak documented in NOTICE |
| `interfaces_current` | SHOULD | Met | Latest-release pin rule, `latest` job |
| `automated_integration_testing` | MUST | Likely, at risk | `verdict` is required on every PR but manually dispatched; a reviewer may read "on each check-in" as automatic. Argue the branch-protection requirement; Owner |
| `regression_tests_added50` | MUST | Likely | Bug fixes land with tests (e.g. #3 fixed with seed vectors); state it |
| `test_statement_coverage80` | MUST | Unknown | Needs G4 first |
| `test_policy_mandated` | MUST | Unmet | G5 sentence makes it Met |
| `tests_documented_added` | MUST | Unmet | G5 |
| `warnings_strict` | MUST | Unmet | G8 |
| `implement_secure_design` | MUST | Met | Fail-closed decoders, single error class, least privilege CI |
| `crypto_weaknesses` | MUST | Met | As Passing |
| `crypto_algorithm_agility` | SHOULD | Met | Suite and profile bytes (REGISTRY.md) |
| `crypto_credential_agility` | MUST | Met | Keys supplied by the caller or a decapsulator/KMS, never compiled in |
| `crypto_used_network` | SHOULD | N/A | Libraries do no networking (KMS examples are outside the library) |
| `crypto_tls12` | SHOULD | N/A | Same |
| `crypto_certificate_verification` | MUST | N/A | Same |
| `crypto_verification_private` | MUST | N/A | Same |
| `signed_releases` | MUST | Unmet until a release | ML-DSA-87 over `SHA256SUMS` plus attestations and a verification guide exist ([docs/release-signing.md](../../release-signing.md)); Met at the first published release |
| `version_tags_signed` | SUGGESTED | Unmet | Sign the first tags (`git tag -s`) |
| `input_validation` | MUST | Met | Strict decoders, variant-byte sweep `tools/registry/test_variant_registry.py`, Crockford pad-bit guard |
| `hardening` | SHOULD | Partial | `-fno-plt` only; add `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE` options to C builds; S |
| `assurance_case` | MUST | **Unmet** | Pieces exist (SECURITY.md, `v2-security-argument.md`, side-channel disclaimer, invariants); write one `docs/assurance-case.md` with threat model, trust boundaries, secure-design argument, common-weakness countermeasures; M |
| `static_analysis_common_vulnerabilities` | MUST | Unmet | G6 |
| `dynamic_analysis_unsafe` | MUST | Unmet | ASan/UBSan/TSan in the gate for `common/c` and the OstrakonID/OstrakonHash C/C++ ports only; OstrakonSeal C/C++ tests run without sanitizers (G9) |

**Verdict: Silver is not reachable yet.** Of the 55 Silver criteria, 15 are Met today, about 8 are
N/A, about 15 are likely Met after a deliberate write-up or check, and the hard blockers are owner-level: `access_continuity` (a second
person with admin access), `coding_standards_enforced` (formatters in the gate),
`assurance_case`, sanitizers for the OstrakonSeal C/C++ tests (G9), coverage measurement (`test_statement_coverage80`), `signed_releases` (needs a
published release), and SAST (G6). Realistic effort: 2–3 weeks of repository work plus the
owner's decisions on a second maintainer and on publishing a release.

## Gold readiness

Prerequisite `achieve_silver`. Rated against <https://www.bestpractices.dev/en/criteria/2>
(2026-12-09).

| Criterion | Status today | Note |
|-----------|--------------|------|
| `bus_factor`, `contributors_unassociated` | **Unmet** | One maintainer; needs at least two unassociated significant contributors |
| `copyright_per_file` | Unmet | Files carry SPDX only; copyright is in NOTICE. Would need a `SPDX-FileCopyrightText` line in every file (extend `check_spdx_headers.py --fix`) |
| `license_per_file` | Met | SPDX header enforced in the gate (TESS-00073) |
| `repo_distributed` | Met | git |
| `small_tasks` | Unmet | `good first issue` label exists but no open issues carry it |
| `require_2FA`, `secure_2FA` | Owner confirms | Check the owner account uses a passkey or TOTP, not SMS; consider org-level 2FA enforcement |
| `code_review_standards` | Partial | CONTRIBUTING.md has the rules; no written review checklist |
| `two_person_review` | **Unmet** | No required reviews; 0 of the last merged PRs had a review (`gh pr list` 2026-12-09). Impossible with one maintainer |
| `build_reproducible` | Unknown | As Silver `build_repeatable` |
| `test_invocation` | Met | Standard per language |
| `test_continuous_integration` | At risk | Manual dispatch; see Passing note |
| `test_statement_coverage90`, `test_branch_coverage80` | Unknown | Needs G4 |
| `crypto_used_network`, `crypto_tls12` | N/A | No networking in the libraries |
| `hardened_site` | Likely | GitHub serves HSTS, CSP and related headers; verify at entry time |
| `security_review` | Partial | Internal reviews exist (`ostrakon-seal/docs/security-audit-v1.2.md`, `docs/reviews/2026-12-05-v2-internal-ai-review.md`); the criterion accepts an internal review, but an external one is the stage-1 outreach goal |
| `hardening` | Partial | As Silver |
| `dynamic_analysis`, `dynamic_analysis_enable_assertions` | Met / Unmet | G7 |

**Verdict: Gold is out of reach** while the project has one maintainer: `bus_factor`,
`contributors_unassociated` and `two_person_review` cannot be met by repository changes. Revisit after
outside contributors join (the point of the outreach kit).

# 2026-12-05 — TESS-00082 — Remove Dependabot; dependency refreshes are manual

Date: 2026-12-05 · Type: `chore` · Branch: `chore/tess-00082-remove-dependabot`

## Summary

Owner decision (2026-12-05): remove Dependabot. This follows TESS-00081, which made every GitHub
Actions workflow manual-only; Dependabot's daily update PRs no longer started any CI.

- `.github/dependabot.yml` is deleted, so no version-update PRs are opened.
- Dependabot security-update PRs were turned off in the repository settings by the owner.
  GitHub vulnerability alerts stay on: they are passive and open no PRs.
- The always-latest owner rule (root `CLAUDE.md` invariant 7) still holds. Dependencies, actions
  and toolchains are now refreshed by hand, in batches, when the owner asks or when a task touches
  a dependency. `bash tools/scripts/check-latest.sh` and the manual `latest` job of
  `conformance.yml` report what is stale.
- Moving an invariant-7 crypto pin is still a `sec(...)` PR that updates the invariant-7 list and
  carries a release note with a "Security considerations" section.
- The Rust `sha3` rule stays, as a manual rule: a `sha3` minor/major move is a code change and a
  `sec(...)` PR, not a routine refresh.

Live references updated: root `CLAUDE.md` (invariant 7, "Other workflows"), `SECURITY.md`,
`docs/supply-chain.md` (the "Updated by" column, the automation section, the `sha3` note), the
ostrakon-security skill, the comment in `tools/check/python/requirements-ci.in`, the
`tools/scripts/check_latest.py` docstring, the `tools/scripts/latest-leg.sh` comment, and the
`latest` job comment and warning text in `.github/workflows/conformance.yml`. History (release
notes, decision records, remediation plans) is unchanged.

No gate code read `.github/dependabot.yml`: `check_latest.py --check-pins` (`validator:pins`)
checks the `uses:` pins in the workflows and actions and the Python locks only, and no other
validator, `all.sh` check or selftest refers to the file.

## Wire/API changes

None.

## Migration guidance

- Close any open Dependabot PRs by hand.
- To refresh dependencies, run `bash tools/scripts/check-latest.sh` (or dispatch `conformance.yml`
  and read the `latest` job summary), update the manifests and lockfiles in a batch PR, and
  dispatch the gate on the branch. Regenerate the Python locks with the `uv pip compile` command in
  `docs/supply-chain.md`.

## Security considerations

This changes the invariant-7 text in root `CLAUDE.md`.

- **Lost:** automatic PRs. Version-update PRs and advisory-driven security-update PRs no longer
  arrive on their own; a fix for a vulnerable dependency waits for a manual refresh.
- **Remains:** the blocking `advisories` check in `verdict` (pip-audit, cargo audit, govulncheck,
  npm audit over every committed lockfile, with accepted advisories only in
  `tools/check/advisory-ignores.txt`), GitHub vulnerability alerts, and the manual `latest` leg
  (`check-latest.sh` report plus the lock-free build and test run on the newest releases).
- The rules for moving a crypto pin are unchanged: a `sec(...)` PR, invariant 7 updated, release
  note with Security considerations.

## Test plan

- `bash tools/check/all.sh lint validators` green (actionlint, shellcheck, markdown links,
  `validator:pins` and the other validators).
- `git grep -i dependabot` outside history shows only the new manual-refresh wording.
- `conformance.yml` dispatched on the branch.

## Rollback

Revert the commit; `.github/dependabot.yml` and the old wording come back. Security-update PRs
also need to be switched back on in the repository settings.

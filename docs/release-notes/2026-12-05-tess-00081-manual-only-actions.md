# 2026-12-05 — TESS-00081 — Every GitHub Actions workflow is manual-only

Date: 2026-12-05 · Type: `chore` · Branch: `chore/tess-00081-manual-only-actions`

## Summary

Owner rule (2026-12-05): GitHub Actions run only when someone dispatches them; nothing runs
automatically. Eleven workflows were already dispatch-only. This change removes the last automatic
triggers:

- `conformance.yml` (the merge gate): `pull_request` and `push` to `main` removed; `workflow_dispatch`
  only. Before merging a PR, dispatch it on the PR branch (`gh workflow run conformance.yml --ref
  <branch>`). The run's check results attach to the branch's head commit, so the required `verdict`
  check on `main` is satisfied as before.
- `scorecard.yml`: the weekly schedule removed; `workflow_dispatch` only.

On a dispatched run on a branch, the vector-freeze and expected-growth checks now compare against the
branch's merge base with `main` (before, a dispatch compared against `HEAD~1` only). Jobs that had a
pull-request path filter (`selftest`, `canaries`, `seal-v2-matrix`, `mark-slow`, `packaging`) run in
full on every dispatch, as they already did. In-progress runs of the same branch are cancelled when a
newer dispatch starts (not on `main`).

Docs updated: root `CLAUDE.md` (CI section, scorecard line), `README.md`, `CONTRIBUTING.md`,
`tools/conformance/README.md`, `ostrakon-mark/CLAUDE.md`, the ostrakon-conformance skill.

Not changed by this PR: Dependabot (`.github/dependabot.yml`) is a GitHub service, not an Actions
workflow; it still opens update PRs on its daily schedule, which no longer start any CI. Whether to
keep it is an open owner question.

Branch protection does not count check runs from a dispatched workflow toward a pull request: the
`verdict` check run lands on the head commit but the PR shows no checks. The `verdict` job therefore
also writes a commit status named `verdict` (success or failure) on the commit it checked
(`statuses: write` on that job only). Commit statuses are read by commit, so the required `verdict`
check is satisfied by a dispatched run.

## Wire/API changes

None.

## Migration guidance

Contributors and agents: dispatch `conformance.yml` on your branch before asking for a merge. Branch
protection on `main` requires `verdict` (since TESS-00049), so a PR without a green `verdict` on its
head commit cannot merge. A squash merge creates a new commit on `main` that has no `verdict`; before
dispatching `release.yml`, dispatch `conformance.yml` on `main`, because the release gate requires a
green `verdict` on the exact commit it releases.

## Test plan

- actionlint over all workflows.
- This PR's own gate was dispatched by hand on its branch and `verdict` passed on the head commit.

## Rollback

Revert the commit; the `pull_request`, `push` and `schedule` triggers come back.

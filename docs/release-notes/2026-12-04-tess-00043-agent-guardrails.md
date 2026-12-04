# TESS-00043 — Agent guard-rails: shared Claude Code settings deny file-tool edits to conformance vectors; SessionStart prints the last `main` gate result (chore)

Date: 2026-12-04 · Type: `chore`

Remediation task T1.7 from `docs/remediation-plan-2026-12-04.md`. Closes the agent half of design
proposal P01 (merge gate).

## Summary

Adds two Claude Code guard-rails, committed so every session in this repository gets them:

- **`.claude/settings.json`** with one `permissions.deny` rule, `Edit(/*/conformance/vectors/**)`. A
  leading `/` anchors at the session's primary working directory, so the rule covers
  `ostrakon-id/`, `ostrakon-hash/` and `ostrakon-seal/conformance/vectors/`. Claude Code checks every
  built-in file-writing tool (Edit, Write, NotebookEdit) against `Edit(...)` rules, so this one rule
  covers Edit and Write. Vector records are appended by running the generator scripts, not by
  hand-editing a vector file.
- **A SessionStart hook** (`startup` and `resume`) that runs `.claude/hooks/last-main-run.sh`. The script
  prints one line with the result of the latest completed `conformance.yml` run on `main` (conclusion,
  short SHA, time, URL), plus a newer in-progress run when there is one. Claude Code adds that line to
  the session context. If `gh` is missing, unauthenticated or offline, the script prints
  `unknown (...)` and exits 0. `gh` runs under a 15-second `timeout`, the hook entry has a 20-second
  timeout, and the command ends in `|| true`, so the hook cannot fail or stall a session.

These are **guard-rails, not controls.** The deny rule binds only Claude's file tools. A shell command,
a script, another editor or a person can still write vector files, and a user can override the rule in
`.claude/settings.local.json`. The hook only informs. The controls remain
`tools/scripts/check-vector-freeze.sh` and the `conformance` workflow gate. `CLAUDE.md` (Polyglot
discipline, item 4) and the `ostrakon-conformance` skill now say so.

`.gitignore` now also ignores `.claude/settings.local.json`, and its comment lists the tracked
`.claude/` paths.

## Wire/API changes

None. No library, vector, generator or harness change.

## Migration guidance

None for consumers. Contributors using Claude Code get the rule and the hook the next time a session
starts in this repository. To append vectors, run the project's generator through the shell
(`ostrakon-id/conformance/scripts/generate.py`, `ostrakon-hash/conformance/scripts/generate_ostrakon_hash.py`,
`ostrakon-seal/conformance/scripts/generate.py`). To opt out locally, override
the rule in `.claude/settings.local.json`; the freeze check still runs in CI.

## Test plan

- `.claude/settings.json` validates against the SchemaStore `claude-code-settings.json` schema
  (draft-07, `jsonschema`); a copy with an unknown `permissions` key is rejected, which confirms the
  schema is strict.
- `bash -n` and `shellcheck` on `.claude/hooks/last-main-run.sh`: clean.
- Hook run with `gh` authenticated: prints the last completed run and the in-progress one, exit 0.
- Hook run with `gh` absent from `PATH`, with an invalid `GH_TOKEN`, and from a directory that is not a
  GitHub checkout: each prints `unknown (...)` and exits 0.
- `tools/scripts/check-vector-freeze.sh origin/main`: passes (no vector touched).

## Rollback

Revert the commit, or delete `.claude/settings.json` and `.claude/hooks/last-main-run.sh`.

# 2026-12-04 — TESS-00041 — Vector-freeze check: path-independent record sets, dict-shaped files, exceptions file, OstrakonMark explicitly unfrozen

Remediation task T1.4 from `docs/remediation-plan-2026-12-04.md`. Closes audit finding
`harness-seal-scripts-5` and the freeze-guard half of `mark-impl-12` (`context.json` was invisible to the
guard). Scope: `tools/scripts/check-vector-freeze.sh`, its new Python implementation and self-test, a new
`tools/conformance/freeze-exceptions.toml`, and documentation. No library, vector or wire change.

## Summary

The old check had four gaps:

- **Vacuous once committed.** It compared the working tree with `HEAD` by default. After the change was
  committed, `HEAD` already contained it.
- **Path-bound.** It compared each file only with the file at the same path, plus a hard-coded
  rename map. A record moved into another file, or a file moved into a subdirectory, was not followed.
- **Blind to dict-shaped files.** A top-level object without a `records`/`vectors` list produced no
  records, so `ostrakon-mark/conformance/vectors/context.json` could be edited freely.
- **No deletion policy.** It had no way to record an approved withdrawal, and the advice it printed
  ("bump the schema/version field") had no backing mechanism.

What changed:

- **Record-set check.** Every vector file under `<project>/conformance/vectors/**` is read at the base
  ref and at the target. Records are keyed by project, file stem and record `name` (`name~2` for a
  repeated name, `#<index>` for an unnamed record). Top-level object members are keyed `$.<member>`.
  Each file also has a `<shape>` pseudo-record. Every base record must exist at the target with identical
  canonical bytes, wherever the file moved inside its project's vectors tree.
- **Canonical comparison.** Object members are sorted and whitespace is ignored. Numbers keep their exact
  source text (`1` is not `1.0`). Duplicate object keys fail.
- **Fails on:** edited records, removed records or files, reshaped files (list to `{"records": [...]}`),
  records moved into another file, files moved into another project, two files with one stem in a project,
  and unparseable JSON. Appending records, adding files, adding members to an object file, reformatting and
  moving a file within its project's vectors tree all pass.
- **`tools/conformance/freeze-exceptions.toml`** is the only way to relax the freeze. Every entry needs a
  decision record: an existing repo path or an http(s) URL. It has three tables:
  - `[[exception]]` allows a listed record to be absent, or a whole file with `record = "*"`. Edits are
    never exempt; an erratum is a withdrawal plus a new record under a new name.
  - `[[project_move]]` replaces the hard-coded TESS-00039 `tessera-*` to `ostrakon-*` map, so history from
    before the rename still compares.
  - `[[unfrozen]]` marks OstrakonMark as **pre-1.0, unfrozen until T4.7**. Its differences are printed as
    `unfrozen-change` lines and never fail.
- **Base selection.** The default base is `merge-base(HEAD, origin/main)` (falling back to `main`). Other
  options: a positional ref used as given, `--merge-base REF`, and `--last-tag` for a release check.
  `--target REV` checks a commit instead of the working tree. Exit status: 0 OK, 1 violation, 2 usage or
  configuration error.
- **Self-test.** `tools/scripts/tests/test-check-vector-freeze.sh` builds a throwaway repository whose
  history copies the real rename and runs 37 cases.

The check is not wired into any workflow here. TESS-00040 (T1.3, `verdict`) does that in parallel; it
should call `check-vector-freeze.sh --merge-base origin/main` in `verdict` and
`check-vector-freeze.sh --last-tag` in `release.yml`.

## Wire/API changes

None. No vector record, library or runner changed. Tooling interface changes:

- The default base changed from `HEAD` to the merge base with `origin/main`. Passing a ref positionally
  works as before (`check-vector-freeze.sh origin/main`).
- New options: `--merge-base`, `--last-tag`, `--target`, `--root`, `--exceptions`.
- New required input: `tools/conformance/freeze-exceptions.toml`. If it is missing, the check exits 2.
- The check needs Python 3.11+ (`tomllib`).

## Migration guidance

- Contributors: run `bash tools/scripts/check-vector-freeze.sh` after any generator `--write`, as before.
  It now also catches changes that are already committed.
- To withdraw a wrong record, add an `[[exception]]` with a decision record and append a corrected record
  under a new name. Do not edit a record in place.
- Seal v2 draft vectors belong in `ostrakon-seal/conformance/vectors-v2-draft/`, outside the
  `conformance/vectors/` tree, until V2.12. A new file inside `vectors/` must not reuse a stem that its
  project already uses.
- T4.7 freezes the OstrakonMark vectors by deleting the `[[unfrozen]]` entry.

## Test plan

- `bash tools/scripts/tests/test-check-vector-freeze.sh`: 37 passed, 0 failed.
- `bash tools/scripts/check-vector-freeze.sh`, `… origin/main` and `… 298f8dd` (the pre-rename baseline):
  all OK.
- The working tree was checked against every earlier commit that touched a vector directory (`6475417`,
  `cb8213f`, `b283497`, `c55fb19`, `244c590`, `7949175`, `f5488a1`, `8744eda`, `c97338d`): all OK, so
  no shipped record has changed since it first shipped.
- `--last-tag` exits 2 on this repository because no tag exists yet.
- `shellcheck` is clean on both shell scripts. `bash tools/scripts/check-md-links.sh` passes.

## Rollback

Revert the PR. The previous script compared paths only and needed no configuration file. Nothing else
depends on `freeze-exceptions.toml` until TESS-00040 wires the check into `verdict`.

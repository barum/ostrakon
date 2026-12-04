# 2026-12-04 — TESS-00035 — Conformance harness: pinned totals, SKIP allow-list, unknown-op failure, no build masking, private scratch dir

Remediation tasks T1.1 and T1.2 from `docs/remediation-plan-2026-12-04.md`. Closes audit findings
`harness-core-2`, `harness-core-10`, `harness-core-3`, `harness-seal-scripts-10` and `harness-core-13`.
Scope: `tools/conformance/run.sh`, two new harness helpers, `conformance.yml`, and documentation that stated
pass totals. No library, vector or wire change.

## Summary

Before this change the harness could be green while testing nothing. It reconciled each runner's
PASS+FAIL+SKIP lines against the file's record count, but it did not check how many records were actually
executed. So emptying a vector file, renaming records to `doc`, or a seal runner SKIPping an op it did not
know all left the run green. The build step had two more gaps: a failed first `go build` was hidden because
the second one succeeded, and a Rust build that went to a `CARGO_TARGET_DIR` elsewhere left the harness
running a stale binary from `$ROOT/target`. Fixed `/tmp/tessera_build_<lang>.log` and
`/tmp/tessera_result_<lang>` paths let concurrent runs, or another user's run, corrupt the summary or block
the build.

What changed:

- **Pinned totals and allow-list.** New `tools/conformance/expected.json` maps each language and
  repo-relative vector file to `{pass, skip, skip_ids}`. It was generated from today's full eight-language
  run and matches the totals that run reported. After the record-count reconciliation, `run.sh` passes each
  (language, file) result to the new `tools/conformance/expected.py verify`. The run fails when a PASS or
  SKIP count differs from the pin, when a SKIPped record name is not on that file's allow-list, when a run
  includes a file that has no pin, or when a pinned file does not run. FAIL is implicitly pinned at zero. Only
  the languages selected for the run are checked.
- **Unknown op fails the run.** When a runner SKIPs a record with `unsupported op`, `unknown op` or
  `no op field` (which the C, Go and Rust seal runners do), the harness reports `UNKNOWN OP` and fails. This
  happens independently of the allow-list.
- **Pins may only grow.** The new `tools/scripts/check-expected-growth.sh <base-ref>` fails when a language
  or a file pin disappears, or when a PASS count (or PASS+SKIP) drops relative to the base ref.
  `conformance.yml` runs it on every pull request.
- **Re-pinning** after vectors are appended:
  `TESSERA_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh`. It refuses to run if anything
  FAILed.
- **No build masking.** Every build step is chained with `&&` in one subshell, so the first failing step
  fails the language and the harness exits 2. The Rust release binaries and the CPython `tessera_id_ext*.so`
  are deleted before building. The Rust target directory now comes from `cargo metadata`, so
  `CARGO_TARGET_DIR` and `.cargo/config` are honoured. The CPython build output is now logged instead of
  being sent to `/dev/null`.
- **Private scratch directory.** Each run creates its own `mktemp -d` under `$TMPDIR` (default `/tmp`) for
  build logs, per-language results, the record-count table, and the C, C++, Go and Rust runner binaries,
  which are copied in after building. The directory is removed on exit. The Go runners no longer write to
  `tools/conformance/go/conformance_runner` or `target-go/`.
- **No hand-typed totals in prose.** PASS/SKIP totals were removed from `CLAUDE.md`, `README.md`,
  `tessera-seal/CLAUDE.md`, `tessera-seal/README.md`, `tools/conformance/README.md`, the
  `tessera-conformance` skill, `docs/decisions/2026-06-13-hub-and-mirrors.md`, and the LaTeX of the
  umbrella (`sec06`, `sec09`), TesseraHash (`sec11`) and TesseraSeal (`sec12`, `sec14`) whitepapers. Each
  now points to the harness output and `expected.json`. PDF rebuild pending: there is no TeX toolchain on
  the authoring machine, and the tracked PDFs are unchanged.

## Wire/API changes

None. Vector files, libraries and runner stdout grammar are unchanged. The harness changes in these ways:

- New file `tools/conformance/expected.json`, now a required input of `run.sh`.
- New `EXPECTED MISMATCH …` and `UNKNOWN OP …` failure lines. A mismatch exits 1.
- New environment variable `TESSERA_CONFORMANCE_UPDATE_EXPECTED=1`.
- Fixed `/tmp/tessera_build_*.log` and `/tmp/tessera_result_*` files are gone. A failed build prints its log
  on stderr and exits 2, as before.

## Migration guidance

- **Adding vector records or files:** after `run.sh` is green, run
  `TESSERA_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh`. Check that only the touched files'
  pins moved, and only upward, then commit `expected.json` together with the vectors.
- **Making a SKIP legitimate**, for example a language that cannot run an op: SKIP it with a specific reason,
  never "unsupported op", then re-pin. The new name appears in `skip_ids` and is reviewed in the diff.
- **Flipping a language to hybrid-supported:** re-pin. The diff should add only the three `hybrid_*.json`
  entries for that language.
- **Scripts that read `/tmp/tessera_result_<lang>` or `target-go/`:** read the `run.sh` summary instead.

## Test plan

- `bash -n tools/conformance/run.sh`.
- Full eight-language run with `TESSERA_CONFORMANCE_UPDATE_EXPECTED=1` (this generated `expected.json`),
  followed by a verify run. The summary was python/c/go/rust 298/0/6, cpp/typescript/java 229/0/6, cpython
  224/0/11, and `ALL LANGUAGES GREEN`.
- Planted faults, each of which turned the run red:
  - `decode.json` emptied: `PASS 0 != pinned 10`, exit 1.
  - A `decode.json` record renamed to `doc`: PASS/SKIP mismatch plus `not on allow-list: ['doc']`, exit 1.
  - A seal `peek_header.json` record given op `bogus_op` (Go seal runner): `UNKNOWN OP` plus pin mismatch,
    exit 1.
  - A syntax error appended to `tools/conformance/go/main.go` (the first of the two Go builds, which used to
    be masked): `build go ... FAILED`, exit 2.
- Two concurrent runs (`python` and `go`) were both green with correct summaries, and no scratch directory
  was left behind.
- `expected.py grow` with a lowered PASS pin and a dropped language failed on both. Against itself, it
  passed.
- `tools/scripts/check-vector-freeze.sh origin/main` passed.

## Rollback

Revert the squash commit. The harness goes back to record-count reconciliation only, with fixed `/tmp`
paths. No vector, library or wire state depends on this change.

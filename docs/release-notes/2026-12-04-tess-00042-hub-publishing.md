# TESS-00042 — Publish from the hub: delete the mirror workflow and generator; docs point at barum/ostrakon (chore)

Date: 2026-12-04 · Type: `chore` · Remediation tasks: T1.6, T10.1 · Owner decision: D3 (publish from the hub)

## Summary

Owner decision D3 is to publish every artifact from the hub repository
[`barum/ostrakon`](https://github.com/barum/ostrakon) and retire the nine generated mirrors. This
change carries out the hub side of that decision:

- Deletes `.github/workflows/mirror.yml`. Its "conformance gate" step was two `echo` lines that ran
  nothing, while the README and the decision record said it enforced the harness before release tags
  propagated (`harness-seal-scripts-3`, T1.6).
- Deletes `tools/mirror/` (`sync-mirrors.sh` and its README). The generator copied vendored
  CPython/Java sources from the working tree instead of the recorded ref, deleted its target
  (including `.git`) before validating arguments, and emitted mirrors without lockfiles or provenance
  (`harness-seal-scripts-4`, `harness-seal-scripts-9`, `ci-release-supply-8`, T10.1).
- Amends `docs/decisions/2026-06-13-hub-and-mirrors.md` with the D3 decision, the path-prefixed tag
  shape (`<project>/<lang>/vX.Y.Z`, `vectors/kit-N`), and the list of satellites to archive; corrects
  its false statement about `mirror.yml`.
- Rewrites `docs/decisions/2026-06-13-go-live-checklist.md` as a single-repository runbook.
- Points `docs/decisions/2026-06-10-distribution-posture.md` (publisher prerequisite, Go import path),
  `docs/export-control.md` (public satellite URLs), `docs/decisions/2026-12-04-repository-security-settings.md`
  and TP-141 in `docs/strategic-backlog.md` at the hub.

The satellite repositories themselves are not touched here; the lead archives them after merge:
`barum/tessera-vectors`, `barum/tessera-rust`, `barum/tessera-python`, `barum/tessera-typescript`,
`barum/tessera-go`, `barum/tessera-c`, `barum/tessera-cpp`, `barum/tessera-java`,
`barum/tessera-cpython`.

## Wire/API changes

None. No wire format, vector, package manifest or source file changes. Package metadata (Rust
`repository`, npm `repository`, Maven `<url>`, Go module paths) already names the hub.

## Migration guidance

- Anyone consuming a `barum/tessera-<lang>` mirror or `barum/tessera-vectors`: switch to the hub,
  `https://github.com/barum/ostrakon`. Go users import `github.com/barum/ostrakon/<project>/go`; the
  mirror path `github.com/barum/tessera-go/<project>` is retired. The conformance vectors live under
  `<project>/conformance/vectors/` in the hub and will be released as `vectors/kit-N`.
- Maintainers: there is no mirror sync step any more. Release from the hub (T10.2/T10.7).

## Test plan

- `bash tools/scripts/check-md-links.sh` over the changed Markdown.
- `bash tools/scripts/check-vector-freeze.sh origin/main` (no vector touched).
- `git grep` for `tools/mirror`, `mirror.yml` and `sync-mirrors` outside historical release notes and
  the remediation plan returns only the decision record's history.
- No unit suite or conformance runner is affected (no code changed).

## Rollback

Revert the commit. That restores the workflow and the generator, but not the satellites' state: if
they were archived, unarchive them (`gh repo unarchive`) before running the generator again.

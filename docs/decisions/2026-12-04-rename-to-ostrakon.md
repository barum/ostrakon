# Decision record: rename the project family from Tessera to Ostrakon

- **Date:** 2026-12-04
- **Ticket:** TESS-00039 (remediation plan task T10.0)
- **Status:** IMPLEMENTED in the repository. Still outstanding: the GitHub repository rename (the lead,
  after merge; GitHub redirects the old URL), a trademark search for "Ostrakon" in software and
  security classes, and a same-day check of the crates.io, PyPI and npm names before any publication.
  (2026-12-05: a preliminary knockout search is recorded in
  [2026-12-05-ostrakon-trademark-knockout.md](2026-12-05-ostrakon-trademark-knockout.md); a full
  clearance search by a trademark attorney is still outstanding.)
- **Owner decision:** D2 in [the remediation plan](../remediation-plan-2026-12-04.md) ("rename to
  Ostrakon"), recorded in [TESS-00037](../release-notes/2026-12-04-tess-00037-owner-decisions.md).
- **Why:** the old name collides with `transparency-dev/tessera`, the Go library behind C2SP
  tile-based transparency logs and Rekor v2 (see the
  [name-clearance record](2026-06-10-name-clearance.md), §6).

## Name map

Case-preserving, applied to file contents and to every path component:

| Old | New |
|-----|-----|
| TesseraID / TesseraHash / TesseraSeal / TesseraMark | OstrakonID / OstrakonHash / OstrakonSeal / OstrakonMark |
| `tessera-id/`, `tessera-hash/`, `tessera-seal/`, `tessera-mark/` | `ostrakon-id/`, `ostrakon-hash/`, `ostrakon-seal/`, `ostrakon-mark/` |
| `tessera_id`, `tessera_seal`, ... (Python modules, C symbols, Rust crates) | `ostrakon_id`, `ostrakon_seal`, ... |
| `TESSERA_ID_E_*`, `TESSERA_SEAL_*`, `TESSERA_CONFORMANCE_SKIP` | `OSTRAKON_ID_E_*`, `OSTRAKON_SEAL_*`, `OSTRAKON_CONFORMANCE_SKIP` |
| `com.tessera.*` (Java) | `com.ostrakon.*` |
| `github.com/barum/tessera/<project>/go` | `github.com/barum/ostrakon/<project>/go` |
| PyPI / npm / crates / Maven `tessera-*` | `ostrakon-*` |
| `Tessera_Whitepaper.pdf`, `TesseraID_Whitepaper.pdf`, ... | `Ostrakon_Whitepaper.pdf`, `OstrakonID_Whitepaper.pdf`, ... |
| `.claude/skills/tessera-*` | `.claude/skills/ostrakon-*` |

Ticket prefixes (TID, THASH, TSEAL, TESS, TMARK) do not change.

## What keeps the old name, and why

`git grep -i tessera` after the rename matches only these categories:

1. **Frozen wire labels** — bytes that feed a hash, KDF or MAC. Changing them changes wire output.
   - `"TesseraMark v1"` (KMAC256 customization; `" asset key"` and `" subkey"` are appended) and
     `"TesseraMark v1 asset tag"` (SHAKE256 input) in the OstrakonMark Python, Rust and TypeScript
     ports and in `ostrakon-mark/SPEC.md`.
   - `"TESSERA-SEAL TSEAL-00048 mlkem cross-check m"` in `tools/scripts/cross-check-mlkem-vectors.py`.
   - `"tessera-hash cross-language interop payload"` in the OstrakonHash Python and Go interop examples.

   Every code line carrying one has the comment `frozen wire label (pre-rename name kept on purpose)`.
   The OstrakonSeal labels (`"pqcrypt v1 header"`, `"pqcrypt v1 aead k"`, `"pqcrypt v1 aead n"`,
   `"pqcrypt v1 commit"`, `"pqcrypt v1 timing pad"`, `"pqcrypt v1 hybrid combiner"`) predate both
   renames and are unchanged. Every other constant passed to SHAKE, cSHAKE, KMAC, HKDF, HMAC, AES and
   FF1 in every port was read; none contains the old name.
2. **Conformance vectors** — the contents of every file under `*/conformance/vectors/` are
   byte-identical and the file names are unchanged (`tessera_hash_decode.json` keeps its name). Only
   the parent project directory moved; `git diff -M100% --name-status` shows every vector file as
   `R100`. Consequences kept in code: the `tessera_hash_*` op names that runners dispatch on, the
   vector file names in generators, runners, docs and `tools/conformance/expected.json`, and five
   generator `doc` strings that are emitted into vector records (marked
   `frozen vector content (pre-rename name kept on purpose)`). All four generators reproduce every
   shipped record byte for byte after the rename.
3. **Freeze tooling** — `tools/scripts/check-vector-freeze.sh` and `tools/conformance/expected.py
   grow` carry the old-to-new project-directory map so they compare moved files against their
   pre-move paths at the base ref. This is the recorded **freeze exception: paths moved, contents
   identical**. The freeze check was strengthened at the same time: a vector file shipped at the ref
   that no longer exists at its (mapped) path is now a violation.
4. **History** — release notes, CHANGELOG indexes, decision records (including this one), the two
   remediation plans and `ostrakon-seal/docs/security-audit-v1.2.md` keep their prose and file names
   as written. Only their relative markdown links were re-pointed at the moved files.
5. **External names** — `transparency-dev/tessera`.
6. **Rename narrative** — `NOTICE`, the root `README.md` and `CLAUDE.md`, the xwing-divergence note,
   and the rename script itself.

Binary artifacts (the four whitepaper PDFs and the root copy, the logo PNGs, the OstrakonID DOCX) were
moved only. Their contents still show the old name until the LaTeX is rebuilt and the PNGs re-rendered.

## No deprecated aliases

The plan text asked for the old C symbol prefixes as deprecated aliases for one release. They were
not added: there is no tagged release and no registry publication, so nothing outside this repository
depends on the old symbols or package names.

## Re-running

`python3 tools/scripts/rename-to-ostrakon.py --dry-run` on the renamed tree reports 0 edits and 0
moves. Lines containing `pre-rename name kept on purpose` are never rewritten.

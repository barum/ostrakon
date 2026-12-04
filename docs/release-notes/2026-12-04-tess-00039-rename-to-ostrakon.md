# TESS-00039 — Rename the project family from Tessera to Ostrakon (refactor)

Date: 2026-12-04 · Type: `refactor` · Plan task: T10.0 · Owner decision: D2

## Summary

The monorepo and its four formats are renamed: TesseraID → OstrakonID, TesseraHash → OstrakonHash,
TesseraSeal → OstrakonSeal, TesseraMark → OstrakonMark, and `tessera` → `ostrakon` everywhere else
(directories, files, Python modules and packages, C/C++ symbols and macros, Rust crates, Go module
paths, npm packages, Java packages and Maven coordinates, CPython extension modules, environment
variables, workflows, skills, docs and LaTeX sources). The change is mechanical and was produced by
the committed, idempotent script `tools/scripts/rename-to-ostrakon.py`. The full record — name map,
what keeps the old name and why — is
[docs/decisions/2026-12-04-rename-to-ostrakon.md](../decisions/2026-12-04-rename-to-ostrakon.md).

## Wire/API changes

- **Wire: none.** No byte on the wire changes. Frozen labels that feed a hash or KDF keep their bytes
  (`"TesseraMark v1"`, `"TesseraMark v1 asset tag"`, the ML-KEM cross-check domain string, the
  OstrakonHash interop payload; the OstrakonSeal `"pqcrypt v1 ..."` labels never contained the name).
- **Conformance vectors: freeze exception "paths moved, contents identical".** Every file under
  `*/conformance/vectors/` moved with its project directory; contents and file names are unchanged
  (`R100` for all 31 files). `check-vector-freeze.sh` and `expected.py grow` map the old project
  directories to the new ones; the freeze check now also fails if a shipped vector file disappears.
- **API: every public name changes.** Examples: `import tessera_id` → `import ostrakon_id`;
  `tessera_seal_encrypt()` → `ostrakon_seal_encrypt()`; `TESSERA_ID_E_HLC_DRIFT` →
  `OSTRAKON_ID_E_HLC_DRIFT`; `com.tessera.seal.TesseraSeal` → `com.ostrakon.seal.OstrakonSeal`;
  `github.com/barum/tessera/tessera-id/go` → `github.com/barum/ostrakon/ostrakon-id/go`; crate
  `tessera-seal` → `ostrakon-seal`; CLI `tessera-seal` → `ostrakon-seal`; plugin binary
  `tessera-seal-plugin-file` → `ostrakon-seal-plugin-file`; env vars `TESSERA_SEAL_PASSPHRASE`,
  `TESSERA_CONFORMANCE_SKIP`, ... → `OSTRAKON_*`. No deprecated aliases: there is no tagged release
  and no registry publication.

## Migration guidance

- Local checkouts: after pulling, delete build outputs under the old directory names (`target/`,
  `node_modules/`, `build/`, `*.so`) and re-run your build; rename any `TESSERA_*` environment
  variables in shell profiles and CI to `OSTRAKON_*`.
- Go consumers: update import paths to `github.com/barum/ostrakon/<project>/go`.
- The GitHub repository is renamed after merge; GitHub redirects the old URL, but update remotes with
  `git remote set-url origin <new url>`.
- Satellite mirror repositories still carry the old names; they are archived by T10.1 (D3 = publish
  from the hub).
- Whitepaper PDFs, logo PNGs and the OstrakonID DOCX were moved only; their contents still show the
  old name. **PDF rebuild pending** (no TeX toolchain on the machine that made the change); PNG
  re-render pending (`rsvg-convert`).

## Test plan

- `bash tools/conformance/run.sh` (all 8 languages): ALL LANGUAGES GREEN, pinned totals match
  `expected.json` — python/c/go/rust 311, cpp/typescript/java 242, cpython 237 (unchanged).
- Every vector generator reproduces every shipped record byte for byte after the rename (OstrakonID and
  OstrakonHash `--write` produce no diff; OstrakonSeal `--check`: 69/69 records; OstrakonMark
  `gen_vectors.py` produces no diff).
- Unit suites: Python (id, hash, seal, seal plugin, mark), both CPython extensions, `cargo test
  --workspace`, `cargo build` of the three fuzz crates, `go vet` + `go test` in every `go.work`
  module, `npm test` in each TypeScript package, `make test` in all seven C/C++ dirs (incl.
  `common/c`), Java `make test` in all three projects, `run-examples.sh` (9/9).
- `check-vector-freeze.sh origin/main`, `check-expected-growth.sh origin/main`,
  `check-lockfile-registry.sh`, `check-doc-vectors.sh`, actionlint — all green.
- `check-md-links.sh`: 0 broken links (the 3 pre-existing broken whitepaper links were re-pointed).
- `rename-to-ostrakon.py --dry-run` on the result: 0 edits, 0 moves.

## Rollback

Revert the commits. Nothing outside the repository depends on the new names yet.

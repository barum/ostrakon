# Claim inventory (TESS-00091)

The owner wants to republish the "why", comparison, migration, monorepo and scale chapters that
TESS-00045 (commit `68c67f8`) removed from the whitepapers. The repository rule in
[CLAUDE.md](../../CLAUDE.md) is:

> Do not add comparison, positioning or scale-narrative chapters back to a whitepaper without a
> script or vector that checks their claims.

[claims.json](claims.json) is the list of claims those chapters make, so that each one can be
checked by a program (Rust, Go, Python, Java), by an exact recomputation, or against a primary
source, or else rewritten or dropped. A chapter may come back only with claims that pass a check.

## Scope

- Every chapter `68c67f8` deleted: the umbrella paper (`latex/sec01`–`sec09`); OstrakonID
  `sec01b_why`, `sec09_part8_compare`, `sec11_part10_migration`, `sec12_part11_ai`; OstrakonHash
  `sec01b_why`, `sec09_comparison`, `sec10_monorepo`; OstrakonSeal `sec01b_why`,
  `sec13_comparison`. Also the lines `68c67f8` removed or changed in the papers it kept.
- The quantitative and comparative claims of the current TL;DR sections
  (`ostrakon-*/latex/sec01*_tldr*.tex`).
- The quantitative claims of the current OstrakonMark whitepaper (`ostrakon-mark/latex/`), which is
  experimental.
- Left out: descriptions of CI, workflows and the development process, which CLAUDE.md governs.

## Schema

`{"claims": [ ... ]}`. Each claim has these fields:

| Field | Meaning |
|-------|---------|
| `id` | `C-ID-NNN`, `C-HASH-NNN`, `C-SEAL-NNN`, `C-MARK-NNN`, `C-UMB-NNN` |
| `project` | `id`, `hash`, `seal`, `mark` or `umbrella` |
| `source` | Always an array. `<path>@68c67f8^:<line>` for removed text, `<path>@main:<line>` for current text. A claim that is repeated in several places has several sources. |
| `quote` | The sentence or sentences, with the LaTeX removed and macros expanded. `...` marks text left out. |
| `kind` | `quantitative`, `comparative`, `security-property`, `interop`, `standard-fact` or `opinion` |
| `errata` | `E<row>/<finding>` for a row of [ERRATA.md](../../ERRATA.md) (for example `E8/seed_id-3`), else `null`. If the quoted text is already the corrected form, the plan says so. |
| `testable_by` | `code` (a program measures or checks it), `math` (recompute a formula exactly), `citation` (check it against the primary source of an external standard or product), `none` (opinion; see `rewrite`) |
| `languages` | The tester languages for a `code` claim, chosen from the ports in the [support table](../../SECURITY.md#support-table). OstrakonMark has no Java port. Suite `0x06` and the decapsulator are not in Java. For `math` claims, `["python", "go"]` (two independent exact recomputations), or the three OstrakonMark ports when they implement the formula. Empty for `citation` and `none`. |
| `test_plan` | What to compute or measure, the inputs, and the pass criterion. Performance is a CPU-time ratio or a CPU-time bound with a tolerance, never an absolute wall-clock figure. |
| `expected` | The result the claim states |
| `rewrite` | A narrower wording that a test can support (for `none`, `citation` and over-broad claims), else `null` |

Validate with `python3 -c "import json; json.load(open('tools/claims/claims.json'))"`.

## Running the checks

Each language checks the claims it is listed for and writes `results/<lang>.json`; `--check`
re-runs and fails if any verdict differs from the committed file (performance numbers may move,
verdicts may not, except that a missed performance bound on an overloaded host is reported, not
failed). Measure on a quiet machine before trusting a performance verdict.

| Leg | Regenerate | Check |
|-----|------------|-------|
| Rust | `cargo run --release --manifest-path tools/claims/rust/Cargo.toml -- --out tools/claims/results/rust.json` | `... -- --check` |
| Go | `go run ./tools/claims/go -out tools/claims/results/go.json` | `go run ./tools/claims/go -check` |
| Python | `python3 tools/claims/python/claims.py --out tools/claims/results/python.json` (venv from `tools/check/python/requirements-ci-lock.txt`) | `... --check` (`--quick` for a short run) |
| Java | `bash tools/claims/java/run.sh --out tools/claims/results/java.json` | `bash tools/claims/java/run.sh --check` |
| Sources | `results/citations.json`, checked by hand against primary sources (dated in the file) | — |

`python3 tools/claims/summarize.py` combines them into [results/summary.json](results/summary.json)
and [REPORT.md](REPORT.md): one verdict per claim (any language refuted → refuted; else any partial →
partial; else confirmed) and whether it may return to a paper as worded, only rewritten, or not at
all. `summarize.py --check` is `validator:claims` in `tools/check/all.sh`: it fails when a listed
claim has no result or the report is stale. The language legs are not in `verdict` (they take minutes
and measure performance); run them when a claim or a port changes.

`bash tools/claims/reproduce-mark-v0.sh` re-runs the OstrakonMark v0 flaw harness at `a3352dd`, the
last commit with the Python v0 reference, for the v0 figures no current port can measure.

## Rule for returning a chapter

A sentence may go back into a whitepaper only if its claim is `confirmed` in REPORT.md, or in the
rewritten form REPORT.md records for a `partial`, `refuted` or `stale` claim, and the sentence cites
this directory or the primary source. `opinion`, `unverifiable` and `untestable` claims stay out. [review.json](review.json) caps at `partial` the claims whose tests cover only part of the
quoted sentence and records their rewrites; a `partial` or `refuted` claim without a rewrite stays
out until one is written and checked.

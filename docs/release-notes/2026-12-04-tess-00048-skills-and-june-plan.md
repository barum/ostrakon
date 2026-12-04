# TESS-00048 — Skills match the code; June remediation plan reconciled and superseded (docs)

Date: 2026-12-04 · Type: `docs` · Branch: `docs/tess-00048-skills-and-june-plan` ·
Remediation plan tasks: T3.13, T3.14 · Closes findings: `docs-governance-7`, `docs-governance-4`

## Summary

**Skills (T3.13).** `CLAUDE.md` says a project skill wins over general guidance, but the five skills under
`.claude/skills/` contradicted the code in several places. Corrected:

- **Crockford guard.** `ostrakon-security` and `ostrakon-id-impl` said the *top* 2 bits of the decoded
  value must be zero. The code and security invariant 4 check the **low 2 bits of the final character**
  (OstrakonID) and the **low 1 bit of the final character** (OstrakonHash). An agent following the skill
  could have "fixed" a decoder to test the first character's high bits, which carry timestamp data. The
  same wrong wording is fixed in `SECURITY.md` and `ostrakon-id/CLAUDE.md`; the skill's `rg` pattern for
  finding the guard now matches the real code in every OstrakonID and OstrakonHash port (`PADDING_BITS`,
  "padding bits", and "overflow bits", which is how the Rust OstrakonID guard is worded).
- **Hybrid suite `0x06` per port.** `ostrakon-seal-impl` and `ostrakon-security` said only Python, Rust
  and Go have hybrid and listed C, C++, TypeScript and CPython as remaining. They now say: harness
  contract Python/Rust/Go/C; library-level C++/TypeScript/CPython (in-suite KAT tests, no seal runner);
  Java is the only port that must still reject `0x06`. X25519 pins for C and TypeScript added.
- **Commands and paths.** `tools/conformance/python/run.py` → `python_runner.py`; Rust OstrakonID bench is
  `cargo run --release --bin bench` (`cargo bench` runs nothing); OstrakonHash bench commands that have no
  target (`make bench`, `cargo bench`, `npm run bench`, Go `-bench`) removed — only the Python bench exists;
  OstrakonHash whitepaper is no longer called a scaffold; the OstrakonHash CPython bindings are located in
  the OstrakonID extension; generator scripts, `generate.py --check`, the seal C++/TS/Java/CPython test
  commands and the per-project whitepaper PDF paths added; the conformance FAIL output format and the
  vector schema now match the runners; "regenerate when Python disagrees with a vector" replaced with the
  append-only rule.
- **Ticket prefixes.** `OSTRAKON_ID-00001`/`-00013` → historical `PQID-00001`/`PQID-00013`;
  `sec(OSTRAKON_HASH-…)` → `sec(THASH-…)`; the conformance skill lists all five prefixes including `TMARK`
  and points at the commit-msg hook.
- **OstrakonMark.** The skills now record that `0x05` is OstrakonMark, that every other decoder rejects it,
  that its vectors are outside the harness (T4.8), and — in `ostrakon-security` — that it is the first keyed
  variant, so its tag comparisons are secret-correlated (finding `docs-governance-11`, carried by T4.1/T4.5).
  The dedicated OstrakonMark skill is TMARK-00003, not this change.
- `[[variant-bytes]]` and `[[authority-order]]` wiki links replaced with real links; `updated:` bumped and
  `version:` raised on all five skills.

**June plan (T3.14).** `docs/remediation-plan-2026-06-10.md` marked 116 items DONE. Each DONE item was
checked against its own acceptance criteria and the 2026-12-04 audit register:

- **19 items REOPENED** with the finding that shows the criteria unmet and the 2026-12-04 task that carries
  them: TP-008, TP-013, TP-019, TP-023, TP-027, TP-031, TP-043, TP-047, TP-058, TP-074, TP-076, TP-077,
  TP-086, TP-089, TP-097, TP-104, TP-116 (was BLOCKED-EXTERNAL with a false "README notice done"), TP-133,
  TP-150.
- **7 items REOPENED and RE-CLOSED**: unmet at audit time, fixed since — TP-016 (TESS-00031), TP-020 and
  TP-021 (TESS-00035), TP-036 (TID-00023), TP-050 (TSEAL-00054, runtime half in T6.1), TP-064 and TP-083
  (this change).
- Status corrections: TP-121 LANDED (TSEAL-00030); TP-123 and TP-124 PARTIAL (library-level hybrid,
  no seal runner); TP-122 ticket is TSEAL-00033; TP-115 IP record closed (D1); TP-006 superseded by the
  rename (D2).
- The file is marked **superseded by `docs/remediation-plan-2026-12-04.md`**, with a status table:
  99 of 150 items closed.
- `docs/strategic-backlog.md`: the header no longer claims the June remediation "closed every correctness,
  truthfulness, packaging, and governance item"; the Java/TypeScript ticket numbers (previously swapped) now
  match `CLAUDE.md`; the four hybrid entries record what landed; the file is marked superseded.

## Wire/API changes

None. Documentation and agent skills only. No code, vector, whitepaper source or PDF changed.

## Migration guidance

None for consumers. Agents and contributors should treat `docs/remediation-plan-2026-12-04.md` as the
only live plan.

## Test plan

- `bash tools/scripts/check-md-links.sh` — green (every new relative link resolves).
- `bash tools/scripts/check-vector-freeze.sh origin/main` — green (no vector touched).
- Spot checks that the corrected skill statements match the code: the Python reference raises
  `InvalidEncoding: ... non-zero padding bits` when the last character's low bit is set and accepts a
  valid ID whose first character is replaced with `Z`; `ostrakon-id/rust/Cargo.toml` declares the bench
  as `[[bin]] name = "bench"`; `ostrakon-hash/benchmarks/bench.py --help` runs; `hybrid_supported()` in
  `tools/conformance/run.sh` lists python/rust/go/c; Java's `testSuite0x06HybridRejected` exists.
- The status table in the June plan was recomputed from the file's `Status:` lines (150 items).

## Rollback

Revert the commit. Nothing depends on the edited text.

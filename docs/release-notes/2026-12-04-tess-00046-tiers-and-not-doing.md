# TESS-00046 — One support table, Tier 1 rule, C++ ID/Hash recorded as independent implementations, NOT-DOING list (docs)

Date: 2026-12-04 · Type: `docs` · Remediation plan tasks T5.1, T5.2, T5.3 (owner decisions D4, D12)

## Summary

- **T5.1 — one support table and a tier rule.** `SECURITY.md` now holds the single support table:
  one row per project × language with tier, platforms, minimum toolchain, seal runner, hybrid status and
  last line-by-line review (none recorded for any port). Tier 1 (receives new behaviour): Python, Go,
  Rust and C for OstrakonID and OstrakonHash; Python, Go and Rust for OstrakonSeal; Python, Rust and Go
  for OstrakonMark (Go not yet written). Every other port is conformance-only: it gains no new behaviour
  and must keep passing the frozen vectors it consumes, or is removed by a decision record.
  `CLAUDE.md` "Polyglot discipline" step 3 now ports new behaviour to Tier 1 ports only; the authority
  order limits the C header's ABI authority to OstrakonID and OstrakonHash. The root README's "8
  languages, all byte-identical" promise is replaced by the tier statement and a link to the table.
  `CONTRIBUTING.md`, the project `CLAUDE.md` files, the project and port READMEs, the three
  `*-impl` skills now say the
  same thing and link to the table. The OstrakonSeal README's own status table, which was out of date,
  is replaced by a summary and the link.
- **T5.2 — C++ classification.** `ostrakon-id/cpp` and `ostrakon-hash/cpp` are recorded as independent
  implementations (no OstrakonID/OstrakonHash C source is included; the Hash header links only the
  shared `common/c` Keccak); only `ostrakon-seal/cpp` (and the seal CPython extension) wrap the C library.
  Corrected statements that called the Hash C++ port a wrapper of the C library — including the
  whitepaper claim that it "inherits" the C struct's caller-synchronized contract, which was false: its
  `Generator` locks a `std::mutex`.
- **T5.3 — `docs/NOT-DOING.md`.** Items moved out of `docs/strategic-backlog.md` and the plan's own
  "Not doing" list, each with a reopen condition: ASCII armour, new v1 suites (CNSA, AEGIS, HQC `0x07`),
  UUIDv8 and masked-timestamp variants, TypeID prefix, OstrakonHash streaming, OstrakonSign, the Java
  hybrid port, the OstrakonHash CPython extension, the age plugin, the unified CLI, the PostgreSQL
  extension, multicodec/in-toto bridges, the evidence-manifest application, IETF drafts, and the
  assurance/process items. It also records the **moratorium**: no new variant or suite byte until 20
  merges have passed the required `verdict` check and every audit high is closed; the sole exception is
  the OstrakonSeal v2 variant byte `0x06` (status *draft* until V2.12). The strategic backlog gains a
  status table.

- **Review follow-ups (same PR).** The C-header authority correction now reaches every place that gave
  `ostrakon_seal.h` (or "the C header" generically) authority over other ports: `CONTRIBUTING.md`,
  `ostrakon-seal/c/README.md`, the header comment in `ostrakon_seal.h`, the Go/Rust/Python/TypeScript
  seal READMEs, the seal skill, and
  `ostrakon-seal/latex/sec01_tldr.tex`, `sec05_mlkem_binding.tex`, `sec14_appendices.tex`. TSEAL-00033
  is "not planned" everywhere it was still "open"/"backlog" (`ostrakon-seal/java/README.md`, Java
  comments, `ostrakon-seal/docs/policy-profiles.md`, and seal LaTeX `sec01`, `sec05b`, `sec09`, `sec12`). The support table's
  *Platforms* column says where each port is actually checked: every port runs in the required
  `verdict` gate (unit suites plus the blocking eight-language harness, TESS-00040); ports without a
  seal runner are checked against the OstrakonSeal vectors only by their in-suite KAT tests.
  Every per-language port README now links to the support table; the
  OstrakonHash CPython README no longer calls the standalone extension a pending follow-up, and the
  seal C++/TypeScript READMEs no longer describe hybrid `0x06` as unported.

## Wire/API changes

None. Comments in `ostrakon_seal.h`, `fuzz_decrypt.c` and the Java seal sources changed; no code. No vectors, no allocated byte changes. The moratorium constrains future allocations only.

## Migration guidance

None for consumers. Contributors: new behaviour goes to the Tier 1 ports of a format; PRs adding
features to conformance-only ports or items on `docs/NOT-DOING.md` are declined until the item's reopen
condition is met. Java OstrakonSeal users: hybrid suite `0x06` will not be added to Java (TSEAL-00033
closed as not planned).

## Test plan

Rebased after TESS-00045 retired the umbrella paper (repo-root `latex/`): this PR's edits to
`latex/sec05_polyglot_discipline.tex`, `sec06_conformance_and_ci.tex`, `sec08_roadmap.tex` and
`sec09_appendices.tex` were dropped with those files.

Documentation only. `tools/scripts/check-md-links.sh` on the changed Markdown;
`tools/scripts/check-vector-freeze.sh origin/main` (no vector touched). LaTeX sources edited without a
local TeX toolchain: PDF rebuild pending.

## Security considerations

The moratorium text is added to security invariant 3 in `CLAUDE.md`. It only narrows what may be
allocated in future; no decoder's accept/reject set changes, so the PR stays `docs(...)`. The support
table makes one existing fact explicit: no port has had an independent line-by-line review, and
conformance-only ports receive security fixes on a best-effort basis after the Tier 1 ports.

## Rollback

Revert the commit.

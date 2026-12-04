# Tessera (umbrella / TESS) release notes — index

Reverse-chronological. Umbrella-level (TESS) changes that span more than one
project — cross-project conventions, the shared conformance harness, the umbrella
whitepaper, repo-wide doc/git hygiene. Per-project changes live in
`tessera-id/docs/release-notes/`, `tessera-hash/docs/release-notes/`, and
`tessera-seal/docs/release-notes/`. (Entries dated on or before 2026-06-08 that
reference the former PQToolkit / PQID / PQHash / PQCrypt names are a historical
ledger — kept verbatim; see TESS-00001 for the rename.)

- 2026-12-04 — [TESS-00040 — One required check `verdict` aggregating lint, validators, every port's unit suite and the blocking eight-language harness via `tools/check/all.sh`; `known_red` list; seeded-fault self-test; timing histogram informational; CLAUDE.md CI reference rewritten (fix)](2026-12-04-tess-00040-verdict-gate.md)
- 2026-12-04 — [TESS-00041 — Vector-freeze check rewritten as a path-independent record-set check (dict-shaped files, moves, exceptions file); OstrakonMark vectors explicitly pre-1.0/unfrozen (fix)](2026-12-04-tess-00041-vector-freeze.md)
- 2026-12-04 — [TESS-00042 — Publish from the hub (D3): mirror workflow and generator deleted; decision record, go-live checklist and docs point at barum/ostrakon; nine satellites listed for archiving (chore)](2026-12-04-tess-00042-hub-publishing.md)
- 2026-12-04 — [TESS-00047 — Post-quantum safety becomes security invariant 9: `check-pq-invariant.sh` confines classical public-key APIs to allow-listed hybrid `0x06` paths and fails symmetric keys under 32 bytes; per-feature post-quantum statement in SECURITY.md (sec)](2026-12-04-tess-00047-pq-invariant.md)
- 2026-12-04 — [TESS-00045 — Retire the umbrella paper, the OstrakonID DOCX pipeline and the comparison/positioning/AI-scale/migration/monorepo chapters; add ERRATA.md; honest front page with a "use this instead" table (docs)](2026-12-04-tess-00045-retire-prose-and-front-page.md)
- 2026-12-04 — [TESS-00043 — Agent guard-rails: committed `.claude/settings.json` denies Claude's file tools on `*/conformance/vectors/**`; SessionStart hook prints the last `main` conformance result; guard-rails, not controls (chore)](2026-12-04-tess-00043-agent-guardrails.md)
- 2026-12-04 — [TESS-00046 — One support table in SECURITY.md (tier, platforms, toolchain, seal runner, hybrid, review) and the Tier 1 rule; C++ OstrakonID/OstrakonHash recorded as independent implementations; docs/NOT-DOING.md with reopen conditions and the variant/suite-byte moratorium (docs)](2026-12-04-tess-00046-tiers-and-not-doing.md)
- 2026-12-04 — [TESS-00039 — Rename the project family from Tessera to Ostrakon: directories, packages, symbols, docs; wire bytes, frozen labels and vector contents/file names unchanged (refactor)](2026-12-04-tess-00039-rename-to-ostrakon.md)
- 2026-12-04 — [TESS-00037 — Owner decisions D1–D4: IP record closed on the owner's statement, rename to Ostrakon planned, hub publishing (docs)](2026-12-04-tess-00037-owner-decisions.md)
- 2026-12-04 — [TESS-00033 — Export-control record corrected against 15 CFR 742.15(b)(2) (determination pending counsel); repository security settings recorded (docs)](2026-12-04-tess-00033-export-record-and-security-settings.md)
- 2026-12-04 — [TESS-00034 — Name-clearance addendum (transparency-dev/tessera), three-condition publication gate, C2SP v1 submission withdrawn (docs)](2026-12-04-tess-00034-name-addendum-and-publication-gate.md)
- 2026-12-04 — [TESS-00036 — Withdraw canonical Pattern 2 (TesseraHash-as-AD); Pattern 1 stops re-pointing not minting; Pattern 5 names SSHSIG/CMS/OpenPGP; patterns marked prose only (sec)](2026-12-04-tess-00036-withdraw-pattern-2.md)
- 2026-12-04 — [TSEAL-00054 (seal-owned) — root README and umbrella whitepaper sources (sec01b, sec07) restate TesseraSeal claims conditionally: harvest-now resistance, no sender auth / forward secrecy, no FIPS/CNSA compliance (docs)](../../ostrakon-seal/docs/release-notes/2026-12-04-tseal-00054-claims.md)
- 2026-12-04 — [TESS-00035 — Conformance harness: pinned per-file totals + SKIP allow-list, unknown-op failure, no build masking, private per-run scratch dir; totals removed from prose (fix)](2026-12-04-tess-00035-harness-totals-and-build-masking.md)
- 2026-12-04 — [TESS-00031 — Upgrade every dependency, toolchain and CI action to the latest release; invariant 7 pins moved (sec)](2026-12-04-tess-00031-upgrade-latest.md)
- 2026-06-20 — [TESS-00027/28/29/30 — tessera-vectors v1.3.2 propagation to all 8 mirrors; mirror-generator Java Makefile, freeze-gate ROOT, and cpp gitignore fixes (chore/fix)](2026-06-20-tess-00027-vectors-v1.3.2-propagation.md)
- 2026-06-15 — [TESS-00026 — Logo wordmark + social card + PNG exports; logos on the whitepaper title pages + README wordmark (docs)](2026-06-15-tess-00026-logo-exports-and-wordmark.md)
- 2026-06-15 — [TESS-00025 — Logo set (SVG) for tessera + the three formats; wired into the READMEs (docs)](2026-06-15-tess-00025-logo-set.md)
- 2026-06-15 — [TESS-00024 — Umbrella whitepaper becomes the repo-root front door (unifying narrative: why three formats + end-to-end walkthrough); root TesseraID PDF demoted to tessera-id/latex/ (docs)](2026-06-15-tess-00024-umbrella-root-front-door.md)
- 2026-06-15 — [TESS-00023 — "Why tessera" positioning case added to README + all four whitepapers; README conformance freshness (docs)](2026-06-15-tess-00023-why-tessera-positioning.md)
- 2026-06-15 — [TESS-00022 — Whitepaper freshness sweep: reconcile all four whitepapers with the 2026-06-13 hybrid ports + KEM_CT_LEN pin (docs)](2026-06-15-tess-00022-whitepaper-freshness-sweep.md)
- 2026-06-10 — [TESS-00019 — Governance remainder: OpenSSF Scorecard workflow, C2SP submission plan, strategic backlog, plan status sweep](2026-06-10-tess-00019-governance-remainder.md)
- 2026-06-10 — [TESS-00018 — Strategic docs: policy profiles, FIPS posture, HPKE/X-Wing decision records, HLC interop, capability-ID positioning](2026-06-10-tess-00018-strategic-docs.md)
- 2026-06-10 — [TESS-00017 — Repo hygiene: gitignore, PDF dedupe, .mailmap identity, commit-msg hook, orphan dirs, branches](2026-06-10-tess-00017-hygiene.md)
- 2026-06-10 — [TESS-00016 — Structured + differential fuzzing for decode surfaces (surfaced a HIGH C seal OOB-read finding; fixed in TSEAL-00049)](2026-06-10-tess-00016-fuzzing.md)
- 2026-06-10 — [TESS-00015 — Testing depth & supply chain: property-based tests, Go race detector, committed Cargo lockfiles, plugin env-passphrase hardening](2026-06-10-tess-00015-testing-depth.md)
- 2026-06-10 — [TESS-00014 — Packaging metadata: crates/npm/Maven/pkg-config at 1.3.1, release workflow draft](2026-06-10-tess-00014-packaging.md)
- 2026-06-10 — [TESS-00013 — Go module paths renamed to github.com/barum/tessera/* (fetchable)](2026-06-10-tess-00013-go-module-paths.md)
- 2026-06-10 — [TESS-00012 — Docs & DX: working CLIs documented, tessera-hash README, examples, link sweep](2026-06-10-tess-00012-docs-dx.md)
- 2026-06-10 — [TESS-00011 — Benchmark provenance: re-run on documented physical hardware, no hand-edits rule](2026-06-10-tess-00011-benchmark-provenance.md)
- 2026-06-10 — [TESS-00010 — Umbrella whitepaper truthfulness: fallback claim, pad guards, roadmap artifact, registry sync (docs)](2026-06-10-tess-00010-umbrella-paper-truthfulness.md)
- 2026-06-10 — [TESS-00009 — KAT coverage expansion: drift, truncation, reserved bytes, string-form invalid, 64KiB/max-AD (sec)](2026-06-10-tess-00009-kat-coverage-expansion.md)
- 2026-06-10 — [TESS-00007 — Conformance harness enforcement: exit codes, record counts, SKIP column, vector freeze](2026-06-10-tess-00007-harness-enforcement.md)
- 2026-06-10 — [TESS-00006 — CI restoration: OpenSSL 3.5 build, PR gate for conformance, SHA-pinned actions, portable macOS steps](2026-06-10-tess-00006-ci-restoration.md)
- 2026-06-09 — [TESS-00004 — Disable CI auto-build on push/PR (manual dispatch only)](2026-06-09-tess-00004-ci-manual-dispatch-only.md)
- 2026-06-09 — [TESS-00003 — tsconfig moduleResolution "node" → "bundler"](2026-06-09-tess-00003-tsconfig-bundler-resolution.md)
- 2026-06-09 — [TESS-00002 — Repoint README CI badges to barum/tessera](2026-06-09-tess-00002-readme-badge-repoint.md)
- 2026-06-08 — [TESS-00001 — Full brand rename: PQToolkit → Tessera](2026-06-08-tess-00001-rename-to-tessera.md)
- 2026-06-08 — [PQTK-00012 — Toolkit validation: conformance honesty, doc truthfulness, git hygiene](2026-06-08-pqtk-00012-toolkit-validation-and-doc-truthfulness.md)

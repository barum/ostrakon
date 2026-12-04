# Remediation and improvement plan — 2026-12-04

**Status:** proposed, not started. Nothing in this plan has been implemented.
**Baseline:** `main` at `298f8dd`.
**Inputs:** the principal-engineer audit of 2026-12-03/04 (207 distinct findings: 13 high, 71 medium,
101 low, 22 info; plus the completeness critic's gaps and 28 surviving mutation probes) and the
adversarial design review of 2026-12-04 (18 proposals, each attacked by two skeptics and ranked by
three judges).
**Owner instruction that overrides the review:** TesseraMark stays in the family. Where the review
recommended removing it (design proposal P07), this plan instead brings it under the project's
process and fixes its two high-severity design flaws (Phase 4).

This plan supersedes nothing in `docs/remediation-plan-2026-06-10.md` silently: task T3.14 reconciles
that document.

---

## How to read this plan

- **Phases** are ordered by dependency and value. A phase may start before the previous one ends
  where the dependency column allows; Phases 0–2 are strictly first.
- **Tasks** (`Tn.m`) are atomic: one pull request each unless marked *(multi-PR)*, one project per PR
  as `CLAUDE.md` requires. Each task names the findings it closes, the change, the acceptance
  criteria and the command that proves it.
- **Ticket prefixes:** `TID`, `THASH`, `TSEAL`, `TESS`, and **`TMARK`** (registered by T0.7). Next
  free numbers at the baseline: TID-00023, THASH-00009, TSEAL-00051, TESS-00031, TMARK-00002.
  Assign numbers when the PR is opened, not in this file.
- **Commit type:** any task touching a security invariant, a wire format, a constant-time path or a
  dependency pin is `sec(...)` and needs a "Security considerations" section in its release notes.
- **Finding IDs** (`seed_seal-1`, `harness-core-3`, …) refer to the audit register. Appendix A maps
  every finding to its task; Appendix B maps every surviving mutant; Appendix C maps the critic's
  gaps; Appendix D maps the design proposals P01–P18.
- **Decisions** (`D1`…) are owner calls the plan cannot make. Each has a recommended default; a task
  blocked on a decision says so.

### Definition of done (every task)

1. The change, its tests and (if behaviour changes) appended conformance records are in one PR.
2. `bash tools/check/all.sh` (built in T1.3) is green, or the task updates `known_red` with a ticket
   and expiry.
3. `tools/scripts/check-vector-freeze.sh origin/main` passes (no shipped vector record changed).
4. Docs that state the changed fact are updated in the same PR (whitepaper LaTeX for normative
   changes, project `CLAUDE.md`, skills, READMEs), or the task lists them as follow-ups by ID.
5. Release-notes entry per the CLAUDE.md template (after D9: the format's CHANGELOG).

---

## Owner decisions required

| ID | Decision | Recommended default | Blocks |
|----|----------|---------------------|--------|
| D1 | The repository and five satellites are public while the IP record is "OPEN". Close the record, or return the repos to private until it closes? | **Decided 2026-12-04:** no employer; the work is the owner's own. IP record closed on the owner's statement; repositories stay public. | Phase 10, any tag |
| D2 | Keep the name "tessera" or rename before the first tag? `transparency-dev/tessera` (the Go library behind C2SP transparency logs and Rekor v2) is active and absent from the clearance memo. | **Decided 2026-12-04: rename to Ostrakon** (task T10.0). A trademark search is still outstanding. | T10.7 |
| D3 | Publish from the hub or from generated mirrors? | **Decided 2026-12-04: publish from the hub**; archive the mirrors (T10.1). | T10.1 |
| D4 | Which ports are Tier 1 (receive new behaviour) and what happens to the rest? | **Decided 2026-12-04: recommended tiers accepted.** | Phase 5 onwards |
| D5 | Delete the Python plugin protocol, keyfile and CLI (11 findings), or keep and repair them? | Delete, once the decapsulator interface (T6.5) replaces the plugin's one useful function. | T6.6 |
| D6 | HLC: refuse to emit past `pt + 60 000 ms` (closes `seed_id-6`, costs availability after a local clock step back), or keep today's acceptance set and record the behaviour? | Keep the frozen acceptance set; append the boundary vector; document the consequence. | T8.2 |
| D7 | TesseraMark decode model (the two highs conflict, see T4.3). | Option B in T4.3: keep keyless direct decode as a *non-evidentiary* locator; all accusation goes through keyed per-session scoring with a corrected bound. | Phase 4 |
| D8 | Retire the umbrella paper, the DOCX pipeline and the non-normative chapters? | Yes (T3.10). Convert normative chapters to `SPEC.md` only when a format next changes. | T3.10 |
| D9 | Replace per-commit release notes with one CHANGELOG per format? | Yes, with security entries kept in a single history file. Changes the CLAUDE.md documentation rule. | T3.12 onwards |
| D10 | TesseraSeal v2 (HPKE-PQ stanzas + committing chunked payload): build now or gate? | **Decided by owner 2026-12-04: build now** (Phase 3A). Freezing (permanent byte, append-only vectors, 1.0) still waits for the gates in V2.12. | Phase 3A |
| D13 | Wire identity for v2: new variant byte or new suite values under 0x04? | Variant byte **0x06**, allocated with status *draft* in `REGISTRY.md` (every current decoder already rejects it; no frozen seal record pins it). Becomes *assigned* at freeze. Note: unrelated to v1 hybrid **suite** byte 0x06. | V2.1 |
| D14 | New pinned dependencies for v2: Rust `sha2` and `ml-dsa` (0.1.x, three advisories in 2026); Go floor raised from 1.26 to 1.27 (`crypto/mldsa`); Python `cryptography >= 51`. | Accept, with a `sec(...)` PR updating security invariant 7 and a supply-chain note; Rust `ml-dsa` pinned exactly and re-reviewed at each bump. | V2.4, V2.5 |
| D15 | Freeze rule for v2 profiles | Profile 0x01 (pure ML-KEM-1024) freezes after external review of the composition argument; profile 0x02 (ML-KEM-1024 + P-384 hybrid) additionally waits for draft-ietf-hpke-pq to become an RFC with KEM 0x0051 unchanged. | V2.12 |
| D11 | Python TesseraSeal runtime: move ML-KEM from kyber-py to `cryptography >= 48`? | Yes (T6.1). kyber-py stays a vector-generation dependency only. | Phase 6 |
| D12 | TesseraMark ports: which languages? | Python (reference), Rust, Go Tier 1; TypeScript conformance-only. | T4.10 |

---

## Phase overview

| Phase | Goal | Exit criterion | Effort (active days) | Depends on |
|-------|------|----------------|----------------------|------------|
| 0 | Publication and governance triage | D1–D3 answered; repo security settings on; issue #3 answered | 1–2 | — |
| 1 | A merge gate that can fail | `verdict` check required for admins; planted faults turn it red | 3 | 0 |
| 2 | Close the code-level high findings | No open high finding in code | 3–4 | 1 |
| 3 | Make every claim true or remove it | No open high claim finding; one registry; README honest | 4–5 | 1 |
| 3A | **TesseraSeal v2** — post-quantum envelope that closes every seal gap (multi-recipient, streaming, key ids, rotation, category-5 commitment, CNSA profile, standard hybrid, ML-DSA sender authentication, forward secrecy via epoch keys, KMS custody) | Python, Go, Rust pass the draft v2 vectors and interoperate; spec and composition argument sent for external review | 18–24 | 1, 2, T6.1, T6.2 |
| 4 | TesseraMark brought under process and redesigned | Mark in harness and CI; both design highs closed; whitepaper exists | 8–12 | 1, D7 |
| 5 | A supportable core | One support table; tier rule in CLAUDE.md; NOT-DOING.md | 1–2 | D4 |
| 6 | TesseraSeal key model and custody | Seed is the only private-key form; decapsulator API; plugin/CLI decided | 5–6 | 2, D5, D11 |
| 7 | Conformance kit that tests what it claims | Runners do not judge; encrypt direction and error classes covered; all 28 mutants killed | 5–7 | 1 |
| 8 | TesseraID and TesseraHash correctness | Generators never stall; HLC rules pinned; C hygiene fixed | 4–6 | 7 (vectors) |
| 9 | TesseraSeal port hardening | Every medium/low seal finding closed; Go and Rust reviewed line by line | 6–8 | 6, 7 |
| 10 | Release engineering and supply chain | First 0.9.x tag possible from a clean pipeline | 3–4 | 0, D1–D3 |
| 11 | Performance claims backed by captures | Every published number has a capture | 2 | 9 |
| 12 | Gated roadmap | Each item starts only when its gate opens | — | listed per item |

Total before Phase 12: roughly 65–85 active days including v2. At the repository's observed pace
(about 20 active days a year) that is three to four years; Phases 0–3 alone (about 12 days) close
every high finding except the two TesseraMark design highs, and Phases 0–3A (about 35 days) deliver
a post-quantum envelope with no known gap, pending external review.

**Order with v2 moved up:** 0 → 1 → 2 → 3 → (T6.1, T6.2 pulled forward) → 3A → 4 → 5 → 6 (rest) → 7
→ 8 → 9 → 10 → 11. Phases 4 (TesseraMark) and 7 (conformance kit) may run in parallel with 3A.

---

## Phase 0 — Publication and governance triage

### T0.1 Settle the IP record *(owner action; TESS)*
- **Closes:** `ci-release-supply-10` (IP half), `docs-governance-9` (IP item).
- **Change:** obtain the employer carve-out or decide D1. Update
  `docs/decisions/2026-06-10-ip-provenance.md` status with date and outcome; if repos go private,
  record that in a new decision record.
- **Accept:** the record's status line is `CLOSED` or the six repositories are private.
- **Verify:** `gh api repos/barum/tessera --jq .visibility`; read the record.

### T0.2 Correct the export-control record *(TESS)*
- **Closes:** `ci-release-supply-10` (export half), `docs-governance-9` (export item).
- **Change:** rewrite `docs/export-control.md` against the current text of 15 CFR 742.15(b)(2) (the
  notice is required for "non-standard cryptography"; the address is `crypt@bis.doc.gov`, not
  `crypto@`). Record counsel's determination; send the notice if counsel says so. Fix the same
  address in `docs/decisions/2026-06-13-go-live-checklist.md:26`.
- **Accept:** record states the rule, the determination, the date and (if sent) the message-id.
- **Note:** a reading of the regulation, not legal advice; the determination is counsel's.

### T0.3 Turn on repository security settings *(owner action; TESS)*
- **Closes:** part of `ci-release-supply-2` (admin bypass), PVR gap in `ci-release-supply-10`.
- **Change:** enable private vulnerability reporting, Dependabot alerts and security updates, secret
  scanning and push protection; set `enforce_admins=true` on `main`; re-enable `scorecard.yml`.
  Record the date in `docs/decisions/` (one short record).
- **Accept:** `gh api repos/barum/tessera/branches/main/protection --jq .enforce_admins.enabled` is
  `true`; `SECURITY.md`'s canonical channel works.

### T0.4 Answer issue #3 *(TSEAL)*
- **Closes:** communication half of `seed_seal-6`.
- **Change:** confirm the defect (Java `generateKeypairFromSeed` ignores the seed), link T2.4, ask
  whether the reporter uses the Java port (input to D4).

### T0.5 Name-clearance addendum *(TESS)*
- **Closes:** design P09 (name half).
- **Change:** addendum to `docs/decisions/2026-06-10-name-clearance.md` naming
  `transparency-dev/tessera` (created 2024-06-11, v1.0.0 2025-09-22) and its role in C2SP and Rekor
  v2; add the disambiguation line to `README.md`; record D2.
- **Accept:** memo mentions the namesake; README line present.

### T0.6 Publication gate *(TESS)*
- **Closes:** design P09 (publish rule); part of `packaging-api-5`.
- **Change:** replace the publish condition in `docs/decisions/2026-06-10-distribution-posture.md`
  with three conditions: all audit highs closed, IP record closed, one outside reviewer or adopter.
  Amend `docs/decisions/2026-06-10-c2sp-submission-plan.md`: v1 is **not** submitted (see V2.0).
- **Accept:** both records amended and dated.

### T0.7 Register TesseraMark in governance *(TMARK)*
- **Closes:** `docs-governance-0` (process part; the rest is Phase 4), `mark-design-12` (duplicate).
- **Change:** add `TMARK` to `.githooks/commit-msg`, `CONTRIBUTING.md` and the ticket table in
  `CLAUDE.md`; record a retroactive decision (`docs/decisions/2026-12-xx-tesseramark-admission.md`)
  stating how the merge of `298f8dd` bypassed the process, that the owner keeps the format, and the
  conditions of Phase 4. Tag nothing for TesseraMark until Phase 4 exits.
- **Accept:** the hook accepts `feat(TMARK-00002) - x`; the record exists.

---

## Phase 1 — A merge gate that can fail

### T1.1 Fix build masking and fixed temp paths in the harness *(TESS)*
- **Closes:** `harness-core-2`, `harness-core-10`.
- **Change:** in `tools/conformance/run.sh` chain every build step with `&&` (lines 69–71 build two Go
  binaries without it); fail the language on any build error; build into a per-run
  `mktemp -d` directory instead of `/tmp/tessera_build_<lang>.log` and `/tmp/tessera_result_<lang>`;
  clean stale Rust/CPython artefacts before building.
- **Accept:** a deliberate Go syntax error makes the run exit non-zero; two concurrent runs do not
  interfere.

### T1.2 Pinned totals and a SKIP allow-list *(TESS)*
- **Closes:** `harness-core-3`, `harness-seal-scripts-10`, `harness-core-13`.
- **Change:** add `tools/conformance/expected.json` = `{language: {vector_file: {pass, skip, skip_ids}}}`
  generated once from today's run (python/c/go/rust 298/0/6; cpp/typescript/java 229/0/6; cpython
  224/0/11). `run.sh` fails if any count differs, if a SKIP is not on the allow-list, or if a
  runner reports an unknown op. Counts may only grow against the base ref. Remove every hand-typed
  PASS total from prose (CLAUDE.md and 11 other files) and point at the harness output instead.
- **Accept:** emptying a vector file, renaming records to `doc`, or skipping one record each fail.

### T1.3 One required check, `verdict` *(TESS)*
- **Closes:** `ci-release-supply-2` (CI half), `harness-core-1`, `ci-release-supply-3` (CI half).
- **Change:** `tools/check/all.sh` runs: actionlint with shellcheck over `.github/workflows/`, the
  validators in `tools/scripts/` (`check-doc-vectors.sh`, `check-lockfile-registry.sh`,
  `check-md-links.sh`, `check-vector-freeze.sh <merge-base>`), the full eight-language harness, and
  every port's unit suite. Delete `continue-on-error: true` at `conformance.yml:122`; ports that are
  red today (Java TesseraSeal on JDK 27, CPython seal default build) go into `known_red` with a
  ticket and an expiry date. A `verdict` job (`if: always()`, `needs:` everything) is the only
  required status check. Move the timing-histogram step out of the blocking path (T7.8).
- **Accept:** branch protection requires `verdict` only; a red unit suite fails `verdict`.
- **Verify:** `bash tools/check/all.sh` locally; open a PR with a broken test.

### T1.4 Make the vector-freeze check sound *(TESS)*
- **Closes:** `harness-seal-scripts-5`, part of `mark-impl-12` (context.json invisible).
- **Change:** rewrite `tools/scripts/check-vector-freeze.sh` as a path-independent record-set check:
  every record (keyed by file stem + record name, any JSON shape including dicts) present at the base
  ref must exist byte-identically at HEAD, wherever it moved; deletions fail unless listed in
  `tools/conformance/freeze-exceptions.toml` with a decision-record link. Cover
  `tessera-mark/conformance/vectors/` with an explicit "pre-1.0, unfrozen" status until T4.7 freezes
  it. Run it against the merge base in `verdict` and against the last release tag in `release.yml`.
- **Accept:** moving, deleting, reshaping or editing a record each fail; appending passes.

### T1.5 Seeded-fault self-test *(TESS)*
- **Closes:** design P01 (gate self-test).
- **Change:** `tools/check/selftest.sh` applies, in a scratch copy, at least: records renamed to
  `doc`; an emptied vector file; a flipped expected byte; a Go syntax error; a C++ library stub that
  accepts everything; a removed `&&` in `run.sh`. Each must turn `all.sh` red. Runs in the same
  `verdict` job on PRs touching `tools/**` or `.github/**`.
- **Accept:** self-test green means every fault was detected.

### T1.6 Mirror workflow: real gate or nothing *(TESS)*
- **Closes:** `harness-seal-scripts-3`.
- **Change:** until D3 is decided, replace the two `echo` lines in `.github/workflows/mirror.yml` with
  a call to `tools/check/all.sh` at the ref being mirrored, or delete the workflow and say so in
  `docs/decisions/2026-06-13-hub-and-mirrors.md`.
- **Accept:** no workflow claims a gate it does not run.

### T1.7 Agent guard-rails *(TESS)*
- **Closes:** design P01 (agent half).
- **Change:** commit `.claude/settings.json` with `permissions.deny` on Edit/Write under
  `*/conformance/vectors/**` (regeneration goes through generators) and a SessionStart line that
  prints the last `main` run's result. Document it as a guard-rail, not a control; the gate is the
  control.

### T1.8 Bring CLAUDE.md's CI reference in line *(TESS)*
- **Closes:** `ci-release-supply-13`.
- **Change:** rewrite the "CI quick reference" in `CLAUDE.md` to the workflows after T1.3; no totals
  in prose (T1.2).

---

## Phase 2 — Close the code-level high findings

### T2.1 C-family TesseraSeal length handling *(sec, TSEAL)*
- **Closes:** `seed_seal-1` (high), `seal-c-family-8`.
- **Change:** in `tessera-seal/c/tessera_seal.c` stop casting `size_t` lengths to `int` for
  `EVP_EncryptUpdate`/`EVP_DecryptUpdate` (lines 485, 515): process in chunks of at most `INT_MAX`
  or reject above a documented limit **before** any work. Fix the order of checks so a plaintext
  above `TESSERA_SEAL_MAX_PLAINTEXT` (line 695) returns an error, never `OK` with unencrypted output.
  Define `TESSERA_SEAL_MAX_PLAINTEXT` without overflow on 32-bit `size_t`. Apply the same to the C++
  wrapper and CPython extension paths that reach it.
- **Tests:** unit tests at `INT_MAX ± 1`, `UINT32_MAX ± 1` and the maximum using a sparse/mapped
  buffer; a 32-bit build in CI (`-m32`) compiles and the macro is non-zero.
- **Accept:** 2–4 GiB inputs neither crash nor return OK unencrypted on OpenSSL 3.5.0–3.5.5 or 4.x.

### T2.2 CPython `tessera_hash_hash_at` *(sec, TID)*
- **Closes:** `seed_hash-0` (high), `c-family-id-hash-5`.
- **Change:** in `tessera-id/cpython/tessera_id_ext.c:257-272` check the return value of
  `tessera_hash_hash_at` and raise on error; parse timestamp and counter with range-checked
  converters (no silent `mod 2^64` / `mod 2^32` wrap).
- **Tests:** out-of-range timestamp (`1<<48`, `-1`) and counter raise `ValueError`/`TesseraHashError`;
  repeated calls never return a previous result.

### T2.3 Java TesseraSeal runs on its documented JDKs *(sec, TSEAL)*
- **Closes:** `seal-interop-matrix-0` (high), `seal-ts-java-0` (high).
- **Change:** accept every PKCS#8 encoding the JDK may emit (seed, expanded, both) by parsing the
  fixed prefixes instead of asserting a size (`TesseraSeal.java:238`); keep the private key as the
  seed (Phase 6 model). Replace `MessageDigest.getInstance("SHAKE256")` (line 470) with the shared
  `common/java` Keccak or a provider available on the floor JDK. Declare and test the floor: CI
  matrix JDK 24 and the latest GA.
- **Accept:** `make build && make test` passes on JDK 24 and 27 with no `JAVA_TOOL_OPTIONS` flag.

### T2.4 Java `generateKeypairFromSeed` honours the seed *(sec, TSEAL)*
- **Closes:** `seed_seal-6`.
- **Change:** derive the key pair from the supplied seed (`TesseraSeal.java:173-183`); never pass
  `null`. Add the seed→public-key records from the frozen vectors as a test.
- **Accept:** all 35 frozen seed/key records reproduce in Java; reply on issue #3 and close it.

### T2.5 Python Crockford decoders are ASCII-only *(sec, TID + THASH)*
- **Closes:** `seed_id-0`. *(two PRs, one per project)*
- **Change:** in `tessera-id/python/tessera_id.py:401-415` and the TesseraHash twin, reject any
  non-ASCII character before `upper()` (U+0131, U+017F and `ß` currently fold to ASCII); raise the
  format's error class, never `IndexError`.
- **Vectors:** append invalid records containing U+0131, U+017F and U+00DF to both `invalid.json`
  files (all eight ports must reject).

### T2.6 Repair the TesseraSeal vector generator *(TSEAL)*
- **Closes:** `harness-seal-scripts-6`.
- **Change:** fix the stale assert at `tessera-seal/conformance/scripts/generate.py:457`; make the
  generator reproduce all 69 shipped records byte for byte (16 cannot be regenerated today); add a
  CI step that runs it and diffs against the shipped files.
- **Accept:** `python generate.py --check` reports 69/69 identical.

---

## Phase 3 — Make every claim true or remove it

### T3.1 Delete canonical Pattern 2; correct Patterns 1 and 5 *(sec, TESS)*
- **Closes:** `pq-claims-0` (high), `namespace-architecture-8`, `namespace-architecture-6`.
- **Change:** remove "TesseraHash-as-AD" from `latex/sec04_canonical_patterns.tex:41-56`,
  `tessera-hash/latex/sec10_monorepo.tex:24-37` and the TesseraSeal AD chapter. Replace with: compare
  the TesseraHash *after* decryption, or pin `SHAKE-256(envelope)` over an authenticated channel; any
  binding stops substitution only when the receiver holds an authenticated pin. Pattern 1: "an ID as
  AD stops re-pointing, not minting". Pattern 5: name SSHSIG, CMS and OpenPGP as the signers to use.
  State that the canonical patterns are prose only until composition vectors exist (V2.3, V2.7).

### T3.2 Remove the "audit log cannot be forged" claim *(sec, TID)*
- **Closes:** `pq-claims-1` (high), design P15 (small version).
- **Change:** replace `tessera-id/latex/sec12_part11_ai.tex:87-89` and the sec05 passage with: an
  identifier proves nothing about when or by whom a record was made; tamper evidence needs an
  append-only log with independent witnesses (Rekor v2, Sigsum, SCITT, any tlog-tiles log).

### T3.3 Fix the collision arithmetic *(TID)*
- **Closes:** `pq-claims-2` (high), `seed_id-3` (high).
- **Change:** recompute the UUIDv7 collision probability (the "one in three frontier training runs"
  sentence at `sec12_part11_ai.tex:33` is wrong by about nine orders of magnitude) and the
  years-to-collision table in sec07 with a committed script (`tessera-id/benchmarks/collision.py`)
  whose output is pasted into the LaTeX; state the formula and assumptions.

### T3.4 Honest post-quantum framing for TesseraID and TesseraHash *(TID, THASH)* *(multi-PR)*
- **Closes:** `pq-claims-3`, `pq-claims-13`, `seed_id-4`, `seed_id-5`, `seed_hash-1`,
  `pq-claims-10` (parameter and BHT parts).
- **Change:** TesseraID: 256 random bits are about unguessability and collision margin; Grover and
  BHT have no oracle against a random ID; drop "post-quantum identifier" from the title and README.
  State that Crockford text is not a bijection (aliases, case). TesseraHash: correct the SHA3-512 vs
  SHAKE-256 parameters, state quantum figures under one cost model as estimates not bounds, and say
  the 512-bit tail buys margin, not a PQ property. Only TesseraSeal keeps "post-quantum".

### T3.5 Harvest-now claim, forward secrecy, sender authentication *(sec, TSEAL)*
- **Closes:** `pq-claims-4`, `seed_seal-0`, critic gap "no forward secrecy page".
- **Change:** make `README.md:51-52` and the seal sec01b conditional (Module-LWE risk accepted; no
  forward secrecy: one static key opens everything ever sealed to it). Write
  `tessera-seal/docs/forward-secrecy.md`. State plainly in the whitepaper and README that TesseraSeal
  has no sender authentication; fix `docs/chunking-recipe.md:26-28`, which claims a property it lacks.

### T3.6 Rewrite the comparison chapter *(TSEAL)*
- **Closes:** `pq-claims-7`.
- **Change:** rewrite `tessera-seal/latex/sec13_comparison.tex` and `docs/hpke-pq-comparison.md` with
  rows for age v1.4.0 (post-quantum by default since 2026-12-01), HPKE-PQ draft -05, CMS with
  ML-KEM (RFC 9936) and MLS; delete "the only format offering both". Add the plain rule: age for
  general use, CMS where CNSA 2.0 is required.

### T3.7 Compliance statements *(sec, TSEAL)*
- **Closes:** `pq-claims-9`.
- **Change:** remove "exact CNSA 2.0 algorithm match" and "algorithms used are FIPS-approved"
  (SHA3-256 in the KDF is outside the CNSA 2.0 profile; the Python stack is not a validated module);
  point to `docs/fips-deployment.md` for what can inherit validation (C on a validated OpenSSL only).

### T3.8 kyber-py statements *(sec, TSEAL)*
- **Closes:** documentation half of `seed_seal-3` (code half: T6.1).
- **Change:** remove "audited" and "constant-time" for kyber-py from `latex/sec05_mlkem_binding.tex`
  (including the "NCC Group audit" row), `requirements.txt` comments and
  `docs/security-audit-v1.2.md`; state kyber-py is educational per its own README.

### T3.9 One registry for variant and suite bytes *(TESS)*
- **Closes:** `docs-governance-1`, `vector-regeneration-11` (registry part), `namespace-architecture-0`,
  `namespace-architecture-10`.
- **Change:** create `REGISTRY.md` (variant bytes with `0x05` = TesseraMark; suite bytes; allocation
  rule from `latex/sec08_roadmap.tex:50`; status per byte: assigned / reserved / withdrawn). Every
  other document links to it instead of restating the table (23 files restate it today). Correct
  `latex/sec03_shared_namespace.tex:53`: only the variant byte at offset 6 is shared; TesseraSeal
  and TesseraMark do not share the 9-byte header. Delete `common/c/tessera_header.h` together with
  its four references (`tessera_seal.c:28`, `Makefile:62`, `common/c` test target,
  `tools/mirror/sync-mirrors.sh:97,101`). Record the agility limitation (no parameter field in
  TesseraID/TesseraHash) as a stated non-goal.
- **Test:** a Python test sweeps all 256 variant values through every decode entry point and checks
  the accept sets `{01,02}`, `{03}`, `{04}`, `{05}` are disjoint.

### T3.10 Retire unchecked prose *(TESS)* — blocked on D8
- **Closes:** `namespace-architecture-12`, `docs-governance-6`, critic gap "DOCX contradicts LaTeX".
- **Change:** delete the umbrella paper (`latex/`) and root `Tessera_Whitepaper.pdf`, the DOCX pipeline
  (`tessera-id/docs/build_whitepaper.js` and siblings), and the comparison, positioning, AI-scale,
  migration and monorepo chapters after their corrections (T3.1–T3.6) are carried into the surviving
  text. Add `ERRATA.md` listing every retracted claim with its finding ID. Fix `CITATION.cff` and
  dangling `\ref`s (12 files). Rebuild the per-project PDFs via `latex.yml`.

### T3.11 Honest front page *(TESS)*
- **Closes:** design P08 (front page).
- **Change:** retitle `README.md:8` ("sortable identifiers, a content-hash wrapper, a sealed-envelope
  format and a forensic mark, defined by test vectors"); delete the hyperscale narrative at lines
  21–55; add a "use this instead" table (UUIDv7, multihash/SHA-256/BLAKE3, age, CMS); add the
  "experimental, not externally reviewed" banner.

### T3.12 Documentation drift sweep *(one PR per project)*
- **Closes:** `seed_id-14`, `seed_hash-11`, `seed_seal-15`, `seal-interop-matrix-13`,
  `docs-governance-8`, `docs-governance-13`, `generators-concurrency-10`, `c-family-id-hash-11`,
  `seal-c-family-13`, `seed_seal-14`, `vector-regeneration-7`, `vector-regeneration-8`,
  `seal-kem-input-validation-7`, `seed_hash-3` (claim half), `seed_hash-9`, `seed_seal-7` (doc half).
- **Change:** correct each statement listed in those findings (status tables vs `SECURITY.md`, hybrid
  support per port, test counts, usage snippets, broken links and line references, limited-ABI and
  BCryptGenRandom claims, "single shared audited Keccak", low-order X25519 rejection claim,
  libsodium claim, "UtC" naming → "encrypt-then-HMAC commitment", whitepaper statements contradicting
  the reference and vectors, places where an implementer must read `generate.py`, the hybrid
  combiner omitting the recipient X25519 key). Switch to per-format CHANGELOGs if D9 is accepted.
- **Accept:** `check-md-links.sh` green; each finding's quoted sentence is gone or corrected.

### T3.13 Skills match the code *(TESS)*
- **Closes:** `docs-governance-7`.
- **Change:** update the five skills under `.claude/skills/` (Crockford guard wording, hybrid status
  per port, commands, paths, ticket prefixes incl. TMARK) and add `tessera-mark-impl` (T4.1); bump
  `updated:`.

### T3.14 Reconcile the June remediation plan *(TESS)*
- **Closes:** `docs-governance-4`.
- **Change:** in `docs/remediation-plan-2026-06-10.md` re-open every item whose acceptance criteria
  are unmet (with the audit finding that shows it), mark the file superseded by this plan, and fix
  the backlog header's closure count.

### T3.15 Citations and references *(one PR per project)*
- **Closes:** `pq-claims-12`, critic gap "five of nine citations wrong, three dead URLs".
- **Change:** check every `.bib` entry against RFC, DOI and ePrint metadata; fix authors, RFC and ePrint
  numbers; replace dead URLs; add normative references for HKDF, HMAC, GCM and ChaCha20-Poly1305.
  Wire `check-md-links.sh` into `verdict` (T1.3) and add a bibliography URL check to `latex.yml`.

---

## Phase 3A — TesseraSeal v2 (moved up by owner decision, 2026-12-04)

**Goal.** One envelope format with no known gap against a quantum-capable adversary, built from
standard parts so that the novel surface an external reviewer must read is small: framing, key ids,
the header commitment, the signer trailer and epoch-key bundles. v1 (suites 0x01, 0x02, 0x06) is
frozen as decode-forever legacy; its high findings are still fixed in Phase 2.

**Rule while building:** v2 lives on variant byte 0x06 with registry status *draft*, its vectors are
unfrozen (outside the freeze glob), packages stay 0.x and are labelled experimental. Nothing is
frozen until V2.12's gates are met. This lets the work start now without making an unreviewed
design permanent.

**Gaps closed by v2** (each mapped to the task that closes it):

| Gap | Closed by |
|---|---|
| Single recipient only | V2.1 recipient stanzas (1–1 024) |
| One-shot, 4 GiB cap, 3–5× plaintext in memory | V2.1 chunked payload (C2SP chunked-encryption, up to 4 PiB, constant memory) |
| No key id; wrong key indistinguishable from corruption; rotation = full re-seal | V2.1 per-envelope recipient tags, `NoMatchingRecipient` error, `rewrap` (header rewrite only) |
| Commitment at NIST category 2 under a category-5 KEM | V2.1 64-byte header MAC (HMAC-SHA-512 keyed from the file key) |
| Commitment HMAC dominates cost (89–94 % at 1 MiB) | V2.1 tag-only commitment; measured 0.21 CPU-s to seal 256 MiB vs 2.16 s for v1 |
| "UtC" misnamed; bespoke key schedule | V2.1 uses HPKE (RFC 9180) and chunked-encryption verbatim |
| Not CNSA 2.0 (SHA3-256 in KDF) | V2.1 profile 0x01: ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM, SHA-384/512 only |
| Non-standard hybrid (X25519 + ML-KEM-1024, combiner omits recipient key) | V2.1 profile 0x02: MLKEM1024-P384 (HPKE KEM 0x0051) verbatim |
| No sender authentication (PQ or otherwise) | V2.7 ML-DSA-87 signer trailer inside the encrypted stream |
| No forward secrecy | V2.8 signed, expiring epoch recipient keys + re-wrap on receipt |
| Keys cannot stay in a KMS/HSM; classical KMS channel | V2.9 decapsulator recipients + mandatory post-quantum TLS check |
| Metadata: AD and sizes in clear, static key hint would link envelopes | V2.1 per-envelope 4-byte tags (age-style), optional anonymous-recipient flag, optional Padmé padding, "what an observer learns" table |
| Pattern 2 (hash-as-AD) and missing composition | V2.7 signer covers the plaintext digest; V2.3 composition vectors |

### V2.0 Decision record and scope *(TSEAL)*
- **Change:** `tessera-seal/docs/decisions/2026-12-xx-v2.md` recording D10, D13, D14, D15; v1 frozen;
  backlog items superseded by v2 (TP-125, TP-126, TP-127, TP-130) closed with a pointer;
  `docs/decisions/2026-06-10-c2sp-submission-plan.md` amended: v1 is not submitted; v2 is a candidate
  only after V2.12. Register 0x06 as *draft* in `REGISTRY.md` (T3.9).

### V2.1 Normative v2 specification *(sec, TSEAL)*
- **Change:** `tessera-seal/SPEC-v2.md` (Markdown first; LaTeX chapter generated at freeze) with:
  - **Layout.** `FIXED(16) = TS(6) | VAR=0x06 | PROFILE(1) | FLAGS(2) | AD_LEN(4, ≤ 65 536) |
    NRECIP(2, 1–1 024)`; then `NRECIP × STANZA`; then `HEADER_MAC(64)`; then `AD`; then the payload.
    `STANZA = TAG(4) | HPKE_ENC(Nenc) | HPKE_CT(48)` (Nenc = 1 568 for profile 0x01, 1 665 for 0x02).
  - **File key:** 32 random bytes from the OS CSPRNG per envelope.
  - **Wrap:** HPKE base mode, single-shot `Seal(pkR, info, aad="", file_key)`, with
    `info = "tseal v2 wrap\0" ‖ FIXED`. Context binds through `info` only (the Go and Python
    single-shot interfaces take no AAD).
  - **Tag:** `TAG = HKDF-Expand-SHA-384(HKDF-Extract-SHA-384(salt = SHA-384(pkR), ikm = HPKE_ENC),
    "tseal v2 tag", 4)`; per envelope, so envelopes to one key are not linkable by the tag; FLAGS bit
    1 ("anonymous") sets TAG to zero and recipients trial-decapsulate.
  - **Header MAC (key commitment, category 5):** `K_hdr = HKDF-SHA-384(ikm = file_key, salt = "",
    info = "tseal v2 header", 64)`; `HEADER_MAC = HMAC-SHA-512(K_hdr, FIXED ‖ stanzas ‖ AD)`, full 64
    bytes, verified in constant time **before** any payload byte is processed. An equivocating sender
    (different file keys per recipient) is rejected by every recipient whose file key differs.
  - **Payload:** exactly c2sp.org/chunked-encryption, Cobblestone-256 (HKDF-Expand-SHA-512,
    AES-256-GCM, 16 KiB chunks, 24-byte salt, 32-byte commitment), keyed by the file key, with
    `context = SHA-512("tseal v2 ctx\0" ‖ FIXED ‖ AD)`. Stanzas are deliberately **not** in the context
    so `rewrap` does not re-encrypt.
  - **Profiles:** `0x01` = KEM 0x0042 ML-KEM-1024, KDF 0x0002 HKDF-SHA-384, AEAD 0x0002 AES-256-GCM
    (CNSA 2.0 primitive set; SHA-384/512 for every hash and key id). `0x02` = KEM 0x0051
    MLKEM1024-P384, same KDF/AEAD (hybrid). No ML-KEM-768 or X25519 profile (below category 5 or
    non-standard pairing). Profiles are tuples of registered identifiers; new profiles are new values,
    never edits.
  - **Key id:** `kid = SHA-384("tessera key id v1" ‖ PROFILE ‖ public key)` (48 bytes); used by the
    signer trailer, epoch bundles and APIs, never sent in clear.
  - **Errors:** `InvalidFormat` (structure, limits), `NoMatchingRecipient` (no stanza opened; decided
    without secrets for tagged stanzas), `DecryptionError` (every authentication failure: stanza
    open after tag match, header MAC, payload commitment, chunk tag, truncation), `SignerError`
    (V2.7), `CustodyError` (V2.9), `BadKey` (profile/key mismatch). Precedence specified.
  - **Streaming semantics:** chunks are released only after verification; the default file API writes
    to a temporary name and renames only after the final chunk (and, if signed, the signature)
    verifies; random access verifies the header MAC and the final chunk first.
  - **Limits:** payload ≤ 4 PiB; AD ≤ 64 KiB; NRECIP ≤ 1 024; total header ≤ 2 MiB.
  - **Padding (FLAGS bit 2):** Padmé padding of the plaintext length inside the payload.
  - **Security analysis table** (property, adversary, assumption, evidence) and **"what an observer
    learns"** table; the composition argument skeleton (V2.11).
- **Accept:** spec reviewed by a second session; the prototype
  (`seal2_merged.py`, adapted to this text) reproduces it.

### V2.2 Python reference *(sec, TSEAL)*
- **Depends on:** T6.1 (`cryptography` backend), T6.2 (seed-only keys).
- **Change:** `tessera-seal/python/tessera_seal_v2.py` on `cryptography >= 51` only (`hpke`, `mlkem`,
  `mldsa`, `AESGCM`; Cobblestone from the library if present, else a ≤ 40-line chunk loop checked
  against the Wycheproof chunked-encryption file). API: `seal_stream(src, dst, recipients, ad,
  profile, signer=None, pad=False)`, `open_stream(src, dst, identities, expected_ad,
  trusted_signers=None, require_signer=False)`, `rewrap(env, identity, new_recipients)`,
  `inspect(env)` (no secrets), one-shot wrappers, `key_id(pub)`.
- **Accept:** 27-case tamper matrix rejected; equivocating sender rejected with zero plaintext
  released; re-wrap leaves payload bytes identical; 256 MiB round trip with constant memory.

### V2.3 v2 vectors (draft) *(TSEAL)*
- **Change:** `tessera-seal/conformance/vectors-v2-draft/` (outside the freeze glob until V2.12):
  structural and limit negatives; tamper matrix (stanza, tag, header MAC, AD, salt, commitment, each
  chunk, truncation, reorder, splice, extension); equivocating sender; multi-recipient opens; rewrap;
  anonymous recipients; padding; a synthetic > 4 GiB stream (generated input, not inline hex);
  profile/key mismatch; signed and unsigned envelopes, forwarded-signature and stripped-signature
  rejects (V2.7); expired and wrong-identity epoch bundles (V2.8). Byte-exact KATs come from a private
  derandomisation seam in the Go test suite (`mlkemtest`) since `cryptography` has none; Python and
  Rust consume them verify-only. Consume upstream Wycheproof `hpke_mlkem1024_*` and chunked-encryption
  files for the primitive layers.

### V2.4 Go port *(sec, TSEAL)*
- **Change:** `tessera-seal/go/v2/` on `crypto/hpke` (`MLKEM1024()`, `MLKEM1024P384()`),
  `crypto/mldsa` (go.mod floor 1.27, D14), stdlib AES-GCM and HKDF; chunk loop checked against
  Wycheproof (no third-party module). Accepts `crypto.Decapsulator` recipients (V2.9).

### V2.5 Rust port *(sec, TSEAL)*
- **Change:** `tessera-seal/rust` v2 module: RFC 9180 key schedule written over the pinned `ml-kem`,
  `hkdf`, `sha2` (new pin) and `aes-gcm` (about 60 lines, tested against Wycheproof HPKE files); the
  P-384 half via a pinned RustCrypto `p384` (D14) or profile 0x02 deferred in Rust; `ml-dsa` exact
  pin for the signer. No `unsafe`.

### V2.6 Harness support *(TESS)*
- **Change:** v2 ops in the Python, Go and Rust runners (`open`, `open_should_fail`, `inspect`,
  `rewrap_then_open`), totals in `expected.json` under a draft section; cross-port matrix (every
  Tier 1 port seals, every other opens) on PRs touching `tessera-seal/`.

### V2.7 Post-quantum sender authentication *(sec, TSEAL)*
- **Change:** FLAGS bit 0 ("signed"). The plaintext stream ends with an encrypted trailer:
  `SIGNER_KID(48) | N(2) | RECIPIENT_KIDS(48·N, sorted) | SIG(4 627)`, ML-DSA-87, hedged, **empty
  FIPS 204 context** (JDK limitation; domain separation in the message), over
  `M = "tseal v2 sig\0" ‖ PROFILE ‖ SIGNER_KID ‖ SHA-512(AD) ‖ RECIPIENT_KIDS ‖ SHA-512(plaintext) ‖
  len64(plaintext)`. Because the trailer is inside the ciphertext, an outsider cannot strip or
  replace it; because it lists the intended recipients, a recipient that forwards to someone else
  fails verification (the recipient's own kid must be in the list); because it covers the plaintext
  digest, a co-recipient that swaps the payload fails. `open_stream(..., trusted_signers,
  require_signer)` fails closed with `SignerError`. Documented limits: non-repudiation (no
  deniability); a recipient can decrypt and re-sign as itself; archival re-wrap preserves the
  signature but verification then needs the original recipient kid, which the archive records.
  Signer keys are 32-byte ML-DSA seeds.
- **Vectors:** verify-only signed envelopes (deterministic signatures from Go/Rust for KATs).

### V2.8 Forward secrecy with epoch recipient keys *(sec, TSEAL)*
- **Change:** an **epoch bundle** = ML-DSA-87 signature by a long-term identity key over
  `"tseal v2 epoch\0" ‖ identity kid ‖ PROFILE ‖ epoch public key ‖ not_before ‖ not_after ‖ seq`.
  `seal` to an epoch bundle verifies it against a pinned identity and refuses expired bundles
  (default lifetime 7 days, 1 day overlap). On receipt the recipient calls `rewrap` to an archive key
  (or a KMS key) and destroys the epoch seed at `not_after` + grace. Copies captured in transit
  become unopenable once the seed is destroyed; the archived copy is protected by the archive key
  only. `tessera-seal/docs/forward-secrecy.md` states exactly this, including that deletion is only
  as good as backups and snapshots allow.

### V2.9 KMS and HSM recipients *(sec, TSEAL)*
- **Change:** extends T6.5 and TPQ.3 to v2: an identity may be a decapsulator (Go
  `crypto.Decapsulator`, Python callable `enc -> shared_secret`); HPKE opens through it with one
  remote call. Back ends (AWS KMS, Google Cloud KMS, PKCS#11) stay outside the library as examples and
  MUST verify the TLS session negotiated a hybrid post-quantum group, failing closed with
  `CustodyError` otherwise. Rate-limit guidance: tagged stanzas mean at most one remote call per
  matching stanza.

### V2.10 Migration from v1 *(TSEAL)*
- **Change:** `reseal_v1_to_v2(env_v1, priv_v1, recipients_v2, ...)` in Tier 1 ports (decrypt v1,
  seal v2, streaming where v1 permits); v1 suite 0x06 users move to profile 0x02. v1 decoders remain
  forever; no new v1 suites.

### V2.11 Composition argument *(sec, TSEAL)*
- **Change:** `tessera-seal/docs/v2-security-argument.md`: reductions for confidentiality (HPKE
  IND-CCA2 per recipient + chunked-encryption), key commitment (HMAC-SHA-512 collision resistance
  under adversarial keys, 256-bit), recipient consistency (header MAC), sender authentication and
  recipient binding (EUF-CMA of ML-DSA-87 + the trailer being encrypted), forward secrecy (deletion
  model), and what is not claimed (deniability, traffic analysis beyond padding, attested release).

### V2.12 External review and freeze gates *(sec, TSEAL)*
- **Gate to freeze profile 0x01:** an outside cryptographer has reviewed V2.1 and V2.11; all review
  findings closed; Phase 1 gate enforced; V2.3 vectors pass in Python, Go and Rust.
- **Gate to freeze profile 0x02:** the above plus draft-ietf-hpke-pq published as an RFC with KEM
  0x0051 unchanged (D15).
- **At freeze:** 0x06 becomes *assigned* in `REGISTRY.md`; vectors move into the freeze glob
  (append-only from then on); LaTeX whitepaper chapter generated from SPEC-v2.md; packages leave 0.x
  only per T10.3.
- **Review route:** C2SP Discourse / CFRG list questions first, then one paid review scoped to
  SPEC-v2.md and V2.11 (the standard parts are out of scope, which keeps the cost down).

### V2.13 Tier 2 ports *(TSEAL)*
- **After freeze:** C (HPKE key schedule written by hand over OpenSSL's ML-KEM, since OpenSSL's HPKE
  has no ML-KEM ids), TypeScript (`@noble/post-quantum` ML-KEM/ML-DSA), Java (JDK HPKE lacks KEM
  0x0042; hand-written schedule), C++ and CPython bindings over C.

### V2.14 Documentation and invariants *(TSEAL)*
- **Change:** `tessera-seal/CLAUDE.md` and the security invariants gain the v2 rules (header MAC
  verified before payload; single `DecryptionError` for authentication failures; file key from OS
  CSPRNG; derived nonces only via chunked-encryption; profile/key consistency; signer trailer
  encrypted; no "Kyber" naming); the `tessera-seal-impl` skill; README "use this when" (multiple
  recipients, KMS-held ML-KEM-1024 keys, CNSA primitive set, PQ sender authentication, streaming);
  release notes with Security considerations.

---

## Phase 4 — TesseraMark brought under process and redesigned (kept, not removed)

TesseraMark currently has no whitepaper, release notes, CI, harness coverage, `CLAUDE.md`, skill or
registered ticket prefix, two confirmed high-severity design flaws, and a single intended consumer
marked "proposal; not implemented" (`tessera-mark/RATIONALE.md:90`). Because no consumer has issued
marks, the format may still change its wire before 1.0; its current vectors are declared pre-1.0.

### T4.1 Onboard TesseraMark into the family's documentation *(TMARK)*
- **Closes:** `docs-governance-0` (remaining), `docs-governance-11`, `packaging-api-11` (names).
- **Change:** add `tessera-mark/CLAUDE.md` (invariants, build/test commands), `tessera-mark/docs/`
  with `release-notes/CHANGELOG.md` and a first entry for `298f8dd`, the skill
  `.claude/skills/tessera-mark-impl/SKILL.md`, and TesseraMark rows in `README.md`, `SECURITY.md`,
  `AGENTS.md`, root `CLAUDE.md` (project list, skills table, invariants). Update security invariant 2
  (first keyed variant: constant-time equality now applies) and invariant 7 (KMAC256/FF1 sources per
  language). Rename the crate and npm package to the cleared names and set `publish = false` /
  `"private": true` until Phase 4 exits.

### T4.2 Experimental banner *(TMARK)*
- **Closes:** interim mitigation for `mark-design-0` and `mark-design-1`.
- **Change:** banner on `SPEC.md` and `README.md`: "v0, experimental; the accusation probability in
  §5.2 is invalid (see T4.3); a decoded mark MUST NOT be used as the basis of an accusation."
- **Accept:** banner present before any other Phase 4 work lands.

### T4.3 Redesign decision and spec v0.2 *(sec, TMARK)* — blocked on D7
- **Closes:** `mark-design-1` (high), `mark-design-0` (high), `mark-design-2`, `mark-design-11`,
  `mark-design-13`, `namespace-architecture-3`, `mark-design-7`.
- **The conflict:** keyless direct decode needs whitening that is the same for every session, which
  lets anyone who observed one cycle of a victim's stream (or knows the victim's code) stamp the
  victim's mark on other content (40/40 trials). Per-session whitening stops the stamping (rebuild
  falls to chance) but removes direct decode (0/200 identified) and forces scoring every candidate.
- **Options:**
  - **A.** Per-session pattern from a published Tardos-family code; decode only by scoring candidates
    with a bound over independent segments. Strongest evidence, highest decode cost.
  - **B (recommended).** Two layers. Keep the session-independent word as a *locator* that narrows
    candidates and is explicitly non-evidentiary (observation-forgeable). Accusation requires a
    second, keyed per-session layer scored against the located candidates, with the corrected bound.
  - **C.** Keep v0.1 and forbid accusations entirely (a pure tracing hint). Cheapest; weakest.
- **Spec changes (all options):** correct the false-match bound to count independent positions only:
  `min(1, N · P[Bin(L_cov, 1/2) ≥ j])` with floor `N/2^L`, never over repeated cycles; choose a
  profile width that meets the stated `< 1e-9` threshold at the stated N (TM32 cannot: 3.6e-9 at
  1e6); drop the "96 s identification" claim unless recomputed; label birthday figures as expected
  pair counts or compute probabilities; put the PRP mode (KMAC-Feistel vs FF1), profile and key epoch
  into the record so a wrong-mode decode is an error, not a wrong index; state collusion resistance
  (or its absence) with the code's proven bound.
- **Process:** write the spec change and a reproduction harness first (the audit's one-cycle
  re-stamp and two-colluder ranking become failing tests that must pass after the change); external
  review of the accusation math before 1.0 (T4.11).

### T4.4 FIPS mode *(sec, TMARK)*
- **Closes:** `mark-design-6`.
- **Change:** either raise the KMAC check tag to at least 32 bits (SP 800-185 floor) in FIPS mode and
  enforce SP 800-38G domain and tweak limits in the exported FF1, or remove "FIPS mode" from the
  spec.

### T4.5 Implementation fixes across Python, Rust, TypeScript *(TMARK)* *(one PR per port)*
- **Closes:** `mark-design-5`, `mark-design-9`, `mark-design-10`, `mark-impl-3`, `mark-impl-4`,
  `mark-impl-5`, `mark-impl-6`, `mark-impl-7`, `mark-impl-11`.
- **Change:** constant-time comparison for the check and binding tags and a `verify_binding` API;
  `false_match_probability` rejects `agreements > observations` (no silent 0, no debug panic);
  range-check every code and word (no silent truncation, no bare `OverflowError`); checked u64
  arithmetic in `sequence()`; one text grammar and one error code per malformed input in all ports;
  zeroise key temporaries and the AES schedule (or drop the "zeroized on drop" claim); implement the
  §6 record string encodings (Base64URL 22 / Crockford 26 with the pad-bit rule) or delete them from
  the spec; remove dead `BAD_PROFILE` or wire it.

### T4.6 Python is the complete reference *(TMARK)*
- **Closes:** `mark-impl-2`, `packaging-api-11` (re-vendored Keccak).
- **Change:** add FF1 mode and `false_match_probability` to `tessera-mark/python/tessera_mark.py`;
  regenerate `ff1.json` from Python, not Rust; use `hashlib` SHAKE/cSHAKE (KMAC built on it) instead
  of a vendored Keccak.

### T4.7 TesseraMark vectors *(TMARK)*
- **Closes:** `mark-impl-1`, `mark-impl-12`, `mark-design-8`.
- **Change:** negative vectors for all 13 SPEC error codes, decoder, text-form and range negatives;
  encode 64–80-bit values as decimal strings or hex, never bare JSON numbers; make `context.json` a
  normal vector file; vectors for the corrected false-match function; cite the KMAC KAT as NIST
  Sample #4 everywhere and add a multi-block KMAC KAT. Freeze the vectors (append-only) when spec
  v0.2 is accepted.

### T4.8 TesseraMark in the harness and CI *(TMARK + TESS)*
- **Closes:** `harness-core-1` (mark part), `ci-release-supply-3` (mark part).
- **Change:** conformance runners for Python, Rust and TypeScript (and Go after T4.10) under
  `tools/conformance/`; the mark vector directory in `run.sh`; expected totals in `expected.json`;
  unit suites in `verdict`. Python mark tests take about 245 CPU-seconds today: split the slow
  statistical tests into a nightly-equivalent job triggered on PRs touching `tessera-mark/`.

### T4.9 TesseraMark whitepaper *(TMARK)*
- **Change:** `tessera-mark/latex/` with the normative spec (from `SPEC.md` v0.2), threat model,
  accusation analysis, and a Security analysis table (property, adversary, assumption, evidence);
  built by `latex.yml`; tracked `TesseraMark_Whitepaper.pdf`.

### T4.10 Go port *(TMARK)* — blocked on D12
- **Change:** `tessera-mark/go/` with KMAC256 built on `cSHAKE256` from the Go standard library (no
  new dependency) and FF1 on `crypto/aes`; passes all mark vectors.

### T4.11 Exit criteria for Phase 4
- Spec v0.2 accepted; both design highs closed with the reproduction tests passing; mark in the
  harness and CI; whitepaper built; one external reviewer has read the accusation analysis before any
  1.0 label or any use as evidence.

---

## Phase 5 — A supportable core

### T5.1 One support table and a tier rule *(TESS)* — blocked on D4
- **Closes:** design P06 (reshaped).
- **Change:** a single support table in `SECURITY.md` (project × language: tier, platforms, minimum
  toolchain, seal runner, hybrid, last line-by-line review commit). README, CLAUDE.md files and port
  READMEs link to it. Change CLAUDE.md "Polyglot discipline" step 3: new behaviour lands in Tier 1
  ports; other ports are conformance-only and must keep passing the frozen vectors or be removed by a
  decision record. Correct the authority order where it names the C header as ABI authority for
  formats where C is not Tier 1. Replace the "eight languages in lockstep" promise at `README.md:142`.

### T5.2 Classify the C++ ports correctly *(TID, THASH)*
- **Change:** record that `tessera-id/cpp` and `tessera-hash/cpp` are independent implementations
  (no C include), not bindings; only `tessera-seal/cpp` wraps C.

### T5.3 NOT-DOING list *(TESS)*
- **Change:** `docs/NOT-DOING.md` from `docs/strategic-backlog.md`: ASCII armour, age plugin
  (TP-130), unified CLI (TP-131), HQC suite 0x07, AEGIS, Java hybrid port (TP-033 equivalent), UUIDv8
  and masked-timestamp variants, PostgreSQL extension (TP-132), TP-134/135/138/139/140, IETF drafts —
  each with a reopen condition. New variant or suite bytes only after N gated merges (N = 20) and
  after the audit highs are closed. Exception: v2's variant byte 0x06 is allocated with status
  *draft* by V2.0 and becomes permanent only at V2.12.

### T5.4 Platform and toolchain coverage *(TESS)*
- **Closes:** critic gap "single platform", `seed_id-13`.
- **Change:** add to `verdict`, for Tier 1 ports only: macOS and Linux arm64 legs, the declared minimum
  toolchain of each language, and a non-blocking latest-toolchain leg; C: a 32-bit build and an
  emulated big-endian (qemu s390x) unit run; Windows only where a CSPRNG path exists (C/C++ TesseraID
  currently has none: `tessera_id.hpp:137` is `#error`; either add `BCryptGenRandom` or declare
  Windows unsupported). Fix the C/C++ portability mismatches in `seed_id-13`.

---

## Phase 6 — TesseraSeal key model and custody

### T6.1 Python ML-KEM from `cryptography` *(sec, TSEAL)* — D11
- **Closes:** `seed_seal-3` (code half), `seed_seal-10`, `ci-release-supply-6` (Python part).
- **Change:** `tessera_seal.py` uses `cryptography >= 48` `MLKEM1024PrivateKey.from_seed_bytes` and
  `decapsulate`; import-time check that the backend has ML-KEM; remove the process-global
  `set_drbg_seed` hook from the public module (move derandomisation into
  `conformance/scripts/` only). kyber-py and pycryptodome become generator-only requirements. Pin
  exact versions in a lockfile used by CI.
- **Accept:** all frozen seal records pass with zero calls into kyber-py; decapsulation < 1 ms.

### T6.2 The 64-byte seed is the only private-key interchange form *(sec, TSEAL)* *(one PR per port)*
- **Closes:** critic gap "key interchange broken across ports", `seal-kem-input-validation-8`,
  `seal-kem-input-validation-10`.
- **Change:** Python keeps and returns the seed (96 bytes for 0x06: seed ‖ X25519 scalar); C gains
  `tessera_seal_keypair_from_seed` for 0x01/0x02 beside the hybrid entry (the expanded struct stays
  as the in-memory form, ABI unchanged); C++ and CPython follow C; Java per T2.3/T2.4; Go, Rust and
  TypeScript already load seeds — TypeScript stores the seed itself. Importing an expanded-only key is
  a `BadKey`-class error except through an explicit `legacy_expanded` entry kept for decrypting old
  envelopes in ports whose library accepts it.
- **Migration note:** keys made by the shipped Python keygen hold no seed and cannot be converted;
  they must be re-issued (acceptable while there are no users; say so in release notes).

### T6.3 `key_interchange.json` *(TSEAL)*
- **Change:** append-only vector file: seed → public key; one envelope every port must open;
  must-reject records for a 3 168-byte expanded key and for a mismatched public key (checked by
  encapsulate-then-decapsulate where the runtime cannot re-derive the public key, e.g. JDK 27).
  Document the 86-byte seed-only PKCS#8 (22-byte prefix) with one vector; no PKCS#8 API.

### T6.4 Key identifier helper and routing recipe *(TSEAL)*
- **Closes:** critic gap "no key id; rotation needs trial decryption".
- **Change:** `key_id(pub) = SHA-384("tessera key id v1" ‖ suite ‖ public_key)` (48 bytes; SHA-384 so
  the same definition serves v2's CNSA profile, see V2.1) as an API helper
  in Tier 1 ports with vectors; document the routing recipe (first 8 bytes of the key id at the start
  of AD, read with the existing `peek_ad`). No wire change; an on-wire recipient tag comes with v2 (V2.1).
  State that a static hint links envelopes to a recipient.

### T6.5 Decapsulator interface *(sec, TSEAL)*
- **Closes:** design P14 (stage 1), `seal-plugin-cli-4` (spec half).
- **Change:** `decrypt_with_decapsulator(envelope, decapsulate, suite, expected_ad)` in Python and
  `DecryptWith(env, crypto.Decapsulator, suite, expectedAD)` in Go (suites 0x01/0x02), through the
  existing uniform failure path, with a custody-failure error class distinct from `DecryptionError`
  and `BadKey`; Rust next. Replace whitepaper §11's WRAP_KEY/UNWRAP_KEY plugin frames with this one
  contract (KEM ciphertext in, 32-byte secret out). CI runs every frozen decrypt vector through a
  decapsulate-only shim. KMS/HSM back ends live outside the library as ~30-line examples that check
  the KMS TLS session negotiated a post-quantum group and fail closed; docs state that custody caps
  harvest resistance at that channel.

### T6.6 Plugin, keyfile and CLI *(sec, TSEAL)* — blocked on D5
- **Closes (by deletion, recommended):** `seal-plugin-cli-2`, `seal-plugin-cli-3`, `seal-plugin-cli-5`,
  `seal-plugin-cli-7`, `seal-plugin-cli-8`, `seal-plugin-cli-9`, `seal-plugin-cli-11`,
  `seal-plugin-cli-13`, `seed_seal-2`, `seed_seal-9`, `seed_seal-12`, and `seal-plugin-cli-4` (rest).
- **Change (D5 = delete):** remove `tessera-seal/plugin/`, `tessera_seal_cli.py`, `cli.py`, the
  `argon2-cffi` dependency and whitepaper §11; storage guidance becomes "keep the seed in a KMS, HSM
  or secret manager"; update CLAUDE.md invariant "Plugin protocol owns key-on-disk".
- **Change (D5 = keep):** one PR per finding: atomic, non-following, 0600 key writes that refuse to
  overwrite; authenticate the embedded public key (AEAD associated data over header, KDF block, key
  id, public key); KDF floors and caps; reject empty passphrases; legacy-upgrade preserves the key;
  CLI uses the library decrypt (delete the second, non-constant-time path), supports `--suite 0x02`
  and binary AD, maps errors to distinct exit codes and removes partial plaintext on failure; URI
  grammar with a checksum; tests for every subcommand, run in `verdict`.

---

## Phase 7 — A conformance kit that tests what it claims

### T7.1 Runners report; one judge decides *(TESS)* *(multi-PR)*
- **Closes:** `harness-core-0`, `harness-core-4`, `harness-core-5`, `harness-core-6`, `harness-core-7`,
  `harness-core-12`, `seal-ts-java-4`.
- **Change:** each runner prints `name ok <hex>` / `name err <CLASS>` / `name unsupported <why>` per
  record; `tools/conformance/judge.py` owns expected values, error classes, the SKIP allow-list and
  totals. First, the point fixes: the C++ runner calls the library for binary reject records
  (`conformance_runner.cpp:189-197`); TypeScript, Java and CPython runners stop pre-deciding length or
  variant; the Python runner stops chaining `decode()` after text decoders; the CPython runner fails
  when the extension is not loaded; C, C++ and Java runners use a real JSON parser (or the judge
  passes pre-parsed hex lines) and never skip a comparison on a missing key. Extend the closed error
  enum to TesseraID and TesseraHash; ports whose exceptions do not map (Java, TypeScript, CPython)
  get library fixes first.

### T7.2 Append the missing records *(one PR per project)*
- **Closes:** `harness-core-8`, `harness-core-9`, `seed_hash-10`, `seed_id-15`,
  `harness-seal-scripts-1`, `harness-seal-scripts-11`, `seal-kem-input-validation-11`,
  `seal-ts-java-8` (unread vector files).
- **Change:** TesseraHash: `hash_only` at 135, 136, 137, 271, 272, 273 bytes; verify with the last
  digest byte flipped and with a wrong variant; confusables; small tampering. TesseraID: HLC
  merge-rule lattice (about 40 records through the existing `hlc_overflow` op, including observing
  `(pt+60000, 0xFFFF)`); text forms carrying variants 0x01 and 0x03; Crockford I, L, O.
  TesseraSeal: hybrid 0x06 commit-tag, AEAD-tag and nonce negatives; `commitment.json` exercised
  through the library's commitment code in C, Go and Rust; malformed public keys (coefficient ≥ q),
  low-order and all-zero X25519, tampered private keys. Every vector file is read by every port that
  claims the operation.

### T7.3 Encrypt direction without a public derandomisation hook *(sec, TSEAL)*
- **Closes:** `harness-seal-scripts-2`.
- **Change:** op `seal.encrypt(pub, pt, ad, suite, ts_ms, ctr)`; the judge checks header fields equal
  the inputs and the Python reference decrypts the result; `encrypt_should_fail` records for
  suite/key mismatch, oversize AD, coefficient ≥ q and all-zero X25519. Byte-exact encrypt KATs
  (`encrypt.json` with `m[32]`, `x_eph_sk[32]`) are consumed only inside each port's own unit suite
  through a private test seam (Go `mlkemtest.Encapsulate1024`, Rust `encapsulate_deterministic`,
  OpenSSL `ikme`), never through an exported or runner-reachable symbol. Reason: with fixed KEM
  randomness, timestamp and counter, two plaintexts share key and nonce (`ct1 ⊕ ct2 = pt1 ⊕ pt2`).

### T7.4 New pure ops *(THASH, TID)*
- **Change:** `tessera_hash_hash_at {timestamp_ms, counter, content_hex}` vectors including the
  `MAX_TIMESTAMP` boundary; `gen_step` op for Standard/TesseraHash/sender generators (start state,
  clock, expected timestamp, counter range) generated from Python (after T8.1).

### T7.5 Upstream vector sets *(TESS)*
- **Closes:** `seed_hash-2`.
- **Change:** `tools/upstream-vectors/` pinned by commit and SHA-256: NIST ACVP SHAKE-256 and SHA3-256
  for `common/c/keccak.c`, `common/c/hkdf_sha3.c` and `common/java` Keccak; Wycheproof
  `hmac_sha3_256`, `mlkem_1024_encaps`, `mlkem_1024_keygen_seed`, `mlkem_1024_semi_expanded_decaps`
  and `x25519` at key import, turned into port-level `BadKey`/`DecryptionError` records. Add the
  Keccak KAT target to `common/c/Makefile` and the Java tests.

### T7.6 Canary mutants *(TESS)*
- **Closes:** design P03 (reshaped); every surviving mutant in Appendix B.
- **Change:** `tools/invariants/canaries.toml`, at most ~40 entries: per Tier 1 port one anchored
  mutant each for binary variant rejection, full-digest verify, constant CSPRNG, the commitment check
  on each decrypt path (incl. hybrid), the encrypt-side suite/key check and the single error class;
  `killed_by[]` lists the records or tests (any may kill). Runs in `verdict` on PRs touching a port
  or `tools/`. Add a per-port test "two IDs have different 32-byte tails" and a CI grep banning
  non-CSPRNG APIs (`Math.random`, `java.util.Random`, `rand()`, `thread_rng`). Each entry states what
  it does not show (e.g. "constant RNG caught; RNG source not verified").

### T7.7 Constant-time evidence that can fail *(sec, TSEAL)*
- **Closes:** `seed_seal-8`, `seal-ts-java-7`, critic gap "Rust decrypt timing differs ~7% by
  failing check".
- **Change:** C: compute the decrypt verdict at `tessera_seal.c:903` and `:1314` as one bitwise mask;
  `tools/ct/memcheck.sh` (Valgrind with secrets marked undefined) over `ct_eq`, the verdict, HMAC
  and HKDF, calibrated with two planted leaks (early return on commitment mismatch; `memcmp` on the
  tag) that must be reported; callgrind instruction counts across failure classes within 0.5 % at
  1 KiB and 1 MiB. Rust: decide whether the pinned AEAD crate's tag-before-decrypt order is acceptable
  (the 4.5 % instruction gap) and either restructure (verify commitment and AEAD tag both before
  branching) or document it. TypeScript AES-GCM and Java ChaCha: same restructure or a documented
  "not constant-time" label. Amend `tessera-seal/latex/sec09_failure_modes.tex:28` and
  `tessera-seal/CLAUDE.md` to one consistent rule ("no secret-dependent timing; failure class is
  determined by attacker-chosen bytes") instead of the synthetic-key pad, which measurably made
  timing less uniform. Label Python and TypeScript ports "not verified constant-time".

### T7.8 Retire the timing-histogram gate *(TSEAL)*
- **Closes:** `harness-seal-scripts-7`, `seed_seal-13`.
- **Change:** remove `timing-histogram.py --profile ci` from the blocking path (its unmodified readings
  spanned 59 µs and three runs gave FAIL, WARN, WARN); keep it as a manual diagnostic. Rename
  `kyberslash_regression.json` records' description to what they test (functional decapsulation
  rejection) and reword `docs/security-audit-v1.2.md:42` so neither is called a KyberSlash
  mitigation; the mitigation is the pinned post-patch library (T10.4).

### T7.9 Differential-fuzz documentation and coverage *(TESS)*
- **Closes:** `harness-core-11`, `harness-seal-scripts-13`.
- **Change:** implement the confusable-folding and bad-alphabet mutations the docs claim, or delete the
  claims; add a TesseraSeal leg (decrypt-side structural mutation across Tier 1 ports).

### T7.10 Fuzz harnesses that reach the interesting code *(TSEAL)*
- **Closes:** `seal-c-family-11`, critic gap "Go fuzz seeds cannot reach an accepting decrypt".
- **Change:** C fuzz harness seeds with valid envelopes for 0x01, 0x02, 0x06 and a known key so
  successful decrypt and AD comparison are reachable; build with ASan+UBSan; test
  `BUF_TOO_SMALL`. Go fuzz seed corpus with valid envelopes; Rust `cargo fuzz` target likewise.

### T7.11 Unit suites consume the frozen vectors *(one PR per port)*
- **Change:** every port's own test suite loads the frozen vector files (e.g. `tests/vectors.rs`);
  measured effect on tessera-hash/rust: cargo-mutants kills 95 → 121 of 174.

---

## Phase 8 — TesseraID and TesseraHash correctness

### T8.1 Generators never stall *(sec, TID + THASH + TSEAL)* *(spec PR, then one PR per port)*
- **Closes:** `generators-concurrency-0`, `generators-concurrency-1`, `generators-concurrency-2`,
  `generators-concurrency-5`, `generators-concurrency-11`, `generators-concurrency-12`, `seed_id-7`,
  `seal-c-family-10`.
- **Change (spec erratum first):** replace the exhaustion spin in
  `tessera-id/latex/sec03_part2_spec.tex:57-78` (and the TesseraHash and TesseraSeal sender text): on
  counter exhaustion use `last_ts + 1`; read the clock once per call; never move backward; return
  `ClockRangeError` only for a reading `< 0` or `≥ 2^48`, leaving state unchanged; expose
  `lead_ms()` (last_ts − clock) so callers can alarm. No resync or strict policy enum. Python first
  (`tessera_id.py:147-149` reads the clock twice), then each port (about one line each; the C carry
  change already passed 21/21). Pre-1970 readings no longer poison C, C++, CPython and Go TesseraHash.
  Replace the C/C++ clock hook with one that cannot be optimised into a non-terminating spin at -O3;
  give Java TesseraHash a clock hook.
- **Vectors:** `gen_step` records (T7.4) for exhaustion, step-back and the `2^48−1` edge.
- **Note:** `tessera-id/CLAUDE.md` "timestamp clamps, never goes backward" stays true.

### T8.2 HLC rules *(sec, TID)* *(multi-PR)*
- **Closes:** `seed_id-8`, `seed_id-9`, `seed_id-2`, `seed_id-6`, `generators-concurrency-4`,
  `generators-concurrency-13`, `c-family-id-hash-8`.
- **Change:** reject observations whose variant byte is not 0x02 (Python `observe()` accepts 0x7f);
  export `HLC_MAX_DRIFT_MS` in Rust and TypeScript; make Rust's default HLC process-wide (it is
  per-thread); fix the C HLC data race (reproduced) and lock the CPython extension's generator; make
  `set_max_drift_ms` in C++ thread-safe; correct every locking statement (README, AGENTS.md,
  CLAUDE.md) to a per-port table. D6: append the record observing `(pt+60000, 0xFFFF)` → emits
  `pt+60001` as today's conformant behaviour, document that lagging peers will reject it and point to
  the tightening override; if the owner chooses the emit bound instead, that is a separate erratum.
- **Optional:** commit the TLA+ models with per-node clocks and a skew parameter as a manual
  `make proofs` target (design P16 reshaped); exhaustive small-scope property tests on the Python
  reference in `tessera-id/python/test_spec_properties.py` (strict order for every clock sequence,
  same-clock acceptance, wire = state at `2^48−1`, Crockford order = byte order, ASCII-only decoding).

### T8.3 C text decoders *(sec, THASH, TID)*
- **Closes:** `seed_hash-4`, `c-family-id-hash-4`.
- **Change:** bound every read by the provided length (no read past the terminator of a short
  string); write to the output only after the whole input validates (or zero it on error) and say so
  in the header.

### T8.4 `common/c` hygiene *(sec, TESS)*
- **Closes:** `c-family-id-hash-6`, `c-family-id-hash-7`.
- **Change:** `tessera_hkdf_sha3_256_expand` rejects `out_len` above `255 × 32` before any arithmetic;
  define `tessera_sha3_256(NULL, 0)`; zeroise HMAC/HKDF key material with a non-elidable wipe.
  Run consuming projects' tests (CLAUDE.md `common/` rule).

### T8.5 Test hooks out of the production API *(TID, THASH, TSEAL)*
- **Closes:** `seed_id-12`, `c-family-id-hash-10`.
- **Change:** clock-override hooks only under a test macro / Cargo feature / internal package; CPython
  extensions export only `PyInit_*` (`-fvisibility=hidden`) and call `tessera_csprng` directly.

### T8.6 Java TesseraID contract *(TID)*
- **Closes:** `seed_id-11` (per D4: fix if Java TesseraID stays; it is conformance-only either way).

### T8.7 Rust TesseraID dependencies *(TID)*
- **Closes:** `seed_id-10`.
- **Change:** remove the three unused runtime dependencies from `tessera-id/rust/Cargo.toml`.

### T8.8 TesseraHash error classes *(THASH)*
- **Closes:** `seed_hash-7`, `seed_hash-8`.
- **Change:** one range-error class across ports and docs; TypeScript error and range handling fixed.

### T8.9 Storage rule and capability threat model *(sec, TID)*
- **Closes:** critic gaps "sortable claim fails in the recommended column" and "bearer-capability
  positioning unreviewed"; design P11 (reshaped).
- **Change:** correct `tessera-id/latex/sec11_part10_migration.tex:14-15`: index form is the 41-byte
  binary value (`bytea` with `CHECK (octet_length(id) = 41)`, `BINARY(41)`, `BLOB`); Crockford only in
  one case under a byte-order collation; Base64URL never as an ordered key (`BYTEA(41)` is not valid
  PostgreSQL). Add `tools/scripts/check-id-ordering.py` (stdlib `sqlite3`, Base64URL as negative
  control) to `verdict`. Write `tessera-id/docs/capability-threat-model.md`: an ID used as a
  credential is never stored, logged or used as associated data (store `SHA-256(id)` under a unique
  index, key the row with native UUIDv7); an ID used as a key is not a credential; reconcile
  `tessera-id/docs/positioning.md` with the umbrella text that calls IDs public.

### T8.10 TesseraHash: identity is the tail *(THASH)*
- **Closes:** `pq-claims-10` (dedup part), `seed_hash-5`.
- **Change:** delete the sentence at `tessera-hash/latex/sec01b_why.tex:6`; normative text: the
  64-byte tail is the content identity and the only deduplication key; two 0x03 values MUST NOT be
  compared to deduplicate; the 9-byte header is an unauthenticated creation receipt; document the
  multihash form `0x19 0x40 ‖ tail` and the per-port one-shot size limits (TypeScript and Java below
  2 GiB). Add `same_content(a, b)` in Tier 1 ports.

### T8.11 Cross-project build links and consumption paths *(TESS)*
- **Closes:** `namespace-architecture-11`, `ci-release-supply-9`.
- **Change:** tessera-hash Go tests resolve without `go.work`; documented Go and npm consumption
  paths work from a clean directory (a CI job installs each documented path).

### T8.12 C-family coverage holes *(TID, THASH)*
- **Closes:** `c-family-id-hash-12`.
- **Change:** tests for every TesseraHash binding in the TesseraID CPython extension (nine untested),
  the `hash_at` error path, Keccak rate boundaries; ASan/UBSan runs of the C unit suites in
  `verdict`.

### T8.13 One Keccak permutation in `common/c` *(THASH)*
- **Closes:** `seed_hash-3` (code half).
- **Change:** `hkdf_sha3.c:48` carries a second Keccak permutation; make it call the one in
  `keccak.c`; optionally unroll the permutation (2.2–2.6× on gcc, ~5 % on clang) behind ACVP vectors
  (T7.5). Streaming TesseraHash waits for a named user (T12.6).

---

## Phase 9 — TesseraSeal port hardening

### T9.1 C reference *(sec, TSEAL)*
- **Closes:** `seal-c-family-4`, `seed_seal-11`, `seal-c-family-12`, `packaging-api-2`,
  `seal-c-family-3`, `benchmarks-perf-3`, `benchmarks-perf-10`.
- **Change:** report allocation and internal failures as an internal-error class, not as
  authentication failure, bad key or RNG failure; secret hygiene per `seed_seal-11` (wipe on every
  path, API edges); `tessera-seal.pc` carries `Requires.private: libcrypto` and correct `-L`; stop
  exporting the test hook and internal primitives; add a version macro; `make test` sets the rpath so
  libcrypto loads; `make bench` compiles on Linux (`benchmarks-perf-5`); `setup.py` finds OpenSSL via
  `pkg-config`; cache the imported ML-KEM private key in a decryption context instead of re-importing
  (and re-running OpenSSL's pairwise test) on every call; hash the commitment input in place instead
  of copying the whole ciphertext (3× → 2× peak memory).

### T9.2 CPython seal extension *(sec, TSEAL)*
- **Closes:** `seal-c-family-1`, `seal-c-family-9`, `seal-interop-matrix-4`,
  `seal-kem-input-validation-6`.
- **Change:** free both key objects on every keygen path; release the GIL around crypto; match the
  Python reference's argument and error handling; enforce suite/key consistency; report malformed
  hybrid envelopes with the right error, not "sk must be 3168 bytes". Default build works (T9.1).

### T9.3 C++ wrapper *(TSEAL)*
- **Closes:** `seal-interop-matrix-8`.
- **Change:** an empty envelope is `InvalidLength`, not an internal error.

### T9.4 TypeScript port *(sec, TSEAL)*
- **Closes:** `seal-interop-matrix-3`, `seal-ts-java-1`, `seal-ts-java-3`, `seal-ts-java-9`,
  `seal-ts-java-11`, `seal-interop-matrix-6`.
- **Change:** upgrade `@noble/post-quantum` (pinned 0.5.4 accepts non-canonical ML-KEM public keys)
  and `@noble/curves` to the releases with the upstream fixes; explicit FIPS 203 modulus check on
  import regardless; runtime type checks on every argument (a string AD must throw); `peekAd` returns
  a copy; private keys are non-serialisable objects; default encrypt uses a monotonic sender like
  Python; reject out-of-range counter and negative timestamp.

### T9.5 Java port *(sec, TSEAL)*
- **Closes:** `seal-ts-java-2`, `seal-ts-java-12`, `seal-ts-java-11` (Java half).
- **Change:** name the JCA provider explicitly (SunJCE / SUN) so a BouncyCastle registered first cannot
  silently supply the cryptography; encode frozen wire labels as US-ASCII bytes, never the platform
  charset; default encrypt uses a monotonic sender.

### T9.6 Rust port *(sec, TSEAL)*
- **Closes:** `seed_seal-4`, `seed_seal-5`, critic gap "clippy deny-level lint on a no-op timing pad".
- **Change:** reject an all-zero X25519 shared secret (Python, Go and C already do); use `zeroize` on
  key material (or remove the dependency and the audit statement claiming it); remove the timing pad
  that computes nothing (T7.7 decides the timing rule); `cargo clippy -D warnings` in `verdict`.

### T9.7 Cross-port API and error consistency *(TSEAL)*
- **Closes:** `packaging-api-8`, `seal-kem-input-validation-5`, `seal-interop-matrix-7`,
  `seal-interop-matrix-11`, `seal-kem-input-validation-12`.
- **Change:** specify error precedence for double faults in the whitepaper and align ports; one stage
  and error class for malformed recipient public keys (no leaked library exceptions); align encrypt
  defaults (counter source) and error names; specify timestamp sentinels (TS = 0, `2^64−1`) and align
  Go/C-family; write the randomness inventory (which ports satisfy "OS CSPRNG only" directly and which
  through a library DRBG seeded from the OS) into the security invariant text.

### T9.8 Line-by-line review of Go and Rust TesseraSeal *(sec, TSEAL)*
- **Closes:** critic gap "Go and Rust seal ports never reviewed line by line".
- **Change:** a recorded review (`tessera-seal/docs/reviews/<date>-go.md`, `-rust.md`) by a session or
  person other than the author of the code, against the whitepaper and the Python reference; record
  the reviewed tree hash in the support table (T5.1). Findings become tasks.

### T9.9 Hybrid suite 0x06 posture *(TSEAL)*
- **Closes:** `seed_seal-7` (decision half).
- **Change:** decision record: 0x06 is frozen legacy (its combiner omits the recipient X25519 public
  key and matches no registered hybrid); its successor is v2 profile 0x02, MLKEM1024-P384 (HPKE
  0x0051) verbatim (V2.1); migration via V2.10.

---

## Phase 10 — Release engineering and supply chain

### T10.0 Rename the project to Ostrakon *(TESS)* — D2 decided 2026-12-04
- **Scope:** product and package names (`tessera-id` → `ostrakon-id`, `tessera-hash` → `ostrakon-hash`,
  `tessera-seal` → `ostrakon-seal`, `tessera-mark` → `ostrakon-mark`; TesseraID → OstrakonID, etc.),
  directories, Go module paths, Rust crates, npm and PyPI names, Java packages (`com.tessera` →
  `com.ostrakon`), C symbol prefixes (with the old prefixes kept as deprecated aliases for one release),
  docs, whitepapers, skills, CLAUDE.md files, the GitHub repository name (GitHub redirects the old URL).
- **Must not change:** any byte on the wire or in a frozen vector. Frozen KDF and domain labels
  (`"pqcrypt v1 ..."`, and any other label that feeds a hash, KDF or MAC) keep their exact bytes;
  the 139 frozen vector records that contain the word "tessera" keep it (ERRATA/NOTICE explains). The
  ticket prefixes (TID, THASH, TSEAL, TESS, TMARK) stay as historical project codes.
- **Before starting:** a trademark search for "Ostrakon" in software and security classes (owner);
  re-check the registries (crates.io, PyPI, npm) the day of the change.
- **Sequencing:** one mechanical PR after the in-flight wave merges and before any further wave, so
  no open PR has to be rebased across the rename; generated by a script that is committed with the PR,
  verified by the full harness and every unit suite.
- **Accept:** `git grep -i tessera` matches only frozen labels, frozen vectors, historical release notes
  and decision records, ERRATA, and the rename record itself.

### T10.1 One publisher *(TESS)* — D3 decided 2026-12-04 (hub)
- **Closes:** `harness-seal-scripts-4`, `harness-seal-scripts-9`, `ci-release-supply-8`.
- **Change (D3 = hub):** publish from the hub with path-prefixed tags; archive the mirrors after
  pointing their READMEs at the hub; delete `tools/mirror/`. **(D3 = mirrors):** generate mirrors in
  hub CI from the tag (not the working tree), validate arguments before deleting anything, keep
  `.git` and lockfiles, attest the mirror tree hash.

### T10.2 Fix `release.yml` and artefacts *(TESS)*
- **Closes:** `ci-release-supply-7`, `packaging-api-6`, `packaging-api-10`, `packaging-api-12`.
- **Change:** remove `--no-verify` and `-DskipTests`; LICENSE and NOTICE inside every wheel, sdist,
  crate, npm tarball and jar; exclude bench, fuzz and test programs from production artefacts;
  `mvn package` runs the tests; correct or implement the `py.typed` claim; artefact lint and a
  console-script smoke test in a clean environment run on every PR touching packaging; GitHub artifact
  attestations and trusted publishing for Tier 1 only.

### T10.3 One version story *(TESS)*
- **Closes:** `packaging-api-4`, `docs-governance-12`.
- **Change:** `docs/versioning.md` with three axes (wire byte: immutable; spec document: vMAJOR.MINOR;
  package: semver per language, reset to 0.9.x until an external review; vector kit: kit-N). Check the
  public mirrors for existing v1.x tags before resetting. TesseraMark stays 0.x.

### T10.4 Lockfiles and advisories *(sec, TESS)*
- **Closes:** `ci-release-supply-5`, `ci-release-supply-12`, `ci-release-supply-6` (remaining).
- **Change:** update the two locked Rust crates with RustSec advisories and the yanked one; reconcile
  `Cargo.lock` with the invariant-7 pin list and update stale metadata; `cargo audit`, `npm audit`,
  `pip-audit` and `govulncheck` in `verdict`; Python lockfile for CI; a provider-version matrix
  (JDK 24–27, OpenSSL 3.5.x and 4.x, Go 1.26/1.27) instead of a CycloneDX file.

### T10.4a Always-latest policy (owner requirement, 2026-12-04) *(sec, TESS)*
- **Rule:** every dependency, toolchain, runner image and CI action is kept on its newest stable
  release, including major versions. Builds stay reproducible: lockfiles and exact pins remain, and
  "latest" is delivered by refreshing them continuously.
- **Change:** (1) one-time upgrade of everything to latest (branch `chore/upgrade-latest-deps`);
  (2) Dependabot version updates (or Renovate) for cargo, gomod, npm, pip, maven and github-actions,
  grouped per ecosystem, every update PR gated by `verdict`; (3) a `latest` leg in `verdict` that
  ignores locks and resolves the newest releases and toolchains on every PR, non-blocking but
  reported, so a breaking release is seen the day it ships; (4) CLAUDE.md invariant 7 restated as
  "one pinned source per primitive, kept at its latest release" instead of fixed version numbers;
  (5) a `tools/scripts/check-latest.sh` report (current vs latest per manifest) run in the gate.
- **Accept:** `check-latest.sh` reports zero outdated entries after each merge of the update PRs.

### T10.5 Licence headers *(TESS)*
- **Closes:** `docs-governance-10`.
- **Change:** SPDX-License-Identifier in all 163 tracked source files (script); fix NOTICE's Keccak
  provenance pointer; a CI check for missing headers.

### T10.6 Distribution posture record *(TESS)*
- **Closes:** `packaging-api-5`.
- **Change:** align Go import paths and the Java groupId with D2/D3 and the name-clearance record.

### T10.7 First tag *(TESS)* — gate
- **Change:** tag `0.9.0` for Tier 1 packages only when: D1 closed, D2 decided, all audit highs
  closed, `verdict` enforced for 20 consecutive merges, release pipeline rehearsed green, and one
  outside reviewer or adopter exists. Record release and vector digests in an existing public
  transparency log (design P15 salvage).

---

## Phase 11 — Performance claims backed by captures

### T11.1 Every published number has a capture *(one PR per project)*
- **Closes:** `benchmarks-perf-1`, `benchmarks-perf-2`, `benchmarks-perf-4`, `benchmarks-perf-5`
  (doc half), `benchmarks-perf-6`, `benchmarks-perf-8`, `benchmarks-perf-9`, `benchmarks-perf-11`,
  `benchmarks-perf-12`.
- **Change:** committed capture files (host, toolchain, CPU-time) behind every table; the 1 MiB seal
  cost attributed to the HMAC-SHA3 commitment (89–94 %), not the AEAD; fix the Rust ARMv8
  explanation; remove the uncaptured seal comparison table or capture it; documented bench commands
  that exist and run; the hash whitepaper's described harness exists or the text goes; ID whitepaper
  quotes the captured C 1.07M and Go 4.0M ops/s; ULID baseline draws CSPRNG per ID; one methodology
  across languages; `methodology.md` reflects the workspace profile pins.

---

## Phase 12 — Gated roadmap (start only when the gate opens)

| ID | Item | Gate | First step |
|----|------|------|------------|
| T12.1 | ~~TesseraSeal v2~~ | **Moved to Phase 3A** (owner decision 2026-12-04) | — |
| T12.2 | ~~Sender authentication~~ | **Moved to V2.7** | — |
| T12.3 | Attested key release into confidential-computing environments (design P14 stage 3). Epoch keys (stage 2) **moved to V2.8** | v2 frozen; a named user with a TEE deployment | Propose an ML-KEM wrap option to key brokers upstream |
| T12.4 | Witnessed evidence recipe (design P15) | An outside party asks for a receipt it will verify with its own code | Until then: T3.2 and T10.7 cover it |
| T12.5 | Formal models beyond the property pack (design P16) | — | Manual `make proofs` with TLA+ and CBMC only; point any bounded checker at `tessera-seal/c` length and header parsing first |
| T12.6 | Streaming TesseraHash (`new/update/finalize` in all Tier 1 ports, chunk-split vectors) (design P10) | A named user; TesseraHash test gaps closed (T7.2, T8.12) | — |
| T12.7 | TesseraID locator / typed checksummed token / SQL kit (design P11 full) | A named deployment | Keep `id_profile.py` as a sketch outside the tree |
| T12.8 | Upstream contributions (design P17 salvage) | Phase 1 done | Add pyca, RustCrypto and Node rows to the IETF pqc-certificates matrix; review Wycheproof PR 272; report library bugs found (e.g. noble non-canonical keys) as ordinary issues |
| T12.9 | Format identification (design P18 salvage) | — | Ship the 7-line libmagic rule for TesseraSeal and a `peek_header`-based inspect example; a how-to page for finding classical-recipient ciphertext with existing tools |

---

## Workstream PQ — every feature post-quantum safe (owner requirement, added 2026-12-04)

**Definition used here.** A feature is post-quantum safe when no property it claims can be broken
by an attacker with a cryptographically relevant quantum computer, now or retroactively
(harvest-now, decrypt-later or forge-later). Concretely:

1. Confidentiality and key establishment use ML-KEM (alone or in a standard hybrid); no
   classical-only key exchange anywhere secret material travels, including the channel to a KMS.
2. Authenticity, where offered, uses ML-DSA (alone or in a standard hybrid); classical signatures
   may appear only alongside a post-quantum one.
3. Symmetric keys are 256-bit (AES-256, ChaCha20, KMAC256, HMAC-SHA3 with 256-bit keys).
4. Hash outputs used for collision resistance are at least 256 bits, and the document states the
   resulting NIST category.
5. Random identifiers draw at least 256 bits from the OS CSPRNG.

**Current state, checked against the code:** classical public-key cryptography appears only in
TesseraSeal's hybrid suite `0x06` (X25519 alongside ML-KEM-1024, so not a weakness). TesseraMark uses
AES-256 FF1, KMAC256 and keys of at least 32 bytes. TesseraHash uses SHAKE-256 with 512-bit output.
TesseraID uses 256 random bits. So every *shipped* primitive already meets 1–5. The gaps are in what
surrounds them:

| Gap | Why it fails the definition | Task |
|---|---|---|
| No sender or origin authentication anywhere | Not unsafe but absent; users fill it with classical signatures | TPQ.5 (now), V2.7 |
| KMS custody path may run over classical TLS | The 32-byte secret returns over that channel (AWS fell back to plain X25519 with OpenSSL 3.0) | TPQ.3, V2.9 |
| Release provenance (Sigstore attestations, git tags) is ECDSA/Ed25519 | A future quantum forger could forge old provenance | TPQ.4 |
| Seal commitment is 256-bit (collision category 2) under a category 5 KEM | Strength mismatch, undocumented | TPQ.6 (v1 documented), V2.1 (64-byte header MAC) |
| Hybrid `0x06` matches no standard; combiner omits the recipient X25519 key | Fallback is non-standard | T9.9, V2.1 profile 0x02 |
| "Quantum-safe" compliance meaning (CNSA 2.0) not met: SHA3-256 in the key schedule | Buyers who mean CNSA 2.0 are not served | V2.1 profile 0x01 |
| No forward secrecy | One later key compromise opens everything harvested | T3.5, TPQ.8, V2.8 |
| Claims on TesseraID/TesseraHash apply quantum algorithms where they do not apply | Overclaim, not a weakness | T3.4 |

### TPQ.1 Make post-quantum safety an enforced invariant *(sec, TESS)*
- **Change:** add the five rules above as security invariant 9 in `CLAUDE.md`, the
  `tessera-security` skill checklist and `SECURITY.md`. Add a CI check in `verdict`: classical
  public-key APIs (`X25519`, `ECDH`, `ECDSA`, `Ed25519`, `RSA`, `secp*`, `P-256/384`) may appear in
  source only inside an allow-listed hybrid code path (today: suite `0x06` in each port); symmetric
  key constants below 32 bytes fail the check.
- **Accept:** adding a classical-only primitive anywhere else turns `verdict` red.

### TPQ.2 Per-feature post-quantum statement *(TESS)*
- **Change:** one table in `SECURITY.md` and each spec: property, quantum attack considered, resulting
  security level (NIST category), assumption, evidence. TesseraID: unguessability 256 bits, no
  quantum-specific attack; TesseraHash: SHAKE-256/512 collision and preimage levels; TesseraSeal:
  ML-KEM-1024 category 5, AEAD 256-bit keys, commitment level (TPQ.6); TesseraMark: AES-256 and
  KMAC256 keys (Grover leaves about 128-bit security), short tags limited classically, not by quantum.
  Replaces the marketing claims removed in T3.4.

### TPQ.3 Post-quantum channel for key custody *(sec, TSEAL)*
- **Change:** extends T6.5. The decapsulator examples MUST verify the TLS session to the KMS negotiated
  a hybrid post-quantum group (e.g. `X25519MLKEM768`) and fail closed otherwise; document the minimum
  client stacks (OpenSSL ≥ 3.5, Go ≥ 1.24 with default `tlsmlkem`). Test against each documented
  endpoint in an opt-in job.

### TPQ.4 Post-quantum release signatures *(sec, TESS)*
- **Change:** extends T10.2. Alongside GitHub attestations (classical), sign each release's digest
  manifest with ML-DSA-87 (OpenSSL 3.5+ `pkeyutl`), publish the public key in `SECURITY.md` and the
  repository, and document verification. Sign tags with an SSH `mldsa44-ed25519` hybrid key once
  OpenSSH 10.6 is available on the maintainer's machine.

### TPQ.5 Post-quantum sender authentication *(sec, TSEAL)*
- **Now:** document how to sign before sealing with existing post-quantum tools: OpenSSL CMS with
  ML-DSA-87 (RFC 9882) and SSHSIG with `mldsa44-ed25519` keys, with a worked example and the rule
  that the signature must name the recipient. No new format.
- **Built:** the ML-DSA-87 signer trailer inside v2 (V2.7).

### TPQ.6 Commitment strength *(sec, TSEAL)*
- **Change:** document v1's 32-byte commitment as 128-bit collision resistance (category 2) in the
  spec; v2 uses a 64-byte HMAC-SHA-512 header MAC keyed from the file key (category 5, V2.1).

### TPQ.7 Standard hybrid and CNSA 2.0 profile for the successor *(TSEAL)*
- **Change:** delivered by V2.1: profile 0x01 (ML-KEM-1024, HKDF-SHA-384, AES-256-GCM, SHA-384/512
  only) and profile 0x02 (MLKEM1024-P384 verbatim; X-Wing excluded because its ML-KEM-768 is below
  category 5). State that v1 is not CNSA 2.0 compliant.

### TPQ.8 Limit what one key compromise exposes *(TSEAL)*
- **Change:** extends T3.5. Key-rotation guidance (rotate recipient keys on a schedule; re-seal
  long-lived data to the new key and destroy the old seed), using the key id helper (T6.4) to route.
  Expiring signed recipient keys are built in V2.8.

**Order:** TPQ.1, TPQ.2 and TPQ.5 (now part) with Phase 3; TPQ.3 with T6.5 and V2.9; TPQ.4 pulled
forward to Phase 1 (sign the vector-kit and source digests from the first gated merge on); TPQ.6–TPQ.8
with Phase 3A.

---

## Not doing (with reopen conditions)

- A lab or scoreboard for other projects' formats (upstream Wycheproof and the IETF matrix exist).
- An own transparency log, a PostgreSQL ledger, SLH-DSA checkpoints.
- A Lean/hax executable specification, Kani as a gate, Tamarin/ProVerif models.
- A harvest-exposure scanner binary.
- New v1 suites (CNSA profile, AEGIS, HQC) — the CNSA-honest construction is v2 profile 0x01.
- A generated-constants pipeline or claims ledger (one registry file and the "no numbers outside the
  harness" rule instead).
- Calendar-timer enforcement (weekly crons, sunset dates, auto-demotion bots): GitHub disables
  scheduled workflows after 60 idle days.

---

## Appendix A — Finding traceability (all 207 distinct findings)

Generated from the audit register; each finding appears exactly once as "primary task". Duplicates
in the register inherit their canonical finding's task.

Counts: 207 distinct (13 high, 71 medium, 101 low, 22 info); every one is assigned.

| Finding | Sev | Area | Finding (short) | Task(s) |
|---|---|---|---|---|
| `ci-release-supply-10` | high | CI, release and supply chain | Go-public blockers remain open and the decision records contradict each other and the repository | T0.1, T0.2, T0.3 |
| `ci-release-supply-2` | high | CI, release and supply chain | The documented merge gate was unpassable for four months while commits kept landing on main | T0.3, T1.3 |
| `docs-governance-0` | high | Documentation and governance | TesseraMark (variant 0x05) was merged outside every documented governance rule | T0.7, T4.1 |
| `pq-claims-0` | high | Post-quantum claims | Canonical Pattern 2 (hash of plaintext as AD) publishes a plaintext fingerprint and does not stop content substitution | T3.1 |
| `pq-claims-1` | high | Post-quantum claims | TesseraID is sold as making audit logs unforgeable, but anyone can mint, copy or back-date a valid ID | T3.2 |
| `pq-claims-2` | high | Post-quantum claims | 'One in three frontier training runs generates a UUIDv7 collision' is wrong by about nine orders of magnitude | T3.3 |
| `seed_hash-0` | high | TesseraHash and common/ | CPython tessera_hash_hash_at returns uninitialised stack memory when the timestamp is out of range | T2.2 |
| `seed_id-3` | high | TesseraID | TesseraID whitepaper comparison numbers are arithmetically wrong | T3.3 |
| `mark-design-0` | high | TesseraMark | Accusation gate math is invalid: false_match_probability / SPEC 5.2 count repeated cycles as independent trials and certify innocents below 1e-9 | T4.2, T4.3 |
| `mark-design-1` | high | TesseraMark | Keyless framing: one observed cycle of a victim's stream (or just the victim's code) lets an attacker stamp the victim's mark on any part of the asset | T4.2, T4.3 |
| `seal-interop-matrix-0` | high | TesseraSeal | Java port: key generation and the whole test suite fail on JDK 27 (ML-KEM PKCS#8 seed encoding) | T2.3 |
| `seal-ts-java-0` | high | TesseraSeal | Java port cannot run on JDK 24, its documented floor and the JDK its only CI job installs | T2.3 |
| `seed_seal-1` | high | TesseraSeal | C, C++ and CPython-extension TesseraSeal cast plaintext and ciphertext lengths to int | T2.1 |
| `namespace-architecture-0` | med | Architecture | "9-byte shared header TS\|\|VAR\|\|CTR" is false for TesseraSeal and TesseraMark; the normative text contradicts its own table | T3.9 |
| `ci-release-supply-3` | med | CI, release and supply chain | Most stated invariants have no automatic check; TesseraMark has no CI at all | T1.3, T4.8 |
| `ci-release-supply-6` | med | CI, release and supply chain | Python crypto dependencies are open-ended floors with no lockfile, and the gate installs the newest release | T6.1, T10.4 |
| `ci-release-supply-7` | med | CI, release and supply chain | release.yml drafts unsigned artifacts with no provenance, and several artifacts are defective | T10.2 |
| `ci-release-supply-8` | med | CI, release and supply chain | Mirror generator deletes its target before validating arguments and emits mirrors without lockfiles or provenance | T10.1 |
| `ci-release-supply-9` | med | CI, release and supply chain | Documented Go and npm consumption paths fail | T8.11 |
| `harness-core-0` | med | Conformance harness | C++ runner decides binary reject records itself; the C++ library's validation is never called | T7.1 |
| `harness-core-1` | med | Conformance harness | Merge gate blocks on only 4 of 8 ports for id/hash, and TesseraMark is outside the harness | T1.3, T4.8 |
| `harness-core-2` | med | Conformance harness | build_lang masks a failed Go build and can leave stale Rust/CPython artifacts under test | T1.1 |
| `harness-core-3` | med | Conformance harness | Harness is green with zero executed tests: no pinned totals and no cap or allow-list on SKIP | T1.2 |
| `harness-core-4` | med | Conformance harness | `expected_error` is never compared and four runners accept any exception; a real TypeScript divergence is hidden | T7.1 |
| `harness-core-8` | med | Conformance harness | HLC merge rule is almost unpinned by KATs: 11 of 14 merge-rule mutants survive | T7.2 |
| `harness-core-9` | med | Conformance harness | TesseraHash KATs miss confusables, small tampering, wrong-variant verify, the SHAKE rate boundary and generation | T7.2 |
| `harness-seal-scripts-1` | med | Conformance harness | Hybrid suite 0x06 has no commit-tag, AEAD-tag or nonce negative vector: C hybrid decrypt can skip commitment verification and every suite stays green | T7.2 |
| `harness-seal-scripts-3` | med | Conformance harness | mirror.yml 'conformance gate' is two echo statements; README and decision doc say it enforces run.sh before release tags propagate | T1.6 |
| `harness-seal-scripts-4` | med | Conformance harness | sync-mirrors.sh copies cpython/java vendored sources from the working tree, not from <ref>, while SOURCE records the ref's SHA | T10.1 |
| `harness-seal-scripts-5` | med | Conformance harness | check-vector-freeze.sh misses deleted, renamed and dict-shaped vector files, is vacuous once a change is committed, and nothing runs it automatically | T1.4 |
| `harness-seal-scripts-6` | med | Conformance harness | Seal vector generator crashes at HEAD and 16 of the 69 shipped seal records cannot be regenerated from it | T2.6 |
| `harness-seal-scripts-7` | med | Conformance harness | Timing gate thresholds are miscalibrated in both profiles: readings on unmodified code spanned 59 us, and the manual profile's limit is below the refe | T7.8 |
| `docs-governance-1` | med | Documentation and governance | Normative specs and the shared C header still declare 0x05 reserved-future; many project-enumerating docs omit TesseraMark | T3.9 |
| `docs-governance-11` | med | Documentation and governance | Security invariants 2 and 7 and the security skill were not updated for the first keyed variant | T4.1 |
| `docs-governance-7` | med | Documentation and governance | Skills ('authoritative playbooks') contradict the code on the Crockford guard and are stale on hybrid status, commands, paths and ticket prefixes | T3.13 |
| `docs-governance-8` | med | Documentation and governance | tessera-seal status tables and per-language READMEs contradict SECURITY.md and CLAUDE.md on hybrid 0x06 support and test counts | T3.12 |
| `packaging-api-2` | med | Packaging and API | tessera-seal.pc cannot link: OpenSSL is only in Libs.private with no -L or Requires, for a static-only library | T9.1 |
| `packaging-api-4` | med | Packaging and API | Version 1.3.1 not bumped after public API changes; 'publish 1.3.1 as-is' would mislabel the release | T10.3 |
| `packaging-api-5` | med | Packaging and API | Distribution posture is stale: Go import paths and Java groupId conflict with the decided mirror and name-clearance records | T0.6, T10.6 |
| `packaging-api-6` | med | Packaging and API | No LICENSE or NOTICE file in any built artifact (wheel, sdist-less wheel, crate, npm tarball, jar) | T10.2 |
| `benchmarks-perf-1` | med | Performance claims | 1 MiB cost is dominated by the HMAC-SHA3 commit, not the AEAD; Rust ARMv8 explanation is wrong | T11.1 |
| `benchmarks-perf-2` | med | Performance claims | Seal whitepaper benchmark table has no capture behind it, contradicts the captures, and its ranking text is inverted | T11.1 |
| `benchmarks-perf-3` | med | Performance claims | C decrypt is slow because it imports the 3168-byte private key on every call, not because of 'an additional dispatch step' | T9.1 |
| `benchmarks-perf-4` | med | Performance claims | Documented bench commands don't exist or run nothing; the hash whitepaper describes a bench harness that doesn't exist | T11.1 |
| `benchmarks-perf-5` | med | Performance claims | The TesseraSeal C bench does not compile on Linux (documented reproduce command fails) | T9.1, T11.1 |
| `benchmarks-perf-6` | med | Performance claims | Id whitepaper quotes C 2.3M and Go 4.6M ops/s with no provenance; captures show 1.07M and 4.0M | T11.1 |
| `pq-claims-10` | med | Post-quantum claims | TesseraHash: dedup 'by equality of identifier alone' is false, the SHA3-512/SHAKE-256 parameters are misstated, and the 512-bit tail is justified only | T3.4, T8.10 |
| `pq-claims-3` | med | Post-quantum claims | The 'post-quantum identifier' headline applies Grover and BHT to random IDs, where neither has an oracle to run against | T3.4 |
| `pq-claims-4` | med | Post-quantum claims | 'Harvest-now, decrypt-later fails against anything sealed today' is unconditional, while the spec accepts a Module-LWE risk, offers a mitigation that  | T3.5 |
| `pq-claims-7` | med | Post-quantum claims | TesseraSeal's competitive table is false or stale on HPKE-PQ, age and MLS, and its 'only format offering both' claim does not hold | T3.6 |
| `pq-claims-9` | med | Post-quantum claims | Compliance statements that do not hold: 'exact CNSA 2.0 algorithm match', 'algorithms used in TesseraSeal are FIPS-approved', and a 16-bit KMAC tag be | T3.7 |
| `seed_hash-1` | med | TesseraHash and common/ | TesseraHash whitepaper quantum-security figures mix cost models and are stated as bounds | T3.4 |
| `seed_hash-2` | med | TesseraHash and common/ | No known-answer tests for the vendored Keccak in common/, and no test at the rate boundary anywhere | T7.5 |
| `seed_hash-3` | med | TesseraHash and common/ | The "single shared audited Keccak" claim is false: tessera-seal does not use common/c/keccak.c and hkdf_sha3.c carries a second Keccak permutation | T3.12, T8.13 |
| `seed_hash-4` | med | TesseraHash and common/ | TesseraHash C Base64URL decoder may read past the terminator of a short string | T8.3 |
| `seed_id-0` | med | TesseraID | Python reference Crockford decoders accept non-ASCII input and can raise IndexError | T2.5 |
| `seed_id-2` | med | TesseraID | Rust default HLC generator is per-thread while Python and Go use one process-wide generator | T8.2 |
| `seed_id-4` | med | TesseraID | TesseraID post-quantum claims are framed in hash-function terms that do not apply to a random identifier | T3.4 |
| `generators-concurrency-0` | med | TesseraID / TesseraHash | Standard and TesseraHash generators busy-spin for the rest of a clock regression (about N seconds, not one millisecond) in all 8 ports | T8.1 |
| `generators-concurrency-1` | med | TesseraID / TesseraHash | Clock is re-read after the exhaustion spin: Python TesseraID reference and Go/TypeScript/Java TesseraHash emit regressed or duplicate identifiers | T8.1 |
| `generators-concurrency-2` | med | TesseraID / TesseraHash | A pre-1970 clock reading wraps to a year-10889 timestamp and permanently poisons the generator in C, C++, the CPython extension and Go TesseraHash | T8.1 |
| `generators-concurrency-4` | med | TesseraID / TesseraHash | 'HLCGenerator is internally locked in every implementation' is false for C (data race reproduced), Rust and the CPython extension; other locking state | T8.2 |
| `mark-design-2` | med | TesseraMark | Default profile cannot meet its own accusation threshold: TM32 false accept 3.6e-9 at 1e6 sessions vs the < 1e-9 rule; the '96 s' identification never | T4.3 |
| `mark-design-6` | med | TesseraMark | 'FIPS mode' is not supportable as written: 12-16-bit KMAC check tag is below the SP 800-185 MAC floor, and the exported FF1 enforces no SP 800-38G lim | T4.4 |
| `mark-impl-1` | med | TesseraMark | Conformance vectors exercise 4 of the 13 SPEC error codes and no decoder, text-form or range negatives | T4.7 |
| `mark-impl-2` | med | TesseraMark | Python 'reference' lacks FF1 mode and false_match_probability; ff1.json is generated from Rust and the normative probability has no vectors | T4.6 |
| `seal-c-family-1` | med | TesseraSeal | CPython extension leaks both key objects on every keygen call | T9.2 |
| `seal-interop-matrix-3` | med | TesseraSeal | TypeScript port encrypts to non-canonical ML-KEM-1024 public keys (FIPS 203 modulus check is ineffective in the pinned @noble/post-quantum 0.5.4) | T9.4 |
| `seal-plugin-cli-2` | med | TesseraSeal | keygen write path: silently overwrites an existing key, is not atomic, follows symlinks, and leaves the key world-readable until chmod | T6.6 |
| `seal-plugin-cli-4` | med | TesseraSeal | Whitepaper section 11 and the protocol spec describe a plugin architecture that does not exist | T6.5, T6.6 |
| `seal-plugin-cli-5` | med | TesseraSeal | CLI cannot use documented wire features: `encrypt --suite 0x02` always crashes and `--ad` cannot carry the canonical binary TesseraID | T6.6 |
| `seal-plugin-cli-7` | med | TesseraSeal | Legacy-keyfile upgrade advice replaces the key; PBKDF2-era legacy files stop unwrapping once argon2-cffi is installed | T6.6 |
| `seal-plugin-cli-8` | med | TesseraSeal | No tests for the CLI or the plugin subcommands, and the plugin test module is not run by any workflow | T6.6 |
| `seal-ts-java-1` | med | TesseraSeal | TypeScript's exact dependency pins hold back two upstream security fixes; hybrid decrypt time depends on the recipient's X25519 key | T9.4 |
| `seal-ts-java-2` | med | TesseraSeal | Java never names a JCA provider, so BouncyCastle registered first silently supplies all the cryptography | T9.5 |
| `seal-ts-java-3` | med | TesseraSeal | TypeScript does no runtime type checks: a string AD silently voids AD binding | T9.4 |
| `seal-ts-java-4` | med | TesseraSeal | Neither suite checks that bad commit tag and bad AEAD tag map to DecryptionError; vector error kinds are ignored and keyless records assert nothing | T7.1 |
| `seed_seal-0` | med | TesseraSeal | TesseraSeal provides no sender authentication and the documents never say so; the chunking recipe claims a property it does not have | T3.5 |
| `seed_seal-12` | med | TesseraSeal | Plugin and keyfile minor issues | T6.6 |
| `seed_seal-13` | med | TesseraSeal | The KyberSlash regression vector and the timing-histogram CI gate cannot detect what their names claim | T7.8 |
| `seed_seal-2` | med | TesseraSeal | The embedded public key in the .tseal-key-v1.1 keyfile is not authenticated | T6.6 |
| `seed_seal-3` | med | TesseraSeal | Documents describe the Python ML-KEM dependency as constant-time and audited, while the installable CLI and plugin decapsulate long-term keys with it | T3.8, T6.1 |
| `seed_seal-5` | med | TesseraSeal | Rust TesseraSeal declares zeroize but never uses it; the internal audit says zeroisation was verified | T9.6 |
| `seed_seal-6` | med | TesseraSeal | Java generateKeypairFromSeed ignores the seed | T0.4, T2.4 |
| `namespace-architecture-10` | low | Architecture | Agility: TesseraID and TesseraHash have no parameter field, so any algorithm or size change costs a global namespace byte and rejection updates in eve | T3.9 |
| `namespace-architecture-11` | low | Architecture | Cross-project code links are test and packaging only, and partly broken: tessera-hash Go tests do not resolve outside go.work; the TesseraID CPython e | T8.11 |
| `namespace-architecture-3` | low | Architecture | TesseraMark PRP mode (KMAC-Feistel vs FF1) is not on the wire: wrong-mode decode returns a valid-looking wrong index | T4.3 |
| `namespace-architecture-6` | low | Architecture | Composition exists only in prose: nothing composes the formats in library code or gated tests, and the cited "TesseraID-as-AD" vectors contain no Tess | T3.1 |
| `namespace-architecture-8` | low | Architecture | Timestamp inside the content identifier is a liability for every documented composition; the canonical patterns fall back to an untagged 64-byte diges | T3.1 |
| `ci-release-supply-12` | low | CI, release and supply chain | Dependency truth table: locked graph diverges from the invariant-7 pin list and some lock metadata is stale | T10.4 |
| `ci-release-supply-5` | low | CI, release and supply chain | Locked Rust dependencies carry two RustSec advisories and one yanked crate; nothing scans for them | T10.4 |
| `harness-core-10` | low | Conformance harness | Fixed /tmp result and log paths: overlapping or other-user runs corrupt the printed summary or block the build | T1.1 |
| `harness-core-11` | low | Conformance harness | DIFFERENTIAL.md and the fuzzer header claim mutations the generator never produces | T7.9 |
| `harness-core-12` | low | Conformance harness | C, C++ and Java runners read vectors by string search without JSON unescaping; C skips a comparison when its key is missing | T7.1 |
| `harness-core-5` | low | Conformance harness | cpython runner passes 39 records with no extension loaded, contrary to the README's TP-027 claim | T7.1 |
| `harness-core-6` | low | Conformance harness | TypeScript, Java and cpython runners pre-decide binary length (Java also the variant) before the library is reached | T7.1 |
| `harness-core-7` | low | Conformance harness | Python reference runner chains decode() after the text decoders, so string-form unknown-variant records do not pin the reference | T7.1 |
| `harness-seal-scripts-10` | low | Conformance harness | C/Go/Rust seal runners SKIP unknown ops and all four accept vacuous or malformed records, with no expected-count pin to notice | T1.2 |
| `harness-seal-scripts-11` | low | Conformance harness | commitment.json does not exercise the library's commitment code in C, Go or Rust | T7.2 |
| `harness-seal-scripts-13` | low | Conformance harness | Differential-fuzz docs claim confusable-folding and bad-alphabet mutations the generator never emits; the fuzz has no TesseraSeal coverage | T7.9 |
| `harness-seal-scripts-2` | low | Conformance harness | Conformance harness never exercises encrypt in any language; a wire-incompatible sender passes the harness and its own unit tests | T7.3 |
| `harness-seal-scripts-9` | low | Conformance harness | sync-mirrors.sh re-sync deletes the existing mirror checkout, including .git and hand-added release gating, and several documented features do not exi | T10.1 |
| `vector-regeneration-7` | low | Conformance vectors | Seal whitepaper statements that contradict the reference or the shipped vectors | T3.12 |
| `vector-regeneration-8` | low | Conformance vectors | Seal whitepaper is silent where an implementer must guess or read generate.py | T3.12 |
| `docs-governance-10` | low | Documentation and governance | No source file carries a license header or SPDX tag, and NOTICE's Keccak provenance pointer leads nowhere | T10.5 |
| `docs-governance-12` | low | Documentation and governance | No single version story: manifests 1.3.1, whitepapers v1.0/v1.1/v1.3, vector tag v1.3.2, TesseraMark 0.1.0 / 'v1' / 'v0.1', zero git tags | T10.3 |
| `docs-governance-13` | low | Documentation and governance | Documented usage snippets, bench commands, links and line references that do not work | T3.12 |
| `docs-governance-4` | low | Documentation and governance | Remediation plan marks items DONE whose acceptance criteria are not met; backlog header overstates closure | T3.14 |
| `docs-governance-6` | low | Documentation and governance | Published root Tessera_Whitepaper.pdf is a stale build that contradicts the tracked latex/ build | T3.10 |
| `docs-governance-9` | low | Documentation and governance | Open release blockers per the repo's own records: IP carve-out, export notification, name reservation, tags, TesseraMark | T0.1, T0.2 |
| `packaging-api-10` | low | Packaging and API | Bench, fuzz and test programs ship inside production artifacts | T10.2 |
| `packaging-api-11` | low | Packaging and API | tessera-mark is publishable under names the clearance decision did not approve, and re-vendors Keccak in Python | T4.1, T4.6 |
| `packaging-api-12` | low | Packaging and API | mvn package runs zero tests; posture doc's py.typed claim is false for the installed wheels | T10.2 |
| `packaging-api-8` | low | Packaging and API | Encrypt and error API diverge across seal ports: Rust/Go/ext default to counter 0; ext error names differ from the Python reference | T9.7 |
| `benchmarks-perf-10` | low | Performance claims | One-shot seal holds about 3x (C) to 4x (Python) the plaintext in memory; docs only mention CLI buffering | T9.1 |
| `benchmarks-perf-11` | low | Performance claims | Bench methodology is inconsistent across languages that are compared in one table | T11.1 |
| `benchmarks-perf-8` | low | Performance claims | Cross-format bench: the ULID baseline skips the CSPRNG within a millisecond, so ULID-vs-TesseraID is not like for like | T11.1 |
| `benchmarks-perf-9` | low | Performance claims | Id whitepaper performance prose contradicts the captures | T11.1 |
| `seed_hash-10` | low | TesseraHash and common/ | TesseraHash conformance vector gaps | T7.2 |
| `seed_hash-7` | low | TesseraHash and common/ | TypeScript TesseraHash error and range handling | T8.8 |
| `seed_hash-8` | low | TesseraHash and common/ | TesseraHash range-error class differs between ports and from the documents | T8.8 |
| `seed_hash-9` | low | TesseraHash and common/ | TesseraHash dependency statements versus manifests | T3.12 |
| `seed_id-10` | low | TesseraID | tessera-id Rust crate declares three unused runtime dependencies | T8.7 |
| `seed_id-11` | low | TesseraID | Java TesseraID contract deviations | T8.6 |
| `seed_id-12` | low | TesseraID | Test-only clock override hooks are part of the production API surface | T8.5 |
| `seed_id-13` | low | TesseraID | C and C++ portability and documentation mismatches | T5.4 |
| `seed_id-15` | low | TesseraID | TesseraID conformance vector gaps | T7.2 |
| `seed_id-5` | low | TesseraID | Spec says text encodings are a bijection, which is false for Crockford | T3.4 |
| `seed_id-6` | low | TesseraID | An HLC generator can emit an ID that honest peers on the same clock reject | T8.2 |
| `seed_id-7` | low | TesseraID | Timestamp overflow and pre-1970 time are handled differently across ports | T8.1 |
| `seed_id-8` | low | TesseraID | HLC observation does not validate the observed variant byte | T8.2 |
| `seed_id-9` | low | TesseraID | HLC_MAX_DRIFT_MS is not exported in Rust or TypeScript although the spec says implementations MUST expose it | T8.2 |
| `c-family-id-hash-10` | low | TesseraID / TesseraHash | Extension .so exports the whole C API including test clock hooks; its internal tessera_csprng call binds through the PLT | T8.5 |
| `c-family-id-hash-11` | low | TesseraID / TesseraHash | Several statements about the C-family code are false or stale (limited ABI, BCryptGenRandom, Keccak reuse, API mirroring, -Werror cleanliness) | T3.12 |
| `c-family-id-hash-4` | low | TesseraID / TesseraHash | TesseraHash text decoders write attacker-chosen bytes into the output before returning an error, and the header does not say so | T8.3 |
| `c-family-id-hash-5` | low | TesseraID / TesseraHash | Extension tessera_hash_hash_at silently wraps out-of-range integers (ts mod 2^64, counter mod 2^32) | T2.2 |
| `c-family-id-hash-6` | low | TesseraID / TesseraHash | tessera_hkdf_sha3_256_expand reports success without writing output when out_len is near SIZE_MAX; tessera_sha3_256(NULL, 0) is UB | T8.4 |
| `c-family-id-hash-7` | low | TesseraID / TesseraHash | HMAC-SHA3-256 and HKDF leave key material on the stack (no zeroisation) | T8.4 |
| `c-family-id-hash-8` | low | TesseraID / TesseraHash | C++ HLCGenerator::set_max_drift_ms races with next() | T8.2 |
| `generators-concurrency-5` | low | TesseraID / TesseraHash | Clock-regression and exhaustion paths are untested and partly untestable: C/C++ hooks cannot release a spin at -O3, Java TesseraHash has no clock hook | T8.1 |
| `mark-design-10` | low | TesseraMark | Text-form parsing differs across the three ports, and several SPEC features have no implementation or vectors | T4.5 |
| `mark-design-11` | low | TesseraMark | Birthday figures are expected-pair counts labelled as probabilities (0.45 printed where the probability is 0.37) | T4.3 |
| `mark-design-5` | low | TesseraMark | First keyed variant has no constant-time equality: check tag compared with ==, binding tag has no verify API | T4.5 |
| `mark-design-7` | low | TesseraMark | Record and text forms carry no keyed tag, key epoch or PRP mode; the embedded word carries no profile, so mixed-profile assets need trial decoding | T4.3 |
| `mark-design-8` | low | TesseraMark | KMAC KAT is NIST Sample #4, not 'sample 6' as SPEC, README and three test names state; no multi-block KMAC KAT in any suite | T4.7 |
| `mark-design-9` | low | TesseraMark | false_match_probability returns 0 when agreements exceed observations (TS, Rust release); Rust debug panics | T4.5 |
| `mark-impl-11` | low | TesseraMark | SPEC section 6 record string encodings (Base64URL 22 / Crockford 26 with pad-bit MUST) are implemented in no port; BAD_PROFILE is dead code in Rust | T4.5 |
| `mark-impl-12` | low | TesseraMark | Vector files store 64- to 80-bit values as bare JSON numbers, and context.json is invisible to the freeze guard | T1.4, T4.7 |
| `mark-impl-3` | low | TesseraMark | Python to_text has no CODE_RANGE check: an out-of-range code silently encodes as another code's valid text | T4.5 |
| `mark-impl-4` | low | TesseraMark | Rust and TypeScript silently truncate out-of-range codes and words (equal check and binding for distinct codes); Python raises a bare OverflowError | T4.5 |
| `mark-impl-5` | low | TesseraMark | Unchecked u64 arithmetic in Rust: sequence() returns an empty result in release (panics in debug) near u64::MAX; false_match_probability panics in deb | T4.5 |
| `mark-impl-6` | low | TesseraMark | from_text accepts a different input language in each port and maps the same malformed text to different error codes | T4.5 |
| `mark-impl-7` | low | TesseraMark | 'Zeroized on drop' covers only the final key structs: key bytes stay in freed heap temporaries and the AES schedule is not wiped | T4.5 |
| `seal-c-family-10` | low | TesseraSeal | C sender context refuses to issue for the whole duration of a backward clock step | T8.1 |
| `seal-c-family-11` | low | TesseraSeal | Shipped fuzz harness cannot reach successful decrypt, suite 0x02, hybrid 0x06 or AD comparison, and runs without UBSan; BUF_TOO_SMALL is untested | T7.10 |
| `seal-c-family-12` | low | TesseraSeal | pkg-config file omits the OpenSSL dependency; test hook and internal primitives are exported; no version macro | T9.1 |
| `seal-c-family-13` | low | TesseraSeal | Header and README statements that contradict the code | T3.12 |
| `seal-c-family-3` | low | TesseraSeal | Out-of-the-box Linux builds fail: `make test` cannot load libcrypto, `make bench` does not compile, setup.py cannot find OpenSSL | T9.1 |
| `seal-c-family-4` | low | TesseraSeal | Allocation and other internal failures are reported as authentication failure, bad key or RNG failure | T9.1 |
| `seal-c-family-8` | low | TesseraSeal | TESSERA_SEAL_MAX_PLAINTEXT evaluates to 0 where size_t is 32 bits | T2.1 |
| `seal-c-family-9` | low | TesseraSeal | CPython binding holds the GIL for whole operations and diverges on argument and error handling | T9.2 |
| `seal-interop-matrix-4` | low | TesseraSeal | CPython extension cannot enforce suite/key consistency, though the whitepaper says all eight ports do | T9.2 |
| `seal-interop-matrix-6` | low | TesseraSeal | TypeScript, Java and CPython ext silently wrap an out-of-range counter and negative timestamp; the Python reference rejects them | T9.4 |
| `seal-interop-matrix-8` | low | TesseraSeal | C++ wrapper reports an empty envelope as an internal error instead of InvalidLength | T9.3 |
| `seal-kem-input-validation-5` | low | TesseraSeal | Malformed recipient public keys: ports disagree on stage and error class, and Python and TypeScript leak library exceptions | T9.7 |
| `seal-kem-input-validation-6` | low | TesseraSeal | CPython ext reports every malformed hybrid envelope as 'sk must be 3168 bytes' | T9.2 |
| `seal-kem-input-validation-7` | low | TesseraSeal | Docs claim low-order X25519 points are rejected at key construction, and that Python's X25519 is libsodium-backed | T3.12 |
| `seal-kem-input-validation-8` | low | TesseraSeal | Expanded private keys are validated differently per port; a non-canonical encoding decrypts in Python, TypeScript and Java but not in C | T6.2 |
| `seal-plugin-cli-11` | low | TesseraSeal | CLI error handling: every failure is exit 1, mostly as raw tracebacks; partial plaintext is left behind when the output write fails | T6.6 |
| `seal-plugin-cli-13` | low | TesseraSeal | Recipient URI grammar: plugin names containing '1' mis-parse, decoding is lenient and non-canonical, and there is no checksum | T6.6 |
| `seal-plugin-cli-3` | low | TesseraSeal | KDF-parameter 'caps' do not prevent resource exhaustion; there is no floor; empty passphrases are accepted | T6.6 |
| `seal-plugin-cli-9` | low | TesseraSeal | Passphrase channel: env-var warning is swallowed by CLI decrypt, no-tty fallback reads the protocol stream, and typing is limited to 120 s | T6.6 |
| `seal-ts-java-11` | low | TesseraSeal | Default encrypt path stamps counter 0 in TypeScript and Java; the Python default is a monotonic sender | T9.4, T9.5 |
| `seal-ts-java-12` | low | TesseraSeal | Java encodes the frozen wire labels with the platform default charset | T9.5 |
| `seal-ts-java-7` | low | TesseraSeal | Decrypt time reveals which check failed for large payloads (TypeScript AES-GCM suites, Java ChaCha suite); the Python reference is flat | T7.7 |
| `seal-ts-java-8` | low | TesseraSeal | Bounds and parse regressions survive both suites, two vector files are never read, and Maven runs no tests | T7.2 |
| `seal-ts-java-9` | low | TesseraSeal | TypeScript peekAd returns a live view for Node Buffer input, and private keys are plain serialisable objects | T9.4 |
| `seed_seal-10` | low | TesseraSeal | A process-global deterministic-encapsulation hook is reachable from the public Python API | T6.1 |
| `seed_seal-11` | low | TesseraSeal | C TesseraSeal secret hygiene and API edges | T9.1 |
| `seed_seal-14` | low | TesseraSeal | Naming and theory statements in the TesseraSeal whitepaper | T3.12 |
| `seed_seal-15` | low | TesseraSeal | TesseraSeal documentation drift bundle | T3.12 |
| `seed_seal-4` | low | TesseraSeal | Rust hybrid suite 0x06 accepts an all-zero X25519 shared secret that Python, Go and C reject | T9.6 |
| `seed_seal-7` | low | TesseraSeal | Hybrid combiner omits the recipient X25519 public key, unlike X-Wing | T3.12, T9.9 |
| `seed_seal-8` | low | TesseraSeal | The "synthetic-key AEAD verify on every failure path" constant-time claim is not implemented as documented | T7.7 |
| `seed_seal-9` | low | TesseraSeal | The Python CLI contains a second, non-constant-time decrypt path | T6.6 |
| `namespace-architecture-12` | info | Architecture | Root Tessera_Whitepaper.pdf is not the same build as latex/Tessera_Whitepaper.pdf | T3.10 |
| `ci-release-supply-13` | info | CI, release and supply chain | CLAUDE.md CI quick reference has drifted from the workflows and from current runner counts | T1.8 |
| `harness-core-13` | info | Conformance harness | Documented PASS totals disagree with each other and with the measured run | T1.2 |
| `vector-regeneration-11` | info | Conformance vectors | Whitepaper drift: 0x05 still reserved-future in three specs, a wrong KAT citation, and an ambiguous TesseraMark masking rule | T3.9 |
| `benchmarks-perf-12` | info | Performance claims | methodology.md says Rust profile pins are ignored; the workspace root now pins LTO and codegen-units=1 | T11.1 |
| `pq-claims-12` | info | Post-quantum claims | Standards alignment summary: FIPS 202/203 are cited and used correctly; HKDF, HMAC, GCM and ChaCha20-Poly1305 are normative but unreferenced; the key  | T3.15 |
| `pq-claims-13` | info | Post-quantum claims | Per-project answer: only TesseraSeal's ML-KEM key transport meets a need created by quantum computers; TesseraID and TesseraHash are larger numbers | T3.4 |
| `seed_hash-11` | info | TesseraHash and common/ | TesseraHash documentation drift bundle | T3.12 |
| `seed_hash-5` | info | TesseraHash and common/ | TesseraHash header fields are not bound to the digest and equality is full-width | T8.10 |
| `seed_id-14` | info | TesseraID | TesseraID documentation drift bundle | T3.12 |
| `c-family-id-hash-12` | info | TesseraID / TesseraHash | Coverage holes: TesseraHash bindings, the hash_at error path, Keccak rate boundaries and sanitizer runs are untested in-repo | T8.12 |
| `generators-concurrency-10` | info | TesseraID / TesseraHash | Whitepaper and README statements about the generators that do not match the code | T3.12 |
| `generators-concurrency-11` | info | TesseraID / TesseraHash | Specified generator algorithms, and where the HLC rules differ from Kulkarni et al. | T8.1 |
| `generators-concurrency-12` | info | TesseraID / TesseraHash | Clock-anomaly behaviour per port (results matrix) | T8.1 |
| `generators-concurrency-13` | info | TesseraID / TesseraHash | Locking per port and whether the documentation states it correctly (table) | T8.2 |
| `mark-design-13` | info | TesseraMark | Smaller overstatements in the threat model and rationale | T4.3 |
| `seal-interop-matrix-11` | info | TesseraSeal | Double-fault precedence differs: Rust checks length before key suite, and Java puts unknown-suite first | T9.7 |
| `seal-interop-matrix-13` | info | TesseraSeal | Documentation drift in the whitepaper and tessera-seal/CLAUDE.md | T3.12 |
| `seal-interop-matrix-7` | info | TesseraSeal | Timestamp sentinels differ: Go cannot emit TS=0, and C/C++/CPython ext turn 2^64-1 into wall clock | T9.7 |
| `seal-kem-input-validation-10` | info | TesseraSeal | Sub-item (b): altering a stored expanded key gives denial of decryption; z is unverifiable and the hash check is not tamper protection | T6.2 |
| `seal-kem-input-validation-11` | info | TesseraSeal | No conformance vector or in-suite test covers malformed public keys, low-order X25519 points or tampered private keys | T7.2 |
| `seal-kem-input-validation-12` | info | TesseraSeal | Sub-item (e): randomness inventory; 'OS CSPRNG only' is met through library DRBGs in C, Java and Python's X25519 | T9.7 |

Register entries recorded as duplicates (82) inherit the task of their canonical finding:

| Duplicate | Canonical | Task(s) |
|---|---|---|
| `benchmarks-perf-0` | `seed_seal-1` | T2.1 |
| `benchmarks-perf-7` | `generators-concurrency-0` | T8.1 |
| `c-family-id-hash-0` | `seed_hash-0` | T2.2 |
| `c-family-id-hash-1` | `generators-concurrency-0` | T8.1 |
| `c-family-id-hash-2` | `seed_hash-4` | T8.3 |
| `c-family-id-hash-3` | `generators-concurrency-2` | T8.1 |
| `c-family-id-hash-9` | `seed_id-0` | T2.5 |
| `ci-release-supply-0` | `seed_seal-3` | T3.8, T6.1 |
| `ci-release-supply-1` | `seal-interop-matrix-0` | T2.3 |
| `ci-release-supply-11` | `seal-c-family-3` | T9.1 |
| `ci-release-supply-4` | `harness-seal-scripts-3` | T1.6 |
| `docs-governance-2` | `docs-governance-0` | T0.7, T4.1 |
| `docs-governance-3` | `harness-seal-scripts-3` | T1.6 |
| `docs-governance-5` | `harness-core-13` | T1.2 |
| `generators-concurrency-3` | `seed_id-2` | T8.2 |
| `generators-concurrency-6` | `seed_id-6` | T8.2 |
| `generators-concurrency-7` | `seed_id-8` | T8.2 |
| `generators-concurrency-8` | `seed_id-7` | T8.1 |
| `generators-concurrency-9` | `seed_id-9` | T8.2 |
| `harness-seal-scripts-0` | `seed_seal-13` | T7.8 |
| `harness-seal-scripts-12` | `seal-c-family-3` | T9.1 |
| `harness-seal-scripts-8` | `ci-release-supply-3` | T1.3, T4.8 |
| `mark-design-12` | `docs-governance-0` | T0.7, T4.1 |
| `mark-design-3` | `docs-governance-1` | T3.9 |
| `mark-design-4` | `docs-governance-0` | T0.7, T4.1 |
| `mark-impl-0` | `docs-governance-0` | T0.7, T4.1 |
| `mark-impl-10` | `mark-design-5` | T4.5 |
| `mark-impl-13` | `docs-governance-0` | T0.7, T4.1 |
| `mark-impl-8` | `mark-design-8` | T4.7 |
| `mark-impl-9` | `mark-design-6` | T4.4 |
| `namespace-architecture-1` | `pq-claims-0` | T3.1 |
| `namespace-architecture-2` | `docs-governance-1` | T3.9 |
| `namespace-architecture-4` | `seed_hash-3` | T3.12, T8.13 |
| `namespace-architecture-5` | `docs-governance-0` | T0.7, T4.1 |
| `namespace-architecture-7` | `seed_id-8` | T8.2 |
| `namespace-architecture-9` | `seed_id-5` | T3.4 |
| `packaging-api-0` | `seed_seal-10` | T6.1 |
| `packaging-api-1` | `seed_seal-5` | T9.6 |
| `packaging-api-3` | `docs-governance-8` | T3.12 |
| `packaging-api-7` | `seed_id-10` | T8.7 |
| `packaging-api-9` | `seed_id-12` | T8.5 |
| `pq-claims-11` | `docs-governance-1` | T3.9 |
| `pq-claims-5` | `seed_seal-7` | T3.12, T9.9 |
| `pq-claims-6` | `seed_seal-14` | T3.12 |
| `pq-claims-8` | `seed_id-3` | T3.3 |
| `seal-c-family-0` | `seed_seal-1` | T2.1 |
| `seal-c-family-2` | `seed_seal-8` | T7.7 |
| `seal-c-family-5` | `seed_seal-11` | T9.1 |
| `seal-c-family-6` | `seed_seal-11` | T9.1 |
| `seal-c-family-7` | `seed_seal-11` | T9.1 |
| `seal-interop-matrix-1` | `seed_seal-4` | T9.6 |
| `seal-interop-matrix-10` | `seal-c-family-3` | T9.1 |
| `seal-interop-matrix-12` | `harness-seal-scripts-2` | T7.3 |
| `seal-interop-matrix-2` | `seed_seal-1` | T2.1 |
| `seal-interop-matrix-5` | `seal-kem-input-validation-6` | T9.2 |
| `seal-interop-matrix-9` | `seal-kem-input-validation-5` | T9.7 |
| `seal-kem-input-validation-0` | `seal-interop-matrix-0` | T2.3 |
| `seal-kem-input-validation-1` | `seed_seal-4` | T9.6 |
| `seal-kem-input-validation-2` | `seal-interop-matrix-3` | T9.4 |
| `seal-kem-input-validation-3` | `seed_seal-2` | T6.6 |
| `seal-kem-input-validation-4` | `seed_seal-6` | T0.4, T2.4 |
| `seal-kem-input-validation-9` | `seed_seal-10` | T6.1 |
| `seal-plugin-cli-0` | `seed_seal-2` | T6.6 |
| `seal-plugin-cli-1` | `ci-release-supply-7` | T10.2 |
| `seal-plugin-cli-10` | `seed_seal-1` | T2.1 |
| `seal-plugin-cli-12` | `seed_seal-12` | T6.6 |
| `seal-plugin-cli-6` | `seed_seal-9` | T6.6 |
| `seal-ts-java-10` | `seed_seal-1` | T2.1 |
| `seal-ts-java-13` | `seed_seal-8` | T7.7 |
| `seal-ts-java-5` | `seed_seal-3` | T3.8, T6.1 |
| `seal-ts-java-6` | `docs-governance-8` | T3.12 |
| `seed_hash-6` | `generators-concurrency-1` | T8.1 |
| `seed_id-1` | `generators-concurrency-0` | T8.1 |
| `vector-regeneration-0` | `harness-seal-scripts-6` | T2.6 |
| `vector-regeneration-1` | `harness-seal-scripts-6` | T2.6 |
| `vector-regeneration-10` | `harness-core-13` | T1.2 |
| `vector-regeneration-2` | `seed_seal-4` | T9.6 |
| `vector-regeneration-3` | `harness-seal-scripts-5` | T1.4 |
| `vector-regeneration-4` | `harness-core-4` | T7.1 |
| `vector-regeneration-5` | `mark-impl-2` | T4.6 |
| `vector-regeneration-6` | `harness-core-9` | T7.2 |
| `vector-regeneration-9` | `harness-seal-scripts-2` | T7.3 |

## Appendix B — Surviving mutation probes (28) and the task that kills each

| Mutant class | Ports where it survived | Killing task |
|---|---|---|
| CSPRNG replaced by a constant | C, C++, Go, Rust, TypeScript, Java (all six with a generator test) | T7.6 (distinct-tails test + canary), T7.2 |
| Verify compares 63 of 64 digest bytes | all six | T7.2 (last-byte flip record), T7.6 |
| Keccak padding wrong at the rate boundary (135 mod 136) | C, Java | T7.2 (135/271-byte records), T7.5 (ACVP) |
| Hybrid commitment check skipped | C, Rust, TypeScript | T7.2 (hybrid commit-tag negative), T7.6 |
| Encrypt-side suite/key check deleted | Go, Rust | T7.3 (`encrypt_should_fail`), T7.6 |
| Distinct error for bad commitment (single-error-class rule) | TypeScript, Java | T7.1 (error classes compared), T7.6 |

Exit check: the canary file (T7.6) contains one entry per row and port, and every entry is killed in
`verdict`.

## Appendix C — Completeness-critic gaps

| Gap | Task |
|---|---|
| No private-key form loads in all eight seal ports | T6.2, T6.3, T2.3, T2.4 (v2 keys are seeds from the start) |
| No key identifier; rotation needs trial decryption or full re-seal | T6.4 (v1), V2.1 + rewrap (v2) |
| Base64URL `CHAR(55)` key does not sort; `BYTEA(41)` invalid | T8.9 |
| TesseraHash large content (TS/Java ≤ 2 GiB, no streaming, slow C Keccak) | T8.10 (document limits), T8.13, T12.6 |
| Go and Rust seal never reviewed; Rust timing gap; clippy; Go fuzz seeds | T9.8, T7.7, T9.6, T7.10 |
| TesseraID bearer-capability positioning has no threat model | T8.9 |
| Five of nine citations wrong, three dead URLs | T3.15 |
| Single-platform coverage | T5.4 |
| DOCX whitepaper contradicts LaTeX | T3.10 |

## Appendix D — Design proposals

| Proposal | Disposition in this plan |
|---|---|
| P01 Merge gate | T1.1–T1.8 (reshaped: no sentinel, no provenance log) |
| P02 Conformance kit v2 | T7.1–T7.5, T7.11 (records first; no exported derandomised encrypt) |
| P03 Invariant ledger | T7.6–T7.8 (canaries, C-only memcheck) |
| P04 Generator contract | T8.1, T8.2 (plain carry; HLC per D6) |
| P05 Key format | T6.1–T6.4, T6.6 |
| P06 Supportable core | T5.1–T5.4 (events, not timers) |
| P07 TesseraMark removal | **Replaced by owner instruction:** Phase 4 keeps and repairs TesseraMark; the admission rule becomes T0.7 + T5.3 |
| P08 Specs and claims | T3.1–T3.15 |
| P09 Publication readiness | T0.1–T0.6, T10.1–T10.7 |
| P10 TesseraHash | T8.10, T8.13, T7.2; streaming T12.6 |
| P11 TesseraID storage | T8.9; locator/token T12.7 |
| P12 Seal v2 | **Phase 3A** (moved up by owner), T0.6 |
| P13 Origin and binding | T3.1, T3.5, TPQ.5; signer trailer V2.7 |
| P14 Key custody | T6.5, V2.9; epoch keys V2.8; attested release T12.3 |
| P15 Witnessed log | T3.2, T1.4, T10.7; recipe T12.4 |
| P16 Proof pack | T8.2 (property pack); T12.5 |
| P17 Conformance lab | T7.5, T12.8 |
| P18 Harvest scanner | T12.9 |

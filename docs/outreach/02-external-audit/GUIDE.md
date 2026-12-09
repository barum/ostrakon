# Outreach stage 1, part 2 — External security review (owner's guide)

- **Ticket:** TESS-00086 (outreach kit, stage 1)
- **Prepared:** 2026-12-09. Web facts checked on 2026-12-09; each one names its source URL.
- **Audience:** the owner. Nothing here has been sent, submitted or signed. Each step marked
  **[OWNER]** can only be done by the owner. Steps marked **[MONEY]** commit money, and steps marked
  **[IRREVERSIBLE]** cannot be undone.
- **Status of review today:** **no external review has taken place.** All earlier reviews were
  internal. Most were done by AI agent sessions inside the project (see §2.3). None of them meets any
  gate below.
- **Not legal advice.** The export-control note in §6 points to counsel. It does not decide anything.

Files in this kit:

| File | Purpose | Who sees it |
|------|---------|-------------|
| [GUIDE.md](GUIDE.md) | This guide: scope decision, budget and time placeholders, the steps | Owner |
| [rfp.md](rfp.md) | Request for proposal for audit firms | Firms (after you fill the placeholders) |
| [ostif-application.md](ostif-application.md) | Draft answers for OSTIF intake and for other sponsor programmes | Owner, to copy into their forms |
| [evaluation-rubric.md](evaluation-rubric.md) | Scoring sheet for proposals | Owner |
| [reviewer-briefing-pack.md](reviewer-briefing-pack.md) | The day-one index for the chosen reviewer | Reviewer |

The two existing review packets remain the documents for each gate:
[OstrakonSeal v2 V2.12 packet](../../reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md) and
[OstrakonMark T4.11 packet](../../reviews/2026-12-05-ostrakon-mark-t4.11-packet.md). This kit wraps
them and does not replace them.

## 1. What the review must unlock

An external review is a condition of three separate gates. One engagement can satisfy all three only
if its scope covers each one.

| Gate | Source | What it needs from the review | Also needs (not the review) |
|------|--------|-------------------------------|-----------------------------|
| **Publication gate, condition 3** | [distribution-posture.md](../../decisions/2026-06-10-distribution-posture.md), "Gating decision" | "At least one person outside the maintainer has reviewed a format's specification or code, or uses a port." It must be recorded in that file with name or handle (or a link), date and scope. Any format counts | Condition 1 (all audit highs closed; check Appendix A of the [remediation plan](../../remediation-plan-2026-12-04.md)), condition 2 (IP record, met 2026-12-04), counsel's export determination, trademark search, T10.7 release conditions |
| **OstrakonSeal v2 profile `0x01` freeze (V2.12, D15)** | [v2 decision record](../../decisions/2026-12-04-ostrakon-seal-v2.md) §D15; [remediation plan](../../remediation-plan-2026-12-04.md) V2.12 | "An outside cryptographer has reviewed" [SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md) (V2.1) and the [composition argument](../../../ostrakon-seal/docs/v2-security-argument.md) (V2.11), and **every review finding is closed** | Phase 1 gate enforced; V2.3 draft vectors pass in Python, Go and Rust |
| **OstrakonSeal v2 profile `0x02` freeze** | Same, plus [profile `0x02` decision](../../decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md) | Same review as `0x01`. The packet welcomes comments on `0x02` but does not ask the reviewer to clear it | draft-ietf-hpke-pq published as an RFC with KEM `0x0051` unchanged. **No review can unlock this alone** |
| **OstrakonMark Phase 4 exit (T4.11)** | [admission record](../../decisions/2026-12-04-tesseramark-admission.md); plan T4.11 | "One external reviewer has read the accusation analysis before any 1.0 label or any use as evidence." That analysis is mathematical (binomial false-match bound, hypothesis count, two-colluder proposition) | Spec v0.2 accepted, both design highs closed with tests, whitepaper built |

What the V2.12 review must cover, taken from the [packet](../../reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md):

- **Claims:** a verdict on Lemma 1, C1–C12, Lemma 2 and argument §12–§14 (the non-claims).
  **[SKETCH]** steps come first: C1 confidentiality, C2 error classes and timing, C8 downgrade,
  C11 trailer, C12 forward secrecy. Each **[CITED]** result is checked against its own model.
- **Open questions** Q1–Q19 of SPEC-v2 §22. Q19 (random access and the signer trailer) postdates the 2026-12-05 V2.12 packet, which lists only Q1–Q18; send Q19 with the packet. **Q18** (a multi-user, multi-challenge bound for C1 over
  `n + q_r` challenge-derived stanzas, `u` honest keys and the number of challenges, for KEM `0x0042`
  and `0x0051`) is load-bearing, and so are Q1, Q2, Q7, Q8, Q16 and Q17. The packet suggests asking
  Q8, Q16 and Q17 (and possibly Q1, Q2, Q4) in public first, on C2SP Discourse or the CFRG list. Q7,
  Q18 and the [SKETCH] claims need the paid review.
- **Out of scope for V2.12:** the standard parts as such (ML-KEM-1024, ML-DSA-87, HPKE, P-384,
  chunked-encryption, HKDF/HMAC/SHA-2, AES-GCM), implementations, v1, and side channels beyond
  software timing.

The minimum the V2.12 gate needs is therefore a **specification and proof review**, not a code
audit. Publication condition 3 needs any outside review of spec or code. The phased scope below
does the spec review first and adds the implementation audit that a first release should have.

## 2. Scope: what there is to review

### 2.1 Lines of code

**Method:** `cloc` is not installed on this machine, so this is a short Python script (kept outside
the repository) run over the working tree at the TESS-00086 branch base on 2026-12-09. It counts
production source only and excludes:

- test files (`test_*`, `*_test.go`, `*_tests.rs`, `tests.rs`, `*Test.java`, `src/test*`);
- `#[cfg(test)] mod` blocks inside Rust files;
- `tests/`, `fuzz/`, `benches/`, `examples/` and `testdata/` directories, and bench, fuzz and
  `check_ilp32` files;
- `conformance/` (vectors and runners), `latex/`, `docs/` and `setup.py`.

**Code** means non-blank lines that are not comment-only. Python counts include docstrings.
**Non-blank** also counts comments. The `ostrakon-mark/python` count includes the vector generator
`gen_vectors.py` and `analysis.py`. Treat the figures as ±10 % sizing data, not as a contract.

| Project | Python | Go | Rust | C | C++ | TypeScript | Java | CPython ext |
|---------|-------:|---:|-----:|--:|----:|-----------:|-----:|------------:|
| OstrakonSeal v1 (`0x04`) | **1 146** | **823** | **697** | 1 483 † | 435 | 679 | 844 | 474 |
| OstrakonSeal v2 draft (`0x06`) | **1 698** | **1 877** | **1 995** | **2 791** | 975 ‡ | 1 911 § | 2 230 § | — |
| OstrakonMark (`0x05`) | **1 242** | **945** | **1 168** | — | — | 723 | — | — |
| OstrakonID (`0x01`/`0x02`) | **570** | **396** | **365** | **458** | 425 | 342 | 561 | 425 |
| OstrakonHash (`0x03`) | **469** | **277** | **305** | **334** | 369 | 278 | 313 | — |
| `common/` | — | — | — | 473 | — | — | 100 | — |

Bold marks a Tier 1 port. The tier rules are in the [support table](../../../SECURITY.md#support-table).
† The v1 seal C library is conformance-only for v1, but the v2 C port is Tier 1 and shares its
build. ‡ The C++ v2 code is a wrapper over the C v2 API. § Tier 1 for v2 profile `0x01` under
TSEAL-00093 (see the v2 port table in [SECURITY.md](../../../SECURITY.md#support-table)).

Specification text (line counts of the files as they stand):

| Document | Lines |
|----------|------:|
| [ostrakon-seal/SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md) (normative v2 draft) | 1 289 |
| [ostrakon-seal/docs/v2-security-argument.md](../../../ostrakon-seal/docs/v2-security-argument.md) (composition argument) | 828 |
| OstrakonSeal whitepaper LaTeX, `ostrakon-seal/latex/sec*.tex` (v1, normative) | 803 |
| [ostrakon-mark/SPEC.md](../../../ostrakon-mark/SPEC.md) (v0.2 draft) | 583 |
| OstrakonMark whitepaper LaTeX, `ostrakon-mark/latex/sec*.tex` | 641 |
| [ostrakon-mark/RATIONALE.md](../../../ostrakon-mark/RATIONALE.md) | 222 |

### 2.2 Recommended phased scope

| Phase | Content | Size | Unlocks | Reviewer profile |
|-------|---------|------|---------|------------------|
| **A1 (required)** | OstrakonSeal v2 **specification and composition argument**: SPEC-v2.md and v2-security-argument.md, the claims of the [V2.12 packet](../../reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md) and Q1–Q19 of SPEC-v2 §22 (the packet lists Q1–Q18; Q19 came later). Profiles `0x01` and `0x02`. For `0x02`, comments only (it is not cleared) | about 2 100 lines of spec and argument | V2.12 for `0x01` (once findings close); publication condition 3 | Cryptographer with provable-security experience (KEM/HPKE composition, multi-user bounds, key commitment) |
| **A2 (strongly recommended)** | **Implementation audit of OstrakonSeal**: v1 (frozen suites `0x01`, `0x02`, hybrid `0x06`) in Python, Go and Rust, plus the C library; v2 profiles `0x01`/`0x02` in Python, Go, Rust and C. Focus: the constant-time decrypt rule, the single `DecryptionError` class, CSPRNG use, suite/profile/key consistency, the decapsulator (custody) contract, parsing of hostile input and FFI-free memory safety in C | about 12 500 code lines (v1 4 149, v2 8 361) | A first `0.9.0` release with an external code review; the SECURITY.md "last line-by-line review" column | Applied-crypto code auditors for C, Go and Rust |
| **B** | OstrakonMark **accusation analysis** per the [T4.11 packet](../../reviews/2026-12-05-ostrakon-mark-t4.11-packet.md) (claims M1–M12, SPEC §15 open items). Mathematics and model, not code | about 1 450 lines of spec, LaTeX and rationale, plus `analysis.py` | T4.11 (with the other exit items) | Statistician or coding theorist who knows fingerprinting codes (Tardos family). An audit firm may not have one; ask, and consider an academic |
| **C** | OstrakonID and OstrakonHash Tier 1 ports (Python, Go, Rust, C) and `common/c` | about 3 650 code lines | Broader release confidence; little cryptographic novelty (SHAKE-256 from standard sources, CSPRNG, canonical encoding) | General code auditor |
| **D** | Conformance-only ports and the v2 TypeScript and Java ports (TS/Java are Tier 1 for v2 profile `0x01`); OstrakonMark code ports | about 12–14k code lines | Nothing gated | Only if budget remains |

**Recommendation:** contract **A1 + A2** as one engagement with two separately priced work
packages, so A1 can go ahead alone if the A2 price is too high. Run **B** as a separate, smaller
engagement with a different reviewer profile. Leave C and D for later. If only one thing can be
funded, fund **A1**. It is the smallest piece and the only one that both opens the V2.12 freeze and
meets publication condition 3.

### 2.3 Existing internal evidence (none of it is an external review)

| Evidence | What it is | Why it is not the external review |
|----------|------------|-----------------------------------|
| The 2026-12-03/04 audit (207 findings) and the adversarial design review | Inputs to the [remediation plan](../../remediation-plan-2026-12-04.md) | Internal to the project. VERIFY: the plan names no outside person, so treat it as internal and agent-run |
| [OstrakonSeal v1 Go](../../../ostrakon-seal/docs/reviews/2026-12-05-go.md) and [Rust](../../../ostrakon-seal/docs/reviews/2026-12-05-rust.md) line-by-line reviews (TSEAL-00080, T9.8) | AI agent sessions separate from the code's authors | The records say themselves that they are not human reviews or external audits |
| [v2 internal AI adversarial review](../../reviews/2026-12-05-v2-internal-ai-review.md) (TSEAL-00102) | AI sessions reviewing SPEC-v2, the argument and six v2 ports | Marked "must never be cited as evidence that a review took place" |
| [security-audit-v1.2.md](../../../ostrakon-seal/docs/security-audit-v1.2.md) | 2026-05-21 internal audit notes | Superseded historical record, internal |
| Canary mutants, [tools/invariants/canaries.toml](../../../tools/invariants/canaries.toml) (105 entries) | Each canary breaks one security invariant in a Tier 1 port, and a test or vector must catch it | Tests the test suite. It is not a review |
| [tools/ct/memcheck.sh](../../../tools/ct/memcheck.sh) | Valgrind evidence for the constant-time decrypt rule, **C family only** (v1 and v2) | Python, Go, Rust, TypeScript and Java are not measured |
| Conformance harness, upstream ACVP/Wycheproof/draft-ietf-hpke-pq vectors, fuzz targets | Interoperability and known-answer checks | Tests correctness, not design |

## 3. Budget and time (placeholders)

No firm publishes a price for this kind of work, so this guide states none. The only public figure
found is OSTIF's own statement that "initial audits could range anywhere from $30k to $200k"
([ostif.org/get-an-audit](https://ostif.org/get-an-audit/), checked 2026-12-09). That is OSTIF's
range for audits in general, not a quote for this scope.

| Item | Placeholder |
|------|-------------|
| Budget ceiling A1 | `<amount, currency>` |
| Budget ceiling A2 | `<amount, currency>` |
| Budget ceiling B | `<amount, currency>` |
| Funding source | `<own funds / OSTIF-raised sponsor / programme grant>` |
| Latest acceptable start | `<YYYY-MM-DD>` |
| Latest acceptable final report | `<YYYY-MM-DD>` |
| Owner time during the audit | Plan `<N>` hours a week for questions and triage (§5 step 18) |

## 4. Choosing a route

| Route | Fits when | Caveat (as verified 2026-12-09) |
|-------|-----------|---------------------------------|
| **OSTIF** (manages the audit, sources the team by RfP, helps find sponsors) | You want a managed process and help raising money | OSTIF does not say it pays. It says it has helped projects "raise funds and source sponsors to cover the entire costs or to split them". Intake form fields are not readable without a browser (VERIFY) |
| **Direct RFP to firms** | You fund it yourself or have a sponsor | You run the evaluation and contract yourself |
| **Sovereign Tech Resilience** (Germany; audits as a service) | The project is widely used critical infrastructure | Its criteria weigh **relevance, prevalence** and vulnerability. Ostrakon is unpublished with no known users, so it is **unlikely to be eligible today** |
| **Sovereign Tech Fund** | Funded development work over €50 000 that may include an audit | Development is the main focus. Audits "may also be included". Same prevalence problem |
| **OTF Security Lab** | Internet-freedom tools | Fit is doubtful. Ostrakon is a format library, not an internet-freedom tool. Apply only if you can honestly argue the fit |
| **NLnet** (Restack call open; next deadline 2027-01-03) | A grant for development work, with support services that can include security audits | VERIFY whether Restack offers audits, and whether the project's scope and the applicant qualify |
| **Alpha-Omega (OpenSSF)** | — | No public application route was found. Its site offers only a membership-inquiry form, and its README describes funding organisations such as the Rust and Eclipse Foundations. **Not a practical route** |

Recommended: run **OSTIF intake and the direct RFP in parallel** (steps 9 to 11 and step 13). Tell OSTIF you
are also collecting quotes, so the same firm is not approached twice for the same work. Sources and
draft answers are in [ostif-application.md](ostif-application.md).

## 5. Steps

Each step is atomic and ends with a check.

### Step 1: Decide scope and ceilings [OWNER]

Pick the phases (§2.2) and fill the §3 placeholders.
**Done when:** this file's §3 table has values, and the chosen phases are written in the RFP's §3.

### Step 2: Confirm the preconditions you can see

Read the "Gating decision" table in
[distribution-posture.md](../../decisions/2026-06-10-distribution-posture.md) and Appendix A of the
[remediation plan](../../remediation-plan-2026-12-04.md). Note which conditions are still open. A
review can start before condition 1 is met, but the reviewer should know which highs are still open.
**Done when:** the open conditions are listed in the RFP's §2 ("Status").

### Step 3: Fix the review commit [OWNER]

Choose a `main` commit with a green `verdict`. Dispatch it first if needed:
`gh workflow run conformance.yml --ref main`. Record its hash.
**Done when:** the commit hash is recorded, its `verdict` status is green, and the RFP's header table ("Review commit") names it.

### Step 4: Produce the in-scope blob list

```bash
git ls-tree -r <review-commit> -- ostrakon-seal/SPEC-v2.md ostrakon-seal/docs/v2-security-argument.md \
  ostrakon-seal/python ostrakon-seal/go ostrakon-seal/rust/src ostrakon-seal/c > review-blobs.txt
```

**Done when:** `review-blobs.txt` exists for the review commit.

### Step 5: Bring the packets' baseline up to the review commit

If either packet's baseline (`5215abb`) differs from the review commit for in-scope files, prepare
`git diff 5215abb <review-commit> -- <files>` as the packets' "How a review is filed" step 1 asks.
Several in-scope files changed after the baseline (for example profile `0x02` in C, TypeScript and
Java, TSEAL-00114/00115/00116). **Update each packet's "Baseline commit" row**, or send the diff.
**Done when:** each packet's "Baseline commit" row names the review commit, or the diff file exists.

### Step 6: Refresh the briefing pack

Check [reviewer-briefing-pack.md](reviewer-briefing-pack.md) against the review commit: links
resolve, the open-questions list matches SPEC-v2 §22, and the known gaps match
[SECURITY.md](../../../SECURITY.md). Run `bash tools/scripts/check-md-links.sh`.
**Done when:** the link check passes and the pack names the review commit.

### Step 7: Export-control check with counsel [OWNER]

See §6. **Done when:** counsel has answered, in writing, whether sending the material or unpublished
fixes to the firms you shortlisted needs any action. Until then, send only what is already public.

### Step 8: Optional: run OSTIF's self-check [OWNER]

OSTIF's page recommends "preliminary checks" using their
[best-practices guide](https://github.com/ostif-org/best-practices-guide).
**Done when:** you have read the guide against the repository and noted any gap, or decided to skip it.

### Step 9: Submit the OSTIF intake form [OWNER]

Submit the intake form linked from [ostif.org/get-an-audit](https://ostif.org/get-an-audit/), using
the answers in [ostif-application.md](ostif-application.md) §1.
**Done when:** the form is submitted; record the date here.

### Step 10: Attend OSTIF's introductory meeting and complete its questionnaire [OWNER]

**Done when:** the meeting has taken place (record its date) and the questionnaire is returned.

### Step 11: Review OSTIF's RfP draft [OWNER]

OSTIF builds an RfP draft; review and approve it. Their process continues with sourcing a team from
their network, kickoff, and fixes during the audit.
**Done when:** you have approved OSTIF's RfP draft in writing. Approving it is **[MONEY]** if it
commits funds.

### Step 12: Optional public questions (cheap, before the paid review) [OWNER]

The V2.12 route in the plan is "C2SP Discourse / CFRG list questions first". Post Q8, Q16 and Q17
(and if you want, Q1, Q2 and Q4) as plain questions about upstream documents. A question is not a
spec submission. Per the v2 decision record, a C2SP **submission** waits for the trademark search.
Posting is public and **[IRREVERSIBLE]**.
**Done when:** each question has a link, recorded in the V2.12 packet header ("Reviewer" row).

### Step 13: Send the RFP to firms in parallel [OWNER]

Fill the placeholders in [rfp.md](rfp.md) (`<your name>`, dates, phases, review commit). Send the
same text at the same time to three to five firms from §7, through each firm's contact route. Give
the same reply deadline to all. Keep a log:

| Firm | Sent | Route | Acknowledged | Proposal received |
|------|------|-------|--------------|-------------------|
| | | | | |

**Done when:** every firm on the list has the RFP, and the log has a "sent" date for each.

### Step 14: Answer bidder questions

Answer every question in writing and send each answer to **all** bidders, so they all bid on the
same information. Do not change the scope after sending without telling every bidder.
**Done when:** the question window has closed and every answer has been shared.

### Step 15: Score proposals

Score each proposal with [evaluation-rubric.md](evaluation-rubric.md). Disqualify any bid that fails
a must-have. Ask the top one or two for a short call and a sample public report.
**Done when:** a filled score sheet exists for every proposal, with a ranked choice and a reason.

### Step 16: Contract [OWNER] [MONEY] [IRREVERSIBLE]

Before signing, confirm the contract states:

- **Scope** by phase, the review commit, and the files (blob list from step 4).
- **Named reviewers** and their time. A sub-contracting rule.
- **Deliverables** from [rfp.md](rfp.md) §6: report, findings table, claim verdicts, Q1–Q19
  answers (A1), public summary, and **one fix retest included**.
- **Publication right.** The project may publish the full report (or an approved summary) under
  `docs/reviews/`, which the [reviews README](../../reviews/README.md) requires.
- **Disclosure.** Findings go to the owner privately, through the
  [vulnerability reporting route](../../../SECURITY.md#reporting-a-vulnerability), with an agreed
  embargo. OSTIF's stated default is 90 days, +30 on request.
- Payment schedule and cancellation terms. Liability is for counsel.

**Done when:** both parties have signed. Record the date and firm in this file.

### Step 17: Kickoff

Send the briefing pack, the review commit, the blob list and any diff. Agree a findings channel and a
weekly call. Confirm that the reviewer can build and run `bash tools/check/all.sh` (or a subset).
**Done when:** the reviewer confirms access and a successful local build of the in-scope ports.

### Step 18: During the audit [OWNER]

- Answer questions within `<N>` working days.
- Do not merge changes to in-scope files without telling the reviewer. If you must merge, send the
  diff.
- For every finding, open a ticket in the owning prefix (`TSEAL-…`, `TMARK-…`, `TID-…`, `THASH-…`).
  Security-relevant fixes are `sec(...)` PRs with a "Security considerations" release-note section,
  as `CLAUDE.md` requires.
- Keep security findings private until they are fixed or the embargo ends.

**Done when:** the reviewer delivers the draft report.

### Step 19: Fix and retest

Fix, accept with a written rationale, or dispute each finding. Record the disposition in the packet's
table. Where a fix restores an invariant, add a canary or vector that would catch the regression. Ask
for the retest.
**Done when:** the reviewer's retest letter or final report marks every finding closed, accepted or
disputed (with their reply).

### Step 20: Publish the report [OWNER] [IRREVERSIBLE]

With the reviewer's permission, commit the report verbatim as
`docs/reviews/<date>-<project>-<gate>-report.md`. Otherwise commit an approved summary and keep the
original. Add a release-notes entry for the owning project. Use a `docs(...)` ticket, or
`sec(...)` if fixes landed.
**Done when:** the report PR is merged on `main`.

### Step 21: Record publication condition 3

In a PR (one project per PR), append a row to the "Outside reviewers / adopters" table in
[distribution-posture.md](../../decisions/2026-06-10-distribution-posture.md) with who, date, scope
and a link to the report. Set condition 3 to "Met <date>".
**Done when:** the PR is merged and the record shows condition 3 met with a link.

### Step 22: Fill SECURITY.md's review column

Fill "Last line-by-line review" in [SECURITY.md](../../../SECURITY.md) for each port that was audited.
**Done when:** the PR is merged and every audited port's row has the date and report link.

### Step 23: Update the reviews README

Update the packet table status in the [reviews README](../../reviews/README.md).
**Done when:** the PR is merged and the table shows the review's status.

### Step 24: Open the V2.12 freeze PR (only when every finding is closed)

Open the freeze PR as the plan describes (`0x06` becomes *assigned*, vectors move under the freeze,
and so on). Profile `0x02` still waits for the RFC.
**Done when:** the freeze PR is merged, or every open finding blocking it has a ticket.

### Step 25: Cite the Mark report in the T4.11 exit PR (if phase B ran)

**Done when:** the Phase 4 exit PR cites the report, or phase B did not run.

## 6. Export control and sharing with foreign firms

The repository is public, and every in-scope file is in it. Sharing a public commit is the normal
case. Two things are not public: fixes developed privately during an embargo, and any unpublished
draft text sent to a firm abroad. Whether these need any action under the EAR (or EU/UK dual-use
rules for a non-US firm), and whether the open 742.15(b) determination affects the engagement, is
**counsel's question**. See [docs/export-control.md](../../export-control.md) and the
[research memo](../../decisions/2026-12-05-export-control-memo.md). This guide gives no legal
advice. **Ask counsel before step 13 if any shortlisted firm is outside your jurisdiction**, and
before sending any non-public material.

## 7. Firm shortlist (verified 2026-12-09)

Each firm is listed only because a public, relevant report by it was found. No firm is endorsed, and
no price is stated.

| Firm | One public report (relevance) | Contact route | Notes |
|------|-------------------------------|---------------|-------|
| **Trail of Bits** (US) | liboqs review, 2024 work, report 2025-04: [PDF](https://github.com/trailofbits/publications/blob/master/reviews/2025-04-quantum-open-safe-liboqs-securityreview.pdf) (post-quantum library). Also the Go cryptography audit that included ML-KEM ([go.dev blog, 2025-05-19](https://go.dev/blog/tob-crypto-audit)), the stdlib our Go port uses | Contact form at [trailofbits.com/contact](https://www.trailofbits.com/contact/) | Site lists cryptography services that include "post-quantum migrations" |
| **NCC Group** (UK/US) | [Public Report: VetKeys Cryptography Review](https://www.nccgroup.com/research/public-report-vetkeys-cryptography-review/) (2025-10-07; protocol implementation) | [nccgroup.com/contact-us](https://www.nccgroup.com/contact-us/) | Index of public reports: [research.nccgroup.com public reports](https://research.nccgroup.com/category/public-reports/) |
| **Cure53** (DE) | [Audit report, noble cryptography libraries](https://cure53.de/audit-report_noble-crypto-libs.pdf) (2024; noble-ciphers and noble-curves, which our TypeScript ports depend on) | Business-enquiry contact in the contact section of [cure53.de](https://cure53.de/) (email or phone only) | Lists "cryptography audits" among its services |
| **Quarkslab** (FR) | [Mbed TLS 4.0 audit for OSTIF](https://blog.quarkslab.com/mbedtls-security-audit.html) (2026-10-20; [PDF](https://github.com/quarkslab/public-reports/blob/main/Reports/26-05-2730-REP_v1.0-1.pdf); TLS and PSA crypto) | [Contact page](https://www.quarkslab.com/contact-quarkslab-cybersecurity-company/) | Has done OSTIF audits. No PQC audit report found (VERIFY whether they offer one) |
| **Least Authority** (DE/US) | [vodozemac (Matrix Olm/Megolm) final audit report](https://leastauthority.com/static/publications/LeastAuthority-Matrix_vodozemac_Final_Audit_Report.pdf) (2022; Rust crypto protocol library) | "Request a Proposal": [leastauthority.com/security-consulting](https://leastauthority.com/security-consulting/) | Audits "cryptographic protocols" |
| **X41 D-Sec** (DE) | [theQRL review 2018](https://raw.githubusercontent.com/theQRL/audits/master/X41-theQRL-Review-2018-Final-Report.pdf) (a post-quantum ledger); listed on [x41-dsec.de/references](https://www.x41-dsec.de/references/) | [x41-dsec.de/contact](https://www.x41-dsec.de/contact/) | Many OSTIF code audits. Recent crypto-library work is VERIFY |
| **Radically Open Security** (NL) | [ntpd-rs audit](https://github.com/pendulum-project/ntpd-rs/blob/main/docs/audits/report-ntpd-rs-v11-final.pdf) (2023, NLnet-funded; covered NTS key handling per [Tweede Golf](https://tweedegolf.nl/en/blog/94/report-ntp-security-audit/)) | [radicallyopensecurity.com/contact](https://www.radicallyopensecurity.com/contact/) | Weakest crypto evidence of the list. VERIFY that they have protocol-proof reviewers before sending A1 |

For **A1** (proof review), prefer firms that show protocol and provable-security work: Trail of Bits,
NCC Group and Least Authority on the evidence found. For **A2**, any of them. For **B**, ask each
firm whether it has a fingerprinting-code or statistics reviewer, and if not, look for an academic
reviewer (VERIFY: no firm report on traitor-tracing codes was found).

## 8. Open items marked VERIFY

- The OSTIF intake form fields. The form is rendered by JavaScript and could not be read.
- Whether the 2026-12-03/04 audit involved anyone outside the project.
- NLnet Restack: audit support and applicant eligibility.
- Quarkslab, X41 and Radically Open Security: post-quantum or proof-review capacity.
- An academic reviewer for phase B, if no firm fits.

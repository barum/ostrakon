# Proposal evaluation rubric

> Prepared 2026-12-09 (TESS-00086). Fill in one sheet per proposal. Score after the bidder-question
> window closes, from the written proposal plus at most one call. Keep the filled sheets with the
> owner. They contain bidders' commercial terms, so do not commit them to the repository.

## 1. Must-haves (pass or fail)

A proposal that fails any of these is out, whatever its score.

| # | Must-have | Pass? |
|---|-----------|-------|
| M1 | If the proposal bids **A1** (v2 spec and composition argument): prices and staffs it with at least one named reviewer who has published or public work in provable security or cryptographic protocol analysis. Mark N/A for a proposal that does not bid A1 (for example a phase B-only bid) | |
| M2 | Accepts the review commit and the blob list as the object of review, and will report the files and time actually read | |
| M3 | Delivers a findings table in the packet template, a verdict per claim and an answer per open question (Q1–Q19 for A1) | |
| M4 | Allows publication of the full report or an approved public summary in the repository | |
| M5 | Includes at least one retest of the fixes | |
| M6 | Will report findings privately with an embargo, and will not disclose before the agreed date | |
| M7 | Declares any conflict of interest with the in-scope standards or libraries | |
| M8 | Counsel has raised no blocker to engaging this firm (see [GUIDE.md](GUIDE.md) §6) | |

## 2. Weighted criteria (score 0–5 each)

Score anchors: **0** absent, **1** weak, **3** adequate, **5** strong with evidence (a public report,
publication or named person).

| # | Criterion | Weight | What a 5 looks like | Score | Weighted |
|---|-----------|-------:|---------------------|------:|---------:|
| W1 | **Proof-review expertise (A1)** | 25 | Named reviewers with public KEM/HPKE composition, multi-user bound or key-commitment work. A concrete plan for checking [SKETCH] steps and for Q18 | | |
| W2 | **Post-quantum implementation expertise (A2)** | 15 | Public reports on ML-KEM or ML-DSA implementations. Experience with constant-time analysis in C, Go and Rust | | |
| W3 | **Method and tooling** | 10 | Manual review plus constant-time tooling, differential testing across ports, fuzzing of parsers. Explains how cross-port disagreements will be found | | |
| W4 | **Language coverage** | 10 | Reviewers fluent in every A2 language (Python, Go, Rust, C) | | |
| W5 | **Deliverables and publication terms** | 10 | Full report publishable verbatim; public summary; retest letter; findings in our template | | |
| W6 | **Price within ceiling** | 10 | Separate prices per work package, at or under the §3 ceilings of the guide. Clear about what is extra | | |
| W7 | **Schedule** | 10 | Start and final-report dates within the guide's §3 window. Realistic effort for the line counts | | |
| W8 | **Quality of public reports** | 5 | Their sample public report is specific: reproductions, root causes, suggested fixes | | |
| W9 | **Phase B capability (if B is in the same RFP)** | 5 | A named reviewer with fingerprinting-code (Tardos family) or statistical-testing background | | |
| | **Total** | **100** | | | **/ 500** |

Weighted score = weight × score. Weights sum to 100, so the maximum is 500. If phase B is
contracted separately, drop W9 and add its 5 points to W1.

## 3. Red flags (note them, and discuss before deciding)

- The scope is quietly reduced (for example "spec review" that turns out to be only a document read
  with no claim verdicts).
- No named people, or the senior names appear only in sales material.
- Effort that is far too small for about 2 100 lines of dense spec and argument, or about 12 500
  lines of code in four languages.
- Their contract terms forbid publication, or allow only a logo-style "audited by" statement.
- They offer to "certify" or call the format "secure" or "FIPS/CNSA compliant". The project claims
  none of this and must not.
- Upselling unrelated work (penetration testing of infrastructure, web apps).

## 4. Score sheet

| Field | Value |
|-------|-------|
| Firm | |
| Proposal date | |
| Work packages priced | A1 / A2 / B |
| Named reviewers | |
| Price A1 / A2 / B | |
| Start / final report | |
| Must-haves M1–M8 | all pass / failed: |
| Weighted total (/500) | |
| Red flags | |
| Call notes | |
| Decision and reason | |

## 5. Decision rule

1. Drop every proposal that fails a must-have.
2. Rank the rest by weighted total.
3. If the top two are within 25 points, prefer the one with the higher W1. A1 opens the V2.12 freeze
   and condition 3, and a weak proof review cannot be repaired by a strong code audit.
4. If no proposal fits the A1 + A2 ceiling, award A1 alone to the best W1 and re-tender A2.
5. Record the decision and reason on the winner's sheet before signing (guide step 16).

# TESS-00080 — External review packets for T4.11 (OstrakonMark) and V2.12 (OstrakonSeal v2) (docs)

Date: 2026-12-05 · Type: `docs` · Branch: `docs/tess-00080-review-packets` ·
Remediation plan: T4.11, V2.12 (preparation only; neither gate is met)

## Summary

The two remaining remediation gates that need a person outside the project now each have a
review packet the owner can hand to a reviewer:

- [docs/reviews/2026-12-05-ostrakon-mark-t4.11-packet.md](../reviews/2026-12-05-ostrakon-mark-t4.11-packet.md)
  — OstrakonMark spec v0.2 accusation analysis (T4.11, Phase 4 exit). Scope (SPEC §4.3–§5, §8,
  §9, §14, §15 and the whitepaper's attribution, threat-model and security-analysis sections), blob
  ids at the baseline commit `5215abb`, the commits that produced the text, twelve claims to check
  (M1–M12: innocent bound, distinct segments, hypothesis count, no framing, two-colluder proof,
  selective erasure, no 3+ claim, Tardos membership, the §9 numbers, the §5.5 policy, the v0
  corrections, the quoted Tardos parameters), the five SPEC §15 open items, what is out of scope
  (code, primitives, the watermark channel, legal questions), deliverables and a findings template.
- [docs/reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md](../reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md)
  — OstrakonSeal v2 freeze gate (V2.12, D15). Scope (SPEC-v2.md and the composition argument in full,
  context documents listed), blob ids, the spec commits, the argument's Lemmas 1–2 and Claims C1–C12
  with their proof markers, the 18 SPEC-v2 §22 open questions with which claims depend on them, a
  suggested split between public list questions and the paid review, what is out of scope (the
  standard parts as such, implementations, v1, non-timing side channels, compliance, the profile
  `0x02` freeze, legal questions), deliverables and a findings template.
- [docs/reviews/README.md](../reviews/README.md) — index, and how a review report is filed and its
  findings closed before a gate PR may cite it.

Both packets state that no reviewer has been chosen and no review has taken place.

## Wire/API changes

None. Documentation only; no code, vector, spec or whitepaper text changes.

## Migration guidance

None. The experimental banner on OstrakonMark, the suspension of its accusation policy (SPEC §5.5)
and the draft status of OstrakonSeal v2 all stay in force.

## Test plan

- `bash tools/check/all.sh lint validators` (includes `check-md-links.sh` over the new files).
- `bash tools/scripts/check-vector-freeze.sh origin/main` (no vector touched).

## Rollback

Revert the commit. Nothing depends on the new files.

## Pending owner items

- Choose, contract and fund the reviewer for each packet; fix the review commit and, if the in-scope
  files changed since the baseline, send the diff with the packet.
- Decide whether to post the public questions (SPEC-v2 Q1, Q2, Q4, Q8, Q16, Q17) to C2SP Discourse or
  the CFRG list before the trademark search for "Ostrakon" is done.
- Counsel's export determination and the trademark search remain outstanding and are not asked of
  either reviewer.

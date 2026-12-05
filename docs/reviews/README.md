# External review packets

This directory holds the briefs the owner hands to outside reviewers for the two remaining gates
that need a person outside the project. A packet says what to read, at which commit, which claims to
check, which questions are open, what is out of scope and what the reviewer is asked to deliver.

**No external review has taken place.** No reviewer has been chosen or engaged for either packet.
Choosing, contracting and paying a reviewer is an owner action. Nothing in this directory may be
cited as evidence that a review happened; only a reviewer's own report, filed next to its packet,
can be.

| Packet | Gate | Project | Status |
|--------|------|---------|--------|
| [2026-12-05-ostrakon-mark-t4.11-packet.md](2026-12-05-ostrakon-mark-t4.11-packet.md) | Remediation plan T4.11 (Phase 4 exit): one external reviewer reads the accusation analysis before any 1.0 label or use as evidence | OstrakonMark (`0x05`) | Packet prepared (TESS-00080); reviewer not chosen |
| [2026-12-05-ostrakon-seal-v2-v2.12-packet.md](2026-12-05-ostrakon-seal-v2-v2.12-packet.md) | Remediation plan V2.12 (D15 freeze gate): an outside cryptographer reviews SPEC-v2.md and the composition argument | OstrakonSeal v2 (draft variant `0x06`) | Packet prepared (TESS-00080); reviewer not chosen |

## How a review is filed

1. The owner chooses the reviewer and fixes the **review commit**: the `main` commit the reviewer
   reads. Each packet names the commit it was prepared at (its *baseline*) and the command that
   lists the blob ids of the in-scope files at any commit, so the reviewer and the project agree on
   the exact bytes read. If the in-scope files changed between the baseline and the review commit,
   the owner sends the reviewer the `git diff <baseline> <review-commit> -- <files>` with the packet.
2. The reviewer delivers a report and a findings table in the packet's template.
3. The report is committed verbatim as `docs/reviews/<date>-<project>-<gate>-report.md` (with the
   reviewer's permission; otherwise a summary the reviewer has approved, and the original kept by
   the owner). Each finding gets a ticket in the owning project's prefix (`TMARK-…` or `TSEAL-…`)
   and its disposition is recorded in the table: fixed (PR), accepted with a documented rationale,
   or disputed (with the reviewer's reply).
4. Only when every finding is closed does the gate's PR (T4.11 exit, or the V2.12 freeze) cite the
   report. The banners, the "not evidence" rule and the draft status stay until that PR merges.

The agent-written internal reviews of the OstrakonSeal v1 Go and Rust ports
([../../ostrakon-seal/docs/reviews/](../../ostrakon-seal/docs/reviews/2026-12-05-go.md), task T9.8)
are not external reviews and do not count toward either gate. Neither does the internal AI
adversarial review of the OstrakonSeal v2 draft,
[2026-12-05-v2-internal-ai-review.md](2026-12-05-v2-internal-ai-review.md) (TSEAL-00102): it was done
by AI agent sessions inside the project, and its findings were fixed in the same PR.

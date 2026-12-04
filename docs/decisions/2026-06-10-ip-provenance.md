# Decision record: IP provenance and copyright ownership (TP-115)

**Date:** 2026-06-10
**Status:** CLOSED 2026-12-04 — owner statement recorded below
**Owner:** Bahram Samani

## Context

The 2026-06-10 audit found that no copyright owner was named anywhere in the repository, while the
specifications explicitly aim to be long-lived normative documents ("intended to outlive any individual
deployment"). Provenance facts on file:

- 49 of 50 commits are authored under an employer email identity (`bahrams@jfrog.com`); 1 commit under a
  personal address via the GitHub web UI.
- Security-relevant commits carry AI co-authorship trailers (Claude), consistent with the development process.
- `LICENSE` is Apache-2.0 at the repo root, but until 2026-06-10 no `NOTICE` file, no per-manifest license
  fields, and no copyright line existed.

## What was done on 2026-06-10

- `NOTICE` created naming **Bahram Samani** as the draft copyright holder, with an explicit pre-publication
  caveat that employer confirmation is pending.
- Repo-local git identity switched to the personal address going forward, with a `.mailmap` unifying the two
  historical identities (see TP-110).

## Open questions the maintainer must close before publication

1. **Employer claim.** Was any of this work performed within the scope of employment or using employer
   resources such that the employer (JFrog) could assert ownership? Obtain either a written carve-out /
   acknowledgment, or a personal-project confirmation consistent with the employment agreement, and record
   the outcome here.
2. **Copyright line.** Confirm the final form: personal name, a legal entity, or joint. Update `NOTICE`,
   README copyright line, and per-manifest license metadata (TP-094) accordingly.
3. **AI co-authorship.** Decide whether to keep the Co-Authored-By trailers as-is (they are factual) and note
   that under current USCO guidance the human author/maintainer claims copyright in the curated, directed
   work product.

## Decision

**2026-12-04 — closed on the owner's statement.** The owner, Bahram Samani, states that there is no
employer: the work is his own, and no employer holds or can assert a claim to it. The copyright holder is
Bahram Samani personally (item 2). The AI co-authorship trailers stay as they are (item 3).

For the record, the history still shows the facts above: 66 of 95 commits at the time of closing were
authored under the `bahrams@jfrog.com` address, and 29 under `barumsumni@gmail.com`. This record relies on
the owner's statement and contains no third-party acknowledgment. All new commits use the personal
address (repo-local git configuration).

Consequences: the repository and its public satellites stay public (remediation-plan decision D1);
publication of artifacts is no longer blocked by this record, but remains subject to the publication gate
in `docs/decisions/2026-06-10-distribution-posture.md`.

# TESS-00034 — Name-clearance addendum (transparency-dev/tessera) and publication gate; C2SP v1 submission withdrawn

Date: 2026-12-04 · Type: `docs` · Branch: `docs/tess-00034-name-addendum-and-publication-gate` ·
Remediation tasks: T0.5, T0.6 ([docs/remediation-plan-2026-12-04.md](../remediation-plan-2026-12-04.md))

## Summary

Three governance records and the root README are amended. No code, wire format, vector or API changed.

- **Name clearance (T0.5).** [2026-06-10-name-clearance.md](../decisions/2026-06-10-name-clearance.md)
  gains §6: `transparency-dev/tessera` (created 2024-06-11, v1.0.0 on 2025-09-22, active), the Go library
  for C2SP tile-based transparency logs, was missing from the original search. It is the strongest live
  collision: same category and same standards venue. The memo's status now says Option A is provisional
  and the final keep-or-rename call is owner decision **D2**, which stays open and must be made before the
  first tag. The root `README.md` now carries the disambiguation line the 2026-06-13 decision required.
- **Publication gate (T0.6).** [2026-06-10-distribution-posture.md](../decisions/2026-06-10-distribution-posture.md)
  replaces its "name clearance is the only gate" rule with three conditions, all required before any
  registry upload, tag, public `go get`, non-draft release or outside spec submission: (1) all audit highs
  closed, (2) IP record closed, (3) one outside reviewer or adopter recorded. All three are currently not
  met. The record also lists its known stale facts (Java groupId, Go import paths) for task T10.6.
- **C2SP plan (T0.6).** [2026-06-10-c2sp-submission-plan.md](../decisions/2026-06-10-c2sp-submission-plan.md)
  gains §0: TesseraSeal v1 is **not** submitted; only v2, after its V2.12 freeze gates, is a candidate.
  The go-live checklist's "execute the C2SP plan" step points at the amendment.

## Wire/API changes

None.

## Migration guidance

None for consumers. Maintainers: do not publish, tag or submit anything until the three conditions in the
distribution-posture record's "Gating decision" table are recorded as met, and D2 is ticked in
name-clearance §6.4.

## Test plan

- `bash tools/scripts/check-vector-freeze.sh origin/main` — passes (no vector touched).
- Relative links in the four edited records and the README checked to resolve.
- `transparency-dev/tessera` facts checked via `gh api repos/transparency-dev/tessera` (+ releases) on
  2026-12-04; the Rekor v2 role is cited from the design review and marked as not re-verified.

## Rollback

Revert the commit. The records return to their 2026-06-10/13 text; nothing else depends on the change.

## Pending owner items

- **D2** (keep or rename) — tick name-clearance §6.4.
- **D1** (IP record) — gate condition 2.
- **D3** (publisher) — affects which README/mirror READMEs carry the disambiguation line and the Go path
  question in T10.6.
- Counsel's export-control determination (T0.2) — listed as a further prerequisite, outside the gate.

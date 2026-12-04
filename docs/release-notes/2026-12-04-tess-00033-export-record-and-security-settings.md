# TESS-00033 — Export-control record corrected; repository security settings recorded (docs)

Date: 2026-12-04 · Type: `docs` · Branch: `docs/tess-00033-export-record-and-security-settings` ·
Remediation plan tasks: T0.2, T0.3 (written record)

## Summary

- **T0.2 — export-control record.** `docs/export-control.md` is rewritten against the current
  15 CFR 742.15(b). Since the 2021 amendments the notice is required only for publicly available
  5D002 source code that implements "non-standard cryptography"; the old file said it was required
  for all such code. The BIS address is `crypt@bis.doc.gov`, not `crypto@bis.doc.gov` as the old
  file and the go-live checklist said. The record now states the rule, the primitive inventory with
  the standard each comes from (adding TesseraMark's FF1 and KMAC256 and the HKDF/HMAC use that the
  old inventory missed), the open questions for counsel, and what to do after each answer. **The
  determination is pending counsel; no notice has been sent.** The record also notes that the hub
  repository is already public.
- `docs/decisions/2026-06-13-go-live-checklist.md`: address corrected; the export step is now
  conditional on counsel's determination.
- **T0.3 — security settings.** New decision record
  `docs/decisions/2026-12-04-repository-security-settings.md` writes down the settings the lead
  maintainer enabled on 2026-12-04 (private vulnerability reporting, Dependabot alerts and security
  updates, secret scanning with push protection, `enforce_admins=true` on `main`, `scorecard.yml`
  re-enabled), each with the `gh` command that shows it and the value it returned on 2026-12-04.

Findings closed: `docs-governance-9` (export item: record corrected; determination pending
counsel), `ci-release-supply-10` (export half recorded and PVR gap closed; the IP half stays with
T0.1), `ci-release-supply-2` (admin-bypass half; the gate half stays with T1.3).

## Wire/API changes

None. Documentation only.

## Migration guidance

None for consumers. Maintainers: do not send the export notice from the old template. Wait for
counsel's determination and use the corrected template in `docs/export-control.md` only if counsel
says a notice is required. `main` protection now applies to administrators.

## Test plan

- Checked 15 CFR 742.15(b) text on 2026-12-04 (last amended 89 FR 23885, 2024-04-04).
- Ran each `gh api` command in the security-settings record; all returned the recorded values.
- `bash tools/scripts/check-vector-freeze.sh origin/main` passes (no vectors touched).

## Rollback

Revert the commit. The GitHub settings themselves are not changed by this PR; reverting it only
removes their written record.

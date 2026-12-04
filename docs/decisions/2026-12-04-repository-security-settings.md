# Decision record: repository security settings enabled

- **Date:** 2026-12-04
- **Ticket:** TESS-00033 (remediation plan task T0.3)
- **Status:** DONE — settings enabled by the lead maintainer on 2026-12-04; this record only writes
  them down
- **Owner:** lead maintainer

## Decision

The following GitHub settings were turned on for `barum/tessera` on 2026-12-04:

| Setting | State | Check (all returned the value shown on 2026-12-04) |
|---------|-------|------------------------------------------------------|
| Private vulnerability reporting | enabled | `gh api repos/barum/tessera/private-vulnerability-reporting` → `{"enabled":true}` |
| Dependabot alerts | enabled | `gh api -i repos/barum/tessera/vulnerability-alerts` → `204 No Content` |
| Dependabot security updates | enabled | `gh api repos/barum/tessera/automated-security-fixes` → `{"enabled":true,"paused":false}` |
| Secret scanning | enabled | `gh api repos/barum/tessera --jq .security_and_analysis.secret_scanning.status` → `enabled` |
| Secret scanning push protection | enabled | `... .security_and_analysis.secret_scanning_push_protection.status` → `enabled` |
| Branch protection applies to admins on `main` | `enforce_admins=true` | `gh api repos/barum/tessera/branches/main/protection --jq .enforce_admins.enabled` → `true` |
| `scorecard.yml` workflow | re-enabled (active) | `gh workflow list --all` → `scorecard  active` |

## Why

- `SECURITY.md` names GitHub private vulnerability reporting as the canonical reporting channel.
  Until this change that channel did not exist (audit finding `ci-release-supply-10`, PVR gap).
- With `enforce_admins=false` the maintainer could push to `main` past the required check; the
  audit found commits landing on `main` while the documented gate could not pass (finding
  `ci-release-supply-2`, admin-bypass half). The other half (a gate that can actually fail) is
  remediation task T1.3.
- Dependabot and secret scanning give the free baseline GitHub offers for a public repository.
- `scorecard.yml` (weekly cron, TESS-00019) had been disabled in the Actions UI, so its schedule
  never ran. It never gates pull requests; `publish_results` stays `false` until publication (see
  the go-live checklist, section D).

## Consequences

- The maintainer can no longer bypass the `main` protection rules; emergency fixes go through a
  pull request like any other change.
- Secret-scanning push protection can block a push; a false positive is bypassed per push with a
  recorded reason, never by turning the setting off.
- Dependabot security pull requests follow the standing "latest release" rule (TESS-00031); a
  Dependabot bump of a pin listed in security invariant 7 is a `sec(...)` change and needs review.

## Not covered here

- Making the `verdict` check required and proving it can fail (remediation tasks T1.1–T1.3).
- The satellite and mirror repositories: D3 (2026-12-04, TESS-00042) retires all nine
  (`barum/tessera-vectors` and the eight `barum/tessera-<lang>` mirrors) in favour of publishing from
  the hub, so their settings are not recorded; once archived they accept no pushes. See the
  [hub-and-mirrors amendment](2026-06-13-hub-and-mirrors.md).

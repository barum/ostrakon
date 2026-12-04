# TESS-00037 — Owner decisions D1–D4: IP record closed, rename to Ostrakon, hub publishing (docs)

Date: 2026-12-04 · Type: `docs`

## Summary

Records four owner decisions for the remediation plan (`docs/remediation-plan-2026-12-04.md`):

- **D1:** there is no employer; the work is the owner's own. `docs/decisions/2026-06-10-ip-provenance.md`
  is closed on the owner's statement, and the pre-publication caveat is removed from `NOTICE`.
- **D2:** the project will be renamed to **Ostrakon** (new plan task T10.0, one mechanical PR after the
  in-flight wave; wire bytes, frozen labels and frozen vectors unchanged).
- **D3:** artifacts are published from the hub repository; the language mirrors will be archived (T10.1).
- **D4:** the recommended port tiers are accepted.

## Wire/API changes

None.

## Migration guidance

None yet. The rename (T10.0) will carry its own migration notes.

## Test plan

Documentation only; `tools/scripts/check-md-links.sh` for the changed files.

## Rollback

Revert the commit.

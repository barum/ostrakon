# 2026-12-05 — TESS-00085 — Preliminary trademark knockout search for "Ostrakon"

Date: 2026-12-05 · Type: `docs` · Branch: `docs/tess-00085-trademark-knockout`

## Summary

Records a preliminary trademark knockout search for "Ostrakon" and its product names in Nice classes
9 and 42: [docs/decisions/2026-12-05-ostrakon-trademark-knockout.md](../decisions/2026-12-05-ostrakon-trademark-knockout.md).
It is not legal advice and not a clearance opinion. A full clearance search by a trademark attorney is
still needed.

Findings:

- **USPTO (searched):** no OSTRAKON mark in classes 9 or 42. The one live OSTRAKON registration
  (Reg. 8086230) covers furniture (class 20). **OSTRACON**, US Reg. 6891914 (LY Corporation, the LINE
  blockchain consensus engine), is phonetically identical and live in classes 9 and 42, limited to
  virtual-currency software. It is the main registered obstacle. OSTRA (Ostra Cybersecurity, classes
  9 and 42) shares the first five letters.
- **EUIPO, TMview, WIPO Global Brand Database and DPMA:** not reachable or not queryable from the
  search machine. Recorded as not checked.
- **Unregistered use:** Ostrakon Software GmbH (Tübingen, since 2007, `ostrakon.org`); an active Go
  CLI `ostrakon` that encrypts secrets (Argon2id + AES-256-GCM); the `ostrakon-app` event-tracking
  product (`ostrakon.dev`); the Ostrakon-VL model; many small GitHub projects.
- **Registries:** every planned name (`ostrakon`, `ostrakon-id`, `ostrakon-hash`, `ostrakon-seal`,
  `ostrakon-mark`, plus `ostrakon-common` on crates.io) is free on PyPI, npm and crates.io. Maven
  Central has nothing under the name. Nothing was reserved.
- **Domains:** `.com`, `.org`, `.net`, `.de`, `.dev`, `.app`, `.io` and `.eu` are all registered by
  others.

Pointers added to the rename record, the distribution-posture record and the go-live checklist. Each
still treats the trademark item as outstanding until counsel's full search is done.

## Wire/API changes

None.

## Migration guidance

None. The name does not change. The owner and counsel use the record's §4 questions as input to the
full clearance search.

## Test plan

- `bash tools/check/all.sh lint validators` (Markdown links, SPDX and the other doc validators).
- Every query in the record was run on 2026-12-05. The record lists each source, query and result.

## Rollback

Revert the commit. This removes the record and the three pointer lines.

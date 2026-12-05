# ostrakon-id/docs (NON-NORMATIVE)

> **Status: NON-NORMATIVE.** The sole normative source for the OstrakonID specification is the LaTeX
> whitepaper at [../latex/](../latex/), published as
> [`OstrakonID_Whitepaper.pdf`](../latex/OstrakonID_Whitepaper.pdf). Where anything here disagrees
> with it, the whitepaper wins.

## Contents

| File | Purpose |
|------|---------|
| [positioning.md](positioning.md) | When to choose OstrakonID over UUIDv7, the 41-vs-16-byte cost, and when *not* to use it |
| [capability-threat-model.md](capability-threat-model.md) | An ID as a public key versus an ID as a credential: threat model, the storage rule (binary key; how a credential is stored as `SHA-256(id)`) and schemas (TID-00037) |
| [hlc-interop.md](hlc-interop.md) | Field-level mappings from the HLC variant to other HLC implementations |
| [release-notes/](release-notes/) | OstrakonID project release notes + `CHANGELOG.md` index |

The DOCX whitepaper pipeline (`build_whitepaper.js`, `wp_*.js`, `OstrakonID_Whitepaper.docx`) that
used to live here was retired in TESS-00045 (owner decision D8): it had no parity check against the
LaTeX and had drifted from it. Retracted claims are listed in [../../ERRATA.md](../../ERRATA.md).

Example identifier strings in the LaTeX sources are checked by
[`tools/scripts/check-doc-vectors.sh`](../../tools/scripts/check-doc-vectors.sh). Never hand-write
example IDs: generate them with the reference implementation and paste verbatim.

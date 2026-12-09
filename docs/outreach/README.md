# Outreach kit, stage 1: review venues (TESS-00086)

Stage 1 puts the work in front of people who can review it. It publishes no package and no release:
the registries (crates.io, PyPI, Go tags) are stage 2 and wait for the publication gate in
[docs/decisions/2026-06-10-distribution-posture.md](../decisions/2026-06-10-distribution-posture.md).
Stage 1 is also how that gate's condition 3 (one outside reviewer or adopter) gets met.

Each venue has its own folder with a `GUIDE.md` (numbered, one action per step, each with a
"Done when:" check) and the documents to send. Nothing here has been sent: every message is a draft
for the owner to review, sign and send.

## Order

Do them in this order. Each step builds on the one before.

| # | Venue | Why this position | Lead time |
|---|-------|-------------------|-----------|
| 1 | [OpenSSF Best Practices badge](01-openssf-best-practices/GUIDE.md) | No outside audience; a self-assessment that surfaces gaps reviewers would otherwise find first | Hours |
| 2 | [External audit (sponsored or paid)](02-external-audit/GUIDE.md) | Longest lead time, so start the applications early; it is the only route that certainly meets gate condition 3 | Months |
| 3 | [IETF HPKE working group interop report](03-ietf-hpke-interop/GUIDE.md) | Concrete, useful findings for a live draft; reaches the people best placed to review OstrakonSeal v2 | Days |
| 4 | [IACR ePrint](04-iacr-eprint/GUIDE.md) | A citable, permanent preprint; needs the paper fixes in its readiness checklist first | Weeks |
| 5 | [NIST pqc-forum announcement](05-nist-pqc-forum/GUIDE.md) | Broadest audience; links to the interop report and the preprint, so it goes last | Days |

## Before anything is sent

These apply to every venue. Each guide repeats the ones it needs as steps.

- **Export control.** Counsel's determination under 15 CFR 742.15(b) is still pending
  ([docs/export-control.md](../export-control.md)). Confirm with counsel before posting or sending
  code or papers. This kit gives no legal advice.
- **Name.** Counsel's trademark clearance for "Ostrakon" is outstanding
  ([knockout search](../decisions/2026-12-05-ostrakon-trademark-knockout.md)). Posts to permanent
  archives (ePrint, IETF lists) fix the name in public.
- **Publication gate.** The [distribution-posture record](../decisions/2026-06-10-distribution-posture.md)
  ("Gating decision") counts "submitting a spec to an outside venue" as publication, which needs all
  three gate conditions; condition 3 is not met yet. The ePrint preprint (a whitepaper, which is a
  spec) and, arguably, the IETF interop report and the pqc-forum post fall near that clause. Each of
  those guides has an owner-decision step: amend the record to say that a preprint or report posted
  for review is not a spec submission, or record that reading with a date, before sending.
- **Honest limits.** Every message states what is not claimed: packages are 0.9.x with no external
  review; OstrakonSeal v1 has no sender authentication and no forward secrecy; v2 is a draft; no
  code is a FIPS-validated module; Python, TypeScript and Java are not verified constant-time;
  OstrakonMark is experimental and a decoded mark is not evidence ([SECURITY.md](../../SECURITY.md)).
- **Privacy.** Drafts use `<your name>` and never an email address; fill them in when sending.
- **Links.** Drafts link to files in this folder on `main`; those links work once this folder is
  merged.

## After each venue

Record the outcome (date sent, link to the archived post or submission, reviewers who volunteered,
issues opened) in the venue's folder, and update the gate table in the distribution-posture record
when a reviewer or adopter meets condition 3.

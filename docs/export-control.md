# Export-control record (ECCN 5D002 self-classification)

> **Status: DETERMINATION PENDING COUNSEL.** Whether this repository needs a 15 CFR 742.15(b)(2)
> notification has **not** been decided. No notification has been sent. This record states the
> rule as the maintainer reads it, the facts counsel needs, and what happens after each answer.
> It is a reading of the regulation, **not legal advice**; the determination is counsel's.
>
> Last revised: 2026-12-05 (TESS-00084: pointer to the research memo). Previously revised
> 2026-12-04 (TESS-00033, remediation plan task T0.2). Rule text checked on 2026-12-05 against
> 15 CFR 742.15(b) in the eCFR up to date as of 2026-12-03 (last amended 89 FR 23885, 2024-04-04;
> paragraph (b)(2) unchanged since 86 FR 16482, 2021-03-29).
>
> **For counsel: read the research memo first.**
> [docs/decisions/2026-12-05-export-control-memo.md](decisions/2026-12-05-export-control-memo.md)
> quotes the current rule text, traces License Exception TSU 740.13(e) (moved into 742.15(b) and
> reserved on 2016-09-20, 81 FR 64656) and the 2021 narrowing to "non-standard cryptography",
> classifies each project, sets out whether each primitive and construction is standard, notes
> EU/UK dual-use rules briefly, and lists the questions only counsel can answer with the
> maintainer's recommendation. Not legal advice.

## Record

| Field | Value |
|-------|-------|
| Rule | 15 CFR 742.15(b) (publicly available encryption source code); notice duty in 742.15(b)(2) |
| Determination | **PENDING COUNSEL** — is any part of this repository "non-standard cryptography" (15 CFR 772.1)? |
| Research memo for counsel | [2026-12-05-export-control-memo.md](decisions/2026-12-05-export-control-memo.md) (TESS-00084) |
| Determination date | — (not yet made) |
| Notification sent | **No** |
| Notification date / message-id | — / — |
| Repository visibility on 2026-12-04 | **Public** (`gh api repos/barum/ostrakon --jq .visibility` → `public`) |
| Correct address (if a notice is sent) | `crypt@bis.doc.gov` **and** `enc@nsa.gov` |

The previous version of this file (and `docs/decisions/2026-06-13-go-live-checklist.md`) gave the
BIS address as `crypto@bis.doc.gov`. That address is wrong; the regulation names
`crypt@bis.doc.gov`. The previous version also said a notice is required for all publicly available
5D002 source code. Since the 2021 amendments that is no longer the rule: the notice is required only
for source code that implements "non-standard cryptography".

## The rule (as the maintainer reads it)

1. **742.15(b)(1).** Subject to the notice requirement in (b)(2), publicly available encryption
   source code classified under ECCN 5D002 is **not subject to the EAR**.
2. **742.15(b)(2) — notice for "non-standard cryptography" only.** If the source code implements
   or performs "non-standard cryptography" as defined in part 772, the publisher must email BIS and
   the ENC Encryption Request Coordinator the internet location of the code (or send each a copy).
   The current text sets no deadline (an earlier version of this record said "before or when it
   becomes publicly available"; that phrase is not in the rule). For code posted online, a new notice is due each
   time the **location** changes; updates to the code at an already-notified location do not need
   a new notice.
3. **Source code implementing only standard cryptography** has no notice duty under (b)(2).
4. **"Non-standard cryptography" (part 772)** means an implementation of cryptography involving
   proprietary or unpublished cryptographic functionality, including algorithms or protocols not
   adopted or approved by a duly recognised international standards body (for example IEEE, IETF,
   ISO, ITU, ETSI, 3GPP, TIA, GSMA) and not otherwise published.

Publicly available object code built from this source is not subject to the EAR when the source
meets 742.15(b) (Note to 15 CFR 734.3(b)(2) and (b)(3); 734.17(b)(2)). License Exception TSU
740.13(e) no longer exists: it was moved into 742.15(b) and reserved on 2016-09-20 (81 FR 64656).
License Exception ENC and the obligations of anyone who ships compiled *products* built from this
code are outside this record. Detail and sources: the
[research memo](decisions/2026-12-05-export-control-memo.md).

## Facts for counsel

Cryptographic functionality in the repository, with the published standard each primitive comes
from:

| Primitive | Where | Published standard |
|-----------|-------|--------------------|
| ML-KEM-1024 | OstrakonSeal suites `0x01`, `0x02`, `0x06` | NIST FIPS 203 |
| AES-256-GCM | OstrakonSeal suite `0x01` | NIST FIPS 197, SP 800-38D |
| ChaCha20-Poly1305 | OstrakonSeal suite `0x02` | IETF RFC 8439 |
| X25519 | OstrakonSeal hybrid suite `0x06` | IETF RFC 7748 |
| SHAKE-256 / Keccak | OstrakonHash; OstrakonSeal key derivation, commitment, hybrid combiner | NIST FIPS 202 |
| HKDF, HMAC | OstrakonSeal nonce and key derivation | IETF RFC 5869, RFC 2104 |
| FF1 format-preserving encryption | OstrakonMark (variant `0x05`) | NIST SP 800-38G |
| KMAC256 | OstrakonMark | NIST SP 800-185 |

The draft OstrakonSeal v2 (HPKE, ML-DSA-87, ECDH P-384, SHA-2, C2SP chunked encryption) and the
release-signing tool `tools/release/pqsign` (ML-DSA-87) add primitives not in this table; the
[research memo](decisions/2026-12-05-export-control-memo.md) section 2.1 lists them with their
standards and section 5 discusses which are standardised.

Open questions only counsel can answer:

- Every primitive above is a published standard. The project **composes** them in its own ways:
  the OstrakonSeal key-committing construction (UtC commitment tag), the SHAKE-256 hybrid combiner
  (`"pqcrypt v1 hybrid combiner"`), and OstrakonMark's keyed mark construction. These compositions
  are published in this repository and its whitepapers but are not adopted by a standards body. Does
  a novel composition of standard primitives count as "non-standard cryptography"?
- OstrakonSeal v2 (remediation plan Phase 3A, owner decision D10: build now) will add HPKE-based
  stanzas (draft-ietf-hpke-pq, an Internet-Draft, not an RFC), ML-DSA, P-384 and SHA-2. Should the
  determination cover v2 now, or be revisited when v2 lands?
- The hub repository is already public. If a notice is required, it was due at publication; what is
  the remedy for a late notice?
- The former generated mirror repositories each have their own URL. Owner decision D3 (2026-12-04,
  TESS-00042) retires them: everything is published from the hub `https://github.com/barum/ostrakon`,
  and the mirrors are to be archived. Five of them are public today (`barum/tessera-vectors`,
  `barum/tessera-rust`, `barum/tessera-python`, `barum/tessera-typescript`, `barum/tessera-go`);
  archiving does not take a public repository offline. If a notice is required, either list those
  URLs in it (one notice may list several URLs) or make them private before archiving.

## After the determination

- **Counsel: no notice required** (standard cryptography only). Set the status line to
  `DETERMINED — no notice required`, fill in the determination date and who made it, and keep the
  primitive inventory current: adding a primitive or construction that is not standard reopens the
  question.
- **Counsel: notice required.** Send the notice below, then record the date sent and the
  message-id in the table above. Send a new notice whenever a public URL is added or changes.

### Notice template (send only if counsel says so)

```text
To: crypt@bis.doc.gov, enc@nsa.gov
Subject: 742.15(b) notification - publicly available encryption source code (Ostrakon)

Pursuant to 15 CFR 742.15(b)(2), this is notification that publicly available
encryption source code classified under ECCN 5D002 is available at:

    https://github.com/barum/ostrakon
    <one line per additional public URL, e.g. any archived satellite that stays public>

Description: "Ostrakon" is a set of open-source reference implementations of
data formats using ML-KEM-1024 (FIPS 203), AES-256-GCM, ChaCha20-Poly1305,
X25519, SHAKE-256, HKDF/HMAC, FF1 and KMAC256, implemented in Python,
C, C++, Go, Rust, TypeScript and Java, published under the Apache License 2.0.

Notifying party: <maintainer name and contact>
Date of public availability: <YYYY-MM-DD>
```

## Checklist

- [ ] Counsel's determination obtained and recorded above (owner action).
- [ ] If required: notice sent to `crypt@bis.doc.gov` and `enc@nsa.gov`; date and message-id
      recorded; sent copy filed in the maintainer's records.
- [ ] If required: new notice for each new or changed public URL.
- [ ] Primitive inventory updated whenever a primitive or construction is added.

## Caveats

- This record is maintained by the project maintainer, who is not an export-control attorney.
  It is not legal advice.
- Distributors and users in other jurisdictions are responsible for their own compliance (for
  example EU dual-use Regulation 2021/821, national import controls on cryptography).
- The 742.15(b) provisions cover the source code as published. Shipping compiled products that
  include this code may carry separate obligations for whoever ships them.

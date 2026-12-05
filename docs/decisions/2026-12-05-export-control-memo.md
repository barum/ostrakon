# Export-control research memo for counsel (publishing Ostrakon)

> **Not legal advice; for counsel.** This memo was prepared by the project's maintainer tooling to
> support, not replace, counsel's determination. It collects the rule text, its history and the
> facts about this repository so counsel can decide quickly. Every conclusion below is a reading
> of the regulations by a non-lawyer, and items marked **[UNCERTAIN]** are open questions for
> counsel. **No notification has been sent**, and nothing in this memo authorises sending one.

- **Date:** 2026-12-05
- **Ticket:** TESS-00084 (supports remediation plan task T0.2; the determination stays an owner/counsel item)
- **Status:** RESEARCH MEMO. The determination itself is recorded in
  [docs/export-control.md](../export-control.md), which stays **DETERMINATION PENDING COUNSEL**.
- **Rule text checked:** eCFR Title 15, "up to date as of 2026-12-03" (the latest issue on
  2026-12-05), retrieved on 2026-12-05 through the eCFR versioner API. Federal Register rules were
  retrieved from federalregister.gov on 2026-12-05. Sources are listed in
  [section 10](#10-sources).

## 1. Short answer

1. **US, source code.** Publicly available encryption source code classified under ECCN 5D002 is
   **not subject to the EAR** (15 CFR 742.15(b)(1)). Since **2021-03-29** (86 FR 16482) an email
   notice is required **only** if the code "provides or performs 'non-standard cryptography'"
   (742.15(b)(2)). Every primitive in this repository comes from a published standard (NIST FIPS
   or SP, or IETF RFC). The constructions that compose those primitives are the maintainer's own,
   and they are published in full in this repository under Apache-2.0. The maintainer's reading is
   that this code is **not "non-standard cryptography"**, so **no notice is required**.
   **[UNCERTAIN]** Whether a published but unstandardised *composition* falls inside the part 772
   definition is the question for counsel (section 5).
2. **US, object code and registry packages.** Publicly available encryption *object code* (for
   example wheels, crates or jars built from this source and posted on public registries) is
   **not subject to the EAR** when the corresponding source code meets the 742.15(b) criteria
   (Note to 734.3(b)(2) and (b)(3); 734.7(b); 734.17(b)(2)). No separate notice or classification
   is needed for the binaries. **[UNCERTAIN]** This holds only while the corresponding source stays
   publicly available (section 3.4).
3. **License Exception TSU 740.13(e) no longer exists.** BIS moved it into 742.15(b) on
   2016-09-20 (81 FR 64656, at 64663) and "removes and reserves" 740.13(e); the current eCFR shows
   `(e) [Reserved]`. A memo or checklist that still cites "TSU 740.13(e)" is out of date.
4. **If counsel decides a notice is required:** one email, to **`crypt@bis.doc.gov` and
   `enc@nsa.gov`**, giving the URL of the source code (or a copy). For code posted online, a new
   notice is due only when the internet location changes, not when the code changes (742.15(b)(2)).
   The template is in [docs/export-control.md](../export-control.md).
5. **EU and UK (brief).** Under the General Software Note of the dual-use control list, software
   "in the public domain" is not controlled. The Category 5 Part 2 carve-outs apply only to GSN
   entries a. (retail) and c. (minimum object code), not to entry b. (public domain) (section 8).
   **[UNCERTAIN]** The current EU text could not be retrieved; see section 8.
6. **Maintainer's recommendation to counsel** (section 9): either answer is defensible on the
   text. Because a notice costs one email and BIS's own guidance page still describes the email as
   the step that releases the code (section 6), the maintainer asks counsel to consider a
   **one-time precautionary notice** listing the hub URL and any satellite that stays public.

## 2. What is being published

| Channel | What | State on 2026-12-05 |
|---------|------|---------------------|
| `https://github.com/barum/ostrakon` (hub) | All source, specifications, whitepapers, conformance vectors | **Public** since before this memo ([go-live checklist](2026-06-13-go-live-checklist.md)) |
| `barum/tessera-vectors`, `barum/tessera-rust`, `barum/tessera-python`, `barum/tessera-typescript`, `barum/tessera-go` | Former generated mirrors (retired by D3) | **Public**; to be archived ([distribution posture](2026-06-10-distribution-posture.md)). Archiving does not take a repository offline |
| crates.io, PyPI | Tier 1 packages `ostrakon-id`, `ostrakon-hash`, `ostrakon-seal`, source and built (wheels, crates) | **Planned, not published** |
| Go module proxy | `github.com/barum/ostrakon/<project>/go` | Fetchable by commit because the hub is public |
| Draft GitHub releases | Checksummed artefacts (crates, sdists, wheels, npm tarballs, jars, vector kit) | **Drafts only** |
| npm, Maven Central | — | Not planned |

All of it is Apache-2.0, free of charge, with no access control, registration or use restriction.

### 2.1 Cryptographic functionality

| Item | Primitives | Published standard | Function |
|------|-----------|--------------------|----------|
| OstrakonSeal v1 suites `0x01`/`0x02` | ML-KEM-1024; AES-256-GCM or ChaCha20-Poly1305; SHAKE-256 / SHA3-256 KDF and UtC commitment; HKDF | FIPS 203; FIPS 197 + SP 800-38D; RFC 8439; FIPS 202; RFC 5869 | **Data confidentiality** (public-key encryption envelope) |
| OstrakonSeal v1 hybrid suite `0x06` (frozen legacy) | X25519 + ML-KEM-1024, SHAKE-256 combiner | RFC 7748; FIPS 203; FIPS 202 | Data confidentiality |
| OstrakonSeal v2 (**draft**, variant `0x06`, Python/Go/Rust) | HPKE base mode; ML-KEM-1024; ML-KEM-1024 + ECDH P-384 hybrid KEM; HKDF-SHA-384/512; HMAC-SHA-512; AES-256-GCM via c2sp.org/chunked-encryption; ML-DSA-87 signatures; SHA-384/512 | RFC 9180; FIPS 203; draft-ietf-hpke-pq (**Internet-Draft**); SP 800-56A / SEC 1; RFC 5869; RFC 2104 / FIPS 198-1; C2SP spec (**not a standards body**); FIPS 204; FIPS 180-4 | Data confidentiality; sender authentication |
| OstrakonMark (experimental, **not packaged**) | KMAC256 (SP 800-185) as the round function of a 12-round balanced Feistel permutation over 40 bits (mode `0x01`), or FF1-AES-256 (SP 800-38G, mode `0x02`); KMAC check and binding tags | SP 800-185; SP 800-38G; FIPS 197 | Keyed permutation of an allocation index; integrity tags |
| OstrakonHash | SHAKE-256, unkeyed | FIPS 202 | Content hashing (no secret parameter) |
| OstrakonID | OS CSPRNG output, no cipher | — | Identifiers |
| `tools/release/pqsign` | ML-DSA-87 (Go stdlib) | FIPS 204 | Release signatures only |

No third-party cryptographic source is vendored. The repository carries its own Keccak-f[1600]
permutations, written for it from FIPS 202 and SP 800-185 (`common/c/keccak_f1600.h`,
`common/java/com/ostrakon/common/Keccak.java`, `ostrakon-mark/typescript/keccak.ts`,
`ostrakon-mark/python/kmac.py`; see `NOTICE`). All other ports call: OpenSSL 3.5+, RustCrypto
crates, Go stdlib, `cryptography`/`kyber-py`, SunJCE, `@noble/post-quantum`.

## 3. The US rules

### 3.1 Classification: ECCN 5D002

- 5D002.c.1 covers "software" having the characteristics of, or performing the functions of,
  equipment in 5A002.a (Supplement No. 1 to part 774, Category 5 Part 2).
- 5A002.a turns on **'cryptography for data confidentiality'** using a **'described security
  algorithm'**. Technical Note 1 excludes cryptography used only for authentication, digital
  signature, data integrity, non-repudiation, DRM and similar. Technical Note 2 lists the described
  algorithms: symmetric keys over 56 bits (2.a), elliptic-curve discrete log over 112 bits (2.b.3),
  and lattice-based asymmetric algorithms (2.c.1, which names "Kyber" as an example). A further
  Technical Note says a 2.c algorithm "may be referred to as being post-quantum".
- "Cryptography" (part 772) "is limited to the transformation of information using one or more
  'secret parameters' (e.g., crypto variables) and/or associated key management".

Maintainer's reading, project by project:

| Item | Likely classification | Why |
|------|----------------------|-----|
| OstrakonSeal (v1, v2) | **5D002.c.1** | Encryption for data confidentiality with AES-256 (2.a), X25519 / P-384 (2.b.3) and ML-KEM (2.c.1) |
| OstrakonMark | **[UNCERTAIN]** 5D002.c.1, or outside 5A002.a | Keyed AES-256 / KMAC permutation of an index (symmetric key over 56 bits), but its purpose is a forensic mark, arguably integrity or tracing rather than confidentiality |
| OstrakonHash | **Not Category 5 Part 2** | Unkeyed SHAKE-256 has no secret parameter, so it is not "cryptography" as defined |
| OstrakonID | **Not Category 5 Part 2** | No cryptographic transformation |
| `pqsign`, v2 ML-DSA | **Not 5A002.a** | Signature only (Technical Note 1.b) |

Nothing here depends on the answer for OstrakonMark, OstrakonHash or OstrakonID: published
software that is not 5D002 is not subject to the EAR under 734.3(b)(3) and 734.7(a) without any
notice. The carve-out in 734.7(b) applies only to 5D002 encryption software.

### 3.2 "Publicly available" and "published"

- **734.3(b)(3)** puts information and "software" that "(i) Are published, as described in
  § 734.7" outside the EAR.
- **734.7(a)(4)**: software is "published" when made available to the public without
  restrictions on further dissemination, including "posting on the Internet on sites available to
  the public".
- **734.7(b)**: "Published encryption software classified under ECCN 5D002 remains subject to the
  EAR unless it is publicly available encryption object code software classified under ECCN 5D002
  and the corresponding source code meets the criteria specified in § 742.15(b) of the EAR."
- **Note to paragraphs (b)(2) and (b)(3) of 734.3**: "Publicly available encryption object code
  'software' classified under ECCN 5D002 is not subject to the EAR when the corresponding source
  code meets the criteria specified in § 742.15(b) of the EAR." The same note says encryption
  source code in electronic form remains subject to the EAR unless 742.15(b) is met (see 734.17).

### 3.3 742.15(b): publicly available encryption source code (current text)

> (1) *Scope and eligibility.* Subject to the notification requirements of paragraph (b)(2) of
> this section, publicly available (see § 734.3(b)(3) of the EAR) encryption source code
> classified under ECCN 5D002 is not subject to the EAR. Such source code is publicly available
> even if it is subject to an express agreement for the payment of a licensing fee or royalty for
> commercial production or sale of any product developed using the source code.
>
> (2) *Notification requirement for "non-standard cryptography."* For publicly available
> encryption source code classified under ECCN 5D002 that provides or performs "non-standard
> cryptography" as defined in part 772 of the EAR, you must notify BIS and the ENC Encryption
> Request Coordinator via email of the internet location (e.g., URL or internet address) of the
> source code or provide each of them a copy of the publicly available encryption source code. If
> you update or modify the source code, you must also provide additional copies to each of them
> each time the cryptographic functionality of the source code is updated or modified. In
> addition, if you posted the source code on the internet, you must notify BIS and the ENC
> Encryption Request Coordinator each time the internet location is changed, but you are not
> required to notify them of updates or modifications made to the encryption source code at the
> previously notified location. In all instances, submit the notification or copy to
> crypt@bis.doc.gov and to enc@nsa.gov.

15 CFR 742.15(b), eCFR up to date as of 2026-12-03. The section's source note ends
"86 FR 16488, Mar. 29, 2021; 88 FR 73494, Oct. 25, 2023; 89 FR 23885, Apr. 4, 2024". The eCFR
version history shows the 2023 and 2024 amendments as substantive changes to the section; the
(b)(2) text above is word for word the text the 2021 rule inserted (86 FR 16488), so those later
amendments did not change paragraph (b). **[UNCERTAIN]** The 2023/2024 changes were not read in
full; they appear to concern paragraph (a) and the section's other paragraphs.

Notes on the text:

- There is no 742.15(b)(3) today. Paragraph (b) has two subparagraphs.
- (b)(1) is self-executing for standard cryptography: with no (b)(2) duty, the code is "not
  subject to the EAR" when it is publicly available.
- The current (b)(2) text sets no deadline. The previous repository record said the notice is due
  "before or when it becomes publicly available"; that phrase is not in the current rule.
  **[UNCERTAIN]** When a (b)(2) notice is due, and whether a late notice cures past publication,
  are questions for counsel (section 9).

### 3.4 Object code and packages on public registries

- 734.17(b)(2), last sentence: "Publicly available encryption source code 'software' and
  corresponding object code are not subject to the EAR, when the encryption source code 'software'
  meets the additional requirements in § 742.15(b) of the EAR."
- So wheels, crates, jars and npm tarballs built from this repository and posted on public
  registries are not subject to the EAR as long as the corresponding source is publicly available
  and meets 742.15(b). Facts that support this: every artefact is built from a tagged commit of
  the public hub, and `release.yml` puts LICENSE and NOTICE in each one.
- No planned artefact bundles third-party cryptographic object code. The Python wheels are pure
  Python, built from their sdists, and declare `cryptography` as a dependency rather than bundling
  it. The CPython extensions are build-from-checkout only and are not published
  (`tools/release/build-artifacts.sh`). Rust crates and sdists are source. The jars call the JDK's
  SunJCE provider. If a future artefact statically links a third-party library (for example
  OpenSSL), that object code's source is a different public project. **[UNCERTAIN]** Counsel may
  want that case looked at again at T10.7.
- BIS's guidance page (Note 2, section 6) says a *product* is not publicly available "merely
  because it incorporates or calls to publicly available open source code". That limits
  downstream products that embed this code. It does not change the status of this repository's
  own published source and object code.

### 3.5 License Exception TSU 740.13(e): history

| Date | Rule | Effect |
|------|------|--------|
| until 2016-09-20 | 740.13(e) (TSU) | Publicly available encryption source code (and corresponding object code) could be exported under TSU after an email notice to BIS and the ENC Encryption Request Coordinator |
| 2016-09-20 | 81 FR 64656 (Wassenaar 2015 Plenary implementation), preamble at 81 FR 64663 | "Section 740.13(e) is deleted because this notification requirement is moved to newly revised § 742.15(b)." 740.13 "is amended by removing and reserving paragraph (e)". Publicly available source code meeting 742.15(b), and the corresponding object code, became **not subject to the EAR** instead of TSU-eligible |
| 2021-03-29 | 86 FR 16482 (Wassenaar 2019 Plenary; "Elimination of Reporting Requirements for Certain Encryption Items"), effective 2021-03-29 | Notice under 742.15(b)(2) narrowed to "non-standard cryptography"; same change for beta-test software under TMP 740.9(c)(8) |
| today | 740.13 in eCFR as of 2026-12-03 | `(e) [Reserved]` |

BIS states that notices sent under TSU before September 2016 "remain valid under 742.15" (BIS
page, Note 1). This repository sent none.

### 3.6 The 2021 change in BIS's own words

86 FR 16482, at 16485: the rule "(1) Eliminates the email notification requirement for
'publicly available' encryption source code and beta test encryption software, except for
'publicly available' encryption source code and beta test encryption software implementing
'non-standard cryptography'". At 16486 it revises 742.15(b)(2) "to eliminate email notification to
BIS and the ENC Encryption Request Coordinator of such software except for 'non-standard
cryptography.' These revisions are estimated to produce an 80% reduction in notifications
regarding publicly available encryption software."

## 4. "Non-standard cryptography" (15 CFR 772.1)

> **Non-standard cryptography.** Means any implementation of "cryptography" involving the
> incorporation or use of proprietary or unpublished cryptographic functionality, including
> encryption algorithms or protocols that have not been adopted or approved by a duly recognized
> international standards body (e.g., IEEE, IETF, ISO, ITU, ETSI, 3GPP, TIA, and GSMA) and have not
> otherwise been published.

How the maintainer reads it:

- The core test is "proprietary or unpublished cryptographic functionality".
- The "including" clause gives the main example, and it is conjunctive: algorithms or protocols
  that (i) have **not** been adopted or approved by a recognised standards body **and** (ii) have
  **not otherwise been published**. Something published but not standardised does not meet the
  example on its plain words.
- NIST is not in the example list (the list is "e.g."). The maintainer assumes FIPS and NIST SP
  publications count as standards, or at least as "otherwise published". **[UNCERTAIN]**

## 5. Is this repository standard cryptography?

| Item | Standard? | Comment |
|------|-----------|---------|
| ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204) | Yes | NIST FIPS, August 2024 |
| AES-256-GCM (FIPS 197, SP 800-38D) | Yes | Also ISO/IEC 18033-3 and 19772 |
| ChaCha20-Poly1305 (RFC 8439) | Yes | IETF |
| X25519 (RFC 7748) | Yes | IETF |
| ECDH P-384 (SP 800-56A, FIPS 186-5, SEC 1) | Yes | |
| HKDF (RFC 5869), HMAC (RFC 2104, FIPS 198-1) | Yes | IETF / NIST |
| SHA-2 (FIPS 180-4), SHA-3 / SHAKE-256 (FIPS 202) | Yes | Hashing; not encryption by itself |
| KMAC256 (SP 800-185) | Yes | NIST SP |
| FF1 (SP 800-38G) | Yes | NIST SP |
| HPKE (RFC 9180) | Yes, in substance | Published in the RFC series by the IRTF CFRG as an Informational RFC, not an IETF standards-track document. "Otherwise published" in any case |
| draft-ietf-hpke-pq (v2 profile `0x02` hybrid KEM) | **Published, not yet standardised** | An IETF Internet-Draft. "Adopted" by an IETF working group is arguably not "adopted or approved" by the IETF as a standard. It is "otherwise published". **[UNCERTAIN]** |
| c2sp.org/chunked-encryption (v2 payload) | **Published, not by a standards body** | C2SP is a community specification project, not a standards body. Built from HKDF and AES-256-GCM. **[UNCERTAIN]** |
| OstrakonSeal UtC commitment, v1 key schedule, v1 hybrid combiner `"pqcrypt v1 hybrid combiner"` | **Published composition** | Built only from FIPS 202 / FIPS 203 / RFC 7748 / AES-GCM. Specified in the whitepaper and `SPEC` files and implemented in eight languages, all public |
| OstrakonMark KMAC256 Feistel permutation (mode `0x01`) | **Published composition; the closest to "non-standard"** | A 12-round balanced Feistel network over 40 bits with KMAC256 as the round function: a small custom block cipher built from a standard primitive. It is fully specified in `ostrakon-mark/SPEC.md` and the code is public. The FF1 mode `0x02` is the NIST-standard alternative. Not packaged or published to any registry |

**Maintainer's conclusion.** Nothing in the repository is "proprietary or unpublished": every
specification, construction and line of code is public under Apache-2.0. Every algorithm is either
standardised or a published composition of standardised algorithms. On the plain words of 772.1,
**no notice is required**. The weakest points are the OstrakonMark Feistel construction and the
v2 dependence on an Internet-Draft and a C2SP specification. **[UNCERTAIN]** Whether BIS reads
"non-standard" to cover a novel published composition of standard primitives is the central
question for counsel. The maintainer found no BIS guidance, advisory opinion or FAQ answering it;
the BIS encryption FAQ (published and last updated March 2017) predates the 2021 rule.

## 6. BIS guidance pages

BIS page "Encryption items not subject to the EAR" (bis.gov, page metadata: created 2025-09-10,
changed 2025-10-16), retrieved 2026-12-05:

- Item 2: "'Publicly available' encryption source code is not subject to the EAR once the email
  notification per section 742.15(b) is sent. A common example would be open source encryption
  source code available for free online."
- Item 3: "'Publicly available' encryption object code is not subject to the EAR when the
  corresponding source code is also 'publicly available' and has been notified as specified under
  Part 742.15(b)."
- Note 1: "Notifications made before September 2016 under License Exception TSU (740.13) remain
  valid under 742.15. A new notification is not required."
- Note 2: "While open source code itself may be publicly available and not subject to the EAR, an
  item is not considered publicly available merely because it incorporates or calls to publicly
  available open source code. Rather, a new item with encryption functionality has been created
  which would need to be evaluated as a whole under the EAR."

**Observation.** Items 2 and 3 describe the email as the step that releases the code for *all*
publicly available source code, which matches the pre-2021 rule, not 742.15(b)(2) as amended in
2021. The regulation controls over guidance, but the page shows how a BIS reader may approach the
question. This is the main reason for the precautionary-notice option in section 9.

## 7. If a notice is sent

- **To:** `crypt@bis.doc.gov` and `enc@nsa.gov` (742.15(b)(2), "In all instances"). The address
  is `crypt@`, not `crypto@`; the earlier repository records had it wrong (fixed by TESS-00033).
- **Content:** the internet location (URL) of the source code, or a copy of it. The regulation
  prescribes no form. Common practice is a short email with the URLs, a one-line description of
  the cryptographic functionality and a contact. The template in
  [docs/export-control.md](../export-control.md) does this.
- **One email may list several URLs**: the hub and each satellite that stays public.
- **Later notices:** only when the internet location changes, for example a new repository, a
  rename of the GitHub owner or repository, or a new registry location. **[UNCERTAIN]** Whether a
  registry package page (crates.io, PyPI) is an "internet location of the source code" needing
  its own notice. The sdists and `.crate` files do contain source. Listing the registry pages in
  the first notice, or in a follow-up when they first go live, avoids the question.
- **Answer:** BIS and NSA send no acknowledgement for these notices as a rule; keep the sent copy
  and its message-id in the record. **[UNCERTAIN]** (practitioner experience, not rule text)

## 8. EU and UK (brief)

- **Legal bases.** EU: Regulation (EU) 2021/821 (dual-use recast), Annex I updated each year by
  Commission delegated regulation. UK: the dual-use list in assimilated (formerly retained)
  Regulation (EC) No 428/2009 Annex I, with the Export Control Order 2008 and the UK Strategic
  Export Control Lists.
- **General Software Note.** UK text (legislation.gov.uk, latest available revision of 428/2009
  Annex I, retrieved 2026-12-05): "Categories 1 to 9 of this list do not control 'software' which
  is any of the following: a. Generally available to the public by being [sold from stock at
  retail] ...; b. 'In the public domain'; or c. The minimum necessary 'object code' ...". The Notes
  say entries **a.** and **c.** do not release Category 5 Part 2 software. There is **no such note
  for entry b.**, so public-domain software in Category 5 Part 2 is released.
- **"In the public domain"** (same text): "'technology' or 'software' which has been made
  available without restrictions upon its further dissemination (copyright restrictions do not
  remove 'technology' or 'software' from being 'in the public domain')". An Apache-2.0 repository
  with no access control fits this on its face.
- **[UNCERTAIN]** EUR-Lex could not be retrieved from this machine on 2026-12-05. The EU Annex I
  GSN has had the same structure since 428/2009 and the UK text above derives from it, but counsel
  should check the current consolidated Annex I of Regulation 2021/821, including the latest
  delegated update.
- **No EU/UK notice regime** comparable to 742.15(b)(2) was found. Member-state rules on
  *supplying or importing* cryptography (for example France's declaration regime for "moyens de
  cryptologie") may matter only if the project is distributed commercially into such a state.
  **[UNCERTAIN]**; flagged, not researched.
- **UK guidance** (Notice to exporters 2018/07, guidance on the Cryptography Note, 2018-04-03)
  warns that "a product using freely available open-source cryptographic software libraries may
  still be controlled". Like BIS Note 2, this concerns downstream products, not this repository.

## 9. Questions for counsel and the maintainer's recommendation

Questions only counsel can answer:

1. Is any part of the repository "non-standard cryptography" under 772.1? In particular, is a
   *published* composition of standard primitives (OstrakonSeal UtC commitment and hybrid
   combiner, the OstrakonMark KMAC256 Feistel permutation, v2's use of draft-ietf-hpke-pq and
   C2SP chunked encryption) "proprietary or unpublished cryptographic functionality"?
2. If a notice is required: the hub has been public since before 2026-12-04. What is the remedy for
   a notice given after publication (for example a prompt notice now, with or without a voluntary
   self-disclosure under 15 CFR 764.5)?
3. Does the maintainer's location or nationality change the analysis (US person or not; code
   hosted on US servers by GitHub)? This memo assumes the EAR applies.
4. Should the determination cover OstrakonSeal v2 and OstrakonMark now, while both are draft or
   experimental, or be revisited when each is first published as a package?
5. Do registry package pages need to be listed in a notice (section 7)?

**Recommendation (maintainer's, for counsel to accept or reject):**

- **Option A: no notice.** Supported by the plain text of 742.15(b)(2) and 772.1 (section 5).
  Record `DETERMINED — no notice required`, with the date and who decided, in
  [docs/export-control.md](../export-control.md). Re-open the question whenever a primitive or
  construction is added.
- **Option B: one precautionary notice (preferred by the maintainer).** One email to
  `crypt@bis.doc.gov` and `enc@nsa.gov` listing `https://github.com/barum/ostrakon` and any
  satellite that stays public, then a follow-up listing registry pages when packages first go
  live. Reasons: it costs one email, it removes the open question for the compositions and the
  OstrakonMark Feistel construction, and it matches what BIS's own guidance page still describes
  (section 6). **[UNCERTAIN]** Whether a voluntary notice has any downside, or implies a
  classification the maintainer does not accept, is for counsel.
- In either case: archive **or make private** the five former mirrors before or with the
  decision, so the set of public locations is the hub alone.

Owner-only items this memo does not close: counsel's determination itself, sending any notice,
and the trademark search for "Ostrakon".

## 10. Sources

Retrieved 2026-12-05. eCFR texts are "up to date as of 2026-12-03" and were fetched through
`https://www.ecfr.gov/api/versioner/v1/full/2026-12-03/title-15.xml?part=<part>&section=<section>`.

| # | Source | Used for |
|---|--------|----------|
| 1 | 15 CFR 742.15, eCFR, [link](https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-742/section-742.15) | Section 3.3 (quoted) |
| 2 | 15 CFR 734.3, eCFR, [link](https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-734/section-734.3) | (b)(3) and the Notes, section 3.2 |
| 3 | 15 CFR 734.7, eCFR, [link](https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-734/section-734.7) (last amended 89 FR 34698, 2024-04-30) | (a)(4), (b) |
| 4 | 15 CFR 734.17, eCFR, [link](https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-734/section-734.17) (as amended 86 FR 16487, 2021-03-29; 89 FR 28598, 2024-04-19) | (b)(2), section 3.4 |
| 5 | 15 CFR 740.13, eCFR, [link](https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-740/section-740.13) | `(e) [Reserved]` |
| 6 | 15 CFR 772.1, eCFR, [link](https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-772/section-772.1) | "Non-standard cryptography", "Cryptography", "Source code", "Object code" |
| 7 | 15 CFR part 774, Supplement No. 1, Category 5 Part 2, eCFR, [link](https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-774) | 5A002.a Technical Notes 1 and 2; 5D002 |
| 8 | 86 FR 16482 (2021-03-29), FR Doc. 2021-05481, "Export Administration Regulations: Implementation of Wassenaar Arrangement 2019 Plenary Decisions; Elimination of Reporting Requirements for Certain Encryption Items", effective 2021-03-29, [link](https://www.federalregister.gov/documents/2021/03/29/2021-05481/export-administration-regulations-implementation-of-wassenaar-arrangement-2019-plenary-decisions) | Sections 3.5 and 3.6; preamble at 16485 to 16486; amendatory text at 16487 to 16488 |
| 9 | 81 FR 64656 (2016-09-20), FR Doc. 2016-21544, "Wassenaar Arrangement 2015 Plenary Agreements Implementation, Removal of Foreign National Review Requirements, and Information Security Updates", [link](https://www.federalregister.gov/documents/2016/09/20/2016-21544) | TSU 740.13(e) moved to 742.15(b); preamble at 64663 |
| 10 | BIS, "Encryption items not subject to the EAR", [link](https://www.bis.gov/learn-support/encryption-controls/encryption-items-not-subject-to-ear) (page changed 2025-10-16) | Section 6 |
| 11 | BIS, "Encryption FAQs" (published and last updated March 2017), [link](https://www.bis.gov/media/documents/encryption-faqs.pdf) | Predates the 2021 rule; no answer on compositions |
| 12 | Regulation (EC) No 428/2009 Annex I as it applies in the UK, legislation.gov.uk, [link](https://www.legislation.gov.uk/eur/2009/428/annex/I) | GSN and "in the public domain", section 8 |
| 13 | UK Export Control Joint Unit, "Notice to exporters 2018/07: guidance on the Cryptography Note" (2018-04-03), [link](https://www.gov.uk/government/publications/notice-to-exporters-201807-guidance-on-the-cryptography-note/notice-to-exporters-201807-guidance-on-the-cryptography-note) | Section 8 |
| 14 | Regulation (EU) 2021/821, EUR-Lex, [link](https://eur-lex.europa.eu/eli/reg/2021/821/oj) | **Not retrieved** (blocked from this machine); counsel to check |

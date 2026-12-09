# Outreach stage 1, part 4 — posting to the IACR Cryptology ePrint Archive

TESS-00086. A step-by-step guide for the owner. It posts **one** project whitepaper to the
Cryptology ePrint Archive, so that cryptographers can read, cite and review it. Nothing here has been
submitted: this directory holds drafts only.

| File | What it is |
|------|------------|
| [GUIDE.md](GUIDE.md) | This guide: which paper, prerequisites, atomic steps, after acceptance |
| [submission-metadata-ostrakon-seal.md](submission-metadata-ostrakon-seal.md) | Title, author, abstract, keywords, category, licence and notes to paste into the form |
| [paper-readiness-checklist.md](paper-readiness-checklist.md) | The LaTeX edits the paper needs first, each with its file path |

Facts were checked against the repository at commit `0e66b05` (`main`, 2026-12-09), the draft
release `release/v0.9.0`, and the live ePrint site on **2026-12-09**. Anything that could not be
confirmed is marked **VERIFY:**.

> **Irreversible.** An accepted ePrint paper cannot be removed. A withdrawn paper keeps its title,
> abstract and every past version online, and cannot be resubmitted. The licence cannot be changed
> once assigned. Steps that cannot be undone are marked **IRREVERSIBLE**.

## 1. What ePrint requires (checked 2026-12-09)

| Rule | What the site says | Source |
|------|--------------------|--------|
| Scope and review | No refereeing "other than verifying that the work seems to be within the scope of cryptology" and meets "some minimal acceptance criteria" | <https://eprint.iacr.org/about.html> |
| Acceptance criteria | Papers must "address research in cryptology and related fields", "be clear, readable, and self-contained", "look somewhat new and interesting", "contain proofs or convincing arguments for any claims" | <https://eprint.iacr.org/operations.html> |
| First page | "must not be anonymous and state title, author name(s), and a contact address or affiliation(s) on the first page" | operations page |
| Claims | Acceptance "does not mean that the editors have verified any claims"; "Authors are solely responsible for the content and the correctness" | operations page |
| Account | The submit form mentions **no account or login**; revisions use the paper ID plus a confirmation code mailed to the contact authors. VERIFY: no account is needed (the form showed none on 2026-12-09) | <https://eprint.iacr.org/submit>, <https://eprint.iacr.org/revise> |
| Title | Required; UTF-8; math in `$…$`; no HTML | submit form |
| Authors | All authors in paper order; ORCID and ROR optional; "At least one author must have an email" | submit form |
| Abstract | At least 64 characters; UTF-8 and LaTeX math only; text commands such as `\emph` and `\cite` rejected; no maximum stated (VERIFY) | submit form |
| Category | One of: Applications, Cryptographic protocols, Foundations, Implementation, Secret-key cryptography, Public-key cryptography, Attacks and cryptanalysis | submit form |
| Keywords | Comma-separated; each at most 40 characters; no LaTeX | submit form |
| File | PDF only, ISO A4 or US Letter; "The file should include the email address(es) of the author(s)." No source files are asked for | submit form |
| Notes | "Additional notes" are public; "Message to editor(s)" is private | submit form |
| Licence | Required; CC BY, CC BY-SA, CC BY-NC, CC BY-NC-SA, CC BY-NC-ND or CC0; a non-exclusive, irrevocable licence to IACR; "Once this license is assigned, it cannot be changed" | submit form, <https://eprint.iacr.org/licenses> |
| Other venues | Posting "does not prevent future or concurrent submission to any journal or conference with proceedings" | operations page |
| Revisions | Authors "may revise their own papers"; "all previous versions are stored and can be retrieved"; posting essentially the same material as several entries is discouraged | operations page |
| Withdrawal | "Once withdrawn, a paper cannot be restored; re-submissions of withdrawn papers will not be accepted"; title, abstract and past versions are kept; "publications cannot be completely removed once accepted" | operations page, submit form |
| Moderation time | **Not stated.** "Email notification of acceptance or rejection is sent to the submitter." VERIFY: expect days; no published figure | operations page |
| Comments | ePrint has no comment or discussion feature on paper pages (VERIFY); feedback arrives by email or elsewhere | — |

## 2. Which paper, and in what order

| Order | Paper | Recommendation | Reason |
|-------|-------|----------------|--------|
| 1 | **OstrakonSeal** ([ostrakon-seal/latex/](../../../ostrakon-seal/latex/)) | **Post, after the readiness edits** | The only one of the four with a cryptographic construction a reviewer can argue about: ML-KEM-1024 key transport, an HKDF schedule with a header-bound salt and derived nonce, a key-commitment tag with a stated category-2 strength, a hybrid combiner with a stated divergence from X-Wing, a constant-time single-verdict decryption rule and a custody interface. It states its non-properties (no sender authentication, no forward secrecy, conditional harvest resistance, not CNSA 2.0, not FIPS-validated). Its v1 wire format is frozen, so the posted text will not go stale on the construction. It is the paper the IETF and pqc-forum steps of this kit point reviewers at. Risk: the editors may judge v1 alone as engineering rather than research; readiness items R9 (contribution and claims table) and R12 (v2 summary) address that. |
| later | **OstrakonSeal v2 composition argument** ([v2-security-argument.md](../../../ostrakon-seal/docs/v2-security-argument.md)) | **Wait**: post as a revision of paper 1 or as its own paper once it exists in LaTeX and the V2.12 external review has read it | It has the most cryptographic content in the repository (reductions marked PROOF / SKETCH / CITED / HEURISTIC) but it is Markdown, non-normative, about a draft that changes. A permanent posting of a moving draft invites citations of text that will change. If it becomes a separate paper, its material must differ from paper 1 (ePrint discourages duplicates). |
| after T4.11 | **OstrakonMark** ([ostrakon-mark/latex/](../../../ostrakon-mark/latex/)) | **Wait for the Phase 4 exit (T4.11)** | It has real cryptographic content (KMAC256 patterns, an innocent bound and a two-colluder proposition), but it is pre-1.0 and experimental, v0.2 has had no external review, its accusation policy is suspended, and its paper carries the banner that a decoded mark MUST NOT be used as evidence. A permanent archive posting now would put an unreviewed attribution scheme into the citable record; readers would quote its bounds as evidence-grade. T4.11 requires one external reviewer to have read the accusation analysis first. Its PDF is also deliberately absent from the draft release. Keep the banner when it is posted. |
| not recommended | **OstrakonID** ([ostrakon-id/latex/](../../../ostrakon-id/latex/)) | **Do not post to ePrint** | A sortable identifier with a 256-bit random tail and a hybrid logical clock. Its cryptographic content is "draw 32 bytes from the OS CSPRNG"; its post-quantum and collision claims were retracted ([ERRATA.md](../../../ERRATA.md) items 5 to 10). It would likely fail "address research in cryptology" and "somewhat new". Better homes: the repository, or a systems venue. |
| not recommended | **OstrakonHash** ([ostrakon-hash/latex/](../../../ostrakon-hash/latex/)) | **Do not post to ePrint** | A 73-byte wrapper around a SHAKE-256 digest with a provenance header. No new construction or argument beyond FIPS 202; its post-quantum and comparison claims were retracted ([ERRATA.md](../../../ERRATA.md) items 12 to 14). Same likely rejection reason. |

## 3. Prerequisites (owner only)

Do these before step 8. None is done yet.

### Step 1 — Export control: confirm with counsel

The 15 CFR 742.15(b) determination is **pending counsel** ([docs/export-control.md](../../export-control.md),
memo: [2026-12-05-export-control-memo.md](../../decisions/2026-12-05-export-control-memo.md)). The
paper describes the constructions that the memo lists as open questions (the commitment tag, the
hybrid combiner). Ask counsel whether posting the paper to a permanent public archive changes
anything, and whether it should wait for the determination. This guide gives no legal advice.

- **Done when:** counsel's answer on posting the paper is recorded (date, who, answer) in
  [docs/export-control.md](../../export-control.md) or in a note in this folder.

### Step 2 — Trademark: decide whether the name goes into a permanent title

Counsel's full clearance search for "Ostrakon" is outstanding; the preliminary knockout found a
phonetically identical US mark in classes 9 and 42 (OSTRACON, F1), an identically named German
software company (F4) and an identically named encryption tool (F5)
([knockout record](../../decisions/2026-12-05-ostrakon-trademark-knockout.md)). An ePrint title and
abstract stay online permanently, even after withdrawal. A research preprint is not a commercial
use of a mark, but if a later rename happens, the posted name cannot be changed (a revision can
change the PDF and the title of the new version; old versions keep the old name). Options: post as
"OstrakonSeal" (default in the metadata file), or use the descriptive alternative title given there.
This is the owner's call; ask the trademark attorney if in doubt.

- **Done when:** the owner has chosen the title, and the choice (and whether counsel was asked) is
  noted in this folder.

### Step 3 — Publication gate: decide whether a preprint is a "spec submission" (owner decision)

The [distribution-posture record](../../decisions/2026-06-10-distribution-posture.md) ("Gating
decision") lists "submitting a spec to an outside venue" among the acts of publication that need
**all three** gate conditions, and condition 3 (one outside reviewer or adopter) is not met. An
ePrint posting puts the OstrakonSeal whitepaper, a normative specification, into a permanent
outside archive. This guide's reading is that a preprint posted for review is not a submission of
the spec to a standards or certification venue (nothing is proposed for adoption, released or
published to a registry), but the record's words could be read either way, so the owner decides
and records it, as the NIST guide does for the forum post. Either amend the record (add a sentence
under "Gating decision" that a research preprint or an interop report posted for review is not
"submitting a spec to an outside venue"), or record in this folder that the owner reads it so, with
the date.

- **Done when:** the distribution-posture record is amended in a merged `docs(TESS-NNNNN)` PR, or a
  dated owner note in this folder says the preprint is not a spec submission under the gate, **or**
  the owner has decided to wait until the gate holds.

### Step 4 — Confirm the paper choice

Read section 2 above and decide. The rest of this guide assumes OstrakonSeal only.

- **Done when:** the owner has confirmed "OstrakonSeal only, now".

### Step 5 — Choose the contact email (it becomes public)

The form needs at least one author email, the form says the PDF "should include" it, and the
operations page accepts "a contact address or affiliation" on page 1. The project's drafts never
carry an email address. Choose an address you are willing to publish permanently (for example a
dedicated address for the project, not a personal one), and decide whether it goes into the PDF or
only into the form (the operations rule is met by the affiliation alone; VERIFY whether the editors
insist on an email in the PDF).

- **Done when:** the address exists, receives mail (send it a test message), and the owner has
  decided "in PDF" or "form only".

### Step 6 — Choose the affiliation line

Use a real affiliation, or "Independent researcher". Do not use "`ostrakon` monorepo maintainer".

- **Done when:** the exact affiliation string is written down.

### Step 7 — Optional: ORCID

ORCID is optional. If the owner has one, it links the paper to the profile.

- **Done when:** the ORCID iD is written down, or the owner has decided to skip it.

## 4. Prepare the paper

### Step 8 — Make the readiness edits in a PR

Create a branch from `main` (for example `docs/tseal-nnnnn-eprint-paper`), mint a TSEAL ticket, and
apply every **Must fix** item (R1 to R9) and the **Should fix** items you accept (R10 to R15) from
[paper-readiness-checklist.md](paper-readiness-checklist.md). Title the PR
`docs(TSEAL-NNNNN) - OstrakonSeal whitepaper: ePrint readiness`. If any edit changes normative text
(it should not: the wire format is frozen), retitle it `sec(...)` and add a release note.

- **Done when:** the PR is open and every chosen checklist item is ticked in its description.

### Step 9 — Re-check the abstract against the edited text

Open [submission-metadata-ostrakon-seal.md](submission-metadata-ostrakon-seal.md#abstract) and
compare each sentence with the edited paper. The abstract in the PDF (R1) and the one in the form
must say the same thing.

- **Done when:** the two abstracts match word for word (apart from LaTeX markup).

### Step 10 — Build the PDF

`latexmk` and `pdflatex` are not installed on the maintainer machine (checked 2026-12-09). Either
install TeX Live and run:

```bash
make -C ostrakon-seal/latex
```

or dispatch the manual CI build on the PR branch and download the artifact:

```bash
gh workflow run latex.yml --ref <branch>
gh run list --workflow latex.yml --limit 1
gh run download <run-id> --name ostrakon-seal-whitepaper --dir /tmp/eprint-pdf
```

`latex.yml` also runs `tools/scripts/check-latex-refs.py` on each paper.

- **Done when:** the build is green and `OstrakonSeal_Whitepaper.pdf` is downloaded.

### Step 11 — Check the built PDF

Work through R16 and R17 of the checklist: page 1 has title, author, affiliation or contact and the
abstract; no undefined references; fonts embedded; US Letter; no "Tessera" in the text; PDF
`/Title` and `/Author` set. Read the whole PDF once on paper or screen.

- **Done when:** every R16 and R17 box is ticked.

### Step 12 — Commit the PDF and merge

Commit the rebuilt PDF to the PR (R18), dispatch the gate on the branch
(`gh workflow run conformance.yml --ref <branch>`), wait for a green `verdict`, and squash-merge.

- **Done when:** the PR is merged and `main` holds the new PDF.

### Step 13 — Freeze the exact file you will upload

Rebuild from the merged commit (step 10 on `main`) or take the PDF from `main`, and record the
40-character commit hash and the SHA-256 of the file:

```bash
git rev-parse HEAD
sha256sum ostrakon-seal/latex/OstrakonSeal_Whitepaper.pdf
```

Put the commit hash into the "Additional notes" text in the metadata file (`<COMMIT>`).

- **Done when:** commit hash and SHA-256 are written down, and that exact file is the one you will
  upload.

## 5. Submit

### Step 14 — Final pre-flight

Re-read the abstract and keywords, confirm steps 1 to 7 are done, and confirm the licence choice
(CC BY, reasons in the metadata file). After the next step none of these can be taken back.

- **Done when:** the owner has said "go" to themselves with the PDF, abstract and licence in front
  of them.

### Step 15 — Fill in the form — **IRREVERSIBLE on submit**

Open <https://eprint.iacr.org/submit> and fill in each field from
[submission-metadata-ostrakon-seal.md](submission-metadata-ostrakon-seal.md), in this order:
title; author (name, affiliation, the email from step 5, ORCID if any); abstract (paste as plain
text; fix any "invalid or unprintable characters" warning by retyping quotes and dashes); category
(Applications); keywords; publication information ("published nowhere else"); PDF (the file from
step 13); additional notes; message to editors; licence (**CC BY — cannot be changed later**);
tick the conditions box. Click **Submit** once.

- **Done when:** the site confirms receipt, and an email with the confirmation code arrives.

### Step 16 — Keep the confirmation code safe

The confirmation code is mailed to the contact author and is the only key for revising or
withdrawing the paper (<https://eprint.iacr.org/revise>; a "Recover confirmation code" link exists
if it is lost). Store it in a password manager. Do not put it in the repository.

- **Done when:** the code is stored outside the repository and the mail is archived.

### Step 17 — Wait for the decision

ePrint publishes no turnaround time (VERIFY: expect days). Acceptance or rejection arrives by email.
If rejected, read the reason, fix it in the paper (a new PR), and decide whether to resubmit; a
rejected (not withdrawn) paper is not barred from resubmission (VERIFY).

- **Done when:** the acceptance email with the paper ID (`YYYY/NNNN`) has arrived, or a rejection
  has been recorded with its reason.

## 6. After acceptance

### Step 18 — Record the posting in the repository

Add a short record file to this folder (for example `RECORD.md`): date submitted, date accepted,
paper ID and URL `https://eprint.iacr.org/YYYY/NNNN`, the commit hash and SHA-256 from step 13,
licence, and category. Never the confirmation code.

- **Done when:** the record is merged.

### Step 19 — Link the preprint from the repository

In one `docs(TSEAL-NNNNN)` PR:

1. [README.md](../../../README.md), OstrakonSeal section: add "Preprint: IACR ePrint YYYY/NNNN".
2. [ostrakon-seal/README.md](../../../ostrakon-seal/README.md), next to the whitepaper link.
3. [CITATION.cff](../../../CITATION.cff): add the ePrint entry (type `article` or `report`, URL)
   to the OstrakonSeal reference.
4. The whitepaper title page ([ostrakon-seal/latex/main.tex](../../../ostrakon-seal/latex/main.tex)):
   add "IACR ePrint YYYY/NNNN" to the build box, then rebuild and commit the PDF. This changes the
   repository PDF only; the ePrint copy changes only if you post a revision (step 22).
5. The gate table of the [distribution-posture record](../../decisions/2026-06-10-distribution-posture.md)
   only if a reviewer comes out of it (condition 3); a posting alone does not meet the condition.

- **Done when:** the PR is merged and every link resolves.

### Step 20 — Tell the other venues

The NIST pqc-forum announcement ([../05-nist-pqc-forum/GUIDE.md](../05-nist-pqc-forum/GUIDE.md))
goes after this one and links the preprint. Give it the ePrint URL.

- **Done when:** the ePrint URL is in the pqc-forum draft.

### Step 21 — Handle responses

ePrint carries no comments (VERIFY). Responses arrive by email, on mailing lists, or as GitHub
issues. For each substantive comment:

1. Thank the sender; ask whether they want to be credited.
2. Open a GitHub issue with a TSEAL ticket; quote the point, not the sender's address.
3. If a claim in the paper is wrong: fix the LaTeX, add the retraction to [ERRATA.md](../../../ERRATA.md),
   and post a revision (step 22). Never argue a correct objection away.
4. If the sender offers a review, record it as a candidate for gate condition 3.

- **Done when:** every comment has an issue or a recorded reply.

### Step 22 — Post a revised version

Revise when a claim is corrected, when v2 reaches its V2.12 freeze, or when the external review
reports. At <https://eprint.iacr.org/revise>, enter the paper ID and confirmation code, click
**Revise**, upload the new PDF (built and frozen as in steps 10 to 13), and say in the public
"Additional notes" what changed and from which commit. All earlier versions stay online.

- **Done when:** the new version is listed on the paper page and the record file (step 18) lists it.

### Step 23 — Withdrawal (only if unavoidable) — **IRREVERSIBLE**

Withdrawing keeps the title, abstract and every past version online, and the paper can never be
resubmitted. Prefer a revision that states the problem. Withdraw only on counsel's advice (for
example an export-control or trademark finding) and record the reason.

- **Done when:** not applicable unless needed.

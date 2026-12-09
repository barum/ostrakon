# Outreach stage 1, part 3: interop report to the IETF HPKE working group

TESS-00086. This is a step-by-step guide for the owner. It sends one implementation report on HPKE
KEM `0x0051` (MLKEM1024-P384) of draft-ietf-hpke-pq-05 to the HPKE working group list. It also
gives an optional path for GitHub issues. Nothing here has been sent: this directory holds drafts
only.

| File | What it is |
|------|------------|
| [GUIDE.md](GUIDE.md) | This guide: venue decision, facts, prerequisites, atomic steps, follow-up |
| [interop-report.md](interop-report.md) | The technical report for WG readers (the email links to it) |
| [email-draft.md](email-draft.md) | Subject and plain-text body of the list message |
| [github-issue-draft.md](github-issue-draft.md) | Optional: two issue drafts (CFRG concrete-hybrid-kems, hpkewg/hpke-pq) |

Repository facts were checked at commit `0e66b05` (`main`, 2026-12-09). Web facts were checked on
**2026-12-09**. Anything that could not be confirmed is marked **VERIFY:**.

## 1. Venue decision

**Send to the HPKE working group list (`hpke@ietf.org`). Do not post to CFRG first, and do not
cross-post.**

Why:

- **draft-ietf-hpke-pq is an HPKE WG document**: datatracker state "WG Document", group `hpke`.
  Its "About This Document" section says discussion takes place on `hpke@ietf.org`. The KEM id
  `0x0051`, the test vectors, and the question of what implementers hit all belong to this WG. The
  WG's charter task 2 reads "Define PQ algorithms for HPKE from among the following".
- **Part of finding 1 belongs to CFRG.** The P-384 `RandomScalar` text and `Nseed` come from
  draft-irtf-cfrg-concrete-hybrid-kems (CFRG, IRTF stream). The email asks the HPKE WG first and
  offers to take that question to CFRG. The optional route for it is issue A in
  [github-issue-draft.md](github-issue-draft.md), on the CFRG draft's own GitHub repository, which
  links back to the HPKE list post. One message per audience; no cross-posting.
- **Not GitHub first.** Both drafts' `CONTRIBUTING.md` files say substantive discussion may need to
  happen on the list. The list reaches the chairs and the implementers. GitHub issues are a
  follow-up for concrete text or vector changes.

## 2. Venue facts (checked 2026-12-09)

| Fact | Value | Source |
|------|-------|--------|
| WG | HPKE Publication, Kept Efficient (`hpke`), Security Area, **Active**. Chairs Martin Thomson and Yaroslav Rosomakho; AD Deb Cooley | <https://datatracker.ietf.org/wg/hpke/about/> |
| List address | `hpke@ietf.org` | WG page; datatracker API `group/2448`; draft-ietf-hpke-pq-05 "About This Document" |
| Subscribe | <https://mailman3.ietf.org/mailman3/lists/hpke.ietf.org/> (the draft text also gives the older `https://www.ietf.org/mailman/listinfo/hpke/`) | WG page; hpkewg/hpke-pq `CONTRIBUTING.md` |
| Archive (public) | <https://mailarchive.ietf.org/arch/browse/hpke> | WG page. The archive index loaded on 2026-12-09. The latest posts were the "Reconciling hybrid composite keys" thread (2026-12-01 to 12-04) and, earlier, "Additional HKDF-SHA384 vectors for draft-ietf-hpke-pq" (2026-10-13/14) |
| Draft status | draft-ietf-hpke-pq-**05**, dated 2026-07-06, expires **2027-01-07**. IETF state "WG Document"; IESG state "I-D Exists"; no shepherd, no responsible AD; Standards Track | <https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/>; datatracker API |
| Related drafts | draft-irtf-cfrg-hybrid-kems-12 and draft-irtf-cfrg-concrete-hybrid-kems-04 (both dated 2026-07-06; IRTF state "Waiting for Document Shepherd"). draft-ietf-hpke-pq-05 cites concrete -03, whose `RandomScalar` is identical to -04's | datatracker API; texts at `https://www.ietf.org/archive/id/` |
| Context | RFC 9180bis (draft-ietf-hpke-hpke-06) was approved as Proposed Standard (IESG Protocol Action, 2026-11-02) | HPKE archive index |
| Draft GitHub | <https://github.com/hpkewg/hpke-pq>: issues **enabled**, 3 open. Tag `draft-ietf-hpke-pq-05` resolves to commit `6433c8f…`, our pinned commit | `gh api repos/hpkewg/hpke-pq` |
| CFRG draft GitHub | <https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems>: issues **enabled**. Open #64 "Nreject value mentioned but never defined" is related to finding 1 | `gh api` |
| CFRG list | `cfrg@ietf.org` (as written in concrete-hybrid-kems-04, the CFRG repository's `CONTRIBUTING.md` and the datatracker); archive <https://mailarchive.ietf.org/arch/browse/cfrg>; subscribe <https://mailman.irtf.org/mailman/listinfo/cfrg> | concrete-04 text; repository `CONTRIBUTING.md` |
| Note Well | By participating you agree to follow IETF processes and policies. If you know that a contribution is covered by patents or patent applications that you, your employer or your sponsor own or control, **you must disclose that or not participate in the discussion** (RFC 8179, BCP 79). Contributors grant rights under RFC 5378 (BCP 78). Expected conduct: RFC 7154 and the anti-harassment policy. The IETF publishes records of its activities | <https://www.ietf.org/about/note-well/> |
| GitHub contributions | "Any edit, commit, pull request, issue, comment or other change made to this repository constitutes Contributions to the IETF Standards Process" (BCP 78, BCP 79, TLP; code components under the Simplified BSD License) | `CONTRIBUTING.md` in both repositories |
| IPR disclosures on the draft | The datatracker document page listed none | <https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/> |

**VERIFY** before step 11:

- **VERIFY: non-member posting.** Neither the WG page nor the IETF list pages state the `hpke`
  list's policy. IETF list threads describe posts from non-subscribers as held for moderation.
  Subscribe first (step 11) and post from the subscribed address. The mailman3 page and the IPR
  search page were behind a browser challenge for automated fetches, so check both in a browser.
- **VERIFY: IPR search.** Open
  <https://datatracker.ietf.org/ipr/search/?submit=draft&id=draft-ietf-hpke-pq> in a browser and
  note whether any disclosure exists. Read it if one does. This is for awareness; it does not
  change what you may say.
- **VERIFY: a newer draft revision.** -05 expires 2027-01-07, so a -06 may appear before you send
  (step 8).
- **VERIFY: "X9.62 hybrid form".** The report attributes the `0x06`/`0x07` point form to ANSI
  X9.62 (OpenSSL calls it `POINT_CONVERSION_HYBRID`). We believe SEC 1 v2.0 defines only the
  compressed and uncompressed forms. Confirm before sending, or change the wording to "the
  `0x06`/`0x07` 'hybrid' form".

## 3. Prerequisites (all must hold before step 14)

Each item is a check, not legal advice.

1. **Export control.** [docs/export-control.md](../../export-control.md) records the 15 CFR
   742.15(b) determination as **pending counsel**, and no notification has been sent. The report
   names constructions and links to the code. Confirm with counsel before posting (step 1). This
   guide gives no legal advice.
2. **Name.** Trademark clearance for "Ostrakon" is outstanding
   ([knockout search](../../decisions/2026-12-05-ostrakon-trademark-knockout.md)). The IETF
   archive is permanent and fixes the name in public. The owner decides (step 2).
3. **Note Well and IPR.** You have read the Note Well and know of no undisclosed patent or patent
   application, owned or controlled by you, your employer or your sponsor, that covers what you
   will post (steps 4 and 5).
4. **The report is merged.** The email links to `interop-report.md` on `main`, and that link only
   works after this folder is merged (step 6).
5. **A mailbox you will watch** for at least two weeks after sending.
6. **Publication gate.** The distribution-posture gate counts "submitting a spec to an outside
   venue" as publication. This report is not a spec submission in this guide's reading; the owner
   decides (step 3).

## 4. Steps

Each step is one action. **OWNER-ONLY** marks a step that needs the owner's own judgement,
identity or accounts. **IRREVERSIBLE** marks a step that cannot be undone: IETF list archives and
GitHub issues are public, permanent and mirrored.

### Step 1: Confirm the export-control position with counsel (OWNER-ONLY)

Ask counsel whether the post may go out while the determination is pending, or whether a notice
must be sent first. Send [docs/export-control.md](../../export-control.md) and its
[research memo](../../decisions/2026-12-05-export-control-memo.md). The post adds no new code
location; it describes and links code that is already public.

**Done when:** `docs/export-control.md` records counsel's answer (or counsel has confirmed in
writing that this post may go out now), and any notice counsel requires has been sent and recorded.

### Step 2: Decide the name question (OWNER-ONLY)

Decide whether to post under the name "Ostrakon" before trademark clearance, or to wait.

**Done when:** the decision and its date are written in the TESS-00086 ticket or PR.

### Step 3: Decide the publication-gate question (OWNER-ONLY)

The [distribution-posture record](../../decisions/2026-06-10-distribution-posture.md) ("Gating
decision") counts "submitting a spec to an outside venue" as publication, which needs all three
gate conditions; condition 3 is not met. The interop report is an implementation report on
someone else's draft, not a submission of an OstrakonSeal specification for adoption, and it
publishes no package, tag or release. In this guide's reading the gate does not apply, but that is
the owner's call. Either amend the record (a sentence under "Gating decision" that an
implementation report or a preprint posted for review is not a spec submission), or write the
reading down.

**Done when:** the decision and its date are written in the TESS-00086 ticket or PR (or the record
is amended in a merged PR), or the owner has decided to wait until the gate holds.

### Step 4: Read the Note Well (OWNER-ONLY)

Read <https://www.ietf.org/about/note-well/> in full, and skim BCP 78 (RFC 5378) and BCP 79
(RFC 8179) through the links there.

**Done when:** you have read it and accept that posting to the list, or opening an issue on either
GitHub repository, is a Contribution under those rules.

### Step 5: Do the IPR self-check (OWNER-ONLY)

Ask yourself, and your employer or sponsor if there is one: does any of us own or control a patent
or patent application that covers MLKEM1024-P384, its seed expansion, point validation, or anything
in the report? If yes, file a disclosure at <https://datatracker.ietf.org/ipr/> before posting, or
do not post. Also do the IPR search in section 2 (VERIFY item).

**Done when:** the answer is "none", or the disclosure is filed and you have its datatracker URL.

### Step 6: Merge this kit to `main`

Merge the PR that adds `docs/outreach/` (TESS-00086), with a green `verdict`.

**Done when:** in a private browser window,
<https://github.com/barum/ostrakon/blob/main/docs/outreach/03-ietf-hpke-interop/interop-report.md>
opens and its relative links resolve.

### Step 7: Pin the report's commit line

The report says it was checked at commit `0e66b05f88cd8827f94f68889eb5c369f4195813`. If any file
the report cites changed between that commit and the merge (seed expansion, point checks, tests,
upstream pins), re-check the affected sentences, then update the commit line in a follow-up PR.

**Done when:** every file the report cites says the same thing at `main` as the report does.

### Step 8: Refresh the external facts (the day you send)

Re-check each item, and edit the report and email if anything changed:

1. <https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/>: still -05? If -06 is out, read its KEM
   `0x0051` and test-vector changes. Re-pin the vector only through the repository's process
   (`tools/upstream-vectors/`), never by hand.
2. <https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/>: still -04, and is
   `RandomScalar` in §3.1.1 unchanged? Also check the editor's copy on GitHub.
3. cfrg/draft-irtf-cfrg-concrete-hybrid-kems issue #64, and any new issue about P-384 or
   `RandomScalar`. If someone has already raised finding 1, reply there or cite it instead.
4. The HPKE archive: any new thread on KEM `0x0051`, seed expansion or point encodings? If there
   is one, consider replying in it.
5. Go: does the newest Go release still loop in `hybridKEM.NewPrivateKey`
   (`src/crypto/hpke/pq.go`)?

**Done when:** each item is checked, and the report and email match what you found.

### Step 9: Re-run the unit evidence (optional but recommended)

From a clean checkout of `main`:

```bash
(cd ostrakon-seal/go && go test ./v2/ -run TestHPKEPQDraft05 -count=1)
(cd ostrakon-seal/python && python3 -m pytest -q test_ostrakon_seal_v2.py -k "HpkePqDraft05 or hpke_pq or p384")
(cd ostrakon-seal/rust && cargo test --release --lib hpke_pq)
python3 -I -B tools/upstream-vectors/extract.py --verify
```

Python needs a virtual environment with `cryptography` ≥ 51 and `pytest`, plus the generator-only
packages in `ostrakon-seal/python/requirements-generator.txt` for the derandomised-encapsulation case
(that case is skipped without them).

**Done when:** all four commands pass.

### Step 10: Re-run the OpenSSL program (optional but recommended)

Build and run the program in Appendix A.1 of the report against `pkg-config openssl`, with
`LD_LIBRARY_PATH` set to its `libdir`.

**Done when:** the program prints `import ok` for both forms with `same ECDH secret: yes`. If
OpenSSL now refuses the hybrid form, rewrite finding 2 to name the versions that accept it.

### Step 11: Subscribe to the list (OWNER-ONLY)

Subscribe the address you will post from at
<https://mailman3.ietf.org/mailman3/lists/hpke.ietf.org/>, then confirm by email. This is
reversible: you can unsubscribe from the same page.

**Done when:** you receive the welcome message, or a test of your subscription in the mailman UI
shows you as a member.

### Step 12: Read recent threads

In <https://mailarchive.ietf.org/arch/browse/hpke>, read at least "Additional HKDF-SHA384 vectors
for draft-ietf-hpke-pq" (October 2026) and "Reconciling hybrid composite keys" (December 2026).

**Done when:** you know whether to start a new thread or reply in an existing one, and the email's
first line fits that choice.

### Step 13: Fill in the email (OWNER-ONLY)

In [email-draft.md](email-draft.md):

- replace `<your name>`;
- decide whether to add one affiliation line. IETF posts are personal contributions; an
  affiliation is optional, but people often state it;
- do not add an email address, phone number or postal address.

**Done when:** the body has no `<...>` placeholder, and the link in it opens.

### Step 14: Send the message (OWNER-ONLY, IRREVERSIBLE)

Send the subject and body to `hpke@ietf.org` from the subscribed address, as **plain text** (no
HTML, no attachments). Send it once. If it is held for moderation, wait; do not re-send.

**IRREVERSIBLE:** the archive is public and permanent. Corrections go in a reply.

**Done when:** the message appears at <https://mailarchive.ietf.org/arch/browse/hpke>. Copy its
archive URL.

### Step 15: Record the post in the repository

Add a file `docs/outreach/03-ietf-hpke-interop/OUTCOME.md` in a `docs(TESS-NNNNN) - …` PR. Give
it the date sent, the archive URL, the draft revision at the time, and "awaiting replies".

**Done when:** the PR is merged and the archive URL is in the repository.

### Step 16: Handle replies (for 30 days; see section 5)

Answer on the list, in the thread. Log each reply in `OUTCOME.md` (date, who, what, action).

**Done when:** day 30 has passed and `OUTCOME.md` has a summary.

### Step 17 (optional): Open the GitHub issues (OWNER-ONLY, IRREVERSIBLE)

Open issues only if the list discussion does not already settle the questions, or if the chairs or
authors ask for issues. Use [github-issue-draft.md](github-issue-draft.md):

- issue A on cfrg/draft-irtf-cfrg-concrete-hybrid-kems (finding 1);
- issue B on hpkewg/hpke-pq (negative vectors).

Replace `<ARCHIVE-URL>` in each first. Each issue is an IETF Contribution (section 2).

**Done when:** each issue you opened is linked in `OUTCOME.md`.

### Step 18: Record the outcome and act on it

When the discussion settles, update `OUTCOME.md` with the result. Then, depending on what the WG
says:

- **The draft adopts Go's stream rule, or says the WG does not care:** no code change. Note the
  answer in the [SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md) §23 references entry in a
  `docs(TSEAL-NNNNN)` PR.
- **The draft keeps the single candidate and requires failure:** this is an owner decision. Either
  keep following Go (and record the deviation in SPEC-v2.md), or align all seven ports, which is a
  `sec(TSEAL-NNNNN)` change across every v2 port. Profile `0x02` is draft, so neither choice
  breaks a frozen promise.
- **The draft adds an "uncompressed only" rule or negative vectors:** pin the new vectors through
  `tools/upstream-vectors/` and run them in every port (`sec(...)` change).
- **A reviewer volunteers** to look at OstrakonSeal v2: record it in the distribution-posture gate
  table ([docs/decisions/2026-06-10-distribution-posture.md](../../decisions/2026-06-10-distribution-posture.md),
  condition 3) and in [docs/outreach/README.md](../README.md).

**Done when:** `OUTCOME.md` records the result, and each follow-up has a ticket.

## 5. Follow-up playbook

| Likely reply | Answer |
|--------------|--------|
| "Why not follow the draft literally?" | So that every one of our ports derives the same key from every seed as Go's `crypto/hpke`, the only library implementation we found. The two rules can only differ on seeds nobody can find. We will follow whatever the WG decides; profile `0x02` is a draft and freezes only after the RFC. |
| "Is finding 2 an OpenSSL bug?" | We do not say so. OpenSSL's decoder implements X9.62, which allows the hybrid form. The point is that the KEM draft needs uncompressed-only decoding, and a composition over OpenSSL has to enforce it itself. |
| "Can you share the code or tests?" | Link the files in report sections 3 and 5 at a pinned commit. Offer a PR of negative vectors (issue B). |
| "Has the format been reviewed?" | No. Say so plainly (report section 9) and invite review of OstrakonSeal v2 ([ostrakon-seal/docs/v2-security-argument.md](../../../ostrakon-seal/docs/v2-security-argument.md)). |
| Off-topic or promotional concerns | Apologise briefly. Keep to the KEM questions; do not argue on the list. |

Do not make new claims in replies that the repository does not support. Do not quote conformance
totals.

## 6. Repository issues found while preparing this kit (not fixed here)

- **The rejection probability is overstated.** 15 files (outside this kit) say "about 2^-190" for
  a rejected first P-384 candidate; some also say "below 2^-189". Find them with
  `grep -rnF '2^-190' --exclude-dir=outreach .` (every file with "2^-189" is among them). They include `ostrakon-seal/CLAUDE.md`,
  the C, Java, TypeScript and Rust sources and READMEs, the TSEAL-00098/114/115/116 release notes,
  and the ostrakon-seal-impl skill. The exact value is (2^384 − n + 1) / 2^384 ≈ 2^-194.2, because
  2^384 − n ≈ 2^189.8; the 2^-190 and 2^-189 figures are true upper bounds, but loose. The report
  uses ≈ 2^-194. Fix the wording in a `docs(TSEAL-NNNNN)` ticket. Release notes are history, so
  leave them as they are.
- **The SPEC-v2.md status note is stale.** Its header still says that Rust implements "profile
  `0x01` only (profile `0x02` deferred in Rust)". Rust has implemented profile `0x02` since
  TSEAL-00097 (see SECURITY.md and the root `CLAUDE.md`).

## 7. Evidence index

Use this table to re-check the claims in the report.

| Claim | Evidence |
|-------|----------|
| Profile `0x02` is KEM `0x0051` + HKDF-SHA384 + AES-256-GCM | [SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md) §3.1 |
| Seven ports implement it; per-port primitive sources | [decision record](../../decisions/2026-12-06-seal-v2-profile-0x02-all-ports.md); release notes TSEAL-00113/114/115/116 under [ostrakon-seal/docs/release-notes/](../../../ostrakon-seal/docs/release-notes/CHANGELOG.md) |
| WG vector pin (commit, SHA-256) | [tools/upstream-vectors/manifest.json](../../../tools/upstream-vectors/manifest.json), source `hpkewg-hpke-pq-test-vectors`. The download on 2026-12-09 matched; tag `draft-ietf-hpke-pq-05` resolves to commit `6433c8f…` |
| Full WG vector checked by Python, Go and Rust only | `TestHpkePqDraft05` (Python), `TestHPKEPQDraft05` (Go), `hpke_pq_draft05_mlkem1024_p384` (Rust). All three passed on 2026-12-09 |
| C, C++, TypeScript and Java check the draft-05 seed → `pkRm` and key-id records | [vectors-v2-draft/upstream_hpke.json](../../../ostrakon-seal/conformance/vectors-v2-draft/upstream_hpke.json); C pins in [tools/conformance/expected.json](../../../tools/conformance/expected.json) (`_draft`, only `doc` skipped); TypeScript and Java `ALLOWED_SKIPS` have no entry for them |
| Earlier Go vector checked by Python, Rust, C, TypeScript and Java | [python/testdata/hpke_pq_mlkem1024_p384.json](../../../ostrakon-seal/python/testdata/hpke_pq_mlkem1024_p384.json) (its `pkRm` equals the KEM `0x0051` record in Go 1.27.4 `src/crypto/hpke/testdata/hpke-pq.json`) |
| Go loops over candidates | Go 1.27.4 `src/crypto/hpke/pq.go` L254–L281. The local copy and the GitHub tag `go1.27.4` have the same SHA-256 |
| The draft has one candidate and fails | concrete-hybrid-kems-04 §3.1.1 and §3.3.1; hybrid-kems-12 §5.1.1 `expandDecapsKeyG`; draft-ietf-hpke-pq-05 §4 |
| noble follows the draft literally | `@noble/post-quantum` 0.7.1 `hybrid.js`: `nistCurveKem`, `concreteHybridKem('MLKEM1024-P384', ml_kem1024, p384, 48)` |
| OpenSSL 4.1 and JDK 27 have no ML-KEM HPKE KEM ids | OpenSSL 4.1.0 `openssl/hpke.h` (`OSSL_HPKE_KEM_ID_*`: `0x0010`–`0x0021` only); JDK 27 `javax/crypto/spec/HPKEParameterSpec.java` (`KEM_DHKEM_*` only) |
| OpenSSL accepts the hybrid form; the others refuse it | Test programs run on 2026-12-09 (report Appendix A.1): OpenSSL 4.1.0; pyca/cryptography 51.0.1; `@noble/curves` 2.4.0; JDK 27 SunEC. Go `crypto/ecdh/nist.go` L120–L125 |
| C port checks the `0x04` prefix | `p384_import_point` in [c/ostrakon_seal_v2.c](../../../ostrakon-seal/c/ostrakon_seal_v2.c) (the comment cites OpenSSL accepting the hybrid form); its test is described in the TSEAL-00114 release notes, test plan |
| Point check before the KEM step and before custodians (I2) | [SPEC-v2.md](../../../ostrakon-seal/SPEC-v2.md) §11 step 4 and the I2 entry in its change history |
| Side-channel status | [ostrakon-seal/docs/side-channel-disclaimer.md](../../../ostrakon-seal/docs/side-channel-disclaimer.md) |

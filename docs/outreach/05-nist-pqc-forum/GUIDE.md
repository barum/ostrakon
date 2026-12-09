# Outreach stage 1, part 5 — announcing Ostrakon on NIST's pqc-forum

TESS-00086. A step-by-step guide for the owner. It posts one announcement to NIST's pqc-forum
Google Group, aimed at ML-KEM and ML-DSA implementers, to **find outside reviewers**. Nothing here
has been sent: this directory holds drafts only.

| File | What it is |
|------|------------|
| [GUIDE.md](GUIDE.md) | This guide: prerequisites, atomic steps, reply playbook |
| [announcement-post.md](announcement-post.md) | Subject and body of the post, ready to paste |
| [reply-templates.md](reply-templates.md) | Prepared answers for the questions most likely to come back |

Facts were checked against the repository at commit `0e66b05` (`main`, 2026-12-09) and against
the live web on **2026-12-09**. Anything that could not be confirmed is marked **VERIFY:**.

## 1. What the forum is (checked 2026-12-09)

| Fact | Value | Source (checked 2026-12-09) |
|------|-------|-----------------------------|
| Posting address | `pqc-forum@list.nist.gov` | NIST "Email List" page, <https://csrc.nist.gov/Projects/post-quantum-cryptography/Email-List> (addresses are obfuscated on the page; decoded from it); also the Google Groups About page, <https://groups.google.com/a/list.nist.gov/g/pqc-forum/about> |
| Join | Send an email to `pqc-forum+subscribe@list.nist.gov`, then click the "Join" link in the confirmation message. The Google Groups About page also says "Anyone on the web" can **ask** to join from the web UI | NIST "Email List" page; Google Groups About page |
| Leave | `pqc-forum+unsubscribe@list.nist.gov` | NIST "Email List" page |
| Who can post | "You must be subscribed to send email to the mailing list" (NIST); "Group members" can post (Google Groups) | Both pages |
| Who can read | "Anyone on the web" can view conversations: the archive is public and permanent | Google Groups About page |
| Member addresses | Hidden from other members ("email addresses are anonymous for this group") | Footer of every thread page |
| Purpose | To "discuss the standardization and adoption of secure, interoperable and efficient post-quantum algorithms" | NIST "Email List" page |
| Written posting rules, moderation policy, code of conduct | **None published** on either page | Both pages |
| General questions to NIST itself | `pqc-comments@nist.gov` (not the forum) | <https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Contact-Info> |

- **VERIFY:** whether a new member's first post is held for moderation. Neither page says so. Plan for
  a delay of a day or more before the post appears.
- **VERIFY:** the NIST page showed "Updated December 09, 2026" when fetched; a search index showed
  2025-12-11 for the same page. Re-read the page on the day you join in case the addresses changed.

### Are implementation announcements welcome? How others did it

There is no written rule, but announcements of open-source ML-KEM / ML-DSA code and tooling are
an established, uncontroversial kind of post on the list. Examples read on 2026-12-09:

| Thread | Date | Shape | Replies seen |
|--------|------|-------|--------------|
| ["Another verified implementation of MLKEM"](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/2vinrUMj6os) (Rod Chapman, AWS LibMLKEM) | 2024-02-13 | Short intro, bulleted goals, a **bold warnings section** (not for production; constant time not verified at generated-code level), invitation to review | One brief friendly reply ("will read it later") |
| ["mlkem-native: A high-assurance, high-performance ML-KEM implementation"](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/lHKjNPZIXa0) (Kannwischer and Becker) | 2024-12-18 | Four paragraphs plus a reference list; states licence (Apache-2.0), verification scope, constant-time claim; asks people to try the alpha and report | None visible |
| ["Crucible: open-source conformance testing framework for ML-KEM and ML-DSA"](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/dPHXug2LxEs) (Nadim Kobeissi) | 2026-03-24 | About four paragraphs; what it tests, which implementations, links; invites contributions | None visible |

What to take from them:

1. **Short and factual works.** Four paragraphs and a link list is the norm. No marketing words.
2. **State limitations up front.** The best-received example put its warnings in bold.
3. **Expect silence.** Two of three got no public reply. Reviewers, if any, tend to reply off-list or
   open issues. The post is a door, not a conversation; plan the follow-ups in section 4 around that.
4. **Make one specific ask.** "Review X, Y, Z; open an issue or reply" beats "feedback welcome".

## 2. Prerequisites (all must hold before step 10)

Each is a check, not legal advice.

1. **Export-control determination.** [docs/export-control.md](../../export-control.md) says the
   15 CFR 742.15(b) determination is **pending counsel** and no notification has been sent. The
   repository is already public and the post adds no new code location, but the post draws attention
   to the code and names its constructions. **Confirm with counsel before posting** that posting is
   fine as things stand, or that any required notice has been sent first. Record the answer in
   `docs/export-control.md`. This guide gives no legal advice.
2. **IETF report first (recommended).** Post after the IETF HPKE interop report prepared in
   `docs/outreach/03-ietf-hpke-interop/` (another part of this kit) has been sent, so the forum post
   can link to it as independent context for the KEM `0x0051` interop claim. If that report is not
   out yet, either wait or delete the line that refers to it in the post.
3. **ePrint preprint first.** The kit's order ([README](../README.md)) puts this post last, after
   the IACR ePrint posting ([../04-iacr-eprint/GUIDE.md](../04-iacr-eprint/GUIDE.md)), whose step 20
   puts the ePrint URL into this post. Post after the preprint is accepted and has its URL, so the
   `[ePrint: <URL>]` line can link it. If the owner decides not to wait, delete that line.
4. **Publication-gate reading.** [docs/decisions/2026-06-10-distribution-posture.md](../../decisions/2026-06-10-distribution-posture.md)
   gates "any registry upload, any version tag, public `go get` consumption, un-drafting a GitHub
   release, or submitting a spec to an outside venue" on three conditions, and condition 3 (one
   outside reviewer) is not met. A forum post that links the already-public hub and asks for review
   is none of those things, in this guide's reading. **The owner decides** (step 4).
5. **The repository says the same as the post.** README, SECURITY.md and ostrakon-seal/README.md
   at the commit you link must still carry the "experimental, not externally reviewed" banner and the
   stated non-properties the post repeats. If any of them changed after `0e66b05`, re-check the post
   against them (step 6).
6. **A mailbox you will watch.** The post goes out from the subscribed address. Member addresses are
   hidden from other members, but the address is visible to list owners and in any reply sent
   directly to you. Use the address you want reviewers to reach. Never put an email address in the
   post body.
7. **Time to respond.** Block an hour a day for the first three working days after the post appears
   (section 4).

## 3. Steps

Each step is atomic: do it, check "Done when", then move on. **IRREVERSIBLE** marks a step that
cannot be undone: the archive is public, permanent and mirrored by others.

### Step 1 — Confirm the export-control position

Ask counsel the question in prerequisite 1, with [docs/export-control.md](../../export-control.md)
and its [research memo](../../decisions/2026-12-05-export-control-memo.md).

**Done when:** `docs/export-control.md` records counsel's answer (or counsel has confirmed in
writing that the post may go out while the determination is pending), and any required notice has
been sent and recorded.

### Step 2 — Decide whether to wait for the IETF report

Check the state of `docs/outreach/03-ietf-hpke-interop/`.

**Done when:** either the IETF report has been sent and you have its archive URL, **or** you have
decided to post without it and deleted the "IETF HPKE" line from the post.

### Step 3 — Decide whether to wait for the ePrint preprint

Check whether the ePrint posting ([../04-iacr-eprint/GUIDE.md](../04-iacr-eprint/GUIDE.md)) has been
accepted (its step 17) and its URL handed to this post (its step 20).

**Done when:** either the `[ePrint: <URL>]` line in [announcement-post.md](announcement-post.md)
carries the preprint's URL, **or** you have decided to post without it and deleted that line.

### Step 4 — Decide the release-timing question (owner decision)

The draft GitHub release for 0.9.0 (created 2026-12-09) exists but is **not published**: no tag and
no registry upload. That unpublished draft carries the ML-DSA-87 signature (`SHA256SUMS.mldsa87.sig`);
nothing is published, tagged or on a registry ([docs/release-signing.md](../../release-signing.md),
[SECURITY.md](../../../SECURITY.md) "Release provenance" row). Un-drafting it is a publication under
the gate, and the gate needs an outside reviewer, which is what this post is looking for.

Options:

| Option | What the post links | Gate | Cost |
|--------|---------------------|------|------|
| **A (recommended)** | Only the public hub `https://github.com/barum/ostrakon`, pinned to a commit | Untouched: no tag, no un-drafted release | The post cannot point at a signed release; it says the pipeline signs with ML-DSA-87 and that only an unpublished draft release carries the signature |
| B | Post after 0.9.0 is published | Needs all three gate conditions, including an outside reviewer, so it waits on the thing the post is meant to find | Indefinite delay |
| C | Un-draft 0.9.0 just for the post | **Breaks the gate.** Not acceptable without amending the decision record | — |

**Recommendation: option A.** Post now (after steps 1 to 3), link only to the public repository at
a fixed commit, and say plainly that nothing is released or published. A reviewer found this way is
what lets the release go out later.

**Done when:** the owner has chosen A or B and written the choice, with the date, in the ticket
TESS-00086 (or the PR that merges this kit), together with the owner's reading that this post is not
"submitting a spec to an outside venue" under the publication gate (or the decision record has been
amended to say so).

### Step 5 — Pin the commit

Choose the `main` commit the post will cite (one with a green `verdict` is best, so a reviewer who
runs `bash tools/check/all.sh` starts from green). Replace every `<COMMIT>` in
[announcement-post.md](announcement-post.md) with the full 40-character hash.

**Done when:** the post has no `<COMMIT>` placeholder and `https://github.com/barum/ostrakon/tree/<hash>`
opens in a private browser window.

### Step 6 — Re-check every claim in the post against that commit

Open the post and, for each sentence, the repository file it rests on (the table at the end of
[announcement-post.md](announcement-post.md) lists them). Look especially at: v1 non-properties
(no sender authentication, no forward secrecy), "not FIPS-validated", "no external review", versions
0.9.x, v2 is a draft, OstrakonMark is experimental and not evidence, which ports are not verified
constant-time, and "an unpublished draft 0.9.0 release carries the ML-DSA-87 signature; nothing is
published, tagged or on a registry".

**Done when:** every sentence matches the pinned commit, and the post contains no conformance totals,
no "quantum-safe" without a property, and no pre-standard algorithm names.

### Step 7 — Fill in the signature

Replace `<your name>` with the name you want on the public archive. No email address, phone number
or company address in the body.

**Done when:** the signature line is your name only.

### Step 8 — Join the list

Send an empty email from the address you chose (prerequisite 6) to
`pqc-forum+subscribe@list.nist.gov`, or click "Ask to join" at
<https://groups.google.com/a/list.nist.gov/g/pqc-forum>. Click "Join" in the confirmation email.

Joining is reversible (`pqc-forum+unsubscribe@list.nist.gov`).

**Done when:** you receive the welcome message, or the group page shows you as a member.

### Step 9 — Read the list for a few days

Read the last two to three weeks of threads in the archive. Look for a recent thread that already
discusses OstrakonSeal's topics (HPKE-PQ, KEM `0x0051`, key commitment, KMS decapsulation). If one
exists, consider replying there instead of starting a new thread.

**Done when:** you have decided "new thread" or "reply to thread <URL>", and checked that no NIST
announcement in progress (a comment period, a workshop deadline) makes this week a bad time.

### Step 10 — Send the post — IRREVERSIBLE

Send the subject and body from [announcement-post.md](announcement-post.md) to
`pqc-forum@list.nist.gov` as **plain text** (no HTML, no attachments, no images), or post it from
the Google Groups web UI with the same text. Send it once: a duplicate after a moderation delay is
worse than a late post.

**IRREVERSIBLE:** the archive is public, permanent and indexed. There is no retraction; corrections
go in a reply.

**Done when:** the post appears in the archive. Copy its thread URL.

### Step 11 — Record the post

Add the thread URL and date to TESS-00086, and open a tracking issue on the hub titled
`docs(TESS-00086) - pqc-forum announcement: feedback log` that links the thread. Every piece of
feedback gets a line there (section 4).

**Done when:** the issue exists and links the archive URL.

### Step 12 — Answer, log and close out (see section 4)

Follow the reply playbook for 30 days. At day 30, summarise in the tracking issue: replies, issues
opened, reviewers recruited (if any), and close it.

**Done when:** the day-30 summary is posted and the tracking issue is closed.

## 4. Follow-up and reply playbook

### Response times

| Kind of message | Target | How |
|-----------------|--------|-----|
| Public technical question or criticism on the thread | Within **one working day** | Reply on-list, plain text, using [reply-templates.md](reply-templates.md) as a starting point; never paste a template unread |
| Offer to review | Within **one working day** | Reply off-list (to author) to agree scope; then confirm publicly that a review is under way only if they agree |
| Something that looks like a **vulnerability** | Within **one working day**, and inside SECURITY.md's 72-hour acknowledgement target | Thank them and move it to the private channel in [SECURITY.md](../../../SECURITY.md) ("Report a vulnerability" in the GitHub Security tab). Do not discuss details on the list |
| Hostile or off-topic reply | Do not answer, or answer once, briefly, with facts | No back-and-forth on the list |

Rules for every reply: keep the same factual register as the post; correct your own mistakes in a
reply, promptly and plainly; do not argue with a cryptographer about a non-claim the repository
already states, point to it; do not promise dates.

### Logging feedback

1. Every distinct technical point becomes **one GitHub issue** on the hub, opened by you, titled with
   the project ticket prefix the fix will use: `TSEAL-` for OstrakonSeal, `THASH-`, `TID-`,
   `TMARK-`, or `TESS-` for the repository. Mint the next free number for that prefix
   ([CLAUDE.md](../../../CLAUDE.md), "Branch and PR conventions").
2. The issue quotes the point (with the archive URL of the message, not an email address), names
   the spec section or file, and states what would close it.
3. Add a line to the TESS-00086 tracking issue: date, archive URL, issue number, one-line summary.
4. A point that is a security finding never becomes a public issue: it goes to private vulnerability
   reporting (above).
5. A point that changes behaviour follows the normal route: spec first, then Python, then every
   Tier 1 port, then vectors ([CLAUDE.md](../../../CLAUDE.md), "Polyglot discipline").

### Recording a volunteer reviewer (publication gate condition 3)

Condition 3 of the gate in
[docs/decisions/2026-06-10-distribution-posture.md](../../decisions/2026-06-10-distribution-posture.md)
reads: at least one person outside the maintainer "has reviewed a format's specification or code,
or uses a port, and that is recorded here with name/handle (or a link), date and scope".

1. **What counts.** A written review of a named scope (a spec section, a port, the composition
   argument): an issue, a pull-request review, a public message or a report the reviewer agrees to
   publish. A "+1", a "looks interesting" or a star does not count.
2. **Consent.** Ask the reviewer how they want to be named (name, handle or link only) before you
   record them. Record nothing they did not agree to.
3. **Record it.** In a docs PR (`docs(TESS-NNNNN) - record outside reviewer`), append a row to the
   "Outside reviewers / adopters" table of that decision record: date, who, scope (format, port, spec
   section), link. Update the "Gate and owner-only items still open" row "Outside reviewer or
   adopter" to **Met** with the date.
4. **Do not overstate it.** A volunteer review recorded for condition 3 is **not** the external
   cryptographer review that the OstrakonSeal v2 freeze (V2.12, owner decision D15) requires, and it
   does not change the "not externally reviewed" banners, unless the owner decides so in a decision
   record. If the volunteer is a cryptographer reviewing SPEC-v2 and the composition argument,
   point them at the [V2.12 review packet](../../reviews/2026-12-05-ostrakon-seal-v2-v2.12-packet.md)
   and let the owner decide, in writing, whether their report serves V2.12.
5. **Credit.** Credit the reviewer in the release notes of the change their review produced, as
   SECURITY.md promises for reporters.

## 5. What not to do

- Do not post more than once in the same week, and do not cross-post the identical text to other
  lists on the same day (the IETF and C2SP routes have their own kit parts).
- Do not un-draft the 0.9.0 release, push a tag, or publish to a registry because of a reply.
- Do not add an email address to the post or to replies; replies to the list already carry the
  sender.
- Do not describe anything as reviewed, audited, compliant or validated.
- Do not restate conformance totals; link [tools/conformance/expected.json](../../../tools/conformance/expected.json)
  if someone asks for numbers.

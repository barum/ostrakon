# Outreach stage 1, part 1 — OpenSSF Best Practices badge (Passing)

TESS-00086. A step-by-step guide for the owner to obtain the OpenSSF Best Practices badge at the
**Passing** level on <https://www.bestpractices.dev>. Nothing here has been submitted and no account
has been created: this directory holds the answers to enter and the fixes to make first.

| File | What it is |
|------|------------|
| [GUIDE.md](GUIDE.md) | This guide: atomic steps, each with "Done when" |
| [passing-answers.md](passing-answers.md) | All 67 Passing criteria: status, text to paste, evidence URL |
| [gaps.md](gaps.md) | Unmet criteria with fixes, Scorecard relation, Silver and Gold readiness |

Facts were checked against the repository at `main` `0e66b05` and the live site on **2026-12-09**
(criteria: <https://www.bestpractices.dev/en/criteria/0>, `/1`, `/2`). Outreach index:
[../README.md](../README.md).

## Where things stand (2026-12-09)

- 67 Passing criteria: **54 Met, 9 Unmet, 4 N/A** ([passing-answers.md](passing-answers.md#tally)).
- **One MUST is Unmet: `warnings_fixed`**, fixed by TESS-00088 (Phase A below; Met once it is merged) ([gaps.md G1](gaps.md#g1-warnings_fixed-must--fixed-by-tess-00088)).
  Everything else that is Unmet is a SHOULD with a rationale (`crypto_pfs`) or SUGGESTED, which do
  not block Passing.
- The badge rule (from the badge's criteria document): every MUST Met or N/A; every SHOULD Met or
  Unmet with a rationale; every SUGGESTED rated.
- Silver and Gold are not reachable soon; see [gaps.md](gaps.md#silver-readiness).

Steps marked **[owner-only]** need the owner's GitHub account, mailbox or a decision. The rest can be
prepared by anyone (or Claude) as a normal PR through the `verdict` gate.

## Phase A — fix the blocking gap first

Steps 1–5 are done in TESS-00088 (branch `fix/tess-00088-warnings`, check id `unit:rust:clippy`);
what remains is Step 6.

### Step 1. Open a ticket and branch for the warnings fix

Mint the next `TESS-NNNNN` (or a `TID-`/`THASH-` ticket) and branch `fix/build-warnings` from `main`.

Done when: the branch exists and the ticket number is recorded in the PR title
`fix(<TICKET>) - remove compiler and clippy warnings; clippy -D warnings over the workspace`.

### Step 2. Remove the C `-Wshadow` warnings

Rename the shadowing locals at `ostrakon-id/c/test_ostrakon_id.c` lines 438–440.

Done when: `make -C ostrakon-id/c clean all 2>&1 | grep -c warning` prints `0`, and likewise for
`ostrakon-hash/c`, `common/c` and the three C++ ports.

### Step 3. Remove the Cargo manifest warning

In `ostrakon-id/rust/Cargo.toml`, stop listing `benches/bench_bin.rs` as both a `bin` and a `bench`
target.

Done when: `cargo build --workspace --all-targets --locked 2>&1 | grep -c '^warning'` prints `0`.

### Step 4. Fix the clippy lints

```bash
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
```

Fix the four `ostrakon-id` and two `ostrakon-hash` findings listed in
[gaps.md G1](gaps.md#g1-warnings_fixed-must--fixed-by-tess-00088).

Done when: the command above exits 0.

### Step 5. Make the gate hold the line

In `tools/check/all.sh`, widen `unit:rust:clippy-ostrakon-seal` to the whole workspace (new check id,
e.g. `unit:rust:clippy`); update the CI table in `CLAUDE.md` and any reference in
`tools/check/selftest.sh`. Add a short release note only if the PR changes a public surface
(otherwise `release-notes: minimal — warnings only, identical wire behavior`).

Done when: `bash tools/check/all.sh --langs "rust c cpp" unit lint validators` is green locally.

### Step 6. [owner-only] Dispatch the gate and merge

```bash
gh workflow run conformance.yml --ref fix/build-warnings
```

Done when: the PR shows a green `verdict` status and is squash-merged.

### Step 7. Optional quick wins before applying (XS each)

Not required for Passing, but they turn three answers to Met or strengthen them (see
[gaps.md](gaps.md#hygiene-found-while-checking-not-criteria-but-reviewers-will-see-them)):

1. Add the "Tests are required" sentence to `CONTRIBUTING.md` (makes `tests_documented_added` Met).
2. Link `CONTRIBUTING.md`, `SECURITY.md` and the issue tracker from README's "Contributing" section.
3. Change "Python: 3.9+" in `CONTRIBUTING.md` to 3.11+.

Done when: merged through `verdict`, and the matching rows in
[passing-answers.md](passing-answers.md) are updated in the same PR.

## Phase B — create the project entry

### Step 8. [owner-only] Sign in

Open <https://www.bestpractices.dev/en/login>, choose "Log in with GitHub" and authorize the OAuth
app with the account that owns `barum/ostrakon` (the site checks the account has write access to
the repository).

Done when: the site shows you signed in (your GitHub name in the top bar).

### Step 9. [owner-only] Add the project

Choose "Get Your Badge Now!" (or "Add project"), select the repository `barum/ostrakon` from the
list, or paste `https://github.com/barum/ostrakon` as the repository URL, and submit. The site may
ask which criteria series to start with; choose the **Passing** (metal) series. **VERIFY:** the
site now also offers OpenSSF Baseline levels; this guide covers only Passing.

Done when: the project page exists and has a number in its URL,
`https://www.bestpractices.dev/en/projects/<project-id>`. Write `<project-id>` down; Step 18 needs it.

### Step 10. [owner-only] Fill the project header fields

| Field | Value |
|-------|-------|
| Name | `Ostrakon` |
| Description | `Specification-first polyglot monorepo of post-quantum-era formats: OstrakonID, OstrakonHash, OstrakonSeal (ML-KEM-1024 envelope) and OstrakonMark (experimental).` |
| Project URL (home page) | `https://github.com/barum/ostrakon` |
| Repository URL | `https://github.com/barum/ostrakon` |
| Implementation languages | `Python, C, C++, Go, Rust, TypeScript, Java` |
| License | `Apache-2.0` |

Done when: the header saves without error.

## Phase C — paste the answers, section by section

The form auto-fills some answers from GitHub ("Met" guesses). **Overwrite every auto-filled answer**
with the status and text from [passing-answers.md](passing-answers.md); do not leave a guess in place.
Save after each section ("Save and continue").

### Step 11. [owner-only] Basics (13 criteria)

Paste from [passing-answers.md "Basics"](passing-answers.md#basics). All 13 are Met; paste the URL
in the justification where the entry gives one (the form requires a URL for `contribution`,
`contribution_requirements`, `license_location`).

Done when: the Basics section shows 13/13 green.

### Step 12. [owner-only] Change Control (9 criteria)

Paste from [passing-answers.md "Change Control"](passing-answers.md#change-control): `version_tags`
Unmet, `release_notes_vulns` N/A, the rest Met (`release_notes` needs its URL).

Done when: the section saves; only `version_tags` (SUGGESTED) is not green.

### Step 13. [owner-only] Reporting (8 criteria)

Before pasting, check the fallback mailbox named in SECURITY.md for `[OSTRAKON SECURITY]` reports
since 2026-06-09, and the Security tab for private advisories. If none, keep
`vulnerability_report_response` N/A; if any, answer Met or Unmet truthfully. Then paste from
[passing-answers.md "Reporting"](passing-answers.md#reporting).

Done when: the section saves with every MUST green.

### Step 14. [owner-only] Quality (13 criteria)

Paste from [passing-answers.md "Quality"](passing-answers.md#quality). After Phase A,
set `warnings_fixed` to Met with the replacement text given in that entry. If Step 7.1 was merged,
set `tests_documented_added` to Met.

Done when: every MUST in Quality is green.

### Step 15. [owner-only] Security (16 criteria)

Paste from [passing-answers.md "Security"](passing-answers.md#security). `crypto_pfs` is Unmet with
the rationale (allowed for a SHOULD); `crypto_call` and `crypto_password_storage` are N/A.
`know_secure_design` and `know_common_errors` are personal statements: only answer Met if you, the
maintainer, stand behind them.

Done when: every MUST in Security is green.

### Step 16. [owner-only] Analysis (8 criteria)

Paste from [passing-answers.md "Analysis"](passing-answers.md#analysis).

Done when: every MUST is green and the page shows **100%** for Passing (the badge turns from
"in progress" to "passing").

### Step 17. [owner-only] Check the result page

Open `https://www.bestpractices.dev/en/projects/<project-id>` while signed out (or in a private
window) and read every answer as a reviewer would. Fix any typo or broken URL.

Done when: the public page shows the Passing badge and every evidence URL opens.

## Phase D — show the badge

### Step 18. Add the badge to README

On a branch `docs/openssf-badge` (ticket `TESS-NNNNN`), add under the README title, replacing
`<project-id>` with the number from Step 9:

```markdown
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/<project-id>/badge)](https://www.bestpractices.dev/projects/<project-id>)
```

Also mention it in `SECURITY.md` near the support table, one line. Release note: minimal
(documentation only).

Done when: the PR is merged through `verdict` and the badge renders on the repository front page.
(Silver's `documentation_achievements` wants this within 48 hours of earning the badge, so do it the
same week.)

### Step 19. [owner-only] Refresh Scorecard

Dispatch `scorecard.yml` once (`gh workflow run scorecard.yml --ref main`). Scorecard's
`CII-Best-Practices` check reads the badge; the run also refreshes the stale code-scanning alerts
from June ([gaps.md "Scorecard"](gaps.md#openssf-scorecard-relation)).

Done when: the run is green and the `CIIBestPracticesID` alert in the Security tab is closed.

## Phase E — keep it

### Step 20. Record the outcome

Add a line to the TESS-00086 tracking (outreach README or the ticket) with the project URL and date.

Done when: the date and `<project-id>` are written down in the repository.

### Step 21. [owner-only] Re-check yearly, and on every material change

Set a calendar reminder for **2027-12-09**. Re-read each answer against the repository then; update it
when a fact changes: first release and tags (`version_tags`, `release_notes`), a vulnerability
report (`vulnerability_report_response`, `release_notes_vulns`), a new gate tool (`static_analysis*`),
or a maintainer change. The site can mark a badge as stale if the project stops being maintained.

Done when: the reminder exists; at each review, every answer is still true or has been edited.

### Step 22. Optional — start Silver

Work through [gaps.md "Silver readiness"](gaps.md#silver-readiness) in the order given there; the
owner decisions (a second maintainer for `access_continuity`, publishing a first release) come first.

Done when: a ticket exists for each Silver blocker, or a decision record says Silver is not pursued.

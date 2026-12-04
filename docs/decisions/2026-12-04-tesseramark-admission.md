# Decision record: retroactive admission of TesseraMark (variant `0x05`)

- **Date:** 2026-12-04
- **Ticket:** TMARK-00002 (remediation plan task T0.7)
- **Status:** ACCEPTED: the owner keeps the format. TesseraMark is admitted *conditionally*, as
  experimental and pre-1.0, until the Phase 4 exit criteria below are met.
- **Owner:** Bahram Samani
- **Closes:** `docs-governance-0` (process part; the rest is closed by T4.1), `mark-design-12`
  (duplicate of `docs-governance-0`).
- **Related:** [remediation plan 2026-12-04](../remediation-plan-2026-12-04.md), Phase 4;
  [history policy](2026-06-10-history-policy.md) (commit-subject hook).

## Context: how commit `298f8dd` bypassed the process

TesseraMark (`tessera-mark/`, a keyed compact forensic mark with a 16-byte storage record under
variant byte `0x05`) entered `main` on 2026-10-23 as commit `298f8dd`, the squash-merge of PR #2.
That merge skipped every governance rule the repository documents for a new format and a new
variant byte:

1. **Unregistered ticket prefix.** The branch commit used `feat(TMARK-00001)`, but `TMARK` was not
   in the `CLAUDE.md` ticket table, `CONTRIBUTING.md`, or the `.githooks/commit-msg` pattern. The
   squash subject on `main` (`TesseraMark: keyed compact forensic mark (variant 0x05) (#2)`) does
   not match the commit convention at all. The hook runs only on local commits, so a server-side
   squash merge never passed through it.
2. **Variant byte allocated without the required gates.** The umbrella roadmap
   (`latex/sec08_roadmap.tex`, "No new variant bytes without a whitepaper update") requires a
   normative whitepaper update in the owning project, conformance vectors in every existing project
   verifying cross-rejection, and sign-off as a security-relevant change. The commit edited the
   variant tables in `CLAUDE.md`, `AGENTS.md` and `SECURITY.md`, but shipped no whitepaper, no
   cross-rejection vectors, and was typed `feat`, not `sec`.
3. **No review.** PR #2 was merged with zero reviews, although a new variant byte is a
   security-relevant change that `CLAUDE.md` says needs explicit review.
4. **No documentation surfaces.** No release notes or CHANGELOG, no `tessera-mark/CLAUDE.md`, no
   project skill, no entry in the root project list or skills table, no README row in the umbrella
   ticket conventions.
5. **No CI or harness coverage.** `tools/conformance/run.sh` does not read
   `tessera-mark/conformance/vectors/`, and no workflow builds or tests the Rust, TypeScript or
   Python code. (The only workflow change in the commit was an unrelated quoting fix to the
   timing-histogram step of `conformance.yml`, mixed into the same PR.)
6. **Reference-order inversion.** The Python file is a prototype rather than the complete reference.
   `ff1.json` was generated from Rust, and `tessera-mark/python/keccak.py` re-vendors Keccak where
   `hashlib` is available. Both contradict the authority order and the "never re-vendor" rule.
7. **Unvalidated security claims.** The 2026-12-04 audit later found two high-severity design flaws
   (`mark-design-0`: invalid accusation-probability math; `mark-design-1`: keyless framing by
   re-stamping an observed cycle). A security review before merge is the step most likely to have
   caught them.

## Decision

1. **The owner keeps the format.** The design review proposed removing TesseraMark (proposal P07).
   The owner has rejected that proposal: TesseraMark stays in the family and is brought under the
   process (remediation plan, Phase 4).
2. **`TMARK` is registered** as the ticket prefix for `tessera-mark/`, numbered from `TMARK-00001`
   (the admitted commit). It is now in the `CLAUDE.md` ticket table, `CONTRIBUTING.md`, the root
   `README.md` conventions list and the `.githooks/commit-msg` pattern
   `(TID|THASH|TSEAL|TMARK|TESS)`.
3. **Variant byte `0x05` stays allocated to TesseraMark.** It is not re-opened. No consumer has
   issued marks (`tessera-mark/RATIONALE.md` §8 marks the intended consumer "proposal; not
   implemented"), so the TesseraMark *wire and vectors are declared pre-1.0 and may still change*
   before Phase 4 exits. This is an explicit, time-boxed exception to the append-only vector rule,
   and it applies only to `tessera-mark/conformance/vectors/`. The vectors become append-only when
   spec v0.2 is accepted (T4.7).
4. **Decode model (owner decision D7): option A.** This replaces the plan's recommended option B.
   TesseraMark v0.2 uses a per-session pattern drawn from a published Tardos-family code. Marks are
   decoded **only by scoring candidates**, with a false-match bound computed over independent
   segments (`min(1, N · P[Bin(L_cov, 1/2) ≥ j])`, floor `N/2^L`, never counting repeated cycles).
   v0.2 has **no keyless direct decode** and no session-independent locator layer. The
   session-independent whitening that allows one-cycle re-stamping (`mark-design-1`) is removed.
5. **Nothing is tagged or published for TesseraMark until Phase 4 exits.** That covers git tags,
   crates.io, npm, mirrors and any "1.0" label. Until then the Rust crate stays `publish = false`
   and the npm package stays `"private": true` (set by T4.1).

## Conditions of admission (Phase 4)

TesseraMark remains *conditionally admitted* until every item below is done. T4.11 is the exit gate.

| Task | Condition |
|------|-----------|
| T4.1 | Family documentation: `tessera-mark/CLAUDE.md`, `tessera-mark/docs/release-notes/` with an entry for `298f8dd`, skill `tessera-mark-impl`, TesseraMark rows in `README.md`, `SECURITY.md`, `AGENTS.md` and root `CLAUDE.md`. Security invariants 2 (constant-time) and 7 (KMAC256/FF1 sources per language) updated. Crate and npm package renamed to cleared names and made unpublishable. |
| T4.2 | Experimental banner on `SPEC.md` and `README.md`, landed **before** any other Phase 4 work: "v0, experimental; the accusation probability in §5.2 is invalid; a decoded mark MUST NOT be used as the basis of an accusation." |
| T4.3 | Spec v0.2 implementing option A (above). It corrects the false-match bound and picks a profile width that meets `< 1e-9` at the stated N. It drops or recomputes the "96 s identification" claim and labels birthday figures correctly. The record carries the PRP mode, profile and key epoch. Collusion resistance is stated with the code's proven bound. A reproduction harness (one-cycle re-stamp, two-colluder ranking) lands first as failing tests that must pass afterwards. |
| T4.4 | FIPS mode either meets SP 800-185 / SP 800-38G limits or is removed from the spec. |
| T4.5 | Implementation fixes in every port: constant-time tag comparison, range checks, checked arithmetic, one text grammar and error code per malformed input, zeroisation or retraction of the claim. |
| T4.6 | Python is the complete reference: FF1, `false_match_probability`, `hashlib` cSHAKE/KMAC (vendored `keccak.py` deleted), `ff1.json` regenerated from Python. |
| T4.7 | Negative vectors for every SPEC error code; no bare JSON numbers above 2^53; vectors frozen (append-only) once v0.2 is accepted. |
| T4.8 | TesseraMark in `tools/conformance/run.sh`, `expected.json` and the `verdict` CI check. |
| T4.9 | `tessera-mark/latex/` whitepaper with threat model, accusation analysis and security-analysis table; tracked `TesseraMark_Whitepaper.pdf`. |
| T4.10 | Go port (stdlib cSHAKE256 and `crypto/aes`, no new dependency). |
| T4.11 | Exit: spec v0.2 accepted; both design highs closed with reproduction tests passing; mark in harness and CI; whitepaper built; one external reviewer has read the accusation analysis before any 1.0 label or any use as evidence. |

## Going forward

- A new project or variant byte follows the full process: registered ticket prefix, whitepaper,
  cross-rejection vectors, `sec(...)` type, explicit review, documentation surfaces and harness
  coverage. The PR must not be merged until all of these exist. Branch protection and a required
  `verdict` check (T0.3, T1.3) will make the merge gate enforce this, so it no longer depends on the
  local hook.
- Where this record conflicts with the remediation plan's recommended default for D7, this record is
  authoritative.

## Pending (owner-only, not decided here)

- D1 (IP record), D2 (name), D3 (publisher) and counsel's export determination all apply to
  TesseraMark as they do to the other formats. They are additional preconditions for any
  TesseraMark publication, beyond the Phase 4 exit.
- D12 (TesseraMark port set) is still open. The plan's recommended default is Python (complete
  reference), Rust and Go Tier 1, with TypeScript conformance-only. This record does not adopt it.
  T4.10 (Go port) stays blocked on D12 until the owner records a decision.

## Amendments

- **2026-12-04 (TMARK-00003):** D12 is decided. The owner accepted the default: Python is the
  complete reference, Rust and Go are Tier 1, and TypeScript is conformance-only. T4.10 is unblocked.
  T4.1 and T4.2 landed in TMARK-00003. The crate is `publish = false`, the npm package is
  `"private": true`, and the experimental banners are on `ostrakon-mark/SPEC.md` and `README.md`.

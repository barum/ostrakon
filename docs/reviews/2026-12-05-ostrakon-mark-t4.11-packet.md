# OstrakonMark spec v0.2 — external review packet for the accusation analysis (T4.11)

| Item | Value |
|------|-------|
| Gate | Remediation plan task **T4.11** (Phase 4 exit), condition "one external reviewer has read the accusation analysis before any 1.0 label or any use as evidence" ([plan](../remediation-plan-2026-12-04.md), [admission record](../decisions/2026-12-04-tesseramark-admission.md)) |
| Project | OstrakonMark (formerly TesseraMark), variant byte `0x05`, spec **v0.2 draft**, experimental, pre-1.0 |
| Packet prepared | 2026-12-05, TESS-00080 |
| Baseline commit | `5215abb1c2c9a8f2183d7da3122fb8ce7a101257` (`origin/main` when this packet was written) |
| Reviewer | **Not chosen.** No review has taken place. |
| Owner decisions in force | D7 = option A (per-session Tardos-family patterns; decode only by scoring candidates; no keyless direct decode); D12 (Python reference, Rust and Go Tier 1, TypeScript conformance-only) |

## 1. What we ask

Read the attribution analysis of OstrakonMark spec v0.2 and tell us whether its accusation bound,
its hypothesis count and its two-colluder statement hold as written, under the stated assumptions,
and whether those assumptions are the right ones. Answer the five open items of SPEC §15. Report
anything that would let an innocent session be accused, or let a framer make a chosen innocent
session score as accusable.

The review is about the **mathematics and the stated model**, not about the code. The project will
use the report to decide whether the experimental banner and the suspension of the accusation
policy (SPEC §5.5) can be lifted at the Phase 4 exit.

## 2. Background in one paragraph

A work is cut into segments, each available in two perceptually equivalent variants (A/B). Each
viewing session gets a per-session pseudo-random variant pattern derived with KMAC256 from a secret
key and the session's 40-bit code (profile MS40, `0x06`). A leaked copy is attributed by reading the
variant of each segment it contains, then scoring a fixed candidate set: candidate `u`'s score is
the number `j_u` of distinct covered segments whose variant matches `u`'s pattern. The false-match
bound is `min(1, N · P[Bin(L_cov, 1/2) ≥ j])`, floored at `N / 2^L_cov`, where `L_cov` counts
distinct segments only and `N` counts every hypothesis tested for the incident. A score is
accusable only below `α = 10⁻⁹`. v0.2 replaced a v0 design with two confirmed high-severity flaws
(an inflated bound that counted repeated cycles as independent, `mark-design-0`; and a shared
whitening that let anyone who saw one cycle stamp a victim's mark, `mark-design-1`); the v0 text is
kept as history only.

## 3. Documents in scope (read in this order)

Blob ids are at the baseline commit. Reproduce them at the review commit with
`git ls-tree <commit> -- <path>`.

| # | File | Blob (baseline) | Lines | What to read |
|---|------|-----------------|-------|--------------|
| 1 | [ostrakon-mark/SPEC.md](../../ostrakon-mark/SPEC.md) | `a3890d793ea1` | 540 | **§4.3–§4.5, §5 (all), §8, §9, §14, §15** in full; §1–§4.2 and §6–§7 for context |
| 2 | [ostrakon-mark/latex/sec05_attribution.tex](../../ostrakon-mark/latex/sec05_attribution.tex) | `c069d431d72a` | 155 | The whitepaper's accusation analysis: Proposition `prop:innocent` (innocent bound), the no-feedback assumption (`sec:no-feedback`), Proposition `prop:two-colluders` |
| 3 | [ostrakon-mark/latex/sec02_threat_model.tex](../../ostrakon-mark/latex/sec02_threat_model.tex) | `ba1cba7a9706` | 59 | Adversaries and the marking assumption |
| 4 | [ostrakon-mark/latex/sec04_construction.tex](../../ostrakon-mark/latex/sec04_construction.tex) | `a2e339a2c8b0` | 72 | Pattern derivation and delivery requirements |
| 5 | [ostrakon-mark/latex/sec07_security_analysis.tex](../../ostrakon-mark/latex/sec07_security_analysis.tex) | `8e8cb5db6346` | 77 | Security analysis table (property, adversary, assumption, evidence) |
| 6 | [ostrakon-mark/latex/sec09_open_items.tex](../../ostrakon-mark/latex/sec09_open_items.tex) | `4639709ca1ba` | 16 | The open items as the whitepaper states them |
| 7 | [ostrakon-mark/RATIONALE.md](../../ostrakon-mark/RATIONALE.md) | `2190a65e392c` | 194 | §3 (threat model), §5 (collusion-resistant layer), §10 (why option A) |
| 8 | [ostrakon-mark/python/analysis.py](../../ostrakon-mark/python/analysis.py) | `baa2ca9a7f17` | 190 | Exact-integer computation of the SPEC §9 coverage table |
| 9 | [ostrakon-mark/python/test_v0_flaws.py](../../ostrakon-mark/python/test_v0_flaws.py) | `976ea258b3cc` | 174 | The reproduction harness: one-cycle re-stamp, repeated-cycle calibration, two-colluder tracing |

The whitepaper LaTeX transcribes SPEC.md and adds the analysis; where they differ, report it (both
are normative and must change together). The built PDF is
[ostrakon-mark/latex/OstrakonMark_Whitepaper.pdf](../../ostrakon-mark/latex/OstrakonMark_Whitepaper.pdf);
if it is older than the review commit's LaTeX, read the `.tex` sources.

**For reference only (not in scope for findings):** the Python reference
[ostrakon-mark/python/ostrakon_mark.py](../../ostrakon-mark/python/ostrakon_mark.py) (`9cb269b834d1`,
612 lines; `Mark.score`, `observation_set`, `false_match_probability`), the vectors in
[ostrakon-mark/conformance/vectors/](../../ostrakon-mark/conformance/vectors/score.json)
(`score.json`, `false_match.json`), and the retired v0 text
[ostrakon-mark/docs/spec-v0.md](../../ostrakon-mark/docs/spec-v0.md) (to see what was wrong).

### Commits that produced the in-scope text

| Commit | Ticket | Change |
|--------|--------|--------|
| `298f8dd` | TMARK-00001 | v0 design (history; the two flaws) |
| `292c16c` | TMARK-00002 | Retroactive admission, decision D7 recorded |
| `d8562e2` | TMARK-00004 | Spec v0.2: per-session patterns, scoring only, corrected bound; FIPS mode removed |
| `fc91d6f` | TMARK-00009 | Python reference implements v0.2; flaw harness flipped to pass |
| `3c2cee0`, `4d92462` | TMARK-00010, TMARK-00011 | Rust and TypeScript ports of v0.2 |
| `b7b5450` | TMARK-00012 | v0.2 vector set |
| `78da484` | TMARK-00013 | Whitepaper (threat model, accusation analysis, security table) |
| `d0aafac` | TMARK-00015 | Mark in the conformance harness and CI |

### Reproducing the numbers (optional)

Python 3.11+, standard library only for these two scripts:

```bash
python3 -B ostrakon-mark/python/analysis.py          # SPEC §9 coverage table, exact integers
python3 -B ostrakon-mark/python/analysis.py --v0     # the v0 figures, errors labelled
python3 -B ostrakon-mark/python/test_v0_flaws.py     # attack counts against the v0.2 reference
```

## 4. Claims to check

Each claim names where it is stated. For each, the reviewer is asked for a verdict (§7).

| ID | Claim | Where |
|----|-------|-------|
| M1 | **Innocent bound.** If candidate `u` did not contribute to the copy, the observation set is fixed from the capture alone (§5.1), and no scoring feedback reaches the adversary, then `j_u ~ Bin(L_cov, 1/2)` up to the PRF advantage against KMAC256, so `P[j_u ≥ j] ≤ P[Bin(L_cov, 1/2) ≥ j]` and the union over the `N` hypotheses gives `min(1, N · P[Bin(L_cov, 1/2) ≥ j])`. | SPEC §5.3; `prop:innocent` |
| M2 | **Distinct segments only.** One observation per distinct segment index, conflicting readings dropped, so repeated captures add no evidence; the floor `N / 2^L_cov` cannot be pushed lower by repetition. | SPEC §5.1, §5.3 |
| M3 | **Hypothesis count.** `N = candidates × alignment hypotheses × scoring runs`, summed over every (PROFILE, MODE, epoch) tried, fixed before comparing with the threshold, is the right multiple-testing correction, and the rules for extending a capture ("a new run") close the obvious p-hacking routes. | SPEC §5.2 |
| M4 | **No framing without the key.** Patterns are PRF outputs on distinct `(code, block)` inputs, so an adversary without `K_pattern` who has seen any segments of any sessions predicts a victim's variant on an unseen segment no better than a fair coin. Replay of segments actually delivered to the victim is the stated residual. | SPEC §4.3, §8 |
| M5 | **Two colluders, full-window captures.** With a window `C` fixed independently of the colluders and every segment of `C` read, `max(j₁, j₂) ≥ (L_cov + |A|)/2` with `|A| ~ Bin(L_cov, 1/2)` fixed by the keys and `C`, so at least one colluder reaches `j*` with probability at least `P[Bin(L_cov, 1/2) ≥ 2j* − L_cov]`. | SPEC §5.4.1; `prop:two-colluders` |
| M6 | **Selective erasure defeats M5, and nothing weaker is claimed.** Windows with any unread, conflicting or cut segment get only the innocent bound; counting erased segments as agreements would break M1. | SPEC §5.1 (third item), §5.4.1, §8 |
| M7 | **Three or more colluders: no tracing guarantee**, but no innocent is accused (M1 still holds). The minority-vote example is correct. | SPEC §5.4.1 |
| M8 | **Tardos membership.** MS40 is the bias-1/2 member of the Tardos family (Nuida et al.'s discrete Tardos codes for coalitions of at most 2), and the symmetric score reduces to `2j − L_cov`, so an exact binomial bound is legitimate. | SPEC §4.3, §5.4.1; SPEC §15 item 3 |
| M9 | **Numbers.** The SPEC §9 table (required `L_cov` and `j*` for `α = 10⁻⁹` at `N = 10⁴, 10⁶, 10⁷`, clean, 5 % and 10 % misread, two colluders) follows from M1 and M5 and is computed exactly, never with a normal approximation. | SPEC §9; `analysis.py` |
| M10 | **Accusation policy.** The five conditions of SPEC §5.5 (bound `< α`; matching PROFILE/MODE/epoch; verified binding tag; human review that reads the result as "derives from session X's delivered stream"; no feedback to the submitter) are sufficient for M1 to apply to any automated action, and the statement "derives from session X's delivered stream, not the holder made the copy" is the right claim. | SPEC §1, §5.5 |
| M11 | **The v0 corrections are right.** Each row of SPEC §14 (bound, whitening, removed direct decode, recomputed coverage times, relabelled birthday figures, collusion statement) correctly describes the v0 error and its fix. | SPEC §14 |
| M12 | **Future Tardos profiles** (reserved `0x07`–`0x0F`): the parameters quoted from Tardos (J. ACM 2008), `m = 100 c₀² k`, `Z = 20 c₀ k`, `k = ⌈ln(N/α)⌉`, and the statement that quantizing the bias table does not affect the innocent bound, are correctly cited. No such profile is specified for use. | SPEC §5.4.2 |

## 5. Open questions (SPEC §15 and whitepaper §9)

These are the questions the project cannot settle itself. The reviewer is asked to answer each, or
to say why it cannot be answered from the material.

1. **Independence argument and hypothesis count.** Is the §5.3 independence argument sound in the
   PRF model with an adversary-independent observation set, and is the §5.2 hypothesis count
   complete? How can an operator's compliance with both (fixed observation set, every run counted)
   be audited after the fact?
2. **Two-colluder proof under noise and partial captures.** Does the §5.4.1 proof extend to noisy
   channels and partial captures? Selective erasure of the segments where the colluders agree
   removes the guarantee. Can a capture pipeline tell adversarial erasure from channel loss, and what
   should the spec claim for windows with unread segments?
3. **Tardos-family statement.** Is MS40 correctly described as the bias-1/2 member of the Tardos
   family (Nuida et al.), and is it right to claim nothing beyond two colluders?
4. **Delivery requirements.** Are the §4.4 requirements (session-bound variants, absolute and stable
   segment indices, perceptually equivalent variants with per-segment "unreadable" reporting)
   achievable in typical CDN set-ups? An informed opinion is enough; no measurement is asked for.
5. **Adaptive (oracle) framing.** §5.3 and the "no framing" property assume no scoring feedback
   reaches the adversary. A framer who submits copies and observes scores, `accusable` flags or only
   whether a takedown followed can learn a victim's bits query by query. Should the spec bound this
   by counting oracle queries (the crude `2^q` factor in §5.3, or something better), forbid scoring
   untrusted submissions, or both?

## 6. Out of scope

- **Code.** The Python, Rust and TypeScript implementations, their constant-time behaviour, the
  conformance harness and the vectors. They are reference material for checking that a formula means
  what the text says. Implementation correctness is covered by the cross-language vectors and the
  project's own reviews. The Go port (T4.10) was written after this packet's baseline
  (TMARK-00017, 2026-12-06) and passes the same vectors; it is out of scope too.
- **Primitives.** KMAC256, cSHAKE256 (SP 800-185) and FF1 (SP 800-38G) are assumed secure as
  published; the KMAC Feistel PRP (SPEC §4.1) and the FF1 parameter limits (§4.2) are in scope only
  if a weakness there would break M1–M5.
- **The watermark channel.** Embedding, perceptual equivalence and robustness of the A/B variants,
  and detector accuracy, beyond the question in §5 item 4.
- **The record and text forms** (SPEC §6–§7), key management and epochs (§3), and the binding tag's
  MAC security (§4.5), except where the accusation policy relies on them.
- **Legal questions:** evidentiary admissibility, data protection, export control and the trademark
  status of the name. These are owner items (counsel's export determination and the trademark
  search for "Ostrakon" are outstanding) and are not asked of this reviewer.
- **v0.** Retired; read it only to understand SPEC §14.

## 7. Deliverables

1. **A written report** naming the reviewer, the review commit, the files read (by path and blob id)
   and the time spent, and stating any part of the in-scope material that was not read.
2. **A verdict per claim M1–M12**: *holds as stated*, *holds with changes* (say which), *does not
   hold* (with a counter-example or the missing step), or *not checked*.
3. **An answer to each open question** in §5, or the reason it cannot be answered.
4. **A findings table** in the template below. Every *holds with changes* or *does not hold* verdict
   has at least one finding.
5. **A closing statement** on whether, once the findings are closed, the accusation analysis is fit
   for the Phase 4 exit (lifting the banner and the §5.5 suspension), or what else is needed.
6. **Publication permission**: whether the report may be committed verbatim under `docs/reviews/`,
   and under what name.

### Findings template

Severity: **critical** (an innocent session can be made accusable, or the bound is wrong by orders of
magnitude); **high** (a stated property does not hold under its stated assumptions); **medium** (an
assumption is missing, unstated or unrealistic, or a proof step is incomplete); **low** (imprecise or
misleading wording, a wrong citation, a numeric error that does not change a conclusion);
**info** (suggestion).

| ID | Severity | Claim / section | Finding | Argument or counter-example | Suggested change | Wire change? |
|----|----------|-----------------|---------|-----------------------------|------------------|--------------|
| MR-01 | | e.g. M5 / SPEC §5.4.1 | | | | yes / no |

The project fills in the disposition columns when it processes the report:

| ID | Ticket | Disposition (fixed / accepted with rationale / disputed) | PR or reply |
|----|--------|-----------------------------------------------------------|-------------|
| MR-01 | TMARK-… | | |

## 8. What the Phase 4 exit still needs besides this review

For the owner's planning; not asked of the reviewer. T4.11 also requires spec v0.2 to be accepted,
both design highs closed with the reproduction tests passing (they pass at the baseline), the mark in
the harness and CI (TMARK-00015), the whitepaper built (TMARK-00013), and, per the project's
`CLAUDE.md`, every Tier 1 port on v0.2, which includes the Go port (T4.10; done after this packet's
baseline by TMARK-00017, so every Tier 1 port is now on v0.2). At the exit,
the vectors become append-only (the `[[unfrozen]]` entry in
`tools/conformance/freeze-exceptions.toml` is deleted). Publication additionally waits for counsel's
export determination and the trademark search.

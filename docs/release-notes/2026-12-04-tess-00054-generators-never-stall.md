# 2026-12-04 — TESS-00054 — Generators never stall: spec erratum and Python reference

Date: 2026-12-04 · Type: `sec` (changes the generator rules behind the strict-monotonicity
invariant in three projects) · Branch: `sec/tess-00054-generators-never-stall` · Remediation plan
task: T8.1, spec PR (`docs/remediation-plan-2026-12-04.md`, Phase 8). Per-port PRs follow.

## Summary

The OstrakonID Standard generator and the OstrakonHash generator handled counter exhaustion by
spinning until the wall clock passed `last_ts`, then reading the clock again. That had three
consequences the audit measured:

- after a backward clock step of N seconds the spin lasted N seconds, not one millisecond, in all
  eight ports (`generators-concurrency-0`);
- the second clock read let the Python OstrakonID reference and the Go, TypeScript and Java
  OstrakonHash ports emit a regressed or duplicate identifier (`generators-concurrency-1`);
- a pre-1970 clock reading wrapped to a year-10889 timestamp and poisoned the generator for good in
  C, C++, the CPython extension and Go OstrakonHash (`generators-concurrency-2`, `seed_id-7`).

The OstrakonSeal C sender context returned `CTR_EXHAUSTED` for the rest of a backward clock step
instead of continuing (`seal-c-family-10`).

This PR replaces the spin with one rule, written into each project's whitepaper and implemented in
the Python references:

1. Read the clock **exactly once** per call.
2. A reading later than `last_ts` becomes the timestamp (Standard: random counter offset; Hash and
   Seal sender: counter 0).
3. Otherwise stay on `last_ts` and advance the counter. A backward clock step never moves the
   timestamp backward and never blocks.
4. On counter exhaustion, emit at `last_ts + 1` (Standard: reseeded counter; Hash and Seal sender:
   counter 0) without consulting the clock again.
5. A reading `< 0` or `≥ 2^48` raises `ClockRangeError`, emits nothing and leaves the state
   unchanged. Exhaustion at `last_ts = 2^48 − 1` raises the same error, because no later
   timestamp exists. Nothing else raises it.
6. `lead_ms()` returns `max(0, last_ts − now_ms())` so callers can alarm when the generator runs
   ahead of the clock. There is no resync or strict-mode policy enum.

`ostrakon-id/CLAUDE.md`'s "timestamp clamps, never goes backward" stays true.

Normative text:

- `ostrakon-id/latex/sec03_part2_spec.tex`: new Standard listing, a "Clock rules (normative)"
  block, an erratum remark replacing the spin remark, and the OstrakonHash generator steps in the
  same file. The narrative in `sec06_part5_implement.tex` (clock clamping, counter exhaustion) is
  updated to match.
- `ostrakon-hash/latex/sec03_wire_format.tex` (Counter), `sec06_generator_and_provenance.tex`
  (new listing, rules, erratum) and `sec08_conformance_and_implementations.tex` (test list).
- `ostrakon-seal/latex/sec03_wire_format.tex`: new "Sender timestamp and counter" paragraph.
  OstrakonSeal had no normative sender text before.

Python reference:

- `ostrakon_id.py` and `ostrakon_id_fast.py`: `StandardGenerator.new()` follows the rule;
  `StandardGenerator.lead_ms()`; new `ClockRangeError(OstrakonIDError)`, re-exported by the fast
  module. The previous code read the clock twice (`ostrakon_id.py:147-149`).
- `ostrakon_hash.py`: `Generator.new()` follows the rule; `Generator.lead_ms()`; new
  `ClockRangeError(OstrakonHashError)`.
- `ostrakon_seal.py`: `SenderContext` follows the rule (it already borrowed `last_ts + 1`; it now
  range-checks the reading and leaves state unchanged on error); `SenderContext.lead_ms()`;
  new `ClockRangeError(OstrakonSealError)`; `MAX_TIMESTAMP_MS` constant.

Findings closed by the spec half (each closes fully when the last per-port PR lands):
`generators-concurrency-0`, `-1`, `-2`, `-5`, `-11`, `-12`, `seed_id-7`, `seal-c-family-10`.
In this PR they are closed in the specification and the Python reference only.

## Wire/API changes

- **Wire format: unchanged.** No byte layout, variant byte or encoding moves. Decoders are
  untouched; they never checked timestamp or counter order. Every identifier or envelope a
  conforming generator emitted before this change is still valid, and both rules emit strictly
  increasing values per generator.
- **Generator behaviour (Python):** the generator no longer blocks. Under a frozen or backward
  clock with exhaustion it emits timestamps ahead of the clock where it used to wait.
  `ClockRangeError` is a new error class in each Python module. It is raised only for out-of-range
  clock readings and exhaustion at `2^48 − 1`; before this PR the Python generators
  silently clamped a negative reading to `last_ts`, and stored a reading `≥ 2^48` in the state
  before failing with `OverflowError`, so every later call failed too.
- **New API:** `lead_ms()` on `ostrakon_id.StandardGenerator`,
  `ostrakon_id_fast.StandardGenerator`, `ostrakon_hash.Generator` and
  `ostrakon_seal.SenderContext`.
- **Conformance vectors: none appended.** The plan pins this behaviour with `gen_step` records,
  but that op is introduced by T7.4. No runner knows it yet, and an unknown op fails the harness
  (TESS-00035), so records cannot ship before T7.4. Python unit tests pin the behaviour in the
  meantime.

## Migration guidance

- Python callers need no change unless they relied on the generator blocking. Callers that want
  to notice a backward clock step or sustained exhaustion can poll `lead_ms()`.
- Callers on a machine whose clock can read before 1970 now get `ClockRangeError` from the call
  rather than an identifier stamped in the year 10889. The generator stays usable for the next
  in-range reading.
- Other ports still implement the old rule until their follow-up PRs land:

  | Follow-up | Project | Port | Change |
  |-----------|---------|------|--------|
  | T8.1-go-id | OstrakonID | Go (Tier 1) | one clock read, borrow `last_ts + 1`, `ClockRangeError`, `LeadMs` |
  | T8.1-rust-id | OstrakonID | Rust (Tier 1) | same |
  | T8.1-c-id | OstrakonID | C (Tier 1) | same; replace the clock hook with one that cannot be compiled into a non-terminating spin at `-O3` (`generators-concurrency-5`); pre-1970 readings no longer wrap |
  | T8.1-go-hash | OstrakonHash | Go (Tier 1) | same; fixes the double read and pre-1970 poisoning |
  | T8.1-rust-hash | OstrakonHash | Rust (Tier 1) | same |
  | T8.1-c-hash | OstrakonHash | C (Tier 1) | same; clock hook as for C OstrakonID |
  | T8.1-go-seal, T8.1-rust-seal | OstrakonSeal | Go, Rust (Tier 1) | add range error and `lead_ms`; borrowing already matches |
  | T8.1-c-seal | OstrakonSeal | C (conformance-only) | borrow instead of `CTR_EXHAUSTED` (`seal-c-family-10`) |
  | T8.1-conformance-only | both | C++, TypeScript, Java, CPython ext | stop spinning and reading twice (bug fix under the tier rule); Java OstrakonHash gets a clock hook (`generators-concurrency-5`) |
  | T7.4 | all | harness | `gen_step` op and records for exhaustion, step-back and the `2^48 − 1` edge, generated from this Python reference |

## Test plan

- `ostrakon-id/python`: `python -m pytest` — 29 passed. New or rewritten:
  `test_spin_clock_regression_counter_exhaust` (borrow `t0 + 1` under a frozen regressed clock,
  `lead_ms() == 501`), `test_generator_never_stalls` (20 000 IDs under a frozen clock, exactly one
  clock read per call, strict order), `test_clock_range_error` (`-1`, `-10^6`, `2^48`, `2^49+7`
  → error with state unchanged; a fresh generator is not poisoned; exhaustion at `2^48 − 1`
  raises). Each runs against both the canonical and the fast module.
- `ostrakon-hash/python`: `python -m pytest` — 33 passed. New:
  `test_generator_clock_regression_counter_exhaust_borrows` (one clock read, `T + 1`),
  `test_generator_frozen_clock_never_stalls` (70 000 calls), `test_generator_clock_range_error`.
- `ostrakon-seal/python`: `python -m pytest` — 105 passed. New `TestSenderClock` (backward step,
  exhaustion under a frozen clock, three out-of-range readings, `2^48 − 1` edge,
  `SenderContext.encrypt` surfaces `ClockRangeError`).
- `OSTRAKON_CONFORMANCE_SKIP="c cpp go rust typescript java cpython" bash tools/conformance/run.sh`:
  Python 428 PASS / 0 FAIL / 7 SKIP, pinned totals match `expected.json`. No vectors changed or
  added, so the other languages are unaffected. CI runs the full harness.
- `bash tools/check/all.sh --langs python unit`: green (id, hash, seal, seal-plugin, mark).
- `bash tools/check/all.sh lint validators`: every validator ok (vector-freeze, expected-growth,
  seal-generator, md-links, variant-registry, pq-invariant, ...) and shellcheck ok. `lint:actionlint`
  could not run locally because actionlint is not installed; no workflow file changed.
- `bash tools/scripts/check-vector-freeze.sh origin/main`: OK.
- LaTeX: no TeX toolchain on the build machine. Sources edited; **PDF rebuild pending** for
  `OstrakonID_Whitepaper.pdf`, `OstrakonHash_Whitepaper.pdf` and `OstrakonSeal_Whitepaper.pdf`.

## Rollback

Revert the squash commit. Rollback is wire-safe: no vector, byte layout or decoder changed.
Reverting restores the spin and the double clock read in the Python references, and removes
`ClockRangeError` and `lead_ms()`. Callers that started catching or polling them would need to
drop those calls.

## Security considerations

- **Availability.** The change removes a denial of service. A backward clock step, or a hostile
  or broken clock source, could stall every Standard/Hash generator for the length of the step, or
  forever if the clock never caught up or a C/C++ hook was optimised into an infinite loop. It
  could also make the C sender refuse to seal.
- **Ordering.** Strict per-generator monotonicity is kept. The emitted timestamp now depends only
  on one reading and the state, so the double-read path that produced regressed or duplicate
  identifiers is gone.
- **Timestamp accuracy.** Under sustained exhaustion or after a backward step, timestamps run
  ahead of the clock by `lead_ms()`. Under the old rule that time was spent blocked instead. A
  peer that treats OstrakonID timestamps as wall time sees at most that lead. Exhaustion needs
  about 7 700 Standard IDs, or 65 536 Hash IDs, per millisecond per generator, so a lead grows
  only as fast as the caller can drive one generator. HLC (variant `0x02`) is unchanged: its
  drift bound applies to observed peers, and its clock-range rules are T8.2.
- **Poisoning.** Out-of-range readings never reach the state. A single pre-1970 reading can no
  longer pin a generator to the year 10889.
- **No secrets involved.** None of these paths touches key material. OstrakonSeal's `TS`/`CTR`
  are provenance only, and `K_session` is fresh per envelope, so nonce uniqueness does not depend
  on them.

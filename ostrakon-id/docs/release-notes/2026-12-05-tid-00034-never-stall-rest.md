# TID-00034 — C++, TypeScript and Java Standard generators never stall (sec)

## Summary

Remediation task T8.1, last per-port follow-up of TESS-00054
([cross-project note](../../../docs/release-notes/2026-12-04-tess-00054-generators-never-stall.md)).
Python, Go (TID-00029), Rust (TID-00030) and C (TID-00031, which the CPython extension wraps) already
follow the never-stall rule. This PR brings the three conformance-only ports to the same rule in one PR
(one project, three small independent ports):

- **C++** `ostrakon-id/cpp/ostrakon_id.hpp`
- **TypeScript** `ostrakon-id/typescript/ostrakon_id.ts`
- **Java** `ostrakon-id/java/src/main/java/com/ostrakon/id/StandardGenerator.java`

In each, the Standard generator now:

- reads the clock **exactly once** per call (the `while now <= last_ts` exhaustion spin is gone);
- emits a reading later than `last_ts` as the timestamp; a reading at or behind it stays on `last_ts`
  (timestamps never move backward);
- on counter exhaustion emits at `last_ts + 1` with a fresh random counter offset, without consulting the
  clock;
- raises a clock-range error for a reading `< 0` or `> 2^48 - 1`, and for exhaustion at `2^48 - 1`, with
  `(last_ts, counter)` unchanged;
- exposes `lead_ms()` / `leadMs()` = `max(0, last_ts - now)` so callers can alarm.

Each port now draws 34 random bytes per call (step, counter offset, 32-byte tail), as C and Rust do, so the
counter offset is independent of the step byte.

Port-specific details:

- **C++**: the internal clock is now signed and floored (`std::chrono::floor`), so a pre-1970 system clock is
  a negative reading the Standard generator rejects, instead of wrapping to a year-10889 `uint64_t` that
  poisoned the generator for good. The HLC generator maps a negative reading to 0, as the C reference does
  (the remaining HLC clock-range rules are T8.2). The test clock hook is now a function pointer,
  `set_clock_for_testing(fn, ctx)` (signed ms, mirroring C's `ostrakon_id_set_clock_for_testing`);
  `set_now_ms_for_testing(uint64_t)` keeps its signature (UINT64_MAX restores) and is built on it. Both exist
  only with `-DOSTRAKON_ID_TEST_HOOKS`. The unit suite now defines that macro.
- **TypeScript**: the reading is floored and a non-finite reading (`NaN`) is rejected too. The module-level
  generator behind `newOstrakonId()` exposes its lead through the new `standardLeadMs()`.
- **Java**: `StandardGenerator.ClockRangeError` extends `RuntimeException`, like `HLCGenerator.HLCDriftError`,
  rather than `OstrakonId.OstrakonIdError` (an `IllegalArgumentException`): a clock fault is not a bad
  argument. `SynchronizedStandardGenerator` overrides `leadMs()` as `synchronized`. A package-private
  `setClockForTesting(LongSupplier)` lets the unit tests count clock reads. No new public hook.

Findings closed for the C++, TypeScript and Java ports (completing T8.1 for OstrakonID):
`generators-concurrency-0`, `generators-concurrency-1`, `generators-concurrency-2`,
`generators-concurrency-5`, `generators-concurrency-11`, `generators-concurrency-12`, `seed_id-7`.

## Wire/API changes

- Wire format: unchanged. Frozen vectors pass unchanged in all three ports.
- Observable behaviour: on counter exhaustion the emitted timestamp is `last_ts + 1` even if the wall clock
  has not reached it. Out-of-range clock readings now raise instead of being clamped (Java/TS) or wrapping
  (C++).
- API additions:
  - C++: `ostrakon_id::ClockRangeError` (derives from `OstrakonIdError`), `kMaxTimestampMs`,
    `StandardGenerator::lead_ms()`; test-only `set_clock_for_testing(fn, ctx)`.
  - TypeScript: `ClockRangeError` (extends `OstrakonIDError`), `MAX_TIMESTAMP_MS`,
    `StandardGenerator.leadMs()`, `standardLeadMs()`.
  - Java: `StandardGenerator.ClockRangeError`, `OstrakonId.MAX_TIMESTAMP_MS`, `StandardGenerator.leadMs()`.
- These are conformance-only ports (D4). The additions are the port of an existing normative rule
  (whitepaper sec03 "Clock rules", TESS-00054), not new behaviour.

## Migration guidance

Callers that must survive a misconfigured clock should catch the port's clock-range error around
`next()` / `newId()`. Callers that care about running ahead of the wall clock (after a backward step or
sustained bursts of more than 65 536 IDs per millisecond) can poll `lead_ms()` / `leadMs()` and alarm. There
is no resync or strict-mode policy, by design. Code that relied on the old spin to keep timestamps at or
below the wall clock must use `lead_ms()` instead.

## Security considerations

Security-relevant (`sec`): generator semantics named in the umbrella invariants. The change removes an
availability hazard (an unbounded spin, CPU-pinning the caller for the whole length of a backward clock
step) and, in C++, an integrity hazard (a pre-1970 clock wrapping to a far-future timestamp that pins the
generator there). Strict monotonicity holds: every ID is strictly greater in byte order than its
predecessor from the same generator, across exhaustion and backward clock steps, and a rejected reading
leaves the state unchanged. The 256-bit tail still comes only from the OS CSPRNG (`getrandom`/`getentropy`,
`node:crypto` / `crypto.getRandomValues`, `SecureRandom`). No new dependencies, no new public clock or RNG
override (the hooks stay behind `OSTRAKON_ID_TEST_HOOKS`, package-private, or in the internal `clock.ts`).
No canary in `tools/invariants/canaries.toml` anchors on these ports' generator code.

## Test plan

- `make -C ostrakon-id/cpp test`: 41 passed, 0 failed (plus the TSan HLC thread test). New checks: step-back
  stays on `last_ts`; exhaustion during a 30 s step-back emits `t0 + 1` with exactly one clock read per
  call; `lead_ms()` 30 000 then 30 001; 200 000 IDs on a frozen clock strictly increasing; `-1`,
  `-1 000 000` and `2^48` throw `ClockRangeError` with state unchanged; `lead_ms()` with a pre-1970 reading;
  the `2^48 - 1` edge emits then throws on exhaustion; the HLC maps a pre-1970 reading to 0. Built at `-O3`
  with `-Wshadow`, no warnings.
- `cd ostrakon-id/typescript && npm test`: all tests pass. New checks mirror the C++ list, plus a forced
  exhaustion (`setStateForTesting(T0, 0xffff)` with the clock 5 s behind) that returns `T0 + 1` after one
  clock read, and `NaN` rejection.
- `make -C ostrakon-id/java test`: 37 passed, 0 failed. The spin test that needed a releaser thread
  (`standard_regression_exhaust_monotonic`) is replaced by `standard_regression_exhaust_borrows`,
  `standard_frozen_clock_never_stalls`, `standard_clock_range_error` and
  `standard_max_timestamp_exhaustion`.
- `OSTRAKON_CONFORMANCE_SKIP="python c go rust cpython" bash tools/conformance/run.sh`: cpp, typescript and
  java each 346 PASS / 0 FAIL / 7 SKIP; pinned totals match `expected.json` (no vectors appended, no re-pin).
- `bash tools/scripts/check-vector-freeze.sh origin/main`; `bash tools/check/all.sh lint validators`.

## Rollback

Revert the PR. The three ports return to the spin-on-exhaustion behaviour and the clock-range errors,
`lead_ms()` / `leadMs()` and the max-timestamp constants disappear. No wire or vector change to undo.

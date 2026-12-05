# THASH-00016 — C++, TypeScript and Java generators never stall (sec)

## Summary

Remediation task T8.1, the last per-port follow-up for OstrakonHash. Ports the generator rule that
[TESS-00054](../../../docs/release-notes/2026-12-04-tess-00054-generators-never-stall.md) wrote into the
whitepaper (sec03 "Counter", sec06) and the Python reference to the three conformance-only ports:
[`cpp/ostrakon_hash.hpp`](../../cpp/ostrakon_hash.hpp) `Generator`,
[`typescript/ostrakon_hash.ts`](../../typescript/ostrakon_hash.ts) `Generator` and
[`java/.../OstrakonHashGenerator.java`](../../java/src/main/java/com/ostrakon/hash/OstrakonHashGenerator.java):

- the clock is read **once** per call;
- a reading later than `last_ts` becomes the timestamp (counter 0); a reading at or behind `last_ts` stays
  on `last_ts` and increments the counter (timestamps never move back);
- on counter exhaustion the generator emits at `last_ts + 1`, counter 0 — **no spin and no second clock
  read**. Before, all three spun (`while now <= last_ts`) for the whole length of a backward clock step,
  then read the clock a second time, so TypeScript and Java could emit a regressed or duplicate header;
- a reading `< 0` or `> 2^48 − 1` raises a clock-range error with state unchanged, and so does exhaustion
  at `2^48 − 1`. C++ now reads the clock as signed, floored milliseconds, so a pre-1970 clock is rejected
  instead of wrapping to a year-10889 timestamp that poisoned the generator;
- new `lead_ms()` / `leadMs()` = `max(0, last_ts − now)` so callers can alarm.

Test clocks (T8.5 rules: test builds only): C++ replaces the `uint64_t` frozen override with a
function-pointer hook, `set_clock_for_testing(fn, ctx)` (plus `set_now_ms_for_testing(int64_t)` and
`reset_clock_for_testing()`), only with `-DOSTRAKON_HASH_TEST_HOOKS`, which only the unit-test target
defines; TypeScript's internal `clock.ts` `setNowMsForTesting` also accepts a function; Java gains its first
clock hook, the package-private `OstrakonHashGenerator.setClockForTesting(LongSupplier)`.

Findings closed (with THASH-00013, THASH-00014 and TID-00031 this completes the OstrakonHash rows):
`generators-concurrency-0`, `generators-concurrency-1` (Go/TypeScript/Java OstrakonHash re-read rows),
`generators-concurrency-2` (C++ row), `generators-concurrency-5` (Java OstrakonHash has no clock hook; the
C++ hook could not release a spin at -O3), `generators-concurrency-12` (C++/TypeScript/Java rows),
`seed_id-7` (OstrakonHash rows).

## Wire/API changes

Wire format unchanged; no vectors changed or appended (`expected.json` unchanged).

API (generator only; the conformance runners do not use the generator):

- C++: new `ostrakon_hash::ClockRangeError : OstrakonHashError`, thrown by `Generator::next`; new
  `Generator::lead_ms() const -> std::uint64_t`. Test-hook build only: `set_now_ms_for_testing` takes
  `std::int64_t` (was `std::uint64_t` with `UINT64_MAX` as "restore"); new `set_clock_for_testing`,
  `reset_clock_for_testing`.
- TypeScript: new exported `ClockRangeError extends OstrakonHashError`, thrown by `Generator.newId` (also
  for a non-integer reading); new `Generator.leadMs(): number`.
- Java: new `OstrakonHashGenerator.ClockRangeException extends IllegalStateException`, thrown by `next`;
  new `leadMs()`, `MAX_TIMESTAMP_MS`. It is deliberately not an `IllegalArgumentException`, so it is never
  confused with the `hashAt`/decode errors.

## Migration guidance

No change for callers whose clock is sane. A caller that sees the clock-range error has a system clock
before 1970 or past the year 10889 — fix the clock; the generator is not poisoned and the next in-range
reading succeeds. Optionally monitor `lead_ms()`/`leadMs()`: a sustained non-zero value means the clock
stepped back or more than 65 536 values per millisecond are being issued. C++ test code that called
`set_now_ms_for_testing(UINT64_MAX)` to restore the clock calls `reset_clock_for_testing()` instead.

## Test plan

- `cd ostrakon-hash/cpp && make test`: 28 checks (19 new: one clock read per call, exhaustion borrows
  `last_ts + 1` without a second read, backward step clamps and `lead_ms`, 3 × 65 536 calls during a
  backward step stay strictly increasing and never stall, pre-1970 and `≥ 2^48` readings throw
  `ClockRangeError` with state unchanged, the `2^48 − 1` edge, frozen/reset hooks). The header also
  compiles with `-O3 -Wall -Wextra -Wpedantic -Wshadow` without the hook macro.
- `cd ostrakon-hash/typescript && npm ci && npm test`: all pass (16 new, the same cases plus NaN and
  fractional readings).
- `cd ostrakon-hash/java && make test`: 21 passed (5 new, replacing the old spin test).
- `OSTRAKON_CONFORMANCE_SKIP="python c go rust cpython" bash tools/conformance/run.sh`: cpp, typescript,
  java 346 PASS / 0 FAIL / 7 SKIP each; pinned totals match.
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.

## Security considerations

Availability fix: a backward clock step or a frozen clock no longer stalls the calling thread (and, in C++
and Java, every other caller blocked on the generator lock). Ordering is unchanged: emitted values stay
strictly increasing per generator; under sustained exhaustion or a backward step the timestamp may lead
the wall clock, which `lead_ms()` exposes. The second clock read that let TypeScript and Java emit a
regressed or duplicate header is gone. A pre-1970 reading no longer poisons the C++ generator. Test clocks
stay out of the production surface (TESS-00062). No new dependency.

## Rollback

Revert the PR. Restores the spinning generators; no wire or vector effect.

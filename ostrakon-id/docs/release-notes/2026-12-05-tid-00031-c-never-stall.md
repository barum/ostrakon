# TID-00031 — C OstrakonID and OstrakonHash generators never stall; test clock hook safe at -O3 (sec)

## Summary

This PR is the C follow-up to remediation task T8.1. The spec erratum and the Python reference landed in
TESS-00054 ([cross-project note](../../../docs/release-notes/2026-12-04-tess-00054-generators-never-stall.md)).
It covers two projects, OstrakonID (`ostrakon-id/c`) and OstrakonHash (`ostrakon-hash/c`). They use the
same clock code and the same test-hook pattern, so both are fixed in one PR. The OstrakonHash
[CHANGELOG](../../../ostrakon-hash/docs/release-notes/CHANGELOG.md) links here.

`ostrakon_id_std_new` and `ostrakon_hash_new` now follow the same rule as Python, Go and Rust:

- They read the clock **exactly once** per call. The old exhaustion path re-read the clock in a
  `do { … } while (ts <= last_ts)` loop.
- A reading later than `last_ts` becomes the timestamp. A reading at or behind `last_ts` stays on
  `last_ts`: the timestamp is clamped and never moves backward.
- On counter exhaustion they emit at `last_ts + 1` **without reading the clock**. The ID generator uses a
  fresh random counter offset; the hash generator uses counter 0. The spin loop is gone.
- A reading below 0 or above `2^48 − 1` returns a new status code: `OSTRAKON_ID_E_CLOCK_RANGE` (−7) or
  `OSTRAKON_HASH_E_CLOCK_RANGE` (−6). Exhaustion at `last_ts = 2^48 − 1` returns the same code. On these
  errors the generator state and `out` are unchanged.
- New `ostrakon_id_std_lead_ms()` and `ostrakon_hash_lead_ms()` return `max(0, last_ts − now)`.
- New constant `OSTRAKON_ID_MAX_TIMESTAMP_MS`. OstrakonHash already had `OSTRAKON_HASH_MAX_TIMESTAMP_MS`.

**Pre-1970 clock.** The old code computed `(uint64_t)tv_sec * 1000`. A negative `tv_sec` therefore wrapped
to a year-10889 timestamp, and the "never backward" clamp then kept that value forever. The clock is now
read as **signed** milliseconds, floored, with `tv_sec` overflow saturated. A failed `clock_gettime` reads
as −1. The Standard generator and the hash generator reject a negative reading. The C HLC generator maps
it to 0 instead of wrapping. HLC clock-range rules belong to T8.2, which is out of scope here.

**Test clock hook.** The old hook was a plain static `uint64_t` read by an inlined `now_ms()`. At -O3 the
compiler may load it once before a polling loop and never reload it. A test, or a second thread, that moved
the clock could therefore never release a spin (`generators-concurrency-5`). The new hook is a function
pointer:

```c
typedef int64_t (*ostrakon_id_clock_fn)(void *ctx);
void ostrakon_id_set_clock_for_testing(ostrakon_id_clock_fn fn, void *ctx);   /* NULL = real clock */
typedef int64_t (*ostrakon_hash_clock_fn)(void *ctx);
void ostrakon_hash_set_clock_for_testing(ostrakon_hash_clock_fn fn, void *ctx);
```

Every clock read is an opaque indirect call. The compiler must assume the call changes memory, so it
cannot fold a reading into a constant. In any case, neither generator has a loop left to spin in. The
existing setters, `ostrakon_id_set_now_ms_for_testing(uint64_t)`,
`ostrakon_hash_set_now_ms_for_testing(uint64_t)` and `ostrakon_hash_set_now_ms_step_for_testing(uint64_t)`,
keep their signatures and meaning: `UINT64_MAX` restores the real clock. They are now built on the new
hook. The conformance runners use them unchanged.

**CPython extension.** `ostrakon-id/cpython` compiles both C files, so it gets the fix automatically.
`raise_status` maps `OSTRAKON_ID_E_CLOCK_RANGE` to the `OstrakonIdError` base class. The ext is
conformance-only, so it gets no new exception class. A failed `ostrakon_hash_new` already raised
`OstrakonIdError`.

**Findings closed for the C ports:** `generators-concurrency-0` (spin on exhaustion),
`generators-concurrency-1` (second clock read), `generators-concurrency-2` (pre-1970 poisoning in C and
the CPython ext), `generators-concurrency-5` (the C hook could not release a spin at -O3; C paths are now
tested), `generators-concurrency-11`, `generators-concurrency-12` and `seed_id-7` (C rows).

**Not in this PR:** C++. `ostrakon-id/cpp/ostrakon_id.hpp` and `ostrakon-hash/cpp/ostrakon_hash.hpp` are
independent header-only implementations and do not share the C clock hook. Both still contain the
exhaustion spin, the pre-1970 wrap (`duration_cast<…>().count()` assigned to `uint64_t`) and a plain
static override. They are conformance-only ports under D4, so they are left for a separate follow-up
together with TypeScript and Java.

## Wire/API changes

- **Wire format:** unchanged. The layout, variant bytes and counter semantics are the same on the
  non-exhausted path, and the frozen vectors pass unchanged. On exhaustion, the emitted timestamp is
  `last_ts + 1` even if the wall clock has not reached it yet. The generator can run ahead of the clock,
  and `*_lead_ms()` reports by how much.
- **New ABI:**
  - OstrakonID: `OSTRAKON_ID_E_CLOCK_RANGE = -7`, `OSTRAKON_ID_MAX_TIMESTAMP_MS`, `ostrakon_id_std_lead_ms()`,
    `ostrakon_id_clock_fn` and `ostrakon_id_set_clock_for_testing()`.
  - OstrakonHash: `OSTRAKON_HASH_E_CLOCK_RANGE = -6`, `ostrakon_hash_lead_ms()`, `ostrakon_hash_clock_fn`
    and `ostrakon_hash_set_clock_for_testing()`.
- **Changed contract:** `ostrakon_hash_new` used to return only `OSTRAKON_HASH_OK`, and `ostrakon_id_std_new`
  used to return only `OK` or `E_RNG`. Both can now return the clock-range status. Callers that ignored
  the return value must start checking it.
- `ostrakon_id_std_new` now draws 34 random bytes per call instead of 33: one for the step, one for the
  new-ms or borrowed-ms counter offset, and 32 for the tail. The old code reused the step byte as the
  post-exhaustion counter offset.

## Migration guidance

- Check the return value of `ostrakon_id_std_new` and `ostrakon_hash_new`, and handle `*_E_CLOCK_RANGE`.
  It means the system clock is before 1970 or past the year 10889. No resync policy exists, by design.
- Callers that care about running ahead of the wall clock can poll `ostrakon_id_std_lead_ms()` or
  `ostrakon_hash_lead_ms()` and raise an alert. This happens after a backward clock step or a burst of
  more than 65 536 IDs in one millisecond.
- Tests that need a moving clock should use `*_set_clock_for_testing(fn, ctx)` and a counting function.
  The frozen-value setters keep working.

## Security considerations

This is a security-relevant (`sec`) change: it changes generator semantics named in the umbrella
invariants.

- It removes an availability hazard. A regressed or frozen clock combined with counter exhaustion used to
  pin the CPU in an unbounded spin.
- It removes an integrity hazard. A pre-1970 clock used to wrap to a far-future timestamp and poison the
  generator permanently.
- Strict monotonicity is preserved. Every ID is strictly greater in byte order than its predecessor from
  the same generator, including across exhaustion and backward clock steps.
- A clock-range error leaves the state unchanged, so one bad reading cannot affect later IDs.
- Randomness still comes only from `common/c/random.c` (OS CSPRNG). There are no new dependencies and no
  new FFI.
- The test hook is a process-global, non-thread-safe test seam, as before. Moving test hooks out of the
  production API is T8.5.
- The canary anchors in `tools/invariants/canaries.toml` (`id-c-variant-rejection`,
  `id-c-csprng-not-constant`, `hash-c-*`) are untouched, and those functions are unchanged.

## Test plan

- `cd ostrakon-id/c && make test`: 52 passed, 0 failed, in both the -O3 build and the ASan + UBSan
  build. Also built at -O3 with clang. The new checks mirror the Python reference:
  - A backward step clamps to `last_ts`.
  - Exhaustion while the clock is frozen 5 ms behind borrows `T + 1` with exactly one clock read, and
    `lead_ms` is 6. The old code would never return.
  - With a frozen clock, 20 001 IDs are strictly increasing, take exactly one clock read each, and borrow
    milliseconds past `T`.
  - A moving test clock is seen on every read at -O3.
  - Readings of `-1`, `-1e6`, `2^48`, `2^49 + 7` and `INT64_MIN` give `E_CLOCK_RANGE`, with state and
    `out` unchanged.
  - A fresh generator is not poisoned by `-5` and recovers.
  - At the `2^48 − 1` edge the generator emits, then refuses to borrow.
  - HLC maps a pre-1970 reading to 0.
  - The legacy setter freezes the clock, and `UINT64_MAX` restores it.
- `cd ostrakon-hash/c && make test`, with gcc and clang at -O3 and with gcc under ASan + UBSan: all
  checks pass. The same coverage applies, with 70 001 IDs on a frozen clock, plus a check that the
  legacy frozen and step setters still drive the hook.
- `tools/conformance/c/conformance_runner` was run on every `ostrakon-id` and `ostrakon-hash` vector file:
  all PASS, 0 FAIL.
- `cd ostrakon-id/cpython && python setup.py build_ext --inplace && python test_ostrakon_id_ext.py`:
  48 passed.
- `bash tools/scripts/check-vector-freeze.sh origin/main` and `bash tools/check/all.sh lint validators`.

## Rollback

Revert the PR. The C generators return to the spin-on-exhaustion behaviour and the static-variable hook.
The new status codes, `*_lead_ms()` and `*_set_clock_for_testing()` disappear. There is no wire or vector
change to undo.

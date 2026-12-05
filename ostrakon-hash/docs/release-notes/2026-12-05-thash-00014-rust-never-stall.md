# THASH-00014 — Rust generator never stalls (sec)

## Summary

Remediation task T8.1, per-port follow-up for `ostrakon-hash/rust`. Ports the generator rule that
[TESS-00054](../../../docs/release-notes/2026-12-04-tess-00054-generators-never-stall.md) wrote into the
whitepaper (sec03 "Counter", sec06) and the Python reference to `OstrakonHashGenerator` in
[`rust/src/lib.rs`](../../rust/src/lib.rs):

- the clock is read **once** per `new_id` call;
- a reading later than `last_ts` becomes the timestamp (counter 0); a reading at or behind `last_ts` stays
  on `last_ts` and increments the counter (timestamps never move back);
- on counter exhaustion the generator emits at `last_ts + 1`, counter 0 — **no spin and no second clock
  read** (before, a frozen or backward-stepped clock kept the caller spinning for the whole regression);
- a reading `< 0` or `> 2^48 − 1` returns `OstrakonHashError::ClockRange` with state unchanged, and so
  does exhaustion at `2^48 − 1`. A pre-1970 system clock is now reported as a negative reading instead of
  being clamped to 0 (`duration_since(UNIX_EPOCH)` error path);
- new `OstrakonHashGenerator::lead_ms()` = `max(0, last_ts − now)` so callers can alarm.

Findings closed for the Rust OstrakonHash port: `generators-concurrency-0`, `generators-concurrency-1`,
`generators-concurrency-2`, `generators-concurrency-5`, `generators-concurrency-12` (Rust row), `seed_id-7`
(Rust OstrakonHash row). Go landed first (THASH-00013); C OstrakonHash follows in its own T8.1 PR.

## Wire/API changes

Wire format unchanged; no vectors changed or appended.

API (breaking for generator callers; the crate is not published):

- `OstrakonHashGenerator::new_id(&self, content) -> Result<OstrakonHash, OstrakonHashError>` (was
  `-> OstrakonHash`). Matches the Rust OstrakonID generators, which already return `Result`.
- New error variant `OstrakonHashError::ClockRange { now_ms: i64 }` (Python `ClockRangeError`). Exhaustive
  `match`es on `OstrakonHashError` need a new arm.
- New `OstrakonHashGenerator::lead_ms(&self) -> u64`.
- `set_ostrakon_hash_now_ms_for_testing`: the "no override" sentinel moves from `-1` (any negative value) to
  `i64::MIN`, so a negative (pre-1970) reading can be injected. Pass `i64::MIN` to restore the system clock.
  (Moving the hook out of the production API is T8.5.)

## Migration guidance

Replace `g.new_id(c)` with `g.new_id(c)?` (or handle `ClockRange`: the system clock is before 1970 or past
the year 10889 — fix the clock; the generator is not poisoned and the next in-range reading succeeds).
Optionally monitor `lead_ms()`: a sustained non-zero value means the clock stepped back or the generator is
issuing more than 65 536 values per millisecond. The crate version is left at 1.3.1 (unpublished; the next
release picks the version).

## Test plan

- `cd ostrakon-hash/rust && cargo test --release --locked`: 10 lib tests (5 new: clock regression clamps
  with `lead_ms`, exhaustion during a backward step borrows `last_ts + 1` with exactly one clock read,
  70 000 calls on a frozen clock stay strictly ordered and never stall, out-of-range readings including
  `i64::MIN`/`i64::MAX` return `ClockRange` with state unchanged and do not poison the generator,
  exhaustion at `2^48 − 1` errors) + 2 vector tests (every frozen record) pass. Tests use a per-generator
  thread-local fake clock, so they run in parallel without a global hook.
- `bash tools/check/all.sh --langs rust harness`: green (no vectors appended; `expected.json` unchanged).
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.
- Canary anchors in `tools/invariants/canaries.toml` for this file are untouched.

## Security considerations

Availability fix: a backward clock step or a frozen clock no longer stalls a thread holding the generator
lock (previously every other caller of the same generator blocked too). Ordering is unchanged: emitted
values stay strictly increasing per generator; under sustained exhaustion or a backward step the timestamp
may lead the wall clock, which `lead_ms()` exposes. A pre-1970 reading no longer silently becomes timestamp 0.
No new dependency.

## Rollback

Revert the PR. Restores the spinning generator and the infallible `new_id` signature; no wire or vector
effect.

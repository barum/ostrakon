# TID-00030 — Rust Standard generator never stalls (sec)

## Summary

Remediation task T8.1, per-port follow-up for `ostrakon-id/rust`. The spec erratum and Python reference
landed in TESS-00054 ([cross-project note](../../../docs/release-notes/2026-12-04-tess-00054-generators-never-stall.md)).
This PR brings the Rust `StandardGenerator` to the same rule:

- the clock is read **exactly once** per `new_id()` call (the old exhaustion path re-read it in a loop);
- a reading later than `last_ts` becomes the timestamp; a reading at or behind it stays on `last_ts`
  (clamp, never backward);
- on counter exhaustion the generator emits at `last_ts + 1` with a fresh random counter offset, **without
  consulting the clock** — the `loop { now_ms() … spin_loop() }` is gone, so a frozen or regressed clock can
  no longer hang the caller;
- a reading `< 0` or `> 2^48 - 1` returns the new `Error::ClockRange { now_ms }` and leaves `(last_ts,
  counter)` unchanged; exhaustion at `last_ts = 2^48 - 1` returns the same error;
- new `StandardGenerator::lead_ms()` = `max(0, last_ts - now)` so callers can alarm.

The internal clock also changes: a pre-1970 system clock used to be mapped to `0` (`unwrap_or(0)`), which
the generator accepted as a valid timestamp and then clamped to forever. It now yields a negative
(floored) reading, which the Standard generator rejects. The HLC generator keeps mapping such a reading to
`0` (`now_ms().max(0)`) — HLC clock-range rules are T8.2, out of scope here.

State is now written only on success: the state machine is a private `next_at(now, rnd)` that takes the
single clock reading and the random bytes, and `new_id()` draws randomness before touching state (CSPRNG
failure still produces no ID and no state change). The random bytes per call grew from 33 to 34: one for
the same-ms step, one for the new-ms/borrowed-ms counter offset, 32 for the tail.

Findings closed for the Rust port: `generators-concurrency-0`, `generators-concurrency-1`,
`generators-concurrency-2`, `generators-concurrency-5`, `generators-concurrency-11`,
`generators-concurrency-12`, `seed_id-7` (spin and double clock read in the Rust Standard generator;
pre-1970 clock poisoning). Go landed first (TID-00029); C and the conformance-only ports follow in their own PRs.

## Wire/API changes

- Wire format: unchanged. Same layout, same variant byte, same counter semantics for the non-exhausted
  path; frozen vectors pass unchanged.
- Observable behaviour: on counter exhaustion the emitted timestamp is `last_ts + 1` even if the wall clock
  has not reached it (the generator may run ahead of the clock; `lead_ms()` reports by how much).
- API additions: `pub const MAX_TIMESTAMP_MS`, `Error::ClockRange { now_ms: i64 }`,
  `StandardGenerator::lead_ms()`.
- **Source-breaking for exhaustive matches** on `ostrakon_id::Error`: the enum is not `#[non_exhaustive]`,
  so a downstream `match` without a wildcard arm needs a `ClockRange` arm. The crate is unpublished
  (`publish` gated on name clearance), so the only in-repo consumers are `tests/vectors.rs` (updated) and the
  conformance runner (uses a wildcard; unchanged).
- `OstrakonId::new()` now panics on `Error::ClockRange` as well as on RNG failure; `try_new()` returns it.

## Migration guidance

Callers that need to survive a misconfigured clock should use `OstrakonId::try_new()` or
`StandardGenerator::new_id()` and handle `Error::ClockRange`. Callers that care about running ahead of the
wall clock (after a backward step or sustained > 65 536 IDs/ms bursts) can poll `lead_ms()` and alarm.
No resync or strict-mode policy exists, by design.

## Security considerations

Security-relevant (`sec`): this touches generator semantics named in the umbrella invariants. The change
removes an availability hazard (an unbounded spin on a regressed or frozen clock, CPU-pinning the caller)
and an integrity hazard (a pre-1970 clock silently producing timestamp-0 IDs and then pinning the
generator there). Strict monotonicity is preserved: every emitted ID is strictly greater in byte order
than its predecessor from the same generator, including across exhaustion and backward clock steps;
`ClockRange` leaves state unchanged so a single bad reading cannot poison later IDs. The 256-bit tail still
comes only from `getrandom`; no unsafe code (`#![forbid(unsafe_code)]` retained) and no new dependencies.
The `id-rust-csprng-not-constant` canary anchor in `tools/invariants/canaries.toml` was updated for the
34-byte buffer and is still killed.

## Test plan

- `cd ostrakon-id/rust && cargo test --release`: 15 lib tests + 2 vector tests pass. New/rewritten tests
  mirror the Python reference: `counter_exhaust_clock_regression` (clock held 500 ms behind for the whole
  call; borrows `T0 + 1`, `lead_ms() == 501` — the old code would never return), `generator_never_stalls`
  (frozen clock, 20 001 calls, exactly one clock read per call via a per-thread read counter, borrows past
  `T0`), `clock_range_error` (`-1`, `-1_000_000`, `2^48`, `2^49 + 7`, `i64::MIN`, `i64::MAX` rejected with
  state unchanged; a fresh generator is not poisoned by `-5`; the `2^48 - 1` edge emits then refuses to
  borrow), `clock_clamp_and_lead`, `real_clock_is_in_range`.
- `OSTRAKON_CONFORMANCE_SKIP="python c cpp go typescript java cpython" bash tools/conformance/run.sh`:
  rust 506 PASS / 0 FAIL / 7 SKIP, pinned totals match `expected.json`.
- `python tools/invariants/run_canaries.py --check` and `--port rust --id id-rust-csprng-not-constant
  --id id-rust-variant-rejection`: both killed.
- `bash tools/scripts/check-vector-freeze.sh origin/main`; `bash tools/check/all.sh lint validators`.

## Rollback

Revert the PR. The generator returns to the spin-on-exhaustion behaviour and `Error::ClockRange` /
`lead_ms()` / `MAX_TIMESTAMP_MS` disappear; no wire or vector change to undo.

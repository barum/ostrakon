# THASH-00013 — Go generator never stalls (sec)

## Summary

Remediation task T8.1, per-port follow-up for `ostrakon-hash/go`. Ports the never-stall generator rule
merged with the spec erratum and Python reference in TESS-00054
([cross-project notes](../../../docs/release-notes/2026-12-04-tess-00054-generators-never-stall.md)) to the
Go `Generator`:

- the clock is read **exactly once** per `New` call;
- a reading later than `lastTS` becomes the timestamp (counter 0); a reading at or behind it stays on
  `lastTS` and advances the counter, so a backward clock step never moves the timestamp back;
- on counter exhaustion `New` emits at `lastTS + 1`, counter 0, without consulting the clock. The old
  `for nowMS() <= lastTS {}` busy-spin is gone: a frozen or stepped-back clock used to hang the
  goroutine (holding the generator mutex) until the wall clock caught up;
- a reading `< 0` or `> 2^48 − 1` returns `ErrClockRange` with state unchanged. Before, a pre-1970
  reading was converted with `uint64(nowMS())`, became a value near `2^64`, was written masked into
  the 48-bit field and stored as `lastTS`, so every later call clamped to it (the generator was
  poisoned for good). Counter exhaustion at `2^48 − 1` also returns `ErrClockRange`;
- `LeadMS()` returns `max(0, lastTS − now)` so callers can alarm on a clock that lags.

Behaviour now matches `ostrakon-hash/python/ostrakon_hash.py` (`Generator.new`, `ClockRangeError`,
`lead_ms`).

## Wire/API changes

Wire format unchanged; no conformance vector changed or appended (generator-step vectors are T7.4).

Go API (breaking, source-level):

- `func (g *Generator) New(content []byte) [73]byte` becomes
  `func (g *Generator) New(content []byte) ([73]byte, error)`.
- New sentinel `ErrClockRange` (`errors.Is`-comparable; Python `ClockRangeError`).
- New method `func (g *Generator) LeadMS() uint64`.

## Migration guidance

Callers of `Generator.New` must take the error:

```go
h, err := gen.New(content)
if err != nil { // errors.Is(err, ostrakonhash.ErrClockRange)
    return err
}
```

The error fires only for a clock outside the 1970–10889 range or after 65 536 hashes in the last
millisecond of the 48-bit range; it is not expected on a healthy host. Callers that want to detect a
lagging clock can poll `LeadMS()`. The only in-repo caller (`ostrakon-hash/examples/go`) is updated; the
conformance runner does not use the generator.

## Security considerations

Closes, for OstrakonHash Go, the availability defects of findings `generators-concurrency-*` and
`seed_id-7` named under T8.1: a test-free denial of service (a frozen or backward-stepped clock stalls
every caller behind the mutex) and the pre-1970 poisoning of generator state. Ordering guarantees are
unchanged: each emitted header is strictly greater than the previous one from the same generator. A
sustained burst above 65 536 hashes per millisecond now runs the timestamp ahead of the wall clock
instead of blocking; `LeadMS()` makes that visible. Timestamps remain an unauthenticated receipt
(THASH-00010).

## Test plan

- `cd ostrakon-hash/go && go vet ./... && go test -count=1 ./...`: pass. New tests:
  `TestOstrakonHashGeneratorClockRegressionCounterExhaustBorrows` (frozen clock behind `lastTS` at
  exhaustion → `T+1`, counter 0, one clock read, `LeadMS() == 6`; replaces the spin test),
  `TestOstrakonHashGeneratorFrozenClockNeverStalls` (70 000 calls on a frozen clock, strictly increasing
  headers, ends at `T+1`), `TestOstrakonHashGeneratorClockRange` (`-1`, `-86 400 000`, `2^48` →
  `ErrClockRange` with state unchanged; the generator then still emits at `T`; exhaustion at `2^48−1`
  → `ErrClockRange`).
- `go vet ./ostrakon-hash/examples/go/... ./tools/conformance/go/...` and `go run ./ostrakon-hash/examples/go`.
- `bash tools/scripts/check-vector-freeze.sh origin/main`: no vector changed.
- `bash tools/check/all.sh lint validators`.

## Rollback

Revert the commit. The old Go generator returns (spin on exhaustion, pre-1970 poisoning) and callers
must drop the error return again. No stored data or wire bytes are affected.

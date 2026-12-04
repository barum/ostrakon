# TID-00023 — CPython ext: `tessera_hash_hash_at` checks its status and range-checks its arguments (sec)

## Summary

The `tessera_id_ext` CPython extension's `tessera_hash_hash_at(content, timestamp_ms, counter)`
binding had two defects (remediation plan T2.2):

- **`seed_hash-0` (high).** It ignored the return value of the C reference
  `tessera_hash_hash_at()`. For a timestamp above `2^48 - 1` the C function returns
  `TESSERA_HASH_E_RANGE` without writing its output, and the binding returned the 73-byte
  uninitialised stack buffer to the caller — in practice often the bytes of a previous call.
- **`c-family-id-hash-5` (low).** It parsed its integers with the `K` / `I` `PyArg_ParseTuple`
  formats, which wrap silently: `timestamp_ms` was taken modulo `2^64` (so `-1` became
  `2^64 - 1`) and `counter` modulo `2^32` (so `2^32 + 1` was accepted as `1`).

The binding now parses both integers with a range-checked converter (`int` in `[0, 2^48 - 1]` and
`[0, 0xFFFF]`), and checks the C status so an error can never return the output buffer.

## Wire/API changes

No wire change. No vector change.

API behaviour of `tessera_id_ext.tessera_hash_hash_at` now matches the Python reference
`tessera_hash.hash_at`:

| Input | Before | After |
|-------|--------|-------|
| `timestamp_ms > 2^48 - 1` (and `< 2^64`) | returned uninitialised / stale bytes | `ValueError` |
| `timestamp_ms < 0` or `>= 2^64` | wrapped (`DeprecationWarning`), then as above | `ValueError` |
| `counter` in `[0x10000, 2^32)` | `ValueError` | `ValueError` (unchanged) |
| `counter < 0` or `>= 2^32` | wrapped mod `2^32`, often accepted | `ValueError` |
| non-`int` timestamp / counter | `TypeError` | `TypeError` (unchanged) |

In-range calls return exactly the same bytes as before.

## Migration guidance

None for correct callers. Callers that passed out-of-range values (and received garbage or a
wrapped value) now get `ValueError`; fix the caller to pass a 48-bit timestamp and a 16-bit counter.

## Security considerations

`seed_hash-0` was an information leak: an out-of-range timestamp made the extension return 73 bytes
of uninitialised C stack, which can contain the previous call's identifier (and its content digest)
or other stack residue, and presented them to the caller as a valid TesseraHash. The fix removes the
leak at two layers (argument range check before the call, status check after it). The wrap fix stops
the extension from minting identifiers whose timestamp or counter differ from what the caller asked
for. No other binding in the extension calls a C function whose status was ignored on an output
path; `tessera_hash_new` and the decoders already check theirs.

## Test plan

- `tessera-id/cpython/test_tessera_id_ext.py`: new `hash_at` cases — in-range results equal the
  reference layout (`TS(6) || 0x03 || CTR(2) || SHAKE-256(content, 64)`) at `0`, a mid value and
  `2^48 - 1` / `0xFFFF`; timestamps `2^48`, `-1`, `2^64`, `2^64 + 5`, `-2^64` raise `ValueError`;
  counters `0x10000`, `-1`, `2^32`, `2^32 + 1`, `2^64` raise `ValueError`; non-int arguments raise
  `TypeError`; 500 rejected calls after a valid one never return bytes; consecutive valid calls
  return their own results. **48 passed, 0 failed** (against the pre-fix extension the same file
  reports 39 passed, 9 failed).
- CPython conformance runner over every `tessera-id` and `tessera-hash` vector file:
  **224 PASS, 0 FAIL, 11 SKIP** (unchanged).
- `tools/scripts/check-vector-freeze.sh origin/main`: no vector touched.

## Rollback

Revert the commit. The previous binding returns to ignoring the status and wrapping its arguments;
no stored data depends on the change.

# TID-00033 — Java OstrakonID contract: typed errors, drift bound 0 = default, no internal-array accessor, no caller-supplied RNG

## Summary

Remediation plan task T8.6; closes audit finding `seed_id-11` (low). The Java port is conformance-only
(decision D4), so this change adds no format behaviour; it removes four places where the Java API
disagreed with the documented OstrakonID contract:

1. Every decode failure, unknown variant included, was a bare `IllegalArgumentException`. Java now has
   the Python reference's taxonomy: `OstrakonId.OstrakonIdError` with subclasses
   `OstrakonId.InvalidEncodingError` (length, character, non-ASCII, pad bits) and
   `OstrakonId.UnknownVariantError` (variant byte other than `0x01` / `0x02`).
2. `new HLCGenerator(rng, 0)` threw, while the spec and the C reference treat a drift bound of `0` as
   the normative default. `0` now means 60 000 ms.
3. `OstrakonId.bytesNoCopy()` was public and returned the internal array, so a caller could rewrite
   the variant byte of an already validated value. It is now package-private (the codec still uses
   it); external code uses `toBytes()`, which copies.
4. The generators accepted a caller-supplied `SecureRandom`, which can be a seeded, deterministic
   instance. Those constructors are removed; every generator draws its random tail from a fresh
   platform `SecureRandom`.

No wire change; the frozen vectors pass unchanged.

## Wire/API changes

Wire: **none**.

Java API (source-incompatible for the callers named below; the artifact is not published):

- New nested exception classes in `OstrakonId`: `OstrakonIdError extends IllegalArgumentException`,
  `InvalidEncodingError extends OstrakonIdError`, `UnknownVariantError extends OstrakonIdError`.
  `new OstrakonId(byte[])`, `Codec.decodeBase64Url` and `Codec.decodeCrockford` throw them;
  `HLCGenerator.nextObserving(OstrakonId)` throws `UnknownVariantError` for a non-HLC observation
  (`IllegalArgumentException` for `null`, unchanged). `HLCGenerator.HLCDriftError` is unchanged and
  stays outside the hierarchy (it is not an argument error).
- `new OstrakonId(byte[])` now validates the variant byte on its private copy, not on the caller's
  array.
- `OstrakonId.bytesNoCopy()`: `public` → package-private.
- Removed: `StandardGenerator(SecureRandom)`, `SynchronizedStandardGenerator(SecureRandom)`,
  `HLCGenerator(SecureRandom, long)`.
- Added: `HLCGenerator(long maxDriftMs)`. `0` = normative default; `[1, 60 000]` tightens the bound;
  negative values and values above 60 000 throw `IllegalArgumentException` (unchanged).
- The cross-project Java conformance runner (`tools/conformance/java/.../ConformanceRunner.java`)
  reads OstrakonID bytes through `toBytes()` instead of `bytesNoCopy()`.

## Migration guidance

- `catch (IllegalArgumentException e)` around decode keeps working; catch `OstrakonId.UnknownVariantError`
  or `OstrakonId.InvalidEncodingError` to tell the two apart.
- `id.bytesNoCopy()` → `id.toBytes()`.
- `new StandardGenerator(rng)` / `new SynchronizedStandardGenerator(rng)` → the no-argument
  constructors.
- `new HLCGenerator(rng, bound)` → `new HLCGenerator(bound)`; `new HLCGenerator(rng, 0)` now works and
  means the default.
- Tests that relied on a seeded `SecureRandom` for reproducible IDs must compare structure instead of
  bytes; the conformance vectors are the reproducibility contract.

## Security considerations

- **CSPRNG invariant.** A caller-supplied `SecureRandom` could be a `SHA1PRNG` or `DRBG` instance
  seeded with a constant, producing predictable random tails; removing the constructors leaves the
  platform's OS-seeded `SecureRandom` as the only source (umbrella invariant 1).
- **Validated-value integrity.** With `bytesNoCopy()` public, a holder of a validated `OstrakonId`
  could set its variant byte to `0x03`/`0x04`/`0x05`, after which `variant()`, `equals`, ordering
  and encoding reflected an invalid value. The accessor is no longer reachable outside the package,
  and the constructor validates its own copy.
- **Drift bound.** Accepting `0` as the default does not relax anything: it maps to the normative
  60 000 ms; relaxing beyond it is still rejected.

## Test plan

- `cd ostrakon-id/java && make test` — 34 passed, 0 failed. New tests: `hlc_drift_bound_zero_is_default`,
  `error_taxonomy`, `internal_bytes_not_exposed`, `no_caller_supplied_rng`; existing decode and
  variant tests now assert the specific error class.
- `OSTRAKON_CONFORMANCE_SKIP="python c cpp go rust typescript cpython" bash tools/conformance/run.sh`
  — Java 346 PASS, 0 FAIL, 7 SKIP; pinned totals match `tools/conformance/expected.json`.
- `bash tools/check/all.sh lint validators` — every check green except `lint:actionlint`, which could
  not run locally (actionlint not installed); this PR touches no workflow, CI runs it.

## Rollback

Revert the PR. No vectors, wire bytes or other ports change, so a revert restores the previous Java API
with no data migration.

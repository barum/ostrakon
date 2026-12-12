# ostrakon-id/java

Java reference implementation of OstrakonID — the 41-byte sortable identifier (Standard `0x01` + HLC `0x02`
variants). The whitepaper at [../latex/](../latex/) is normative; the Python reference at
[../python/ostrakon_id.py](../python/ostrakon_id.py) is the readable canonical source. Stdlib only
(`SecureRandom` for the 32-byte CSPRNG tail); no third-party dependencies. JDK 17+.

**Support status:** **Conformance-only** port for OstrakonID. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

## API contract (TID-00033)

- Errors: `OstrakonId.OstrakonIdError` (an `IllegalArgumentException`) with subclasses
  `InvalidEncodingError` (length, character, non-ASCII, pad bits) and `UnknownVariantError`
  (variant byte other than `0x01` / `0x02`), mirroring the Python reference. `HLCGenerator.HLCDriftError`
  is separate.
- `new HLCGenerator(maxDriftMs)`: `0` means the normative 60 000 ms; `[1, 60 000]` tightens it; anything
  else is rejected.
- `OstrakonId` never exposes its internal array: `toBytes()` returns a copy.
- Generators draw the random tail from the OS CSPRNG of a pinned JDK provider (`NativePRNGNonBlocking` from `SUN`, or `Windows-PRNG` from `SunMSCAPI`), each checked to be the JDK's own class (TID-00038): a provider registered ahead of the JDK ones is never used, and an impostor provider makes the constructor throw `IllegalStateException`. There is no constructor taking a caller's RNG.
- `StandardGenerator` never stalls (TESS-00054, TID-00034): one clock read per call; at or behind `lastTs`
  it stays on `lastTs`; counter exhaustion emits at `lastTs + 1` without waiting. A reading outside
  `[0, OstrakonId.MAX_TIMESTAMP_MS]` (e.g. pre-1970), or exhaustion at that maximum, throws
  `StandardGenerator.ClockRangeError` (a `RuntimeException`, like `HLCDriftError`) with state unchanged.
  `leadMs()` reports how far the generator runs ahead of the clock.

## Build / test / bench

```bash
cd ostrakon-id/java
make test     # raw-javac build + test runner (the historical path; still works)
make bench
```

## Install / consumption

The artifact is **not on Maven Central, and Maven Central publication is not planned** (Java is a
conformance-only port); Maven coordinates use groupId `io.github.barum` per the
[name-clearance record](../../docs/decisions/2026-06-10-name-clearance.md) (TESS-00073); posture record: [docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Build the jar locally from the Maven pom (TESS-00014):

```bash
cd ostrakon-id/java
mvn -q package                       # runs the tests, then → target/ostrakon-id-0.9.1.jar
```

Consume it as a local jar (`--class-path target/ostrakon-id-0.9.1.jar`), or install it into your local
repository for Maven/Gradle builds:

```bash
mvn -q install                       # coordinates: io.github.barum:ostrakon-id:0.9.1
```

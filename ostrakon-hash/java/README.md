# ostrakon-hash/java

Java reference implementation of OstrakonHash — the 73-byte SHAKE-256 content hash format (variant `0x03`).
The whitepaper at [../latex/](../latex/) is normative; the Python reference at
[../python/ostrakon_hash.py](../python/ostrakon_hash.py) is the readable canonical source.

**Support status:** **Conformance-only** port for OstrakonHash. Tier, checked platforms, minimum toolchain and review status are in the
[support table](../../SECURITY.md#support-table) (the single source of truth).

SHAKE-256 comes from the shared Java Keccak in [../../common/java/](../../common/java/) (compiled in by
both the Makefile and the Maven build via `build-helper-maven-plugin` — never re-vendored inside this
project, per the umbrella supply-chain invariants). No third-party dependencies. JDK 17+.

## Build / test

```bash
cd ostrakon-hash/java
make build
make test
```

## Generator

`OstrakonHashGenerator.next` never blocks (TESS-00054, THASH-00016): one clock read per call; counter
exhaustion emits at `last_ts + 1`, counter 0. A clock reading outside [0, 2^48 − 1], or exhaustion at
2^48 − 1, throws `OstrakonHashGenerator.ClockRangeException` (an `IllegalStateException`, distinct from the
`IllegalArgumentException` of `hashAt` and the decoders) with the state unchanged. `leadMs()` returns
`max(0, last_ts − now)` for alarming. The test clock `setClockForTesting(LongSupplier)` is
package-private.

## Install / consumption

The artifact is **not on Maven Central, and Maven Central publication is not planned** (Java is a
conformance-only port); Maven coordinates use groupId `io.github.barum` per the
[name-clearance record](../../docs/decisions/2026-06-10-name-clearance.md) (TESS-00073); posture record: [docs/decisions/2026-06-10-distribution-posture.md](../../docs/decisions/2026-06-10-distribution-posture.md).
Build the jar locally from the Maven pom (TESS-00014):

```bash
cd ostrakon-hash/java
mvn -q package                       # runs the tests, then → target/ostrakon-hash-0.9.0.jar
```

Consume it as a local jar (`--class-path target/ostrakon-hash-0.9.0.jar`), or install it into your local
repository for Maven/Gradle builds:

```bash
mvn -q install                       # coordinates: io.github.barum:ostrakon-hash:0.9.0
```

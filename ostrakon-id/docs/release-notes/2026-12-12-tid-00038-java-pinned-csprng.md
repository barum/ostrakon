# TID-00038 — Java generators take the random tail from the pinned JDK OS CSPRNG (sec)

## Summary

The OstrakonID Java port built its generators' random source with `new SecureRandom()`. That
constructor returns the first `SecureRandom` service of the highest-priority JCA provider, so any
provider registered ahead of the JDK ones (by `java.security` configuration, a library calling
`Security.insertProviderAt`, or an application server) silently supplied the 32-byte random tail.
The TESS-00091 claim-validation run showed it: with a planted provider at position 1 serving a
constant stream, every Java-generated OstrakonID carried that constant as its tail. Without a
planted provider, a default Linux JDK already used `NativePRNG`; it and the pinned
`NativePRNGNonBlocking` produce bytes the same way (`/dev/urandom` XORed with an OS-seeded SHA1PRNG
stream inside the JDK) and differ only in `generateSeed`, which the generators do not call. So on a
default JDK the bytes are produced as before; what changes is that nothing else can be substituted.
That source is an OS-seeded generator inside the pinned platform library, which umbrella invariant 1
allows. The OstrakonSeal Java port already pinned its randomness
(TSEAL-00079); the OstrakonID port did not.

`StandardGenerator`, `SynchronizedStandardGenerator` and `HLCGenerator` now take randomness only
from `StandardGenerator.osRandom()` (package-private): `NativePRNGNonBlocking` from the `SUN`
provider object (`/dev/urandom` mixed as above), or `Windows-PRNG` from `SunMSCAPI`
(`BCryptGenRandom`) on Windows. Each provider object is checked to be the JDK's own class in its JDK
module (`sun.security.provider.Sun` in `java.base`, `sun.security.mscapi.SunMSCAPI` in
`jdk.crypto.mscapi`), as the OstrakonSeal port does, so a provider that merely registers under the
name `SUN` is refused. If neither source is available the constructor throws
`IllegalStateException` and no generator exists; there is no userspace fallback.

The Java port is conformance-only. This change adds no behaviour: wire output, encodings, API
signatures and vectors are unchanged; only the source of the random bytes is pinned.

## Wire/API changes

None on the wire. API: the three generator constructors can now throw `IllegalStateException`
when the JDK `SUN` provider (or `SunMSCAPI` on Windows) is missing or has been replaced. Before,
they used whatever `SecureRandom` the JCA configuration supplied.

## Migration guidance

None for a standard JDK. A deployment that deliberately removes or replaces the `SUN` provider
must keep it installed (it may sit at any position) to construct an OstrakonID generator.
A process that cannot read `/dev/urandom` (some sandboxes or minimal containers) used to fall back
silently to the JDK's `DRBG` or `SHA1PRNG`; it now gets `IllegalStateException` from the
constructor. That is intended: no OstrakonID is produced without the OS source.

## Security considerations

- **Before:** anyone able to register a JCA provider ahead of the JDK ones in the process could
  choose the random tail of every OstrakonID the Java port generated, making IDs predictable and
  breaking unguessability (umbrella security invariant 1, "OS CSPRNG only"). That includes a
  well-meaning library that installs a deterministic or weak `SecureRandom` service.
- **After:** the tail comes only from the JDK's own OS-backed source; a planted provider is ignored
  and an impostor `SUN` provider makes construction fail closed.
- **Residual:** code with full reflective access to `java.base` internals, or a modified JDK, can
  still replace the source; that is outside the threat model, as for the OstrakonSeal Java port.
  `NativePRNGNonBlocking` reads `/dev/urandom`, which does not block; on Linux kernels before
  5.18 it can return bytes before the kernel pool is initialised (early boot only). The JDK does not
  call `getrandom(2)`.

## Test plan

- New unit tests in `ostrakon-id/java/src/test/java/com/ostrakon/id/OstrakonIdTest.java`:
  - `tail_ignores_first_provider`: inserts a provider at position 1 whose every `SecureRandom`
    name returns a constant 0xA5 stream, checks that an unpinned `new SecureRandom()` does return
    it, then checks that the three generators' tails do not.
  - `impostor_sun_provider_refused`: replaces `SUN` with an impostor of the same name at the same
    position; every generator constructor must throw `IllegalStateException`; the real provider is
    restored and checked.
- Both tests fail on the previous code (`37 passed, 2 failed`) and pass with this change
  (`cd ostrakon-id/java && make test`: `39 passed, 0 failed`).
- `bash tools/conformance/run.sh` for Java (frozen vectors unchanged) and the `verdict` gate.

## Rollback

Revert the commit. The previous behaviour (`new SecureRandom()`) returns; no data or wire format
depends on this change.

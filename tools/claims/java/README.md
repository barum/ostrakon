# Claim validation, Java leg (TESS-00091)

Runs every claim in [../claims.json](../claims.json) whose `languages` lists `java` against the Java
ports (OstrakonID, OstrakonHash, OstrakonSeal v1; all conformance-only) and writes
[../results/java.json](../results/java.json).

```bash
bash tools/claims/java/run.sh --out tools/claims/results/java.json   # regenerate (30-60 s on the shared box)
bash tools/claims/java/run.sh --check                                # exit 1 if any verdict differs from the committed file
bash tools/claims/java/run.sh --only C-ID-007,C-SEAL-026             # a subset, JSON on stdout
```

`--check` compares verdicts only; the measured numbers of the performance claims move with load.

## How it works

- **Build.** Plain `javac` (JDK 26+; JDK 27 in the committed results) compiles `common/java` Keccak,
  the three ports' `src/main/java` and `src/` here into a temporary directory. No Maven, Gradle or
  third-party jar.
- **Test hooks.** `src/com/ostrakon/{id,hash,seal}/*Hooks.java` sit in the ports' packages to reach
  their package-private test clocks. They are compiled only into this scratch build.
- **Independent references, JDK only.** SHAKE-256 from the SUN provider's `SHAKE256` digest (not
  `common/java`); an OstrakonSeal v1 re-derivation (`IndepSeal`) from SunJCE ML-KEM-1024 (seed-form
  PKCS#8), SunJCE `HmacSHA3-256` with RFC 5869 HKDF, and SunJCE AES-256-GCM / ChaCha20-Poly1305;
  UUIDv4 and UUIDv7 from `java.util.UUID`; spec-minimal and RFC 9562 Method 2 UUIDv7, ULID, KSUID
  and NanoID written from their specifications.
- **Randomness seam.** The Java ports have no CSPRNG test seam, so `FixedRandom` registers a JCA
  provider first for one constructor call; it shows which source each port draws from.
- **Performance.** Thread CPU time (`ThreadMXBean.getCurrentThreadCpuTime`), warm-up, interleaved
  alternatives, medians or sums over 5 repetitions, ratios with a tolerance.
- **Verdicts.** `confirmed`, `refuted`, `partial` or `untestable-here`. A `refuted` or `partial`
  verdict carries a truthful rewrite in `notes`. A checked property that fails is reported as
  `refuted`; an unexpected exception is a harness `error` and exits 2.

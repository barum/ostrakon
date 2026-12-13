# Claim checks, Rust leg (TESS-00091)

`ostrakon-claims` runs one check for every claim in [../claims.json](../claims.json) whose
`languages` lists `rust`, using the Rust ports by path (`ostrakon-id`, `ostrakon-hash`,
`ostrakon-seal`, `ostrakon-mark`), and writes [../results/rust.json](../results/rust.json). Each
check tries to refute its claim: `confirmed` means the measurement supports the claim as worded;
`partial` and `refuted` carry a truthful rewrite in `notes`; `untestable-here` says why.

```bash
# regenerate the results (release build; the performance claims need it)
cargo run --release --manifest-path tools/claims/rust/Cargo.toml -- --out tools/claims/results/rust.json

# exit non-zero if any verdict differs from the committed file (measured numbers are not compared)
cargo run --release --manifest-path tools/claims/rust/Cargo.toml -- --check

# a subset while working on a check (cannot be combined with --out)
cargo run --release --manifest-path tools/claims/rust/Cargo.toml -- --only C-ID-001,C-MARK-013
```

Notes:

- The crate is a member of the root Cargo workspace and adds no third-party crate: every
  dependency is already pinned in `Cargo.lock`. Comparators (UUIDv4, UUIDv7, KSUID, ULID, NanoID)
  are built from their specifications with the OS CSPRNG; OstrakonSeal and KMAC256 are re-derived
  from the pinned primitives to check the ports independently.
- It enables the `test-hooks` feature of `ostrakon-id` (the clock override) for the
  frozen-millisecond, drift and skewed-clock claims, as the conformance runner does.
- Performance figures are thread CPU time from `/proc/thread-self/schedstat`, measured as
  interleaved repetitions and reported as ratios; the host is shared, so only ratios with a
  tolerance decide a verdict. Cross-language ratios use the committed same-host captures in
  `ostrakon-*/benchmarks/` for the other language.
- Test inputs that need to be reproducible (codes, contents, delays) come from a SHAKE-256 stream
  seeded by the claim id; product randomness always comes from the ports' own OS CSPRNG calls.

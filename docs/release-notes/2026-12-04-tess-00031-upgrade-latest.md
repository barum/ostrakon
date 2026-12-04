# TESS-00031 — Upgrade every dependency, toolchain and CI action to the latest release (sec)

Date: 2026-12-04 · Type: `sec` (moves pinned crypto libraries listed in security invariant 7) ·
Branch: `chore/upgrade-latest-deps`

## Summary

Every dependency, lockfile, toolchain pin and GitHub Action in the repository was moved to its
newest stable release, including major versions, under a new standing rule: the project is kept on
the latest releases, with pins and lockfiles retained so builds stay reproducible and refreshed
continuously (remediation plan task T10.4a). No wire format, vector or public API changed.

## Wire/API changes

None. All 366 frozen vector records pass in all eight languages; observable behaviour is unchanged.

Source changes forced by upstream API breaks (behaviour-preserving):

- `tessera-seal/rust/src/lib.rs`: AEAD key and nonce built with `try_from` for `aead` 0.6 /
  `hybrid-array`; a wrong-length nonce (unreachable: HKDF always yields 12 bytes) now returns the
  existing error instead of panicking.
- `tessera-mark/rust/src/ff1.rs`: `aes` 0.9 / `cipher` 0.5 imports; the AES key is borrowed
  (`key.into()`) rather than copied onto the stack.

Consumer-visible floors (raised to the oldest release still supported upstream):

- Python packages: `requires-python >= 3.11` (was 3.9/3.10; 3.9 and 3.10 are end-of-life).
- npm packages: `engines.node >= 22` (newly declared; 22, 24 and 26 are tested in CI).
- Go modules: `go 1.27.4` (was 1.26). Older 1.27.x toolchains download 1.27.4 automatically.
- Java: unchanged (`release` 17 for TesseraID/TesseraHash, 24 for TesseraSeal); Maven plugins pinned.
- CPython extensions: PEP 639 SPDX licence string; build backend `setuptools >= 84.2.1`.

## Security considerations

- **Invariant 7 pins moved** (Rust): `sha3` 0.10 → 0.11, `aes-gcm` 0.10 → 0.11, `chacha20poly1305`
  0.10 → 0.11, `hmac` 0.12 → 0.13, `hkdf` 0.12 → 0.13, `getrandom` =0.3.4 → =0.4.3, `x25519-dalek`
  2 → 3 (`curve25519-dalek` 4 → 5), `ml-kem` 0.3.2 → 0.3.4. TypeScript: `@noble/post-quantum` 0.5.4 →
  0.7.1 (this also picks up upstream's FIPS 203 modulus-check fix, finding
  `seal-interop-matrix-3`), `@noble/ciphers` 1.3 → 2.4, `@noble/hashes` 1.8 → 2.4, `@noble/curves`
  2.0 → 2.4. Python floors: `cryptography` 51.0.1, `kyber-py` 1.2.0, `pycryptodome` 4.7.0,
  `argon2-cffi` 25.1.0. Go: `golang.org/x/crypto` 0.59.0. CI OpenSSL 4.1.1 (floor still 3.5).
- **Not moved to the very latest:** Rust `sha3` 0.12 moved SHAKE into a separate `shake` crate and
  its SHA3-256 no longer fits `hmac` 0.13; adopting it would add a direct dependency, so the
  project stays on 0.11. TesseraMark's KMAC256 stays on `sha3` 0.10 because 0.11+ removed cSHAKE.
- **New transitive crates** (no new direct dependency): `shake` 0.1.0 and `sponge-cursor` 0.1.0
  (via `ml-kem` 0.3.4 → `sha3` 0.12), `cpubits` 0.1.1 (via `aes` 0.9 / `polyval` 0.7). The Rust tree
  now holds three `sha3` versions (0.10, 0.11, 0.12).
- No crypto library was replaced, no direct dependency added, no `unsafe` introduced.
- `npm audit`, `pip-audit` and `go mod verify` are clean. `cargo clippy` still fails on the
  pre-existing `eq_op` lint in `ct_eq` (remediation task T9.6), unchanged by this upgrade.
- Java TesseraSeal still fails on JDK 25.0.4+ without
  `JAVA_TOOL_OPTIONS=-Djdk.mlkem.pkcs8.encoding=expandedKey` (finding `seal-interop-matrix-0`, task
  T2.3); the `tessera-seal.yml` Java job sets it as a documented workaround.

## Migration guidance

- Python users on 3.9 or 3.10, Node users below 22, and Go users below 1.27 must upgrade their
  runtime.
- Rust consumers of the crates pick up the new RustCrypto majors through Cargo; no API change in
  tessera crates.
- Nothing to do for stored identifiers, hashes, envelopes or keys.

## Test plan

- `bash tools/conformance/run.sh` (all 8 languages, local, OpenSSL 4.1.0): python/c/go/rust
  298 / 0 / 6; cpp/typescript/java 229 / 0 / 6; cpython 224 / 0 / 11; ALL LANGUAGES GREEN.
- Unit suites: `cargo test --workspace` (48), Go `go test ./...` (all modules), npm test in five
  packages (31, 32, 29, 8 tests), pytest (26, 29, 74, 35 plugin, 18 mark), both CPython extensions
  (31, 71), Java `make test` (30, 17, 76 with the JDK flag), C/C++ `make test` in seven
  directories (all pass).
- `actionlint` 1.7.12 with shellcheck: clean on all 14 workflows; every action pinned by full SHA;
  `permissions: contents: read` everywhere.
- Not yet run: the workflows on GitHub (new action majors, Python 3.15, JDK 27, macOS openssl@4),
  and a full compile of OpenSSL 4.1.1 in CI.

## Rollback

Revert the squash commit. Lockfiles in the previous commit restore every prior version; no data
migration is involved.

## Appendix — every version change

| Ecosystem | Manifest | Package | From | To |
|---|---|---|---|---|
| rust | `tessera-hash/rust/Cargo.toml` | base64 | 0.22 (0.22.1) | 0.23 (0.23.1) |
| rust | `tessera-hash/rust/Cargo.toml` | sha3 | 0.10 (0.10.9) | 0.11 (0.11.0) |
| rust | `tessera-id/rust/Cargo.toml` | getrandom | 0.3 (0.3.4) | 0.4 (0.4.3) |
| rust | `tessera-id/rust/Cargo.toml` | base64 | 0.22 (0.22.1) | 0.23 (0.23.1) |
| rust | `tessera-id/rust/Cargo.toml` | serde / serde_json / hex | 1.0.228 / 1.0.150 / 0.4.3 | 1.0.229 / 1.0.154 / 0.4.3 |
| rust | `tessera-mark/rust/Cargo.toml` | aes | 0.8 (0.8.4) | 0.9 (0.9.4) |
| rust | `tessera-seal/rust/Cargo.toml` | ml-kem | 0.3 (0.3.2) | 0.3 (0.3.4) |
| rust | `tessera-seal/rust/Cargo.toml` | aes-gcm | 0.10 (0.10.3) | 0.11 (0.11.1) |
| rust | `tessera-seal/rust/Cargo.toml` | chacha20poly1305 | 0.10 (0.10.1) | 0.11 (0.11.0) |
| rust | `tessera-seal/rust/Cargo.toml` | x25519-dalek | 2 (2.0.1) | 3 (3.0.0) |
| rust | `tessera-seal/rust/Cargo.toml` | sha3 | 0.10 (0.10.9) | 0.11 (0.11.0) |
| rust | `tessera-seal/rust/Cargo.toml` | hmac | 0.12 (0.12.1) | 0.13 (0.13.0) |
| rust | `tessera-seal/rust/Cargo.toml` | hkdf | 0.12 (0.12.4) | 0.13 (0.13.0) |
| rust | `tessera-seal/rust/Cargo.toml` | getrandom | =0.3.4 | =0.4.3 |
| rust | `tessera-seal/rust/Cargo.toml` | zeroize | 1 (1.8.2) | 1 (1.9.2) |
| rust | `tools/conformance/rust/Cargo.toml` | hmac | 0.12 | 0.13 (0.13.0) |
| rust | `tools/conformance/rust/Cargo.toml` | sha3 | 0.10 | 0.11 (0.11.0) |
| rust | `*/rust/fuzz/Cargo.toml (id, hash, seal)` | libfuzzer-sys | 0.4 (0.4.13) | 0.4 (0.4.13) |
| rust | `Cargo.lock (root) + tessera-{id,hash,seal}/rust/Cargo.lock + tools/conformance/rust/Cargo.lock + */rust/fuzz/Cargo.lock` | (all transitive) | various | latest compatible |
| go | `go.work` | go directive | 1.26 | 1.27.4 |
| go | `tessera-id/go/go.mod` | go directive | 1.26 | 1.27.4 |
| go | `tessera-id/examples/go/go.mod` | go directive | 1.26 | 1.27.4 |
| go | `tessera-hash/go/go.mod` | go directive | 1.26 | 1.27.4 |
| go | `tessera-hash/go/go.mod (+go.sum)` | golang.org/x/crypto | v0.51.0 | v0.59.0 |
| go | `tessera-hash/go/go.mod (+go.sum)` | golang.org/x/sys (indirect) | v0.44.0 | v0.50.0 |
| go | `tessera-hash/examples/go/go.mod` | go directive | 1.26 | 1.27.4 |
| go | `tessera-seal/go/go.mod (+go.sum)` | go directive | 1.26 | 1.27.4 |
| go | `tessera-seal/go/go.mod (+go.sum)` | golang.org/x/crypto | v0.51.0 | v0.59.0 |
| go | `tessera-seal/go/go.mod (+go.sum)` | golang.org/x/sys (indirect) | v0.44.0 | v0.50.0 |
| go | `tessera-seal/examples/go/go.mod` | go directive | 1.26 | 1.27.4 |
| go | `tools/conformance/go/go.mod (+go.sum)` | go directive | 1.26 | 1.27.4 |
| go | `tools/conformance/go/go.mod (+go.sum)` | golang.org/x/crypto (indirect) | v0.51.0 | v0.59.0 |
| go | `tools/conformance/go/go.mod (+go.sum)` | golang.org/x/sys (indirect) | v0.44.0 | v0.50.0 |
| go | `tools/conformance/go/tessera_seal_runner/go.mod (+go.sum)` | go directive | 1.26 | 1.27.4 |
| go | `tools/conformance/go/tessera_seal_runner/go.mod (+go.sum)` | golang.org/x/crypto | v0.51.0 | v0.59.0 |
| go | `tools/conformance/go/tessera_seal_runner/go.mod (+go.sum)` | golang.org/x/sys (indirect) | v0.44.0 | v0.50.0 |
| npm | `tessera-seal/typescript/package.json` | @noble/post-quantum | 0.5.4 | 0.7.1 |
| npm | `tessera-seal/typescript/package.json` | @noble/ciphers | 1.3.0 | 2.4.0 |
| npm | `tessera-seal/typescript/package.json` | @noble/hashes | 1.8.0 | 2.4.0 |
| npm | `tessera-seal/typescript/package.json` | @noble/curves | 2.0.1 | 2.4.0 |
| npm | `tessera-id, tessera-hash, tessera-seal, tessera-mark, tools/conformance (typescript/package.json)` | typescript | ^5.0.0 | ^7.0.2 |
| npm | `tessera-id, tessera-hash, tessera-seal, tessera-mark, tools/conformance (typescript/package.json)` | @types/node | ^20.0.0 | ^26.6.11 |
| npm | `all 5 typescript/package.json` | engines.node | (none) | >=26.0.0 |
| npm | `all 5 typescript/package-lock.json` | (lockfiles) | old | regenerated (lockfileVersion 3) |
| python | `tessera-seal/python/requirements.txt + tessera-seal/python/pyproject.toml` | cryptography | >=46.0.0 | >=51.0.1 |
| python | `tessera-seal/python/requirements.txt + tessera-seal/python/pyproject.toml` | kyber-py | >=1.0.0 | >=1.2.0 |
| python | `tessera-seal/python/requirements.txt + tessera-seal/python/pyproject.toml` | pycryptodome | >=3.20.0 | >=4.7.0 |
| python | `tessera-seal/python/pyproject.toml` | argon2-cffi | >=23.1.0 | >=25.1.0 |
| python | `tessera-{id,hash,seal}/python/requirements-dev.txt` | hypothesis | >=6.100 | >=6.170.28 |
| python | `tessera-{id,hash,seal}/python/requirements-dev.txt` | pytest | >=8 | >=9.2.0 |
| python | `tessera-{id,hash,seal}/python/requirements-dev.txt` | pytest-cov | >=5 | >=7.1.0 |
| python | `tessera-{id,hash,seal}/python/pyproject.toml [build-system]` | setuptools | >=77 | >=84.2.1 |
| python | `tessera-{id,seal}/cpython/pyproject.toml [build-system]` | setuptools | >=61 | >=84.2.1 |
| python | `tessera-{id,hash,seal}/python/pyproject.toml` | requires-python | >=3.9 | >=3.11 |
| python | `tessera-{id,seal}/cpython/pyproject.toml` | requires-python | >=3.9 | >=3.10 |
| java | `tessera-hash/java/pom.xml` | org.codehaus.mojo:build-helper-maven-plugin | 3.6.0 | 3.9.0 |
| java | `tessera-id/java/pom.xml, tessera-hash/java/pom.xml, tessera-seal/java/pom.xml` | org.apache.maven.plugins:maven-surefire-plugin | 3.6.0 (implicit Maven 3.10.0 default) | 3.6.1 |
| java | `tessera-id/java/pom.xml, tessera-hash/java/pom.xml, tessera-seal/java/pom.xml` | org.apache.maven.plugins:maven-compiler-plugin | 3.16.0 (implicit default) | 3.16.0 (explicit pin) |
| java | `tessera-id/java/pom.xml, tessera-hash/java/pom.xml, tessera-seal/java/pom.xml` | maven-clean-plugin / maven-resources-plugin / maven-jar-plugin / maven-install-plugin / maven-deploy-plugin | 3.5.0 / 3.5.0 / 3.5.1 / 3.2.0 / 3.2.0 (implicit defaults) | 3.5.0 / 3.5.0 / 3.5.1 / 3.2.0 / 3.2.0 (explicit pins) |
| ci-and-toolchains | `.github/workflows/*.yml (all 14 workflows)` | actions/checkout | v4.3.1 @34e11487 | v7.0.1 @3d3c42e5aac5ba805825da76410c181273ba90b1 |
| ci-and-toolchains | `conformance, release, python, cpython, tessera-seal .yml` | actions/setup-python | v5.6.0 @a26af69b | v7.1.0 @6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 |
| ci-and-toolchains | `conformance, release, go, tessera-seal .yml` | actions/setup-go | v5.6.0 @40f1582b | v7.1.0 @d8cbb8045d7f43706b9177cceb36c1f91a6644d5 |
| ci-and-toolchains | `conformance, release, typescript, tessera-seal .yml` | actions/setup-node | v4.4.0 @49933ea5 | v7.2.0 @8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce |
| ci-and-toolchains | `conformance, release, java, tessera-seal .yml` | actions/setup-java | v4.8.0 @c1e32368 | v6.3.0 @d1374f8ac74474200d16ef8ecee22c7ae7a51880 |
| ci-and-toolchains | `conformance, release, c, tessera-seal .yml` | actions/cache | v4.3.0 @0057852b | v6.1.0 @55cc8345863c7cc4c66a329aec7e433d2d1c52a9 |
| ci-and-toolchains | `conformance, release, latex, scorecard, tessera-seal .yml` | actions/upload-artifact | v4.6.2 @ea165f8d | v7.0.2 @cf430e030ddbb5b0abf93d22962f4752f3646cd9 |
| ci-and-toolchains | `release.yml` | actions/download-artifact | v4.3.0 @d3f86a10 | v8.0.2 @9000827ccba6bdab643e8b6fd33ac0654aef8333 |
| ci-and-toolchains | `conformance, release, rust, tessera-seal .yml` | dtolnay/rust-toolchain | v1 @e97e2d8c | v1 @683b588c487a69d01f6c6ddf40f036ff682cc2c8 |
| ci-and-toolchains | `conformance, release, rust, tessera-seal .yml` | Swatinem/rust-cache | v2.9.1 @c1937114 | v2.9.3 @d1527c8f67ef9af357290475d4af4b0fab8f12e0 |
| ci-and-toolchains | `scorecard.yml` | ossf/scorecard-action | v2.4.3 @4eaacf05 | v2.6.0 @23f22cd43608bae7a1f1fa2603d7314dee9538a5 |
| ci-and-toolchains | `scorecard.yml` | github/codeql-action/upload-sarif | v3.36.2 @dd903d2e | v4.39.5 @915412ff23e8b7659517e607487dbeae018f2934 |
| ci-and-toolchains | `conformance, release, c, tessera-seal .yml` | OpenSSL (built from source on Linux) | 3.5.7 (sha256 a8c0d28a...) | 4.1.1 (sha256 cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62) |
| ci-and-toolchains | `c.yml, tessera-seal.yml (c + cpython-ext jobs)` | OpenSSL (Homebrew, macOS) | openssl@3 (3.5.10) | openssl@4 (4.1.1) |
| ci-and-toolchains | `conformance, release, tessera-seal .yml` | Python (single-version jobs) | 3.12 | 3.15 |
| ci-and-toolchains | `python.yml` | Python matrix | [3.10, 3.11, 3.12, 3.13] | [3.11, 3.12, 3.13, 3.14, 3.15] |
| ci-and-toolchains | `cpython.yml` | Python matrix | [3.10, 3.11, 3.12, 3.13] | [3.10, 3.11, 3.12, 3.13, 3.14, 3.15] |
| ci-and-toolchains | `tessera-seal.yml` | Python matrix | [3.11, 3.12, 3.13] | [3.11, 3.12, 3.13, 3.14, 3.15] |
| ci-and-toolchains | `conformance, release, go, tessera-seal .yml` | Go | 1.26 | 1.27 |
| ci-and-toolchains | `conformance, release, tessera-seal .yml` | Node (single-version jobs) | 22 | 26 |
| ci-and-toolchains | `typescript.yml` | Node matrix | [20, 22] | [26] |
| ci-and-toolchains | `conformance, release, tessera-seal .yml` | Java (Temurin) | 24 | 27 |
| ci-and-toolchains | `java.yml` | Java matrix | [17, 21] | [17, 21, 25, 27] |
| ci-and-toolchains | `rust.yml / all rust jobs` | Rust toolchain | stable (+beta matrix) | stable (+beta matrix), unchanged |

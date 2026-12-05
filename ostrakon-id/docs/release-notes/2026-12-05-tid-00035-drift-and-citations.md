# TID-00035 — OstrakonID and OstrakonHash documentation drift sweep and citations (docs)

## Summary

Remediation tasks T3.12 (documentation drift sweep) and T3.15 (citations) for OstrakonID and
OstrakonHash, in one docs PR because the two formats share `common/c`, the CPython extension and
several of the drifted statements. Every changed sentence was checked against the code on `main`;
every bibliography entry was checked against its RFC, DOI, ePrint or publisher page.

Statements corrected (finding IDs from the 2026-12-04 audit register):

- **`seed_id-14`, `generators-concurrency-10`** — the Python "fast" variant does not pre-fill a
  CSPRNG buffer (it makes one 33-byte `os.urandom` call per ID; the readable reference makes two), and
  "every reference fetches 33 bytes in one call" is wrong (Go and `_fast` read 33, Rust/C/C++/TS/Java
  read 34, the Python reference reads 1 + 32): whitepaper sec06 and sec10, and the `_fast` module
  docstring (which also named `monotonic_ns` and a bytearray buffer that do not exist). TypeScript
  targets Node 22+ (package `engines`), not 18+/20+, and writes the timestamp as 16-bit high + 32-bit
  low, not two 24-bit halves. Java targets JDK 17 (`maven.compiler.release`), not OpenJDK 25. The Rust
  crate uses `std` and `getrandom` 0.4 (README said "no_std-friendly", the paper said 0.3). The
  HLC locking statement now says what each port does (TypeScript has no lock; Rust uses `&mut self`)
  instead of "internally locked everywhere". The title page states that the spec version (v1.1) is not
  the package version.
- **`docs-governance-13`** (ID/Hash parts) — `cargo bench` replaced by `cargo run --release --bin bench`
  (README, CLAUDE.md); stale line references to `ostrakon_id.py` replaced by symbol references; the
  OstrakonHash TypeScript README snippet (`hashOnly(...).toBase64URL()` does not exist) replaced by a
  working one; the Java HLC override in the README is `HLCGenerator(maxDriftMs)`, not
  `HLCGenerator(rng, maxDriftMs)`.
- **`c-family-id-hash-11`** — the CPython extension is not built with the limited stable ABI (comment
  fixed); the C CSPRNG has no `BCryptGenRandom` path and no runtime fallback chain (one source chosen at
  compile time: `getrandom`, `getentropy` or `/dev/urandom`) — `ostrakon-id/c/README.md`,
  `ostrakon-id/README.md`, `ostrakon_id.c`, `common/c/random.h`, whitepaper sec07/sec10/sec14;
  `hkdf_sha3.h` no longer claims to build on `keccak.c`; the CPython extension's surface follows the C
  ABI, it does not mirror `ostrakon_id_fast.py` (README tree).
- **`seed_hash-3` (claim half)** — "a single shared, reviewed Keccak" is false: `common/c/keccak.c` is
  used by OstrakonHash alone; OstrakonSeal's C port takes SHAKE-256 from OpenSSL and `hkdf_sha3.c`
  carries a second Keccak-f permutation (code fix is T8.13). Only the Java Keccak is shared with
  OstrakonSeal. Corrected in OstrakonHash whitepaper sec03/sec04/sec11, `common/README.md` (consumer
  table; `random.c` is used by OstrakonID only), `keccak.h` and `hkdf_sha3.h`. The "reviewed in
  ostrakon-seal v1.0" / "inherits C audit" / "Go stdlib reviewed" audit column is gone.
- **`seed_hash-9`** — Go's SHAKE-256 comes from `golang.org/x/crypto/sha3`, a module outside the standard
  library (the whitepaper and CLAUDE.md said stdlib); the Rust port uses the third-party RustCrypto
  `sha3` 0.11 and `base64` 0.23 crates (README said `sha3` 0.10).
- **`seed_hash-11`** — the CPython OstrakonHash bindings exist (inside `ostrakon_id_ext`, and the harness
  runs every OstrakonHash vector through them); README, CLAUDE.md, `cpython/README.md` and whitepaper
  sec08 said "planned / not implemented". The bench section now describes the Python-only `bench.py`
  (there is no C harness and no `make bench` / `npm run bench` for OstrakonHash). `keccak.h` uses an
  `OSTRAKON_COMMON_KECCAK_H` include guard (was `OstrakonID_KECCAK_H`). The C header comment
  "Internally locked by the caller" now says "not internally locked".
- **Other drift found on the way** — ML-DSA-44 signatures are 2 420 bytes (FIPS 204 Table 2), not about
  3 300; the OstrakonID appendix no longer cites a 2026-06-10 harness run as the merge gate.

Citations (T3.15, `pq-claims-12` scope for these two papers): `kulkarni2014hlc` now cites the
peer-reviewed OPODIS 2014 paper (DOI 10.1007/978-3-319-14472-6_2) with the Buffalo tech report as the
extended version; `roughtime` cites RFC 10049 (published October 2026) instead of the Internet-Draft;
`cockroachdb_hlc` points at the current documentation host and section; `paseto` names Paragon
Initiative Enterprises (there is no "PASETO Working Group"); `snowflake` sources its 41/10/12 bit split
to the 2010 source README; DOIs added for Grover, BHT, Chailloux–Naya-Plasencia–Schrottenloher and
FIPS 202; `bernstein2009` links the paper PDF rather than an index page; Crockford's page carries its
2002 date. OstrakonID now cites BCP 14 (RFC 2119, RFC 8174) for its requirement key words. Uncited
entries were removed (OstrakonID: `ccpa`, `commoncrawl`, `euaiact`, `fips203`, `gdpr`, `nanoid`,
`nist80057`, `nistairmf`, and `tsid`, which credited the wrong author; OstrakonHash: `ulid`,
`paseto-v4`). Every remaining entry is cited and every `\cite` key resolves. Every URL returns 200
except three that refuse automated clients with 403 and were confirmed by other means (the Snowflake
blog via the Internet Archive, the ACM DOI via Crossref, the IEEE 1588 page by direct fetch).

## Wire/API changes

None. Documentation, comments, LaTeX and bibliography only. The only non-comment source change is the
`common/c/keccak.h` include-guard macro name, which no file references.

## Migration guidance

None.

## Test plan

- `make -C common/c test`, `make -C ostrakon-hash/c test`, `make -C ostrakon-hash/cpp test`,
  `make -C ostrakon-id/c test-plain`: all pass.
- CPython extension rebuilt; `test_ostrakon_id_ext.py` 67 passed.
- `pytest` OstrakonID Python (20 passed) and OstrakonHash Python (33 passed).
- `OSTRAKON_CONFORMANCE_SKIP="python go rust typescript java" bash tools/conformance/run.sh` (c, cpp,
  cpython): all green, pinned totals match.
- `bash tools/check/all.sh lint validators`: every validator green (md-links, vector-freeze included);
  `lint:actionlint` cannot run locally (actionlint not installed) and no workflow changed.
- PDF rebuild pending (no TeX toolchain on the authoring machine).

## Rollback

Revert the commit. Nothing depends on the new wording.

## Security considerations

No behaviour changes. The corrections remove over-claims a reviewer might rely on: a single reviewed
Keccak (there are two C permutations), a Windows CSPRNG path and runtime fallback in the C code (neither
exists), and audit statements for the Go, Rust and C Keccak sources that no review backs.

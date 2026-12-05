# TID-00037 — Rust OstrakonID dependencies, storage rule and capability threat model, cross-project build links and consumption paths (sec)

## Summary

Remediation tasks T8.7, T8.9 and T8.11 in one PR.

- **T8.7 — Rust OstrakonID dependencies (`seed_id-10`, duplicate `packaging-api-7`).** The
  `ostrakon-id` crate declared `serde` (with `derive`), `serde_json` and `hex` as runtime dependencies
  but its library uses none of them. `serde` and `hex` are gone; `serde_json` moved to
  `[dev-dependencies]` (the vector test `tests/vectors.rs` reads JSON). A consumer now builds
  `base64` and `getrandom` only (`cargo tree -e normal`). The root `Cargo.lock` and the crate's
  standalone `Cargo.lock` and `fuzz/Cargo.lock` were pruned accordingly (no version moved; the
  standalone locks also pick up the 0.9.0 package version that TESS-00069 set).
- **T8.9 — Storage rule and capability threat model (critic gaps "sortable claim fails in the
  recommended column" and "bearer-capability positioning unreviewed", design P11).** The whitepaper
  recommended `CHAR(55)` (Base64URL, which does not sort in generation order as text) and
  `BYTEA(41)` (not valid PostgreSQL) and called Base64URL fit for primary-key columns. New normative
  subsection `sec:storage` ("Storage and ordered keys", sec03): an ordered key holds the 41-byte binary
  value (`bytea` with `CHECK (octet_length(id) = 41)`, `BINARY(41)`, `BLOB`); Crockford is an ordered
  key only as canonical upper case under a byte-order collation; Base64URL is never an ordered key.
  sec01, sec03 (encodings), sec04 and sec13 corrected to match. The plan's target
  `sec11_part10_migration.tex` no longer exists (retired by TESS-00045); the same statements lived in
  sec01/sec04 and were fixed there. New check `tools/scripts/check_id_ordering.py`
  (`validator:id-ordering`, so part of `verdict`): IDs from the Python reference Standard and HLC
  generators under a scripted clock (bursts, more than 64 ms advance, a clock step back) stored in
  SQLite sort in generation order as `BLOB` and as byte-collated upper-case Crockford (`ORDER BY` and
  keyset pagination); negative controls — Base64URL text and mixed-case Crockford — must mis-sort, or
  the check fails. New `ostrakon-id/docs/capability-threat-model.md`: an ID is a **key** (public:
  logged, indexed, sorted, used as associated data) by default, or opt-in a **credential**, which is
  never stored (store `SHA-256(id)` under a unique index, key the row with a native UUIDv7), never
  logged, never used as associated data and never sorted; an ID handled as a key is not a credential.
  `ostrakon-id/docs/positioning.md` is reconciled with the umbrella texts that call an OstrakonID
  public (`docs/composition-patterns.md`, `SECURITY.md`) and its migration sketch no longer suggests a
  Base64URL text column or `BYTEA(41)`.
- **T8.11 — Cross-project build links and consumption paths (`namespace-architecture-11`,
  `ci-release-supply-9`).** `ostrakon-hash/go/go.mod` required `github.com/barum/ostrakon/ostrakon-id/go
  v0.0.0` (no replace, no tag can satisfy it) for one cross-rejection test, so the module's tests
  resolved only inside the root `go.work`, and a consumer's `go mod tidy` failed. The test now builds
  the OstrakonID-shaped buffers itself; the reverse direction moved to
  `TestDecodeRejectsOstrakonHashShapes` in `ostrakon-id/go`; the requirement is gone. The documented
  npm path `npm install <git url>` never worked (no root `package.json`; npm cannot install a
  subdirectory of a git repository): the distribution-posture record and the three TypeScript READMEs
  now document the tarball path (`npm ci && npm pack`, then `npm install <tgz>`), which TESS-00069's
  `packaging:artifacts` already installs from a clean directory. New
  `tools/release/check_go_consumption.py` (`packaging:go-consumption`, CI job `packaging`, which now
  installs Go and also runs on PRs touching a project's `go/` directory): publishes the checkout's three
  Go modules to a throwaway `file://` module proxy at the `versions.toml` version, then `go get`,
  `go mod tidy`, `go build`, `go run` and `go vet` a consumer of each module alone and of all three in a
  new directory with `GOWORK=off`, and runs `go vet ./...` with `GOWORK=off` in every module. Run
  against `origin/main` it fails on both the in-module resolution and the hash-only consumer's
  `go mod tidy` (the defect); on this branch it passes.

The remaining cross-project code link, the OstrakonID CPython extension compiling
`ostrakon-hash/c/ostrakon_hash.c` (`ostrakon_id_ext` carries the OstrakonHash bindings), is
intentional (ostrakon-hash/CLAUDE.md, port tiers) and builds from a checkout only; it is unchanged.
The Python `ostrakon-hash` tests still import the OstrakonID reference for cross-rejection; they run
from the checkout and are not part of any package.

## Wire/API changes

None. No wire byte, vector or public API changed. The `ostrakon-id` Rust crate drops three unused
runtime dependencies; no public item used them. The `ostrakon-hash` Go module drops a test-only
requirement. The whitepaper gains a normative storage recommendation (SHOULD for binary storage,
MUST NOT for Base64URL as an ordered key); it constrains deployments, not the format.

## Migration guidance

- Rust consumers: nothing to do; if you relied on `ostrakon-id` pulling in `serde`, `serde_json` or
  `hex` transitively, depend on them directly.
- Databases: if OstrakonIDs are stored as Base64URL text (`CHAR(55)`, `VARCHAR`, `TEXT`) and sorted or
  paginated by that column, the order is not generation order. Add a binary column (`bytea` with
  `CHECK (octet_length(id) = 41)` / `BINARY(41)` / `BLOB`), backfill it by decoding, index it, and sort
  by it. Crockford text columns are fine only if every value is canonical upper case and the column
  collation compares bytes (`COLLATE "C"`, a `_bin` collation); canonicalize (decode and re-encode)
  existing values.
- If an OstrakonID grants access on possession (share links, unlisted objects), follow
  [capability-threat-model.md](../capability-threat-model.md) §2: replace the stored ID with
  `SHA-256(id)` under a unique index, key the row with a UUIDv7, and remove the ID from logs and
  associated data.
- Go consumers: `go get github.com/barum/ostrakon/<project>/go@<commit>` (a path-prefixed tag once one
  exists) now resolves under `go mod tidy` for every module. npm consumers: install the tarball
  (`npm pack` or a draft release asset), not a git URL.

## Test plan

- `cargo test --release` in `ostrakon-id/rust`: 18 unit + 2 vector tests pass; `cargo tree -e normal
  --depth 1` lists `base64` and `getrandom` only; `cargo test --lib --locked` in `ostrakon-id/rust/fuzz`
  passes; the conformance runner builds with `--locked`.
- `go test -race -count=1 ./...` in `ostrakon-id/go` and `go test -count=1 ./...` in `ostrakon-hash/go`,
  each with and without `GOWORK=off`: pass.
- `python3 -B tools/release/check_go_consumption.py`: passes on this branch; against an export of
  `origin/main` it reports the unresolvable `ostrakon-id/go@v0.0.0` in the module and in the hash-only
  consumer's `go mod tidy`.
- npm tarball path from a clean directory (`npm ci && npm pack`, `npm install <tgz>`, import):
  `ostrakon-id` checked by hand; all three are checked by `packaging:artifacts`.
- `python3 -B tools/scripts/check_id_ordering.py`: passes (1010 IDs, both negative controls detected);
  run five times to confirm the negative controls do not depend on the random tails.
- `tools/scripts/check-latex-refs.py ostrakon-id/latex`: 0 problems (the new `sec:storage` label
  resolves). PDF rebuild pending (no TeX toolchain on the build machine).
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.

## Rollback

Revert the PR. The Rust dependency removal, the Go test move and the new checks are independent of
any wire artefact; reverting restores the unused dependencies, the `v0.0.0` requirement (and with it
the consumer failure) and the old storage text.

## Security considerations

- **Storage rule.** Sorting by a Base64URL text column silently returns records out of time order;
  keyset pagination over it skips or repeats rows. Systems that use the order for retention, audit
  replay or "latest" queries could act on the wrong record. The rule and its gate check remove the
  recommendation that led there. A Crockford column under a case-insensitive collation or holding
  confusable spellings can also hold one ID under several spellings; the README already said to
  dedupe on the 41-byte value, and the whitepaper now says so for keys.
- **Capability use.** The positioning page called an OstrakonID "capability-grade", which invited
  storing, logging and indexing bearer secrets, while the umbrella documents called IDs public. The
  threat model separates the two roles; a credential is stored only as `SHA-256(id)` (a 256-bit
  uniform input needs no salt or slow hash), never logged, never used as associated data (OstrakonSeal
  AD travels in clear) and never sorted. Nothing in the format changes; the guidance does.
- **Supply chain.** The `ostrakon-id` crate's consumers no longer build a JSON parser and the
  `serde_derive`/`syn` proc-macro stack (security invariant 7: no parser dependencies without
  justification). `getrandom` stays at the caret requirement `0.4` (locked at 0.4.3) rather than the
  exact pin the audit compared it with in `ostrakon-seal`: an exact pin in a library crate forces every
  consumer onto that patch release and can make dependency resolution fail; the lockfile keeps builds
  reproducible.
- The Go consumption check runs with `GOSUMDB=off` only for its throwaway modules inside a temporary
  directory; it writes nothing into the repository or the user's module cache.

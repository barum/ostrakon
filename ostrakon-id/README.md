<img src="../assets/logo/ostrakon-id.svg" width="88" height="88" align="left" alt="OstrakonID logo">

# OstrakonID Reference Implementations

OstrakonID — 41-byte time-sortable ID with a 256-bit random tail. The 256 bits make IDs
unguessable and put collisions between independent generators out of reach at any
plausible rate (figures: [benchmarks/collision.py](benchmarks/collision.py)). OstrakonID is
not a post-quantum format — a random ID gives Grover/BHT nothing to search — and an ID
proves nothing about when or by whom a record was made (anyone can mint, copy or
back-date one); tamper evidence needs signatures and an append-only, witnessed log.

For the project overview, see the [root README](../README.md). For the full
specification, rationale, security analysis, and benchmark methodology, see
[latex/OstrakonID_Whitepaper.pdf](latex/OstrakonID_Whitepaper.pdf).

**Positioning** — when to choose OstrakonID over UUIDv7/ULID/KSUID, the honest 41-vs-16-byte
cost arithmetic, and when *not* to use it: [docs/positioning.md](docs/positioning.md)
(non-normative; HLC interop mappings in [docs/hlc-interop.md](docs/hlc-interop.md)).

## Wire format (41 bytes)

```
0       6      7       9                              41
+-------+------+-------+------------------------------+
|  TS   | VAR  |  CTR  |          Random              |
| 48 b  |  8 b | 16 b  |           256 b              |
+-------+------+-------+------------------------------+
```

- `VARIANT_STANDARD = 0x01` — wall-clock ms + ms-scoped counter
- `VARIANT_HLC      = 0x02` — Hybrid Logical Clock for distributed causality

## Encodings

- **Base64URL** (canonical wire form): 55 chars, no padding.
- **Crockford Base32** (human-typable): 66 chars, case-insensitive, folds
  `I`/`L` → `1` and `O` → `0`. Decode rejects non-canonical values: the 330-bit decoded
  string carries a 328-bit value, and the 2 stream-trailing pad bits (the low
  2 bits of the final character) must be zero. Crockford decode is **not a bijection**:
  case and the `I`/`L`/`O` aliases give one ID many accepted spellings. Compare, dedupe,
  index or sign the 41-byte value or the re-encoded canonical string, never raw input text.
- **Storage** (whitepaper § "Storage and ordered keys", TID-00037): a sorted or indexed column holds
  the 41-byte binary value (PostgreSQL `bytea` with `CHECK (octet_length(id) = 41)`, MySQL
  `BINARY(41)`, SQLite `BLOB`). Crockford text sorts correctly only as canonical upper case under a
  byte-order collation; Base64URL text never does. An ID used as a credential is stored only as
  `SHA-256(id)`: [docs/capability-threat-model.md](docs/capability-threat-model.md).

## Tree

```
python/      Reference impl (ostrakon_id.py) + optimized impl (ostrakon_id_fast.py) + CLI, pytest suite
examples/    Runnable use-as-a-library examples (Python + Go + interop pipe)
c/           Canonical C ABI (ostrakon_id.h is the source of truth for offsets)
cpp/         Header-only C++ port (ostrakon_id.hpp)
go/          Idiomatic Go, `go test ./...`
rust/        Rust port (uses `std`), `cargo test --release`
typescript/  Node 22+ / browser, tsc + node test runner
java/        Plain make-driven build
cpython/     CPython C extension wrapping the C reference; its surface follows the C ABI (TID-00020)
benchmarks/  Bench captures, one file per language, with host, toolchain and CPU time (benchmarks/methodology.md)
docs/        Non-normative notes (positioning, HLC interop) and release notes
latex/       LaTeX source for the typeset whitepaper PDF
```

## Authority order

When implementations disagree, resolve in this order:

1. [`latex/OstrakonID_Whitepaper.pdf`](latex/OstrakonID_Whitepaper.pdf) and [`latex/`](latex/) source — normative spec.
2. [`python/ostrakon_id.py`](python/ostrakon_id.py) — readable reference. Defines API shape and semantics.
3. [`c/ostrakon_id.h`](c/ostrakon_id.h) — canonical C ABI. Source of truth for field offsets and error codes.
4. Other languages follow Python + C.

Never resolve a cross-language disagreement by changing the spec to match the outlier.

## Use as a library

Runnable examples live under [examples/](examples/) and are exercised by
`bash tools/scripts/run-examples.sh` (from the repo root) so they cannot rot:

- [examples/python/example.py](examples/python/example.py) — generate, encode, decode, sort.
- [examples/go/example.go](examples/go/example.go) — the same flow in Go.
- [examples/python/interop_encode.py](examples/python/interop_encode.py) →
  [examples/go/interop/main.go](examples/go/interop/main.go) — encode in Python, decode
  byte-identically in Go.

```python
import ostrakon_id

raw = ostrakon_id.new()                  # 41-byte Standard (variant 0x01) ID
text = ostrakon_id.encode_b64(raw)       # 55 chars (or encode_b32 → 66 chars)
assert ostrakon_id.decode_b64(text) == raw
hlc = ostrakon_id.new_hlc()              # HLC variant (0x02) for distributed causality
```

## CLI

Installed command (the package also installs library modules `ostrakon_id`,
`ostrakon_id_fast`, and `ostrakon_id_cli`):

```bash
pip install -e ostrakon-id/python    # from the repo root
ostrakon-id new                      # Standard ID, canonical Base64URL (55 chars)
ostrakon-id new-hlc                  # HLC ID
ostrakon-id decode STRING            # Base64URL (55) or Crockford (66), auto-detected
ostrakon-id encode --b32 HEX         # 82 hex chars → chosen text encoding (--b32 | --b64)
```

From a checkout without installing:

```bash
python3 ostrakon-id/python/cli.py new
```

## Quick start per language

**Support tiers.** Python, Go, Rust and C are Tier 1 (they receive new behaviour); C++, TypeScript,
Java and the CPython extension are conformance-only (they must keep passing the frozen vectors and gain
nothing new). The C++ port is an independent header-only implementation, not a binding of the C library.
Platforms, minimum toolchains and review status: [support table](../SECURITY.md#support-table).

### Python
```bash
cd python && python3 -m pytest test_ostrakon_id.py -v
cd python && python bench.py
```

### Go
```bash
cd go && go test ./...
cd go && go run ./cmd/bench   # published figures; `go test -bench=. -benchmem` also reports allocations
```

From another module: `go get github.com/barum/ostrakon/ostrakon-id/go@<commit>` (a `ostrakon-id/go/vX.Y.Z`
tag once one exists), or a `replace` directive pointing at a checkout. The module has no requirement
on any sibling Ostrakon module, so its tests and a consumer's `go mod tidy` resolve without `go.work`
(TID-00037); `packaging:go-consumption` checks it from a clean directory
([distribution posture](../docs/decisions/2026-06-10-distribution-posture.md#how-to-consume-today-each-path-checked-from-a-clean-directory)).

### Rust
```bash
cd rust && cargo test --release
cd rust && cargo run --release --bin bench   # bench is a [[bin]] target; `cargo bench` runs nothing
```

### TypeScript
```bash
cd typescript && npm install && npm test
cd typescript && npm run bench
```

### C
```bash
cd c && make test
cd c && make bench
```

### C++
```bash
cd cpp && make test
cd cpp && make bench
```

### Java
```bash
cd java && make test
cd java && make bench
```

### CPython extension
```bash
cd cpython && python3 setup.py build_ext --inplace && python test_ostrakon_id_ext.py
cd cpython && python bench_ostrakon_id_ext.py
```

### Benchmark captures
Every published figure comes from a capture file in [benchmarks/](benchmarks/), written by
[tools/bench/capture.sh](../tools/bench/capture.sh) (host, toolchain, load and CPU time around the
harness output). One protocol for every language: [benchmarks/methodology.md](benchmarks/methodology.md).
```bash
bash benchmarks/capture-all.sh            # every language
bash benchmarks/capture-all.sh c go rust  # a subset
```

### Whitepaper (LaTeX)
```bash
cd latex && make
```

## CSPRNG call sites

Every implementation draws the 32-byte random tail from the OS CSPRNG —
no userspace PRNG fallback is permitted (see normative §3 in the whitepaper).

| Language    | Call                                                    |
|-------------|---------------------------------------------------------|
| Python      | [`os.urandom`](python/ostrakon_id.py)                          |
| C           | `getrandom(2)` on Linux, `getentropy(3)` on Apple/BSD, `/dev/urandom` on other POSIX systems (chosen at compile time; no runtime fallback, no Windows path) |
| C++         | `getrandom(2)` on Linux and FreeBSD, `getentropy(3)` on Apple and OpenBSD; any other platform (Windows included) stops with `#error` — unsupported, see [SECURITY.md](../SECURITY.md#support-table) |
| Go          | [`crypto/rand.Read`](go/ostrakon_id.go)                        |
| Rust        | [`getrandom::fill`](rust/src/lib.rs)                    |
| TypeScript  | `node:crypto.randomFillSync` / `crypto.getRandomValues` |
| Java        | `SecureRandom` `NativePRNGNonBlocking` from the JDK `SUN` provider (`Windows-PRNG` from `SunMSCAPI` on Windows), each pinned by provider object and checked to be the JDK class (TID-00038) |
| CPython ext | Same as C (compiles the C reference)                    |

## Invariants that hold across every implementation

- **41-byte** layout, big-endian, with the field offsets fixed by [`c/ostrakon_id.h`](c/ostrakon_id.h).
- **Variant bytes**: `0x01` (Standard) and `0x02` (HLC). Any other byte → decode error.
- **Encoding lengths**: Base64URL exactly 55 chars (no padding); Crockford Base32
  exactly 66 chars (case-insensitive, confusable-folded; the 2 stream-trailing pad
  bits — the low 2 bits of the final character — must be zero on decode).
- **Locking**: `StandardGenerator` is **not** internally locked (per-thread or
  caller-wrapped). The `HLCGenerator` read-modify-write of `(l, c)` is atomic:
  a lock in Python, Go, C, C++ and Java, `&mut self` in Rust, and no lock in
  TypeScript (no shared-memory threads). Per port, see
  [Locking per port](#locking-per-port) below.
- **HLC drift bound**: `HLC_MAX_DRIFT_MS` = 60 000 ms, exported by every port.
  Peer HLC more than 60 s ahead of local physical time is a hard error, not a
  silent clamp.
- **HLC observations** must carry variant `0x02`; any other variant byte
  (Standard `0x01` included) is rejected as an unknown variant with the HLC
  state unchanged (TID-00032). APIs that take a bare `(l, c)` pair (C++,
  Java's raw overload) have no variant byte to check.

### Locking per port

As of TID-00032. "Module default" is the generator behind the module-level
`new()` / `new_hlc()` convenience functions.

| Port | `StandardGenerator` | Standard module default | `HLCGenerator` | HLC module default |
|------|---------------------|-------------------------|----------------|--------------------|
| Python (`ostrakon_id`, `_fast`) | unlocked | process-wide, `threading.Lock` | `threading.Lock` | process-wide |
| Go | unlocked | process-wide, `sync.Mutex` | `sync.Mutex` | process-wide |
| Rust | `&mut self` (compiler-enforced) | **thread-local** | `&mut self` (compiler-enforced) | process-wide `Mutex` (was thread-local before TID-00032) |
| C | caller-synchronized (one per thread) | — | library mutex chosen by the generator's address (caller-synchronized before TID-00032; build with `-pthread`) | — |
| C++ | unlocked | — | `std::mutex` (incl. `set_max_drift_ms`, TID-00032) | — |
| Java | unsynchronized; `SynchronizedStandardGenerator` wrapper | — | `synchronized` | — |
| TypeScript | unlocked (no shared-memory threads) | one per isolate / worker | unlocked (no shared-memory threads) | one per isolate / worker |
| CPython ext | — | process-wide, module mutex | — | process-wide, C library lock |

The C lock covers the library's own accesses: initialise a shared C HLC
generator and set `max_drift_ms` before sharing it, and do not touch `l` / `c`
directly while other threads generate.

### HLC boundary behaviour (decision D6)

The drift check runs on the observation before the counter-overflow carry, so
observing `(pt + 60 000, 0xFFFF)` is accepted and lands on `(pt + 60 001, 0)`
(pinned by `conformance/vectors/hlc_merge.json`). A peer whose clock equals
this node's rejects that ID as 60 001 ms ahead, and peers whose clocks lag
reject anything more than 60 s ahead of their own clock; the generator never
bounds its own `l` against its clock, so after a near-boundary observation it
stamps ahead of the clock until physical time catches up. The acceptance set is
frozen. Nodes that re-emit observed HLC values to further peers should tighten
their own bound with the per-generator override (C `max_drift_ms`, C++
`set_max_drift_ms`, Java's `HLCGenerator(maxDriftMs)`), e.g. to 30 000 ms.

Changing any of those is a spec change: update [`latex/`](latex/) and
[`docs/`](docs/), then port to every Tier 1 port in lockstep. See the repo-level
[CLAUDE.md](../CLAUDE.md) and [AGENTS.md](../AGENTS.md) for the full workflow.

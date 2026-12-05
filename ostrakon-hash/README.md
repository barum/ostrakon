<img src="../assets/logo/ostrakon-hash.svg" width="88" height="88" align="left" alt="OstrakonHash logo">

# OstrakonHash Reference Implementations

OstrakonHash — 73-byte content identifier with a 512-bit
SHAKE-256 tail and provenance metadata (timestamp + counter). NOT a hash function,
NOT a MAC, NOT a signature — a content identifier with hash-derived collision
resistance.

For the project overview, see the [root README](../README.md). For the full
specification, rationale, and security analysis, see
[latex/OstrakonHash_Whitepaper.pdf](latex/OstrakonHash_Whitepaper.pdf).

## Wire format (73 bytes)

```
0       6      7       9                                        73
+-------+------+-------+----------------------------------------+
|  TS   | VAR  |  CTR  |        SHAKE256(content, 64 B)         |
| 48 b  |  8 b | 16 b  |                512 b                   |
+-------+------+-------+----------------------------------------+
```

- `VARIANT_HASH = 0x03` — the only OstrakonHash variant. Decoders MUST reject every
  other byte (the namespace is shared monorepo-wide; allocations are listed in
  [../REGISTRY.md](../REGISTRY.md)).
- The (TS, CTR) header is **provenance metadata only**: two hashes of the same
  content produced at different times share the 64-byte tail and differ only in
  the header. Verification touches the tail exclusively.

## Identity and deduplication

- **The 64-byte tail is the content identity and the only deduplication key.**
  Two OstrakonHash values MUST NOT be compared as whole 73-byte values to decide
  whether they name the same content: the same content hashed at two different
  times gives two different 73-byte values. Use `same_content(a, b)` (Python),
  `SameContent(a, b)` (Go) or `same_content(a, b)` / `OstrakonHash::same_content`
  (Rust), or compare bytes `9..73` yourself. Whole-value equality (`==` on the
  Rust type, `bytes ==` in Python) is *wire* equality, not content equality.
- **The 9-byte header is an unauthenticated creation receipt.** Nothing binds the
  timestamp or counter to the tail; anyone can rewrite them, and they record when
  *some* generator ran, not when the content was created or by whom. Bind them with
  a signature or a witnessed log if they matter.
- **Multihash form.** The tail is exactly a SHAKE-256 multihash digest:
  `0x19 0x40 ‖ tail` (multicodec `shake-256` = `0x19`, varint length 64 = `0x40`),
  66 bytes. Use it to interoperate with IPFS/CID tooling; the header has no
  multihash equivalent and is dropped.

## Input size limits (one-shot APIs)

Every port hashes a complete in-memory buffer; there is no streaming API yet.

| Port        | Largest content per call                                         |
|-------------|------------------------------------------------------------------|
| Python      | available memory (`bytes`/`bytearray`/`memoryview`)              |
| C, C++      | `SIZE_MAX` bytes (`size_t` length; address space in practice)    |
| Go          | `math.MaxInt` bytes (`[]byte`)                                   |
| Rust        | `isize::MAX` bytes (`&[u8]`)                                     |
| TypeScript  | 2³¹ − 1 bytes: Node's `Hash.update` throws `ERR_OUT_OF_RANGE` ("data is too long") above that (measured on Node 26), even though a `Uint8Array` can be larger |
| Java        | the JVM's maximum `byte[]` length, just under 2³¹ (`Integer.MAX_VALUE − 2` on HotSpot) |

Content of 2 GiB or more therefore cannot be hashed by the TypeScript or Java ports
today; use Python, C, C++, Go or Rust.

## Encodings

- **Base64URL** (canonical wire form): 98 chars, no padding. The final character
  carries 2 bits of value plus 4 stream-trailing zero pad bits (the low 4 bits of
  the final character); decode rejects non-zero pad bits as non-canonical.
- **Crockford Base32** (human-typable): 117 chars, ASCII only (non-ASCII input
  such as U+0131 or U+00DF is rejected, never case-folded), case-insensitive, folds
  `I`/`L` → `1` and `O` → `0`. 117 × 5 = 585 bits for a 584-bit value, so the
  1 stream-trailing pad bit (the low bit of the final character) must be zero.

## Tree

```
python/      Reference impl (ostrakon_hash.py) + CLI (cli.py / ostrakon_hash_cli.py), pytest suite
c/           Canonical C ABI (ostrakon_hash.h pins offsets); Keccak from ../common/c/
cpp/         Header-only C++ port (ostrakon_hash.hpp); Keccak from ../common/
go/          Idiomatic Go, `go test ./...`
rust/        Rust port, `cargo test --release`
typescript/  Node 22+ (node:crypto SHAKE-256), tsc + node test runner
java/        Plain make-driven build; Keccak from ../common/java/
cpython/     README only: the CPython bindings ship inside ostrakon-id/cpython (ostrakon_id_ext)
examples/    Runnable use-as-a-library examples (Python + Go + interop pipe)
conformance/ Cross-language KAT vectors + generator script (see conformance/README.md)
benchmarks/  Python bench harness (bench.py) + capture with host, toolchain and CPU time; no other language has a bench
latex/       LaTeX source for the typeset whitepaper PDF
```

## Authority order

When implementations disagree, resolve in this order:

1. [`latex/`](latex/) source and the built `OstrakonHash_Whitepaper.pdf` — normative spec.
2. [`python/ostrakon_hash.py`](python/ostrakon_hash.py) — readable reference. Defines API shape and semantics.
3. [`c/ostrakon_hash.h`](c/ostrakon_hash.h) — canonical C ABI. Source of truth for field offsets and error codes.
4. Other languages follow Python + C.

Never resolve a cross-language disagreement by changing the spec to match the outlier.

## Use as a library

Runnable examples live under [examples/](examples/) and are exercised by
`bash tools/scripts/run-examples.sh` (from the repo root) so they cannot rot:

- [examples/python/example.py](examples/python/example.py) — hash, verify, encode, decode.
- [examples/go/example.go](examples/go/example.go) — the same flow in Go.
- [examples/python/interop_encode.py](examples/python/interop_encode.py) →
  [examples/go/interop/main.go](examples/go/interop/main.go) — hash in Python at a fixed
  (ts, counter), verify and recompute byte-identically in Go.

```python
import ostrakon_hash

h = ostrakon_hash.Generator().new(b"content")   # 73-byte OstrakonHash (variant 0x03)
assert ostrakon_hash.verify(h, b"content")      # constant-time tail check
text = ostrakon_hash.encode_b64(h)              # 98 chars (or encode_b32 → 117 chars)
assert ostrakon_hash.decode_b64(text) == h

later = ostrakon_hash.hash_at(b"content", 1_800_000_000_000)
assert later != h                                # different receipts...
assert ostrakon_hash.same_content(h, later)      # ...same content
```

## CLI

Installed command (the package also installs library modules `ostrakon_hash` +
`ostrakon_hash_cli`):

```bash
pip install -e ostrakon-hash/python   # from the repo root
ostrakon-hash hash FILE               # or: ... hash --stdin
ostrakon-hash verify HASH FILE        # exit 0 + "OK" on match; or: ... verify HASH --stdin
ostrakon-hash decode STRING           # Base64URL (98) or Crockford (117), auto-detected
```

From a checkout without installing:

```bash
python3 ostrakon-hash/python/cli.py hash --stdin < file
```

## Quick start per language

**Support tiers.** Python, Go, Rust and C are Tier 1 (they receive new behaviour); C++, TypeScript
and Java are conformance-only (they must keep passing the frozen vectors and gain nothing new). The C++
port is an independent implementation of the format that shares only the `common/c` Keccak. There is no
standalone CPython extension: the OstrakonID extension `ostrakon_id_ext` carries `ostrakon_hash_*` bindings
(built from [c/](c/) and `common/c/keccak.c`), and the conformance harness runs every OstrakonHash vector
through them. Platforms, minimum toolchains and review status:
[support table](../SECURITY.md#support-table).

### Python
```bash
cd python && python3 -m pytest test_ostrakon_hash.py -v
```

### Go
```bash
cd go && go test ./...
```

From another module: `go get github.com/barum/ostrakon/ostrakon-hash/go@<commit>` (a `ostrakon-hash/go/vX.Y.Z`
tag once one exists), or a `replace` directive pointing at a checkout. The module has no requirement
on any sibling Ostrakon module, so its tests and a consumer's `go mod tidy` resolve without `go.work`
(TID-00037); `packaging:go-consumption` checks it from a clean directory
([distribution posture](../docs/decisions/2026-06-10-distribution-posture.md#how-to-consume-today-each-path-checked-from-a-clean-directory)).

### Rust
```bash
cd rust && cargo test --release
```

### TypeScript
```bash
cd typescript && npm install && npm test
```

### C
```bash
cd c && make test
```

### C++
```bash
cd cpp && make test
```

### Java
```bash
cd java && make test
```

### Whitepaper (LaTeX)
```bash
cd latex && make
```

## SHAKE-256 sources

No third-party crypto beyond the pinned table below (versions as in each
port's manifest); C, C++, and Java use the vendored Keccak under
[../common/](../common/) — never a second copy inside this project.

| Language    | SHAKE-256 source                                        |
|-------------|---------------------------------------------------------|
| Python      | stdlib [`hashlib.shake_256`](python/ostrakon_hash.py)    |
| C           | vendored [`../common/c/keccak.h`](../common/c/keccak.h) |
| CPython ext | same C Keccak, compiled into `ostrakon_id_ext`          |
| C++         | vendored [`../common/c/keccak.c`](../common/c/keccak.c) (compiled in) |
| Go          | [`golang.org/x/crypto/sha3`](go/ostrakon_hash.go) — a module outside the standard library (`go.mod` pins it), not stdlib |
| Rust        | RustCrypto [`sha3` crate 0.11](rust/src/lib.rs) (third-party; Base64 from the `base64` crate 0.23) |
| TypeScript  | `node:crypto` `createHash("shake256")` (Node 22+, OpenSSL-backed) |
| Java        | vendored [`../common/java/com/ostrakon/common/Keccak.java`](../common/java/com/ostrakon/common/Keccak.java) |

## Invariants that hold across every implementation

- **73-byte** layout, big-endian, field offsets fixed by [`c/ostrakon_hash.h`](c/ostrakon_hash.h).
- **Variant byte**: `0x03` only. Any other byte → decode error.
- **Encoding lengths**: Base64URL exactly 98 chars (no padding, low 4 pad bits of
  the final character zero); Crockford Base32 exactly 117 chars (ASCII only, case-insensitive,
  confusable-folded, low pad bit of the final character zero).
- **Tail purity**: the 64-byte tail is a pure function of content —
  `SHAKE-256(content, 64)` — and verification never consults the header.
- **Keccak sourcing**: C/C++/Java from [`../common/`](../common/); Python/Go/Rust/TS
  per the table above. No re-vendoring.

Changing any of those is a spec change: update [`latex/`](latex/) and rebuild the
whitepaper, then port to every Tier 1 port in lockstep. See the repo-level
[CLAUDE.md](../CLAUDE.md) and the project [CLAUDE.md](CLAUDE.md) for the full workflow.

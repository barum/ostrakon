<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/ostrakon-wordmark-dark.svg">
    <img src="assets/logo/ostrakon-wordmark.svg" width="440" alt="ostrakon">
  </picture>
</p>

# ostrakon — Post-Quantum Identifier, Hash & Encryption Toolkit

[![conformance](https://github.com/barum/ostrakon/actions/workflows/conformance.yml/badge.svg?branch=main)](https://github.com/barum/ostrakon/actions/workflows/conformance.yml)

The conformance badge tracks the cross-language gate, which runs on every push and pull request
to `main`. The per-language suites (python, c, cpp, go, rust, typescript, java, cpython-extension,
ostrakon-seal, latex) are manual-dispatch workflows — see the
[Actions tab](https://github.com/barum/ostrakon/actions) for their latest runs.

`ostrakon` is a specification-first, polyglot monorepo of post-quantum-era data formats.
Each project under this root is an independent spec with normative wire format, polyglot
reference implementations, and (where applicable) its own whitepaper.

> **Renamed from "tessera" on 2026-12-04** (owner decision D2) — see the
> [rename record](docs/decisions/2026-12-04-rename-to-ostrakon.md). The old name collided with
> [transparency-dev/tessera](https://github.com/transparency-dev/tessera) (the Go library for C2SP
> tile-based transparency logs), to which this project was never related; the earlier
> [name-clearance record](docs/decisions/2026-06-10-name-clearance.md) documents that collision. A
> trademark search for "Ostrakon" is still outstanding.

## Why ostrakon — coordination-free data identity at hyperscale

Two forces are reshaping how large systems handle data, and they pull in the same direction.

**1. Scale-out with no coordinator.** Distributed systems — and machine-learning training
clusters in particular, now pushing past **1M+ accelerators** — mint identifiers on every node
with no central allocator in the hot path. Every shard, sample, checkpoint, row, event, and
lineage record needs a unique, ideally sortable handle generated *locally*. A worker-ID scheme
(Snowflake's 10-bit worker field caps at **1,024** workers) cannot even enumerate such a fleet;
the alternative is a random-field ID whose field is wide enough that independent generators
*never* collide. Using the birthday bound, P(collision) ≈ n² / 2^(b+1), a fleet that mints on the
order of 10¹⁸ IDs over its lifetime sees:

| Format | Random bits | P(≥1 collision) @ ~10¹⁸ IDs |
|---|---|---|
| ULID | 80 | ≈ 1 (effectively certain) |
| UUIDv4 | 122 | ~9% |
| **OstrakonID** | **256** | **~10⁻⁴¹ (never)** |

OstrakonID keeps a 48-bit millisecond prefix so IDs stay **time-sortable** (index locality on
append-heavy checkpoint/sample stores — the thing UUIDv4 destroys) and spends a full 256 bits on
the random tail, putting collisions permanently out of reach no matter how large the fleet grows.
UUIDv7 and ULID already brought sortability to random IDs; ostrakon's difference is the PQ-era
field width *plus* a Hybrid-Logical-Clock variant for causal ordering across the fleet.

**2. Data outlives the cryptography.** Datasets, checkpoints, ledgers, and provenance are retained
for years — across the arrival of cryptographically-relevant quantum computers. ostrakon sizes
every field for that horizon: OstrakonID's 256-bit tail retains ~128-bit second-preimage strength
against Grover search (an attacker can't feasibly target or forge a specific record's ID),
OstrakonHash carries a 512-bit SHAKE-256 content tail — the dedup key — whose width is classical
safety margin rather than a post-quantum property, and OstrakonSeal encrypts artifacts under ML-KEM-1024 with a key-committing AEAD — so
*harvest-now, decrypt-later* fails against what is sealed today **as long as ML-KEM-1024 (Module-LWE)
stays unbroken and the recipient's static private key is never exposed**. OstrakonSeal has no forward
secrecy (one compromised recipient key opens everything ever sealed to it) and no sender
authentication (anyone holding the public key can seal); see
[ostrakon-seal/docs/forward-secrecy.md](ostrakon-seal/docs/forward-secrecy.md). The three share one variant-byte
namespace, so an artifact can be **identified** (OstrakonID), **content-addressed** (OstrakonHash),
and **sealed** (OstrakonSeal) with primitives that interlock — e.g. binding an OstrakonID as an
envelope's associated data pins ciphertext to the record it belongs to.

## Projects

- **Start here — the unifying narrative:** [Ostrakon_Whitepaper.pdf](Ostrakon_Whitepaper.pdf)
  (sources: [latex/](latex/)). The repo-root front door: why three formats (identity, integrity,
  confidentiality) instead of one, how they compose end-to-end for a single record, and the shared
  variant-byte namespace, polyglot discipline, and conformance harness that keep them one system.
  **Non-normative** relative to the three project whitepapers below; when they disagree, the
  project whitepaper wins.

### [ostrakon-id/](ostrakon-id/) — Time-Sortable Identifier

A 41-byte, time-sortable identifier with a 256-bit random tail: unguessable, with a collision
margin that holds at any plausible generation rate, and a practical drop-in for
ULID/UUIDv7-shaped workloads. It makes no post-quantum claim (a random ID gives quantum search
nothing to attack) and does not make records unforgeable. Two variants share the wire format: Standard (wall-clock +
monotonic counter) and HLC (Hybrid Logical Clock for distributed causality).

- Whitepaper: [ostrakon-id/latex/OstrakonID_Whitepaper.pdf](ostrakon-id/latex/OstrakonID_Whitepaper.pdf)
- Whitepaper sources: [ostrakon-id/latex/](ostrakon-id/latex/) (LaTeX) and [ostrakon-id/docs/](ostrakon-id/docs/) (DOCX pipeline)
- Project README: [ostrakon-id/README.md](ostrakon-id/README.md)
- Project CLAUDE.md (invariants + per-language guide): [ostrakon-id/CLAUDE.md](ostrakon-id/CLAUDE.md)
- CLI (Python): `ostrakon-id` after `pip install -e ostrakon-id/python`, or
  `python3 ostrakon-id/python/cli.py` from a checkout (new / new-hlc / decode / encode)

### [ostrakon-hash/](ostrakon-hash/) — SHAKE-256 Content Identifier

A 73-byte SHAKE-256-based content identifier with a 512-bit hash tail and provenance
metadata (timestamp + counter). NOT a hash function, NOT a MAC, NOT a signature — a
content identifier with hash-derived collision resistance. The 64-byte tail is the content
identity and the only deduplication key (`same_content(a, b)` in Python, Go and Rust); the
9-byte header is an unauthenticated creation receipt. The 512-bit width is classical margin;
OstrakonHash makes no post-quantum claim.

- Project README: [ostrakon-hash/README.md](ostrakon-hash/README.md)
- Project CLAUDE.md: [ostrakon-hash/CLAUDE.md](ostrakon-hash/CLAUDE.md)
- Whitepaper: [ostrakon-hash/latex/OstrakonHash_Whitepaper.pdf](ostrakon-hash/latex/OstrakonHash_Whitepaper.pdf) (built from [ostrakon-hash/latex/](ostrakon-hash/latex/); version 1.0, 2026-05-21)
- CLI (Python): `ostrakon-hash` after `pip install -e ostrakon-hash/python`, or
  `python3 ostrakon-hash/python/cli.py` from a checkout (hash / verify / decode)

### [ostrakon-mark/](ostrakon-mark/) — Keyed Compact Forensic Mark

> **Experimental (v0, pre-1.0).** The accusation probability in its spec (§5.2) is invalid; a
> decoded mark **MUST NOT** be used as the basis of an accusation. The wire may still change, the
> packages are unpublishable, and the project is not yet in the conformance harness or CI. It is
> being redesigned under remediation Phase 4
> ([admission record](docs/decisions/2026-12-04-tesseramark-admission.md)).

A short (24–64 bit) **keyed code** for low-bandwidth forensic channels (A/B segment watermarks,
audio, image, text marks). It is a keyed permutation (12-round KMAC256 Feistel by default, FF1
per SP 800-38G as an optional FIPS mode) of a per-asset allocation index, so codes are unique per
asset by construction, non-sequential, authenticated by a keyed check tag, and invert to the index
without a search. Profiles TM24/TM32 (default)/TM40/TM48/TM64. Owns variant byte `0x05`, which
appears only in the 16-byte storage record, never in the embedded word.

- Spec: [ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md) · Rationale: [ostrakon-mark/RATIONALE.md](ostrakon-mark/RATIONALE.md)
- Implementations: Rust (`ostrakon-mark/rust`), TypeScript (`ostrakon-mark/typescript`), Python reference (`ostrakon-mark/python`)
- Vectors: [ostrakon-mark/conformance/vectors/](ostrakon-mark/conformance/vectors/) (pre-1.0, not yet frozen)
- Project CLAUDE.md: [ostrakon-mark/CLAUDE.md](ostrakon-mark/CLAUDE.md)
- Release notes index: [ostrakon-mark/docs/release-notes/CHANGELOG.md](ostrakon-mark/docs/release-notes/CHANGELOG.md)

### [ostrakon-seal/](ostrakon-seal/) — Post-Quantum Encryption Envelope

A 16-byte-header variable-body envelope that wraps a plaintext such that **only the
recipient's ML-KEM-1024 private key can open it**. v1 mandatory suite is ML-KEM-1024 +
AES-256-GCM + 32-byte UtC commitment tag + HKDF-SHA3-256 (no classical fallback in the
core promise). v1.2 added an optional **hybrid suite `0x06`** (X25519 + ML-KEM-1024 +
AES-256-GCM + UtC) for callers who want a defense-in-depth layer; non-hybrid suites
`0x01`/`0x02` remain the spec promise. Owns variant byte `0x04`.

- Project README: [ostrakon-seal/README.md](ostrakon-seal/README.md)
- Project CLAUDE.md: [ostrakon-seal/CLAUDE.md](ostrakon-seal/CLAUDE.md)
- Whitepaper sources: [ostrakon-seal/latex/](ostrakon-seal/latex/)
- Side-channel disclaimer: [ostrakon-seal/docs/side-channel-disclaimer.md](ostrakon-seal/docs/side-channel-disclaimer.md)
- Security audit notes: [ostrakon-seal/docs/security-audit-v1.2.md](ostrakon-seal/docs/security-audit-v1.2.md)
- Release notes index: [ostrakon-seal/docs/release-notes/CHANGELOG.md](ostrakon-seal/docs/release-notes/CHANGELOG.md)
- CLI (Python): `ostrakon-seal` after `pip install -e ostrakon-seal/python`, or
  `python3 ostrakon-seal/python/cli.py` from a checkout (keygen / pubkey / encrypt / decrypt / info)

## Shared infrastructure

### [common/](common/) — Shared library code

Code lives here only when more than one project depends on it. Today: Keccak/SHAKE-256
primitives for C, C++, and Java.

- Discipline: [common/README.md](common/README.md)

### [tools/](tools/) — Cross-project test infrastructure

Conformance runners that exercise both projects from a single binary per language. Test
harnesses, not library code; not part of either project's normative surface.

- Layout: [tools/README.md](tools/README.md)
- Cross-language harness: `bash tools/conformance/run.sh`

## Supported languages

Each project ships reference implementations in 8 languages, all byte-identical for the
same wire format. Status as of 2026-06-15:

| Lang | OstrakonID | OstrakonHash | OstrakonSeal (suites `0x01`/`0x02`) | OstrakonSeal hybrid `0x06` |
|------|------|--------|--------------------------------|------------------------|
| Python      | [ostrakon-id/python/](ostrakon-id/python/)         | [ostrakon-hash/python/](ostrakon-hash/python/)         | [ostrakon-seal/python/](ostrakon-seal/python/)         | ✓ (PQCK-00021) |
| C           | [ostrakon-id/c/](ostrakon-id/c/)                   | [ostrakon-hash/c/](ostrakon-hash/c/)                   | [ostrakon-seal/c/](ostrakon-seal/c/) (OpenSSL 3.5+)    | ✓ (TSEAL-00030) |
| C++         | [ostrakon-id/cpp/](ostrakon-id/cpp/)               | [ostrakon-hash/cpp/](ostrakon-hash/cpp/)               | [ostrakon-seal/cpp/](ostrakon-seal/cpp/) (v1.1 wrapper)| ✓ lib (TSEAL-00031) |
| Go          | [ostrakon-id/go/](ostrakon-id/go/)                 | [ostrakon-hash/go/](ostrakon-hash/go/)                 | [ostrakon-seal/go/](ostrakon-seal/go/) (stdlib mlkem)  | ✓ (PQCK-00029) |
| Rust        | [ostrakon-id/rust/](ostrakon-id/rust/)             | [ostrakon-hash/rust/](ostrakon-hash/rust/)             | [ostrakon-seal/rust/](ostrakon-seal/rust/) (RustCrypto)| ✓ (PQCK-00028) |
| TypeScript  | [ostrakon-id/typescript/](ostrakon-id/typescript/) | [ostrakon-hash/typescript/](ostrakon-hash/typescript/) | [ostrakon-seal/typescript/](ostrakon-seal/typescript/) (@noble) | ✓ lib (TSEAL-00032) |
| Java        | [ostrakon-id/java/](ostrakon-id/java/)             | [ostrakon-hash/java/](ostrakon-hash/java/)             | [ostrakon-seal/java/](ostrakon-seal/java/) (SunJCE)    | — (TSEAL-00033) |
| CPython ext | [ostrakon-id/cpython/](ostrakon-id/cpython/) (bundles OstrakonHash) | [ostrakon-hash/cpython/](ostrakon-hash/cpython/) (planned) | [ostrakon-seal/cpython/](ostrakon-seal/cpython/) (v1.1, wraps the C reference) | ✓ lib (TSEAL-00034) |

Per-language conformance runners live under [tools/conformance/](tools/conformance/).
Hybrid suite `0x06` has two axes: **✓** marks the four languages whose ostrakon-seal conformance
runner consumes the `hybrid_*.json` vectors byte-identically (Python, C, Go, Rust); **✓ lib** marks
languages that implement suite `0x06` at the library level — verified by an in-suite KAT against the
same frozen vectors — but have no ostrakon-seal conformance runner yet (C++, TypeScript, CPython
ext). Only **Java** (TSEAL-00033, backlog) still rejects `0x06` as `UNKNOWN_SUITE`.

The Go workspace is at [go.work](go.work); the Rust workspace is at [Cargo.toml](Cargo.toml).

## Running the conformance gate

```bash
# Full cross-language harness, all projects, all vectors:
bash tools/conformance/run.sh

# Subset of languages:
bash tools/conformance/run.sh python rust go

# Skip a language (e.g., when its toolchain isn't installed locally):
OSTRAKON_CONFORMANCE_SKIP="cpython java" bash tools/conformance/run.sh

# OstrakonSeal v1.3 alpha (Python + C + Go + Rust only):
OSTRAKON_CONFORMANCE_SKIP="cpp typescript java cpython" bash tools/conformance/run.sh
```

The harness pins its own totals: [tools/conformance/expected.json](tools/conformance/expected.json)
holds the exact PASS and SKIP counts per language and vector file plus the allow-list of records that
may SKIP, and a run that deviates from it fails (TESS-00035). Read current totals from the harness
summary or that file; this README does not restate them. Hybrid suite `0x06` vectors are consumed by
the four languages with an ostrakon-seal runner — Python, C (TSEAL-00030), Go, and Rust; C++,
TypeScript, Java, and the CPython extension have no ostrakon-seal runner, so the harness skips them
(wired in `tools/conformance/run.sh:hybrid_supported()`) — though C++, TypeScript, and the CPython ext
now implement suite `0x06` at the library level (Java alone still rejects it).

## Library usage examples

Each project ships runnable use-as-a-library examples under `<project>/examples/`
(Python + Go today, including cross-language interop pipes — "seal in Python, open
in Go"). Execute all of them in one shot:

```bash
bash tools/scripts/run-examples.sh
```

## Per-project test commands

See each project's CLAUDE.md for the canonical command per language:

- [ostrakon-id/CLAUDE.md](ostrakon-id/CLAUDE.md)
- [ostrakon-hash/CLAUDE.md](ostrakon-hash/CLAUDE.md)
- [ostrakon-seal/CLAUDE.md](ostrakon-seal/CLAUDE.md)
- [ostrakon-mark/CLAUDE.md](ostrakon-mark/CLAUDE.md) (Rust, TypeScript, Python; not in the harness yet)

## Contributing

- Repo-wide conventions: [CLAUDE.md](CLAUDE.md)
- Hard invariants that must not silently break: [AGENTS.md](AGENTS.md)
- One project per PR. Cross-cutting (e.g., `common/` extraction) PRs explicitly noted in the title.
- Branch naming: `<type>/<short-description>` (e.g., `feat/ostrakon-hash-keccak-vendoring`).
- Commit messages: `<type>(<TICKET>) - <short description>` where TICKET names the project
  (`TID-NNNNN`, `THASH-NNNNN`, `TSEAL-NNNNN` for OstrakonSeal, `TMARK-NNNNN` for OstrakonMark, `TESS-NNNNN` for umbrella/repo changes).

## License

See [LICENSE](LICENSE).

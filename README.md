<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/ostrakon-wordmark-dark.svg">
    <img src="assets/logo/ostrakon-wordmark.svg" width="440" alt="ostrakon">
  </picture>
</p>

# ostrakon — sortable identifiers, a content-hash wrapper, a sealed-envelope format and a forensic mark, defined by test vectors

> **Experimental, not externally reviewed.** No format here has had an independent cryptographic
> or security review, none has a tagged release (packages are 0.9.x, OstrakonMark 0.1.0; see
> [docs/versioning.md](docs/versioning.md)), and wire formats may still change. Do not use
> them to protect anything that matters. For production work, use the established tools in
> [Use this instead](#use-this-instead). Claims withdrawn from earlier revisions are listed in
> [ERRATA.md](ERRATA.md).

[![conformance](https://github.com/barum/ostrakon/actions/workflows/conformance.yml/badge.svg?branch=main)](https://github.com/barum/ostrakon/actions/workflows/conformance.yml)

The conformance badge tracks the cross-language gate, which runs only when dispatched by hand (no GitHub Actions workflow runs automatically, TESS-00081). The per-language suites (python, c, cpp, go, rust, typescript, java, cpython-extension,
ostrakon-seal, latex) are manual-dispatch workflows — see the
[Actions tab](https://github.com/barum/ostrakon/actions) for their latest runs.

`ostrakon` is a specification-first, polyglot monorepo. Each project under this root is an
independent format with a normative wire layout, reference implementations in several languages,
and a set of known-answer test vectors that every implementation must reproduce byte for byte.
The vectors are the contract; the prose around them is secondary.

> **Renamed from "tessera" on 2026-12-04** (owner decision D2) — see the
> [rename record](docs/decisions/2026-12-04-rename-to-ostrakon.md). The old name collided with
> [transparency-dev/tessera](https://github.com/transparency-dev/tessera) (the Go library for C2SP
> tile-based transparency logs), to which this project was never related; the earlier
> [name-clearance record](docs/decisions/2026-06-10-name-clearance.md) documents that collision. A
> trademark search for "Ostrakon" is still outstanding.

## Use this instead

Each format here overlaps with an established, standardized, widely deployed tool. Unless you need
the specific property in the right-hand column — and accept that this code is unreviewed — use the
established tool.

| You need | Use this instead | Consider ostrakon only if you need |
|---|---|---|
| A sortable unique identifier | **UUIDv7** ([RFC 9562](https://www.rfc-editor.org/rfc/rfc9562)) | a 256-bit unguessable tail, a mandatory intra-millisecond counter, or a Hybrid-Logical-Clock variant, at 41 bytes per ID (OstrakonID) |
| A content address or digest | **SHA-256** or **BLAKE3**, wrapped in **[multihash](https://github.com/multiformats/multihash)** / a CID when the algorithm must be self-describing | a fixed 73-byte SHAKE-256 value carrying a producer timestamp and counter (OstrakonHash) |
| File or blob encryption | **[age](https://age-encryption.org)** v1.4.0 or later (post-quantum hybrid recipients by default) | key commitment on a single-recipient, fixed-layout envelope with a polyglot KAT contract, without sender authentication or forward secrecy (OstrakonSeal) |
| Encryption under CNSA 2.0 or an existing PKI | **CMS** with ML-KEM ([RFC 9936](https://www.rfc-editor.org/rfc/rfc9936)) from a FIPS 140-3 validated module | — (no OstrakonSeal v1 suite is CNSA 2.0-compliant) |
| Signatures or provenance statements | **SSHSIG**, **CMS** `SignedData` or **OpenPGP** | — (ostrakon defines no signature format) |
| Tamper-evident audit logs | a transparency log with independent witnesses (Rekor v2, Sigsum, SCITT, C2SP tlog-tiles) | — (an identifier proves nothing about when or by whom a record was made) |

OstrakonMark (a keyed forensic mark) has no direct standardized equivalent; it is being redesigned
(remediation plan Phase 4) and is the least mature format here.

Only OstrakonSeal makes a post-quantum claim, and that claim is conditional: *harvest-now,
decrypt-later* fails against an envelope **only as long as ML-KEM-1024 (Module-LWE) stays unbroken and
the recipient's static private key is never exposed**. OstrakonSeal has no forward secrecy (one
compromised recipient key opens everything ever sealed to it) and no sender authentication (anyone
holding the public key can seal); see
[ostrakon-seal/docs/forward-secrecy.md](ostrakon-seal/docs/forward-secrecy.md). OstrakonID's random
tail and OstrakonHash's digest are classical constructions; quantum computers neither weaken the
former nor turn the latter's extra width into a post-quantum property.

## Projects

The normative documents are the per-project whitepapers below. There is no umbrella paper: the
former repo-root `Ostrakon_Whitepaper.pdf` and its `latex/` sources were retired in TESS-00045
(see [ERRATA.md](ERRATA.md)). How the formats compose is described, non-normatively and without
test coverage, in [docs/composition-patterns.md](docs/composition-patterns.md).

### [ostrakon-id/](ostrakon-id/) — Time-Sortable Identifier

A 41-byte, time-sortable identifier with a 256-bit random tail: unguessable, with a collision
margin that holds at any plausible generation rate. It makes no post-quantum claim (a random ID
gives quantum search nothing to attack) and does not make records unforgeable. Two variants share
the wire format: Standard (wall-clock + monotonic counter) and HLC (Hybrid Logical Clock for
distributed causality).

- Whitepaper: [ostrakon-id/latex/OstrakonID_Whitepaper.pdf](ostrakon-id/latex/OstrakonID_Whitepaper.pdf) (sources: [ostrakon-id/latex/](ostrakon-id/latex/))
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

> **Experimental, pre-1.0.** A decoded or scored mark **MUST NOT** be used as the basis of an
> accusation. The Python reference, the Rust and Go ports and the TypeScript port implement the spec v0.2
> draft (no port implements v0, whose accusation probability, §5.2, is invalid); v0.2 is not yet
> externally reviewed. The wire may still change,
> the packages are unpublishable. Its vectors run through the conformance harness for Python, Rust,
> Go and TypeScript (TMARK-00015, TMARK-00017), and its unit suites run in CI. It is being redesigned under remediation Phase 4
> ([admission record](docs/decisions/2026-12-04-tesseramark-admission.md)).

A short **keyed code** for low-bandwidth forensic channels (A/B segment watermarks, audio, image,
text marks). It is a keyed permutation (12-round KMAC256 Feistel, or FF1-AES-256 per SP 800-38G
as PRP mode `0x02`; no FIPS claim) of a per-asset allocation index, so codes are unique per asset
by construction and non-sequential. Spec v0.2 (profile MS40, 40-bit codes) embeds a per-session
KMAC256 pattern and attributes a capture only by scoring candidate codes against a stated
false-match bound; v0 (profiles TM24–TM64) embedded a code word with a keyed check tag. Owns
variant byte `0x05`, which appears only in the 16-byte storage record, never in the embedded
channel.

- Spec: [ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md) · Rationale: [ostrakon-mark/RATIONALE.md](ostrakon-mark/RATIONALE.md)
- Whitepaper sources: [ostrakon-mark/latex/](ostrakon-mark/latex/) (TMARK-00013, spec v0.2)
- Implementations: Python reference (`ostrakon-mark/python`), Rust (`ostrakon-mark/rust`), Go (`ostrakon-mark/go`), TypeScript (`ostrakon-mark/typescript`), all on spec v0.2
- Vectors: [ostrakon-mark/conformance/vectors/](ostrakon-mark/conformance/vectors/) (pre-1.0; set completed by TMARK-00012, frozen when spec v0.2 is accepted)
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

## Shared infrastructure

### [REGISTRY.md](REGISTRY.md) — Variant and suite byte registry

The single list of every one-byte identifier on the wire: the variant byte at offset 6 (the only
field all formats share), OstrakonSeal suite bytes, and the profile sub-namespaces, each with a
status (assigned, draft, reserved, reserved-future, permanently reserved, withdrawn).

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

Ports are tiered (owner decision D4, 2026-12-04). **Tier 1** ports receive new behaviour:
Python, Go, Rust and C for OstrakonID and OstrakonHash; Python, Go and Rust for OstrakonSeal
(and OstrakonMark, whose Go port landed in TMARK-00017). Every other port is **conformance-only**: it gets no
new features and must keep passing the frozen conformance vectors it consumes today, or be removed
by a decision record. The single source for tier, platforms, minimum toolchain, seal-runner and
hybrid status, and review status of every port is the
[support table in SECURITY.md](SECURITY.md#support-table); the table below only lists where each
port lives. Things deliberately not being built are in [docs/NOT-DOING.md](docs/NOT-DOING.md).

| Lang | OstrakonID | OstrakonHash | OstrakonSeal (suites `0x01`/`0x02`) | OstrakonSeal hybrid `0x06` |
|------|------|--------|--------------------------------|------------------------|
| Python      | [ostrakon-id/python/](ostrakon-id/python/)         | [ostrakon-hash/python/](ostrakon-hash/python/)         | [ostrakon-seal/python/](ostrakon-seal/python/)         | ✓ (PQCK-00021) |
| C           | [ostrakon-id/c/](ostrakon-id/c/)                   | [ostrakon-hash/c/](ostrakon-hash/c/)                   | [ostrakon-seal/c/](ostrakon-seal/c/) (OpenSSL 3.5+)    | ✓ (TSEAL-00030) |
| C++         | [ostrakon-id/cpp/](ostrakon-id/cpp/) (independent) | [ostrakon-hash/cpp/](ostrakon-hash/cpp/) (independent) | [ostrakon-seal/cpp/](ostrakon-seal/cpp/) (v1.1 wrapper)| ✓ lib (TSEAL-00031) |
| Go          | [ostrakon-id/go/](ostrakon-id/go/)                 | [ostrakon-hash/go/](ostrakon-hash/go/)                 | [ostrakon-seal/go/](ostrakon-seal/go/) (stdlib mlkem)  | ✓ (PQCK-00029) |
| Rust        | [ostrakon-id/rust/](ostrakon-id/rust/)             | [ostrakon-hash/rust/](ostrakon-hash/rust/)             | [ostrakon-seal/rust/](ostrakon-seal/rust/) (RustCrypto)| ✓ (PQCK-00028) |
| TypeScript  | [ostrakon-id/typescript/](ostrakon-id/typescript/) | [ostrakon-hash/typescript/](ostrakon-hash/typescript/) | [ostrakon-seal/typescript/](ostrakon-seal/typescript/) (@noble) | ✓ lib (TSEAL-00032) |
| Java        | [ostrakon-id/java/](ostrakon-id/java/)             | [ostrakon-hash/java/](ostrakon-hash/java/)             | [ostrakon-seal/java/](ostrakon-seal/java/) (SunJCE)    | — (TSEAL-00033) |
| CPython ext | [ostrakon-id/cpython/](ostrakon-id/cpython/) (bundles OstrakonHash) | — (not implemented; not scheduled) | [ostrakon-seal/cpython/](ostrakon-seal/cpython/) (v1.1, wraps the C reference) | ✓ lib (TSEAL-00034) |

Per-language conformance runners live under [tools/conformance/](tools/conformance/).
Hybrid suite `0x06` has two axes: **✓** marks the four languages whose ostrakon-seal conformance
runner consumes the `hybrid_*.json` vectors byte-identically (Python, C, Go, Rust); **✓ lib** marks
languages that implement suite `0x06` at the library level — verified by an in-suite KAT against the
same frozen vectors — but have no ostrakon-seal conformance runner yet (C++, TypeScript, CPython
ext). Only **Java** rejects `0x06` as `UNKNOWN_SUITE`; its hybrid port (TSEAL-00033) is not planned
(Java is conformance-only).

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
- [ostrakon-mark/CLAUDE.md](ostrakon-mark/CLAUDE.md) (Rust, TypeScript, Python; in the harness since TMARK-00015)

## Contributing

- Repo-wide conventions: [CLAUDE.md](CLAUDE.md)
- Hard invariants that must not silently break: [AGENTS.md](AGENTS.md)
- One project per PR. Cross-cutting (e.g., `common/` extraction) PRs explicitly noted in the title.
- Branch naming: `<type>/<short-description>` (e.g., `feat/ostrakon-hash-keccak-vendoring`).
- Commit messages: `<type>(<TICKET>) - <short description>` where TICKET names the project
  (`TID-NNNNN`, `THASH-NNNNN`, `TSEAL-NNNNN` for OstrakonSeal, `TMARK-NNNNN` for OstrakonMark, `TESS-NNNNN` for umbrella/repo changes).

## License

See [LICENSE](LICENSE).

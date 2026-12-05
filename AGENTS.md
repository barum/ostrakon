# AGENTS.md

## Project Shape

`ostrakon` is a specification-first, polyglot monorepo of post-quantum-era data formats.
Each project under this root is an independent spec with its own normative wire format and
byte-identical polyglot reference implementations:

- **[ostrakon-id/](ostrakon-id/)** — a 41-byte time-sortable identifier (Standard + HLC variants).
- **[ostrakon-hash/](ostrakon-hash/)** — a 73-byte SHAKE-256 content hash.
- **[ostrakon-seal/](ostrakon-seal/)** — a post-quantum encryption envelope (ML-KEM-1024 + AES-256-GCM + UtC commit).
- **[ostrakon-mark/](ostrakon-mark/)** — a keyed compact forensic mark (16-byte storage record, variant `0x05`).
  **Experimental, pre-1.0**: its accusation probability is invalid and a decoded mark MUST NOT be used
  as the basis of an accusation; in the conformance harness and CI since TMARK-00015 (Python, Rust,
  TypeScript); still experimental until remediation Phase 4 exits.

Repo-wide conventions and the full security-invariant list live in [CLAUDE.md](CLAUDE.md);
per-project invariants live in each project's `CLAUDE.md`
([ostrakon-id/CLAUDE.md](ostrakon-id/CLAUDE.md), [ostrakon-hash/CLAUDE.md](ostrakon-hash/CLAUDE.md), [ostrakon-seal/CLAUDE.md](ostrakon-seal/CLAUDE.md), [ostrakon-mark/CLAUDE.md](ostrakon-mark/CLAUDE.md)).
Treat the project whitepaper → Python reference → C header as the authority order; never
change the spec to match an outlier implementation.

Start with [README.md](README.md) for the language tree, then use each project's whitepaper
and reference implementations as the source of truth:

- [ostrakon-id/latex/OstrakonID_Whitepaper.pdf](ostrakon-id/latex/OstrakonID_Whitepaper.pdf), [ostrakon-id/python/ostrakon_id.py](ostrakon-id/python/ostrakon_id.py), [ostrakon-id/c/ostrakon_id.h](ostrakon-id/c/ostrakon_id.h)
- [ostrakon-hash/latex/OstrakonHash_Whitepaper.pdf](ostrakon-hash/latex/OstrakonHash_Whitepaper.pdf), [ostrakon-hash/python/ostrakon_hash.py](ostrakon-hash/python/ostrakon_hash.py), [ostrakon-hash/c/ostrakon_hash.h](ostrakon-hash/c/ostrakon_hash.h)
- [ostrakon-seal/latex/OstrakonSeal_Whitepaper.pdf](ostrakon-seal/latex/OstrakonSeal_Whitepaper.pdf), [ostrakon-seal/python/ostrakon_seal.py](ostrakon-seal/python/ostrakon_seal.py), [ostrakon-seal/c/ostrakon_seal.h](ostrakon-seal/c/ostrakon_seal.h)
- [ostrakon-mark/SPEC.md](ostrakon-mark/SPEC.md) and its whitepaper source [ostrakon-mark/latex/](ostrakon-mark/latex/) (TMARK-00013; no C header), [ostrakon-mark/python/ostrakon_mark.py](ostrakon-mark/python/ostrakon_mark.py)

## What To Preserve

- Wire formats are fixed: OstrakonID 41 bytes, OstrakonHash 73 bytes, OstrakonSeal 16-byte header + variable body.
  The OstrakonMark 16-byte record is the exception: it is pre-1.0 and may still change until spec v0.2 is
  accepted and its vectors freeze (remediation T4.11; T4.7 completed the vector set).
- **Shared variant-byte namespace** at offset 6 of every wire form (the only field all formats share).
  Allocations and statuses live in [REGISTRY.md](REGISTRY.md) — link to it, do not copy its tables.
  Assigned: `0x01`/`0x02` OstrakonID, `0x03` OstrakonHash, `0x04` OstrakonSeal v1, `0x05` OstrakonMark;
  `0x06` is a draft held for OstrakonSeal v2 (rejected by every released decoder); `0x00`/`0xFF`
  permanently reserved. Every project's decoder rejects every byte it does not own. The v1 hybrid
  suite byte `0x06` (offset 7 of an OstrakonSeal v1 header) is a different namespace. A new variant
  byte is an ABI break and requires a spec update and a `REGISTRY.md` edit.

- Canonical encodings: OstrakonID uses Base64URL (55 chars) and Crockford Base32 (66 chars); OstrakonHash
  uses analogous fixed-length encodings; OstrakonSeal v1 ships binary-only.
- StandardGenerator is intentionally not internally locked; HLCGenerator must be internally locked
  (true in every OstrakonID port since TID-00032; per-port table in
  [ostrakon-id/README.md](ostrakon-id/README.md#locking-per-port)).
- HLC drift handling is part of the OstrakonID contract and must stay bounded at 60 seconds (`HLC_MAX_DRIFT_MS = 60_000`);
  out-of-bounds peer HLC is a hard error, never clamped.
- All randomness (OstrakonID's 32-byte tail, ML-KEM/X25519 internal randomness) MUST come from an OS
  CSPRNG (getrandom / getentropy / BCryptGenRandom / os.urandom / SecureRandom /
  crypto.getRandomValues / `/dev/urandom`). NO userspace PRNG fallback; CSPRNG failure surfaces
  an error and produces no output.
- OstrakonMark keyed tags are secret-correlated: compare them in constant time. Every port
  (Python TMARK-00009, Rust TMARK-00010, TypeScript TMARK-00011) implements spec v0.2, which has no
  check tag; its only keyed tag, the binding tag, is compared through `verify_binding` /
  `verifyBinding` in constant time. Never compare a keyed tag with `==`. Keep the crate `publish = false`
  and the npm package `"private": true` until remediation Phase 4 exits.
- OstrakonSeal invariants (key-committing AEAD, single `DecryptionError`, one combined constant-time
  verdict on decrypt with C evidence from `tools/ct/memcheck.sh`, deterministic nonce, no key-on-disk
  format, no "Kyber"/"ECDH"/"Curve25519" naming in public APIs) are detailed in
  [ostrakon-seal/CLAUDE.md](ostrakon-seal/CLAUDE.md) and [CLAUDE.md](CLAUDE.md) §Security invariants.
- Post-quantum safety (CLAUDE.md invariant 9): classical public-key primitives only inside an
  allow-listed hybrid path (today OstrakonSeal suite `0x06`, and the P-384 half of the v2 draft profile
  `0x02` in the Python v2 reference, the Go v2 port and the v2 draft vector generator, plus P-384 name
  tokens in the Rust v2 port, which refuses `0x02`), symmetric keys of 256 bits, collision
  hashes of at least 256 bits, random identifiers of at least 256 bits. Run
  `bash tools/scripts/check-pq-invariant.sh` before pushing; the per-feature statement is in
  [SECURITY.md](SECURITY.md#post-quantum-statement-per-feature).

## Work Style

- Use the reference implementations to confirm behavior before changing any other language.
- Keep implementations aligned across languages when changing wire format, encoding, validation,
  or generator semantics. Wire output from one language MUST decode byte-identically in every other.
- Prefer the smallest change that keeps tests and benchmarks consistent with the spec.
- One project per PR. Do not duplicate material from the whitepapers in this file; link to the
  authoritative docs instead.
- Run the cross-language conformance harness before pushing wire/encoding/generator changes:
  `bash tools/conformance/run.sh`.

## Useful Commands

Per-language test/bench commands live in each project's `CLAUDE.md`. Examples:

- OstrakonID Python: `cd ostrakon-id/python && python3 -m pytest test_ostrakon_id.py -v`
- OstrakonHash Python: `cd ostrakon-hash/python && python3 -m pytest test_ostrakon_hash.py -v`
- OstrakonSeal Python: `cd ostrakon-seal/python && python3 -m pytest test_ostrakon_seal.py -v`
- OstrakonMark (in the harness since TMARK-00015): `cargo test -p ostrakon-mark`;
  `cd ostrakon-mark/typescript && npm ci && npm test`;
  `cd ostrakon-mark/python && python3 -m unittest test_ostrakon_mark`
- Conformance harness (all languages × all 4 projects): `bash tools/conformance/run.sh`

## Testing Signals

When behavior changes, make sure tests still cover:

- variant-byte validation and cross-rejection (each project rejects bytes it does not own)
- OstrakonID monotonicity, sort order, clock regressions, HLC drift rejection, concurrency for shared generators
- binary/text round-trips and encoding malleability guards
- OstrakonSeal round-trip per suite, AD binding, header bit-flip rejection, suite-byte cross-rejection

## Docs To Update

If public behavior changes, update the relevant whitepaper LaTeX, project `CLAUDE.md`, release
notes under `<project>/docs/release-notes/`, and the applicable READMEs alongside the code. See
the documentation-surfaces discipline in [CLAUDE.md](CLAUDE.md).

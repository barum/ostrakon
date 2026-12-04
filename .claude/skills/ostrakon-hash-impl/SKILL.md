---
name: ostrakon-hash-impl
description: This skill should be used when the user wants to "add an OstrakonHash feature", "port OstrakonHash across languages", "change the OstrakonHash wire format", "add a new OstrakonHash variant", "update OstrakonHash encoders/decoders", "regenerate OstrakonHash benchmarks", "fix an OstrakonHash cross-language mismatch", "audit OstrakonHash invariants", "modify SHAKE-256 handling in OstrakonHash", or any request that touches the OstrakonHash 73-byte layout, SHAKE-256 digest behavior, variant byte 0x03, Base64URL/Crockford encodings, or the polyglot reference implementations under ostrakon-hash/.
version: 1.0.0
created: 2026-05-20T00:00:00Z
updated: 2026-12-04T18:00:00Z
---

# ostrakon-hash-impl — Working on the OstrakonHash reference implementations

OstrakonHash is a **SHAKE-256 content-hash format** carried in the same wire-shape family as OstrakonID. This skill encodes the rules for changing it correctly. The umbrella discipline lives in [../../../CLAUDE.md](../../../CLAUDE.md); OstrakonID-specific rules live in the sibling [ostrakon-id-impl](../ostrakon-id-impl/SKILL.md) skill.

## Authority order

1. OstrakonHash whitepaper LaTeX under [ostrakon-hash/latex/](../../../ostrakon-hash/latex/) (scaffold as of 2026-05-20 — content pending).
2. [ostrakon-hash/python/ostrakon_hash.py](../../../ostrakon-hash/python/ostrakon_hash.py) — readable Python reference.
3. [ostrakon-hash/c/ostrakon_hash.h](../../../ostrakon-hash/c/ostrakon_hash.h) — canonical C ABI, error codes, offsets.
4. Go, Rust, TypeScript, C++, Java follow. CPython extension at `ostrakon-hash/cpython/ostrakon_hash_ext.c` is **planned, not implemented** (no file exists yet) — flag this if asked to ship a CPython binding.

Never resolve a cross-language disagreement by changing the spec to match the outlier.

## The hard invariants (do not silently break)

1. **73-byte layout**: `TS(6) || VAR(1) || CTR(2) || SHAKE256(content)(64)`, big-endian.
2. **Variant byte = `0x03`.** Allocated from OstrakonID's reserved-future range. OstrakonID decoders MUST reject `0x03`; OstrakonHash decoders MUST reject every byte that isn't `0x03` (today). See umbrella [variant byte allocation](../../../CLAUDE.md#security-invariants-do-not-silently-break).
3. **Hash primitive**: SHAKE-256 (Keccak-f[1600]) with a 64-byte digest length. Python uses `hashlib.shake_256`; Go uses `golang.org/x/crypto/sha3`; C, C++, Java use the vendored Keccak in [common/](../../../common/).
4. **No re-vendoring** of Keccak/SHAKE-256 inside `ostrakon-hash/`. Every C/C++/Java impl includes from `common/`.
5. **Canonical encodings**: Base64URL (98 chars, no padding) and Crockford Base32 (117 chars, ASCII only — reject non-ASCII before any case folding, since Python's `str.upper()` maps U+0131→`I`, U+017F→`S`, U+00DF→`SS` (THASH-00009) — case-insensitive, `I/L→1`, `O→0` confusables accepted). Encoded lengths are fixed per variant; conformance vectors pin them.
6. **Identity semantics** (normative since THASH-00010, whitepaper `sec:wire-identity`): bytes 9..73 (the 64-byte digest tail) are the content identity and the **only** deduplication key; two values MUST NOT be compared as whole 73-byte values to dedupe (use `same_content(a, b)` in Python/Rust, `SameContent` in Go). The 9-byte header is an *unauthenticated creation receipt* — anyone can rewrite it. Multihash form of the tail: `0x19 0x40 ‖ tail`.
7. **Honest strength statement**: SHAKE-256 at d = 512 has capacity 512 (not SHA3-512's 1024); FIPS 202 claims 256-bit collision *and* 256-bit (second-)preimage. Quantum figures are query-model estimates, not bounds (whitepaper `sec:security-estimates`); the 512-bit width is classical margin, not a post-quantum property. Don't reintroduce "post-quantum" framing for OstrakonHash.

A change that affects any of these is a **spec change**. See "Spec change workflow" below.

## How to make an implementation-only change

Optimization or bug-fix work within one language that keeps observable behavior identical:

1. Identify the files in `ostrakon-hash/<lang>/`. Stay inside that directory.
2. Capture a baseline by running the existing test suite (commands below).
3. Make the change.
4. Run tests; they must all still pass with no modifications. If you had to "update" a test, you've altered observable behavior — promote to spec-change workflow.
5. Run the cross-language conformance harness (`bash tools/conformance/run.sh`) — it must stay green.
6. Refresh `ostrakon-hash/benchmarks/<lang>.txt` if performance is the point.

## How to make a spec change (cross-language)

1. **Update the spec first**: edit `ostrakon-hash/latex/` (once content lands) and rebuild the whitepaper.
2. **Update the Python reference** ([ostrakon-hash/python/ostrakon_hash.py](../../../ostrakon-hash/python/ostrakon_hash.py)) so it matches the new spec. Make the new Python tests pass.
3. **Update C** ([ostrakon-hash/c/ostrakon_hash.h](../../../ostrakon-hash/c/ostrakon_hash.h) first if offsets/constants/error-codes change, then `ostrakon_hash.c`).
4. **Port to the remaining Tier 1 ports** — Go, Rust (C done in step 3) — in lockstep. Each must produce byte-identical output for the same input as Python. C++, TypeScript and Java are **conformance-only** (D4, [SECURITY.md support table](../../../SECURITY.md#support-table)): they do not gain new behaviour and must keep passing the frozen vectors. The C++ port is an independent implementation (only the Keccak is shared), not a binding — fixes in C do not reach it.
5. **Regenerate conformance vectors** in `ostrakon-hash/conformance/vectors/` from the Python reference; commit verbatim.
6. **Mirror tests** to every Tier 1 port.
7. **Refresh benchmarks** if performance-relevant.
8. **Write release notes** at `ostrakon-hash/docs/release-notes/YYYY-MM-DD-<slug>.md` with sections: Summary, Wire/API changes, Migration, Test plan, Rollback (and Security considerations if applicable). Append to `ostrakon-hash/docs/release-notes/CHANGELOG.md`.
9. **Update READMEs** — root `README.md`, `ostrakon-hash/README.md`, language-specific READMEs.

Prefer parallel agent execution for the per-language port — each port is independent once Python + spec are settled.

## Commands

Test & bench, by language (all from repo root):

```
# Python
cd ostrakon-hash/python && python3 -m pytest test_ostrakon_hash.py -v
cd ostrakon-hash/python && python bench.py     # if present

# Go
cd ostrakon-hash/go && go test ./...
cd ostrakon-hash/go && go test -bench=.

# Rust
cd ostrakon-hash/rust && cargo test --release
cd ostrakon-hash/rust && cargo bench

# TypeScript
cd ostrakon-hash/typescript && npm install && npm test
cd ostrakon-hash/typescript && npm run bench

# C
cd ostrakon-hash/c && make test
cd ostrakon-hash/c && make bench

# C++
cd ostrakon-hash/cpp && make test
cd ostrakon-hash/cpp && make bench

# Java
cd ostrakon-hash/java && make test
cd ostrakon-hash/java && make bench

# CPython extension — NOT YET IMPLEMENTED (planned)
# When it lands, mirror ostrakon-id/cpython structure.

# Cross-language conformance (both projects)
bash tools/conformance/run.sh
OSTRAKON_CONFORMANCE_SKIP="cpython java" bash tools/conformance/run.sh
```

## What lives where

- [ostrakon-hash/python/ostrakon_hash.py](../../../ostrakon-hash/python/ostrakon_hash.py) — Python reference; readable canonical source.
- [ostrakon-hash/c/ostrakon_hash.h](../../../ostrakon-hash/c/ostrakon_hash.h), [ostrakon-hash/c/ostrakon_hash.c](../../../ostrakon-hash/c/ostrakon_hash.c) — C ABI, sources Keccak from [common/c/keccak.h](../../../common/c/keccak.h).
- [ostrakon-hash/cpp/ostrakon_hash.hpp](../../../ostrakon-hash/cpp/ostrakon_hash.hpp) — C++ header.
- [ostrakon-hash/go/ostrakon_hash.go](../../../ostrakon-hash/go/ostrakon_hash.go) — Go impl, uses `golang.org/x/crypto/sha3`.
- [ostrakon-hash/rust/src/lib.rs](../../../ostrakon-hash/rust/src/lib.rs) — Rust impl.
- [ostrakon-hash/typescript/ostrakon_hash.ts](../../../ostrakon-hash/typescript/ostrakon_hash.ts) — TS impl.
- [ostrakon-hash/java/src/](../../../ostrakon-hash/java/src/) — Java impl, uses [common/java/com/ostrakon/common/Keccak.java](../../../common/java/com/ostrakon/common/Keccak.java).
- [ostrakon-hash/conformance/vectors/](../../../ostrakon-hash/conformance/vectors/) — KAT vectors driving cross-language conformance.
- [ostrakon-hash/benchmarks/](../../../ostrakon-hash/benchmarks/) — checked-in bench output, one per language.
- [ostrakon-hash/latex/](../../../ostrakon-hash/latex/) — whitepaper LaTeX (scaffold).

## Cross-language consistency checks

After any change affecting wire/encoding/digest behavior:

1. Generate N hashes in Python from a fixed corpus; emit raw 73-byte hex, Base64URL, and Crockford forms.
2. In each other language, decode both encoded forms and assert the resulting 73-byte arrays equal Python's.
3. Re-encode in each language and assert strings round-trip identically.

Python is right by [authority order](#authority-order). Run `bash tools/conformance/run.sh` to do this automatically.

## Anti-patterns specific to this repo

- Don't re-vendor Keccak inside `ostrakon-hash/c|cpp|java/`. Use [common/](../../../common/).
- Don't add new digest lengths or hash primitives without updating the whitepaper and every language. SHAKE-256 with 64-byte output is the contract.
- Don't widen the variant set beyond `0x03` without a whitepaper update — adding a variant is an ABI break.
- Don't use the timestamp bytes for content equality. They're provenance, not identity.
- Don't replace the SHAKE-256 implementation with a faster stream cipher or "equivalent" hash. The Keccak choice is normative.
- Don't relax the Crockford 2-bit-equivalent canonical-form check for OstrakonHash's 117-char encoding (analogous to OstrakonID's 2-bit guard at the 66-char length).

## When you're done

In the PR description / commit summary, name explicitly:

- Which language(s) changed.
- Whether this was a spec change (and if so, that whitepaper + all impls were updated).
- Whether benchmark files were refreshed.
- Test command(s) you ran and that they passed.
- Whether the conformance harness was run and stayed green.
- Whether any [security invariant](../../../CLAUDE.md#security-invariants-do-not-silently-break) was touched — if yes, the PR is `sec(OSTRAKON_HASH-NNNNN) - ...` and the release-notes entry has a "Security considerations" section.

If a change is purely internal with no operator impact: state `release-notes: minimal — code-only refactor, identical wire behavior`.

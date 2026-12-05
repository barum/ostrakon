---
name: ostrakon-mark-impl
description: This skill should be used when the user wants to "add an OstrakonMark feature", "port OstrakonMark across languages", "change the OstrakonMark wire format", "add an OstrakonMark profile", "regenerate OstrakonMark vectors", "fix an OstrakonMark cross-language mismatch", "audit OstrakonMark invariants", "work on the TesseraMark redesign", "implement spec v0.2 / Tardos scoring", "touch KMAC256 or FF1 in OstrakonMark", "add the OstrakonMark Go port", or any request that touches variant byte 0x05, the 16-byte mark record, profiles TM24–TM64, the keyed check/binding tags, the A/B segment channel, accusation or false-match math, or the polyglot implementations under ostrakon-mark/.
version: 1.2.0
created: 2026-12-04T00:00:00Z
updated: 2026-12-05T12:00:00Z
---

# ostrakon-mark-impl — Working on OstrakonMark (variant `0x05`)

OstrakonMark (formerly TesseraMark) is a **keyed compact forensic mark**: a 24–64-bit keyed
permutation of a per-asset allocation index, carried in a low-bandwidth A/B channel, with a keyed
check tag, a server-side binding tag and a 16-byte storage record under variant byte `0x05`. It is
the family's **first keyed format**. It is **experimental and pre-1.0**: the project
[CLAUDE.md](../../../ostrakon-mark/CLAUDE.md) is authoritative for its status and invariants. The
umbrella discipline is in [../../../CLAUDE.md](../../../CLAUDE.md).

## Read first

1. [ostrakon-mark/CLAUDE.md](../../../ostrakon-mark/CLAUDE.md): status, invariants, dependencies,
   commands.
2. [docs/decisions/2026-12-04-tesseramark-admission.md](../../../docs/decisions/2026-12-04-tesseramark-admission.md):
   conditional admission, the Phase 4 conditions, D7 = option A.
3. [docs/remediation-plan-2026-12-04.md](../../../docs/remediation-plan-2026-12-04.md) Phase 4
   (T4.1–T4.11). Find the task your change belongs to.
4. [ostrakon-mark/SPEC.md](../../../ostrakon-mark/SPEC.md) (v0.2 draft, the target),
   [docs/spec-v0.md](../../../ostrakon-mark/docs/spec-v0.md) (v0, what the code implements) and
   [RATIONALE.md](../../../ostrakon-mark/RATIONALE.md).

## Rules that override habit

- **Never present a decode as evidence.** The shipped code implements v0
  ([docs/spec-v0.md](../../../ostrakon-mark/docs/spec-v0.md)). Its §5.2 accusation bound is invalid
  (`mark-design-0`) and its §4.4 whitening allows one-cycle re-stamping (`mark-design-1`); both are
  reproduced as expected failures in
  [python/test_v0_flaws.py](../../../ostrakon-mark/python/test_v0_flaws.py).
  [SPEC.md](../../../ostrakon-mark/SPEC.md) is the v0.2 draft (TMARK-00004), not implemented yet.
  Its two-colluder guarantee (§5.4.1) holds only when every segment of a window fixed in advance is
  read; selective erasure of agreed segments is a stated residual (§8). Do not
  remove the experimental banners from `SPEC.md` or `README.md`, and do not write docs, examples or
  APIs that call a v0 decode an accusation. The banners come off only at the T4.11 exit.
- **D7 = option A is decided.** v0.2 uses per-session Tardos-family patterns, decodes only by
  scoring candidates, and uses `min(1, N · P[Bin(L_cov, 1/2) ≥ j])` (floor `N/2^L`) over
  independent segments. There is no keyless direct decode and no locator layer. Do not propose
  option B, and do not extend the v0 direct decode (spec-v0 §5.1) or whitening (spec-v0 §4.4).
- **D12 is decided.** Python is the complete reference. Rust and Go are Tier 1 (Go is T4.10).
  TypeScript is conformance-only.
- **Do not publish.** Keep `publish = false` (Rust) and `"private": true` (npm), add no Python
  packaging, and create no tag, until Phase 4 exits and the owner items D1/D2/D3 and counsel's
  export determination are closed.
- **Frozen wire labels.** `"TesseraMark v1"`, `"TesseraMark v1 asset key"`,
  `"TesseraMark v1 subkey"` and `"TesseraMark v1 asset tag"` keep the old name on purpose. Never
  rename them.
- **Constant time.** Check and binding tags are secret-correlated. Compare them in constant time
  (umbrella invariant 2). Rust (TMARK-00006: `split_word`, `verify_check`, `verify_binding`) and
  TypeScript (TMARK-00007: `splitWord` via `timingSafeEqual`, `verifyBinding`) do, and so does
  Python (TMARK-00008: `split_word`, `verify_check`, `Mark.verify_binding` via
  `hmac.compare_digest`). Every existing port now compares both tags in constant time; the Go port
  (T4.10) must too. Never compare a keyed tag with `==`.
- **Dependencies.** KMAC256 comes from cSHAKE: Rust `sha3` 0.10; Python takes SHAKE256 from
  stdlib `hashlib` and cSHAKE256/KMAC256 from the minimal in-tree sponge
  [python/kmac.py](../../../ostrakon-mark/python/kmac.py), a recorded exception (TMARK-00005:
  neither `hashlib` nor `cryptography` exposes cSHAKE; the permutation is checked against
  `hashlib.shake_256` at import); TypeScript uses its own `keccak.ts`; Go uses the stdlib (T4.10).
  FF1 uses AES-256 (Rust `aes` 0.9, Python `cryptography` >= 51, `node:crypto`, Go `crypto/aes`).
  Any other crypto source is a `sec(...)` change to umbrella invariant 7.
- **Vectors are pre-1.0 until T4.7.** `ostrakon-mark/conformance/vectors/` may still be rewritten,
  and this is the only directory in the repo where that is allowed. After T4.7 it is append-only
  like every other project. Regenerate with the generators. Never edit by hand.

## Workflow for a change

1. Name the Phase 4 task (T4.x) and the ticket (`TMARK-NNNNN`). Primitive, tag-comparison,
   accusation-math and record changes are `sec(TMARK-…)`.
2. Spec first: edit [SPEC.md](../../../ostrakon-mark/SPEC.md). After T4.9 also edit
   `ostrakon-mark/latex/`. No TeX toolchain? Say "PDF rebuild pending".
3. Python reference next ([python/ostrakon_mark.py](../../../ostrakon-mark/python/ostrakon_mark.py)).
4. Port to Rust and TypeScript (and Go once T4.10 lands) in lockstep.
5. Regenerate vectors: `cd ostrakon-mark/python && python3 -B gen_vectors.py` writes every file
   (`context`, `allocate`, `invalid`, `ff1`, `false_match`). The Python reference is the only
   generator (TMARK-00005 removed the Rust FF1 example); `test_ostrakon_mark.py` fails when a
   committed file differs from the generator output.
6. Run all three suites (the harness does not cover OstrakonMark until T4.8):

   ```bash
   cargo test -p ostrakon-mark
   (cd ostrakon-mark/typescript && npm ci && npm test)
   (cd ostrakon-mark/python && python3 -B -m unittest test_ostrakon_mark test_v0_flaws)   # ~4 CPU-minutes; 3 expected failures
   ```

7. Write the release note in
   [ostrakon-mark/docs/release-notes/](../../../ostrakon-mark/docs/release-notes/CHANGELOG.md) and
   add a CHANGELOG line. Update `ostrakon-mark/CLAUDE.md` and this skill (refresh `updated:`) when a
   fact they state changes.
8. Cross-cutting: compose with [ostrakon-conformance](../ostrakon-conformance/SKILL.md) (vectors,
   harness from T4.8) and [ostrakon-security](../ostrakon-security/SKILL.md) (keyed tags, accusation
   math, dependencies).

## Known gaps (do not mistake for design)

| Gap | Fixed by |
|-----|----------|
| Invalid accusation bound, one-cycle re-stamping, TM32 misses `< 1e-9` at `N = 1e6`, PRP mode/epoch not in the record | T4.3: closed in the design by SPEC v0.2 (TMARK-00004); the code still implements v0 until the v0.2 implementation PR flips `test_v0_flaws.py` |
| "FIPS mode" below SP 800-185 / 800-38G limits | T4.4: term dropped in SPEC v0.2 §2; FF1 is MODE `0x02` with SP 800-38G limits (§4.2) |
| Variable-time tag comparison, no `verify_binding`, unchecked ranges/arithmetic, divergent text grammar, zeroisation claim, §6 string encodings unimplemented | T4.5: closed in every existing port — Rust (TMARK-00006), TypeScript (TMARK-00007) and Python (TMARK-00008) — with the decoding grammar in [docs/spec-v0.md](../../../ostrakon-mark/docs/spec-v0.md) §7. Only Rust makes a (scoped) zeroisation claim; Python and TypeScript make none |
| Python lacks FF1 and `false_match_probability`; re-vendored `keccak.py`; `ff1.json` generated from Rust | T4.6: closed by TMARK-00005 (Python is the complete reference; `kmac.py` replaces `keccak.py`; every vector file, including `ff1.json` and `false_match.json`, comes from `gen_vectors.py`) |
| Missing negative vectors, bare JSON numbers above 2^53, vectors not frozen | T4.7 |
| Not in `tools/conformance/run.sh`, `expected.json` or CI | T4.8 |
| No whitepaper | T4.9 |
| No Go port | T4.10 |

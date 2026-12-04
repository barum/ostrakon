# ostrakon-mark — CLAUDE.md

Project-specific guidance for OstrakonMark, the keyed compact forensic mark (variant byte `0x05`).
The repo-wide umbrella file is at [../CLAUDE.md](../CLAUDE.md). Ticket prefix: `TMARK-NNNNN`.

## Status: experimental, pre-1.0, conditionally admitted

OstrakonMark (formerly TesseraMark) entered `main` on 2026-10-23 as `298f8dd` without going through the
repository's process. It is admitted **conditionally** by
[../docs/decisions/2026-12-04-tesseramark-admission.md](../docs/decisions/2026-12-04-tesseramark-admission.md)
and is brought under the process by Phase 4 of the
[remediation plan](../docs/remediation-plan-2026-12-04.md) (T4.1–T4.11). Until the Phase 4 exit
(T4.11) the following hold. Do not weaken any of them in a PR that is not the exit PR:

- **Not evidence.** The shipped code implements v0 ([docs/spec-v0.md](docs/spec-v0.md)). Its
  accusation probability (§5.2) is invalid (`mark-design-0`), and its session-independent whitening
  (§4.4) lets anyone who has observed one cycle stamp a victim's mark onto other content
  (`mark-design-1`). Both are reproduced as expected-failure tests in
  [python/test_v0_flaws.py](python/test_v0_flaws.py). [SPEC.md](SPEC.md) is **spec v0.2** (TMARK-00004,
  draft for review), which closes both in the design; it is not implemented yet. A decoded or
  scored mark MUST NOT be used as the basis of an accusation. The experimental banners on `SPEC.md`
  and `README.md` stay until v0.2 is implemented, the reproduction tests pass against it, and one
  external reviewer has read SPEC §5.
- **Pre-1.0 wire and vectors.** No consumer has issued marks, so the wire and
  `conformance/vectors/` may still change before v0.2 is accepted. This is a time-boxed exception to
  the umbrella append-only vector rule, and it applies to this directory only. From T4.7 the vectors
  are frozen (append-only) like every other project's.
- **Unpublishable.** [rust/Cargo.toml](rust/Cargo.toml) has `publish = false` and
  [typescript/package.json](typescript/package.json) has `"private": true`. There is no Python
  package (no `pyproject.toml`), and none is added before the exit. No git tag, crates.io/npm/PyPI
  release, mirror or "1.0" label. Owner items D1 (IP record), D2 (name clearance: the trademark
  search for "Ostrakon" is outstanding) and D3 (publisher), plus counsel's export determination, are
  further preconditions for any publication.
- **Decode model is decided (D7 = option A) and specified (SPEC v0.2).** Profile MS40 (`0x06`):
  per-session KMAC256 pattern (the bias-1/2 member of the Tardos family), attribution **only** by
  scoring candidates with `min(1, N · P[Bin(L_cov, 1/2) ≥ j])` (floor `N/2^L_cov`) over distinct
  segments, `N` counting every hypothesis tested (SPEC §5.2). Two colluders are traced with a proof
  only when every segment of a window fixed in advance is read (selective erasure of the segments
  where they agree defeats it, SPEC §5.1, §8); three or more are explicitly not (SPEC §5.4). There is **no keyless direct decode**, no check tag
  and no locator layer. Do not build anything on the v0 direct decode or whitening.
- **No "FIPS mode" (T4.4, SPEC §2).** FF1 stays only as PRP MODE `0x02` with the SP 800-38G limits
  of SPEC §4.2 enforced; no OstrakonMark code makes a FIPS claim.
- **The v0 flaw harness must flip.** The PR that implements v0.2 in Python adds an adapter for it to
  `python/test_v0_flaws.py`, runs the same contract against it (it must pass), and drops the v0
  adapter and its `expectedFailure` marks together with v0. An unexpected success already turns the
  suite red.
- **Port set is decided (D12).** Python is the complete reference. Rust and Go are Tier 1 (Go is
  T4.10, not written yet). TypeScript is conformance-only: it must pass the vectors but does not
  receive new features first.

## Authority order

1. [SPEC.md](SPEC.md) (v0.2 draft) is the normative target until the whitepaper exists. `latex/` and
   `OstrakonMark_Whitepaper.pdf` are T4.9, not written yet. Until v0.2 is implemented, the code and
   vectors follow [docs/spec-v0.md](docs/spec-v0.md); do not "fix" the code towards v0.2 piecemeal.
2. [python/ostrakon_mark.py](python/ostrakon_mark.py), the complete reference (TMARK-00005, T4.6):
   both PRP modes (KMAC Feistel and FF1), `false_match_probability` (exact integer arithmetic), the
   record and text forms. Every vector file is generated from it by
   [python/gen_vectors.py](python/gen_vectors.py); no other port generates vectors.
3. [rust/](rust/) (Tier 1), then [typescript/](typescript/) (conformance-only).

There is no C header. Never resolve a cross-language disagreement by changing the spec to match an
outlier.

## Hard invariants (current v0 wire)

These describe the shipped v0 code. SPEC v0.2 changes the record (`ATAG(6) ‖ VARIANT ‖ PROFILE ‖
MODE ‖ EPOCH(2) ‖ CODE(5)`), retires profiles `0x01`–`0x05`, adds MS40 `0x06`, and replaces the
error list (SPEC §10). They move together in the v0.2 implementation PR, with `REGISTRY.md`.


- **Variant byte `0x05`**, in the 16-byte **record** only (`ATAG(6) ‖ VARIANT(1) ‖ PROFILE(1) ‖
  CODE(8, big-endian)`, variant at offset 6 like the rest of the family). The embedded channel word
  never carries a variant byte. The record decoder rejects every other variant (`UNKNOWN_VARIANT`),
  and OstrakonID, OstrakonHash and OstrakonSeal decoders reject `0x05`.
- **Profiles** TM24 `0x01`, TM32 `0x02` (default), TM40 `0x03`, TM48 `0x04`, TM64 `0x05`. `0x00` and
  `0xFF` are permanently reserved. `0x06`–`0x0F` are reserved for coded and collusion-resistant
  profiles, and `0x10`–`0xFE` are reserved-future. Unknown profile → `UNKNOWN_PROFILE`. Code bits
  above `n` must be zero (`NONCANONICAL`).
- **Single keyed primitive: KMAC256** (NIST SP 800-185). Keys shorter than 32 bytes are rejected
  (`SHORT_KEY`). The optional FF1 mode (SP 800-38G, AES-256, radix 2) is the only other primitive.
  FF3/FF3-1 MUST NOT be used.
- **Frozen wire labels.** The customization strings `"TesseraMark v1"`, `"TesseraMark v1 asset key"`,
  `"TesseraMark v1 subkey"` and `"TesseraMark v1 asset tag"` feed KMAC/SHAKE. They keep the pre-rename
  name on purpose (see the umbrella CLAUDE.md "Name" section). Code lines carry the comment
  `frozen wire label (pre-rename name kept on purpose)`. Do not "fix" them.
- **Constant-time comparison of keyed tags.** OstrakonMark is the family's first keyed variant, so
  umbrella security invariant 2 applies in full. The check tag and the binding tag are
  secret-correlated and MUST be compared in constant time. **Rust** does (TMARK-00006): `split_word`
  and `verify_check` compare the check tag, and `verify_binding` the binding tag, with a
  constant-time helper. **TypeScript** does (TMARK-00007): `splitWord` compares the check tag with
  `node:crypto` `timingSafeEqual`, and `Mark.verifyBinding(code, sessionId, tag)` compares the
  binding tag the same way. **Python** does (TMARK-00008): `split_word` and `verify_check` compare
  the check tag, and `Mark.verify_binding(code, session_id, tag)` the binding tag, with
  `hmac.compare_digest`. New code MUST NOT compare a keyed tag with `==`.
- **Python input contract (TMARK-00008).** Every code, word, index and segment is range-checked
  before use (`CODE_RANGE` / `INDEX_RANGE`, segments are u64, `sequence()` rejects a range past
  `2^64 − 1`), never truncated and never a bare `OverflowError`. A `Profile` that is not field for
  field a registered profile is `BAD_PROFILE` (`Mark`, `encode_record`, `to_text`). Observation
  variants must be 0 or 1. Wrong Python types are `TypeError`; conditions without a §10 code are
  `ValueError`. `from_text` follows the [docs/spec-v0.md](docs/spec-v0.md) §7 grammar like Rust
  (a single check character that is not the expected symbol, even a non-symbol such as `#`, is
  `BAD_CHECK`; TypeScript returns `BAD_TEXT` there, a known divergence until the T4.7 negative
  vectors pin it). The §6 record strings are `record_to_base64url/record_from_base64url` (22) and
  `record_to_crockford/record_from_crockford` (26). Python makes no zeroisation claim.
- **Range checks (Rust, TMARK-00006).** Every Rust API that takes a code or channel word rejects
  `code ≥ 2^n` / `word ≥ 2^L` with `CODE_RANGE` instead of truncating; `sequence()` uses checked
  segment arithmetic (`INDEX_RANGE` past `2^64 − 1`); `false_match_probability` returns `None` when
  `agreements > observations`; `from_text` follows the v0 decoding grammar ([docs/spec-v0.md](docs/spec-v0.md) §7).
- **Zeroisation (Rust).** Key bytes held by `AssetKey` and `Mark`, KMAC256's heap copies of a key,
  the Keccak sponge state (`sha3` feature `zeroize`) and the FF1 AES key schedule (`aes` feature
  `zeroize`) are wiped on drop. Stack copies left by moves are not; do not claim more.
- **TypeScript input contract (TMARK-00007).** Every code, word, index and segment is range-checked
  before use (`CODE_RANGE` / `INDEX_RANGE`, segments are u64), never truncated. A `Profile` object
  that is not field-for-field a registered profile is `BAD_PROFILE`. `fromText` follows one grammar
  (ASCII only; trim ASCII space/tab/CR/LF; `O`→0, `I`/`L`→1; malformed structure or symbol
  `BAD_TEXT`, pad bits `NONCANONICAL`, check symbol `BAD_CHECK`). The v0 §6 record strings are
  `MarkRecord.toBase64Url/fromBase64Url` (22) and `toCrockford/fromCrockford` (26). Wrong JS types
  and conditions without a §10 code are `TypeError` / `RangeError`. The grammar is the [docs/spec-v0.md](docs/spec-v0.md) §7
  decoding grammar that the Rust port follows (TMARK-00006).
- **Keys never leave the server.** Only codes are embedded. The binding tag is stored server-side
  and is never embedded.
- **Error codes** (v0) are the 13 in [docs/spec-v0.md](docs/spec-v0.md) §10; v0.2 has its own 13 in SPEC §10. Errors MUST NOT reveal which check failed beyond those codes.
  Rust's `MarkError` has 12: `BAD_PROFILE` (odd code width) cannot arise from its closed `Profile`
  enum, so the dead variant was removed (TMARK-00006).

## Dependencies (umbrella security invariant 7)

| Port | KMAC256 / cSHAKE / SHAKE | FF1 AES-256 | Other |
|------|--------------------------|-------------|-------|
| Python | SHAKE256 from stdlib `hashlib`; cSHAKE256/KMAC256 from the minimal sponge in [python/kmac.py](python/kmac.py), because neither `hashlib` nor `cryptography` exposes cSHAKE (deviation recorded in TMARK-00005; the permutation is checked against `hashlib.shake_256` at import) | `cryptography` >= 51 AES-256 (already pinned by OstrakonSeal) | none |
| Rust | RustCrypto `sha3` 0.10 (cSHAKE256; later releases removed cSHAKE), feature `zeroize` | RustCrypto `aes` 0.9, feature `zeroize` | `zeroize` 1 |
| TypeScript | own Keccak in [typescript/keccak.ts](typescript/keccak.ts) (no third-party dependency) | `node:crypto` `aes-256-ecb` | none at runtime |
| Go (T4.10) | stdlib cSHAKE256 | stdlib `crypto/aes` | no new dependency |

No new third-party crypto dependency without a `sec(...)` PR that updates umbrella invariant 7.

## Build and test

From the repo root (Python via the project venv; see the umbrella CLAUDE.md for machine setup):

| Port | Test |
|------|------|
| Rust | `cargo test -p ostrakon-mark` |
| TypeScript | `cd ostrakon-mark/typescript && npm ci && npm test` |
| Python | `cd ostrakon-mark/python && python3 -B -m unittest test_ostrakon_mark test_v0_flaws` (slow: about 4 CPU-minutes of statistical tests; `test_v0_flaws` adds about 15 s and reports 3 expected failures) |

Vector generation (pre-1.0, so regeneration may rewrite until T4.7 freezes them):

- `cd ostrakon-mark/python && python3 -B gen_vectors.py` writes every vector file: `context.json`,
  `allocate.json`, `invalid.json`, `ff1.json` and `false_match.json`. `test_ostrakon_mark.py` fails
  if a committed file differs from the generator. The Rust FF1 generator example was removed in
  TMARK-00005.
- `python3 -B ostrakon-mark/python/analysis.py` prints the SPEC v0.2 §9 coverage table (exact
  integer arithmetic); `--v0` prints the v0 figures with the v0 errors labelled.
- `python3 -B ostrakon-mark/python/test_v0_flaws.py` prints the v0 attack counts (re-stamp 40/40)
  next to the v0.2 model's.

**Not in the harness yet.** `tools/conformance/run.sh` does not read
`ostrakon-mark/conformance/vectors/`, and no workflow builds or tests this project. That is T4.8.
Until then, run all three suites above for any change here.

## Files to keep aligned

- [SPEC.md](SPEC.md), [docs/spec-v0.md](docs/spec-v0.md), [RATIONALE.md](RATIONALE.md), [README.md](README.md)
- [python/ostrakon_mark.py](python/ostrakon_mark.py), [python/kmac.py](python/kmac.py), [python/gen_vectors.py](python/gen_vectors.py), [python/analysis.py](python/analysis.py), [python/test_v0_flaws.py](python/test_v0_flaws.py)
- [rust/src/](rust/src/) (`mark.rs`, `kmac.rs`, `ff1.rs`, `record.rs`, `profile.rs`, `error.rs`), [rust/tests/vectors.rs](rust/tests/vectors.rs), [rust/tests/hardening.rs](rust/tests/hardening.rs)
- [typescript/ostrakon_mark.ts](typescript/ostrakon_mark.ts), [typescript/ff1.ts](typescript/ff1.ts), [typescript/keccak.ts](typescript/keccak.ts)
- [conformance/vectors/](conformance/vectors/)
- Skill: [../.claude/skills/ostrakon-mark-impl/SKILL.md](../.claude/skills/ostrakon-mark-impl/SKILL.md)

## Documentation

Release notes go in [docs/release-notes/](docs/release-notes/CHANGELOG.md), one file per change, with
the umbrella template (Summary, Wire/API changes, Migration guidance, Test plan, Rollback, and
Security considerations for `sec(...)` changes). Any change to a primitive, a tag comparison, the
accusation math or the record is `sec(TMARK-…)`.

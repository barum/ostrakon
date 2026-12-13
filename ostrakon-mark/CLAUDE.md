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

- **Not evidence.** [SPEC.md](SPEC.md) is **spec v0.2** (TMARK-00004, draft for review). The
  **Python reference implements v0.2** (TMARK-00009), and the three properties of
  [python/test_v0_flaws.py](python/test_v0_flaws.py) pass against it. The **Rust port
  (TMARK-00010), the Go port (TMARK-00017) and the TypeScript port (TMARK-00011) implement v0.2**
  too, so every Tier 1 port does. No port implements v0
  any more
  ([docs/spec-v0.md](docs/spec-v0.md)), whose accusation probability
  (§5.2) is invalid (`mark-design-0`) and whose session-independent whitening (§4.4) lets anyone who
  has observed one cycle stamp a victim's mark onto other content (`mark-design-1`). A decoded or
  scored mark MUST NOT be used as the basis of an accusation (SPEC §5.5 is suspended; a `Score`
  with `accusable=True` is not an accusation). The experimental banners on `SPEC.md` and
  `README.md` stay until every Tier 1 port implements v0.2 and one external reviewer has read
  SPEC §5.
- **Pre-1.0 wire and vectors.** No consumer has issued marks, so the wire and
  `conformance/vectors/` may still change before v0.2 is accepted. This is a time-boxed exception to
  the umbrella append-only vector rule, and it applies to this directory only. T4.7 (TMARK-00012)
  completed the vector set; the vectors freeze (append-only, like every other project's) when spec
  v0.2 is accepted at the Phase 4 exit (T4.11), which also deletes the `[[unfrozen]]` entry in
  `tools/conformance/freeze-exceptions.toml`. The v0.2 files carry the plain names
  (`context`, `kmac`, `allocate`, `pattern`, `score`, `false_match`, `ff1`, `text`, `invalid`); the last v0 files
  were deleted in TMARK-00010: nothing read them once Rust and TypeScript both moved to v0.2.
- **Unpublishable.** [rust/Cargo.toml](rust/Cargo.toml) has `publish = false` and
  [typescript/package.json](typescript/package.json) has `"private": true`. There is no Python
  package (no `pyproject.toml`), and none is added before the exit. The Go module
  [go/go.mod](go/go.mod) (`github.com/barum/ostrakon/ostrakon-mark/go`) gets no
  `ostrakon-mark/go/vX.Y.Z` tag and no release listing (`tools/release` lists only id, hash and
  seal); it is still fetchable by commit pseudo-version from the public repository, like a git
  dependency on the Rust crate.
  No git tag, crates.io/npm/PyPI release, mirror or "1.0" label. Owner items D1 (IP record), D2 (name clearance: the trademark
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
- **The v0 flaw harness has flipped (TMARK-00009).** `python/test_v0_flaws.py` runs its three
  properties (one-cycle re-stamp, repeated-cycle calibration, two-colluder tracing) against the
  real v0.2 reference through `V02Scheme`; the v0 adapter, its `expectedFailure` marks and the
  test-only v0.2 model are gone with the Python v0 codec. Any new scheme or profile gets an adapter
  there and must pass the same contract.
- **Port set is decided (D12).** Python is the complete reference. Rust and Go are Tier 1 (Go
  landed in T4.10, TMARK-00017). TypeScript is conformance-only: it must pass the vectors but does
  not receive new features first.

## Authority order

1. [SPEC.md](SPEC.md) (v0.2 draft) and the whitepaper source [latex/](latex/) (TMARK-00013, T4.9)
   are the normative target and change together, in the same PR: a spec change edits `SPEC.md`
   and the matching `latex/sec*.tex`. The paper adds the threat model, the accusation analysis
   and the Security analysis table; it keeps the experimental banner and the "not evidence" rule
   on its title page. The built `latex/OstrakonMark_Whitepaper.pdf` is tracked; with no local TeX,
   rebuild it with `gh workflow run latex.yml --ref <branch>` and commit the artifact. No port follows
   [docs/spec-v0.md](docs/spec-v0.md) any more; it is kept as history. Do not build anything new
   on it.
2. [python/ostrakon_mark.py](python/ostrakon_mark.py), the complete v0.2 reference (TMARK-00009):
   MS40, both PRP modes (KMAC Feistel and FF1 with the SP 800-38G limits), the per-session pattern,
   §5.1 observation sets, `Mark.score` with the exact §5.3 bound, the record, record strings and
   text form. Every v0.2 vector file is generated from it by
   [python/gen_vectors.py](python/gen_vectors.py); no other port generates vectors. It no longer
   contains the v0 codec.
3. [rust/](rust/) (Tier 1, v0.2 since TMARK-00010) and [go/](go/) (Tier 1, v0.2 since
   TMARK-00017), then [typescript/](typescript/) (conformance-only, v0.2 since TMARK-00011).

There is no C header. Never resolve a cross-language disagreement by changing the spec to match an
outlier.

## Hard invariants

### Spec v0.2 (Python reference TMARK-00009, Rust TMARK-00010, TypeScript TMARK-00011, Go TMARK-00017)

- **Record** `ATAG(6) ‖ VARIANT(0x05) ‖ PROFILE ‖ MODE ‖ EPOCH(2, BE) ‖ CODE(5, BE)`; decode order
  `INVALID_LEN`, `UNKNOWN_VARIANT`, `UNKNOWN_PROFILE` (including the retired v0 bytes
  `0x01`–`0x05`, so a v0 record is never misread), `UNKNOWN_MODE`. Mapping the epoch to a key is
  `mark_for_record(raw, asset_keys)` (`UNKNOWN_EPOCH`).
- **Profile** MS40 `0x06` only; **MODE** `0x01` KMAC256 Feistel (12 rounds, 20-bit halves), `0x02`
  FF1-AES-256 radix 2, `len = 40`, tweak = `ctx`. `ctx = PROFILE ‖ MODE ‖ I2OSP(epoch, 2)` feeds every
  subkey (`prp`, `ff1`, `pattern`, `bind`), so profile, mode and epoch separate every output.
- **Pattern** `X_b = KMAC256(K_pattern, I2OSP(code, 5) ‖ I2OSP(s >> 12, 8), 4096 bits, "pattern")`,
  bit `s & 4095` MSB first. No channel word, check tag, whitening or direct decode exists.
- **Scoring only.** `observation_set` keeps one reading per distinct segment (conflicts dropped);
  `Mark.score(observations, candidates, n_total)` rejects an empty or duplicated candidate list and
  `N` below the candidates scored (`BAD_COUNT`); `accusable` is decided exactly (`Fraction`, bound
  `< 10⁻⁹`), never on a rounded float.
- **Implementation limit `L_cov ≤ 2^14` (SPEC §5.3, normative since TMARK-00017).** Every port
  (`MAX_L_COV` in Python, Rust and TypeScript, `MaxLCov` in Go) refuses `L_cov > 2^14` in
  `false_match_probability` / `false_match_fraction` / `accusation_threshold`, and more than `2^14`
  distinct covered segments in `Mark.score`, as `BAD_COUNT` before any work or allocation that
  depends on `L_cov` (in `Mark.score`: right after the one validating pass of §5.1 that counts the
  distinct covered segments, before sorting, grouping, any pattern block or tail; the raw number
  of readings is never the check, TMARK-00019). Every port computes only the tails of the agreement counts it needs, in one
  descending pass with a running binomial (`T(0) = 2^L_cov` without a pass; Python `_tails`, used by
  `Mark.score` and `false_match_fraction`, and an incremental `accusation_threshold`); no table of
  every tail. Worst case at the limit is under 0.15 s per call in every port (SPEC §5.3 gives
  the figures). Vectors: `false_match_n1_l16384_j0`, `false_match_n2_l16384_j1`,
  `false_match_n2_l16384_j8192` (clamped to 1), ten exact non-trivial bounds at `L_cov = 2^14` and
  `2^14 − 1` (TMARK-00018: mid-range, each side of the `α` boundary for `N = 10⁶` and `2^40`,
  subnormal) and, in `invalid.json`, `false_match_l_cov_above_limit*` (`L_cov = 2^14 + 1`). Their
  exact fractions have up to 4 933 decimal digits, above CPython's default 4 300-digit int/str limit:
  the Python generator, `test_ostrakon_mark` and the Python mark runner call
  `gen_vectors.allow_bound_digits()` (raises it to `BOUND_MAX_DIGITS`, never lifts it).
- **Errors** are the 13 of SPEC §10 (`ERROR_CODES`); `MarkError` refuses any other code. Wrong
  Python types are `TypeError`; an epoch outside `[0, 2^16)` (no §10 code) is `ValueError`.
- **FF1 limits** (SPEC §4.2) are enforced by `Ff1`: radix in `[2, 2^16]`, `radix^minlen ≥ 10⁶`,
  `len < 2^32`, numerals below the radix, tweak `≤ Ff1.MAX_TWEAK_LEN` (256 bytes); violations are
  `INDEX_RANGE` (encrypt, radix) or `CODE_RANGE` (decrypt).
- **Binding tag** `KMAC256(K_bind, ctx ‖ I2OSP(code, 5) ‖ encode_string(session id), 256, "bind")`,
  verified only through `Mark.verify_binding` (`hmac.compare_digest`). It is the only keyed tag in
  v0.2 (no check tag); it is stored server-side and never embedded. Only the pattern is embedded.
- **Python input contract (TMARK-00008, carried into v0.2 by TMARK-00009).** Every code, index,
  segment and count is range-checked before use (`CODE_RANGE` / `INDEX_RANGE`, segments are u64,
  `pattern()` rejects a range past `2^64 − 1`), never truncated and never a bare `OverflowError`.
  `from_text` keeps the v0 §7 decoding grammar for the SPEC §7 form (a single check character that
  is not the expected symbol, even a non-symbol such as `#`, is `BAD_CHECK`; the v0 TypeScript
  port returned `BAD_TEXT` there, and the v0.2 TypeScript port no longer does); an unimplemented MODE in
  the body is `UNKNOWN_MODE`, checked after the check symbol. The §6 record strings are
  `record_to_base64url/record_from_base64url` (22) and `record_to_crockford/record_from_crockford`
  (26). Python makes no zeroisation claim.
- **Rust input contract (TMARK-00010, carrying TMARK-00006 into v0.2).** Same names as Python
  in Rust idiom (`Mark::new(&AssetKey, Profile, PrpMode, epoch)`, `Mark::from_key_bytes` for raw
  bytes with Python's `SHORT_KEY` → `UNKNOWN_PROFILE` → `UNKNOWN_MODE` order, `allocate`,
  `index_of`, `pattern_bit`, `pattern`, `pattern_block`, `binding`, `verify_binding`, `score`,
  `observation_set`, `false_match_probability` / `false_match_fraction` / `accusation_threshold`,
  `Record`, `mark_for_record`, `to_text` / `from_text`). Codes and indices are `u64` checked against
  `2^40` (`CODE_RANGE` / `INDEX_RANGE`); epochs are `u16` and segments `u64`, so the vectors'
  `2^64` segment records (`pattern_segment_2_64`, `score_segment_2_64`) and the `-1` variant
  record (`score_negative_variant`, the variant is `u8`) are unrepresentable and
  `tests/vectors.rs` lists them by name; `pattern()` uses checked arithmetic. The §5.3 bound is
  exact (an in-crate big integer, `src/big.rs`; no new dependency): numerator, power-of-two
  denominator, `accusable` decided in integers and the float rounded once (ties to even, subnormals
  included), byte-identical to Python on every vector. `MarkError` has exactly the 13 SPEC §10
  codes. `verify_binding` compares in constant time (`ct_eq`, `black_box`). FF1 enforces the §4.2
  limits with a stated `maxlen` (`radix^ceil(len/2) ≤ 2^96`, 192 numerals at radix 2) because the
  numeral arithmetic is `u128`; longer input is a range error. Zeroisation: `AssetKey`, the `Mark`
  subkeys, KMAC256's key copies, the Keccak state and the AES key schedule are wiped on drop; stack
  copies left by moves are not.
- **TypeScript v0.2 port (TMARK-00011, conformance-only).** Mirrors the Python names in
  camelCase (`Mark.create(assetKey, profile, mode, epoch)`, `allocate`, `indexOf`, `patternBlock`,
  `patternBit`, `pattern`, `binding`, `verifyBinding`, `score`, `observationSet`,
  `falseMatchFraction`, `falseMatchProbability`, `accusationThreshold`, `encodeRecord`,
  `decodeRecord`, `markForRecord(raw, Map<epoch, key>)`, `recordTo/FromBase64Url`,
  `recordTo/FromCrockford`, `toText`, `fromText`). Codes, indices, segments and `N` are `bigint`;
  PROFILE, MODE, epoch, `L_cov`, agreements and counts are safe-integer numbers. The §5.3 bound is
  computed exactly in `bigint` and rounded once to the nearest double (ties to even, as Python's
  `float(Fraction)`); `accusable` is decided on the exact value. `verifyBinding` compares with
  `node:crypto` `timingSafeEqual`. `MarkError` (in `errors.ts`) refuses any code outside the 13 of
  SPEC §10; a wrong JS type is `TypeError`, an epoch outside `[0, 2^16)` or an FF1 key that is not
  32 bytes is `RangeError`. `Ff1` enforces the SPEC §4.2 limits like Python. The suite replays
  every v0.2 vector file, including every `invalid.json` record. No zeroisation claim.
- **Go v0.2 port (TMARK-00017, T4.10, Tier 1).** Package `ostrakonmark` in [go/](go/), module
  `github.com/barum/ostrakon/ostrakon-mark/go`, standard library only (no `require`, no `go.sum`).
  Names mirror Python and Rust in Go idiom: `New(assetKey, profile, mode, epoch)` (checks
  `SHORT_KEY` → `UNKNOWN_PROFILE` → `UNKNOWN_MODE`), `DeriveAssetKey`, `Subkey`, `Context`,
  `AssetTag`, `(*Mark).Allocate` / `IndexOf` / `PatternBlock` / `PatternBit` / `Pattern` /
  `Binding` / `VerifyBinding` / `Score`, `ObservationSet`, `FalseMatchFraction` /
  `FalseMatchProbability` / `AccusationThreshold` / `IsAccusable`, `EncodeRecord`, `DecodeRecord`,
  `MarkForRecord(raw, map[uint16][]byte)`, `RecordTo/FromBase64URL`, `RecordTo/FromCrockford`,
  `ToText`, `FromText`, `NewFF1`, `KMAC256`. Codes, indices, segments and `N` are `uint64`
  (codes and indices checked against `2^40`); PROFILE and MODE are `byte`, epochs `uint16`;
  `Observation.Variant` is an `int`, so a variant of `-1` reaches `ObservationSet` and is
  `BAD_OBSERVATION`; only the two `2^64` segment records of `invalid.json` are unrepresentable
  (`vectors_test.go` and the Go runner list them by name). The §5.3 bound is exact (`math/big`
  `Rat`), rounded once by `Rat.Float64` (nearest, ties to even, subnormals included); `accusable` is
  decided on the exact value. `MaxLCov = 2^14` is the SPEC §5.3 implementation limit (above it
  `FalseMatchFraction` / `FalseMatchProbability` / `AccusationThreshold` / `Score` return
  `BAD_COUNT` before allocating, as every port).
  `Pattern` reserves at most 2^20 entries up front, and `Record.Bytes` returns the
  `EncodeRecord` errors instead of truncating a code ≥ `2^40`. `MarkError` has exactly the 13 SPEC §10 codes (the `Err*` sentinels,
  `AllErrors`, `CodeOf`); an FF1 key that is not 32 bytes is `ErrFF1KeyLen`, which has no §10 code.
  `VerifyBinding` compares with `crypto/subtle.ConstantTimeCompare`. FF1 enforces the §4.2 limits
  with `math/big` numerals (maxlen `2^32 − 1`, as Python). KMAC256 is built on stdlib
  `crypto/sha3.NewCSHAKE256` (checked against NIST SP 800-185 Samples #4–#6 in
  `hardening_test.go`), AES-256 from `crypto/aes`. No cgo, no `unsafe`, no test hooks. The suite
  replays every v0.2 vector file (`vectors_test.go`), runs the three `test_v0_flaws.py` properties
  (`flaws_test.go`), the Rust hardening cases (`hardening_test.go`) and three fuzz targets
  (`fuzz_test.go`). No zeroisation claim.
- **Frozen wire labels and KMAC256/FF1 sources** are unchanged from v0 (see below).

### v0 (history: no port implements it)

The bullets below describe the retired v0 wire ([docs/spec-v0.md](docs/spec-v0.md)) and the v0
Rust (TMARK-00006) and TypeScript (TMARK-00007) ports that TMARK-00010 and TMARK-00011 replaced.
The frozen wire labels, the keys-never-leave-the-server rule and the constant-time rule still apply
to v0.2.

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
  secret-correlated and MUST be compared in constant time. **Rust** did under v0 (TMARK-00006)
  and its v0.2 `verify_binding` still does (TMARK-00010). **TypeScript** did under v0 (TMARK-00007):
  `splitWord` compared the check tag with `node:crypto` `timingSafeEqual`, and its v0.2
  `Mark.verifyBinding` still compares the binding tag that way (TMARK-00011). (Python did the same under v0, TMARK-00008; v0.2 has no check tag, see
  above.) New code MUST NOT compare a keyed tag with `==`.
- **TypeScript input contract (TMARK-00007).** Every code, word, index and segment is range-checked
  before use (`CODE_RANGE` / `INDEX_RANGE`, segments are u64), never truncated. A `Profile` object
  that is not field-for-field a registered profile is `BAD_PROFILE`. `fromText` follows one grammar
  (ASCII only; trim ASCII space/tab/CR/LF; `O`→0, `I`/`L`→1; malformed structure or symbol
  `BAD_TEXT`, pad bits `NONCANONICAL`, check symbol `BAD_CHECK`). The v0 §6 record strings are
  `MarkRecord.toBase64Url/fromBase64Url` (22) and `toCrockford/fromCrockford` (26). Wrong JS types
  and conditions without a §10 code are `TypeError` / `RangeError`. The grammar is the [docs/spec-v0.md](docs/spec-v0.md) §7
  decoding grammar, which the v0.2 `from_text` of Python and Rust keeps.
- **Keys never leave the server.** Only codes are embedded. The binding tag is stored server-side
  and is never embedded.
- **Error codes** (v0) are the 13 in [docs/spec-v0.md](docs/spec-v0.md) §10; v0.2 has its own 13 in SPEC §10. Errors MUST NOT reveal which check failed beyond those codes.
  (Rust's v0 `MarkError` had 12, without `BAD_PROFILE`; its v0.2 `MarkError` has the 13 of SPEC §10.)

## Dependencies (umbrella security invariant 7)

| Port | KMAC256 / cSHAKE / SHAKE | FF1 AES-256 | Other |
|------|--------------------------|-------------|-------|
| Python | SHAKE256 from stdlib `hashlib`; cSHAKE256/KMAC256 from the minimal sponge in [python/kmac.py](python/kmac.py), because neither `hashlib` nor `cryptography` exposes cSHAKE (deviation recorded in TMARK-00005; the permutation is checked against `hashlib.shake_256` at import) | `cryptography` >= 51 AES-256 (already pinned by OstrakonSeal) | none |
| Rust | RustCrypto `sha3` 0.10 (cSHAKE256; later releases removed cSHAKE), feature `zeroize` | RustCrypto `aes` 0.9, feature `zeroize` | `zeroize` 1 |
| TypeScript | own Keccak in [typescript/keccak.ts](typescript/keccak.ts) (no third-party dependency) | `node:crypto` `aes-256-ecb` | none at runtime |
| Go (TMARK-00017) | stdlib `crypto/sha3` (`NewCSHAKE256`, `SumSHAKE256`) | stdlib `crypto/aes` | stdlib `crypto/subtle`, `math/big`; no module dependency |

No new third-party crypto dependency without a `sec(...)` PR that updates umbrella invariant 7.

## Build and test

From the repo root (Python via the project venv; see the umbrella CLAUDE.md for machine setup):

| Port | Test |
|------|------|
| Rust | `cargo test -p ostrakon-mark` |
| Go | `cd ostrakon-mark/go && go vet ./... && go test -race -count=1 ./...` (fuzz: `go test -run '^$' -fuzz=FuzzDecodeRecord -fuzztime=30s`, also `FuzzRecordStrings`, `FuzzFromText`) |
| TypeScript | `cd ostrakon-mark/typescript && npm ci && npm test` |
| Python | `cd ostrakon-mark/python && python3 -B -m unittest test_ostrakon_mark test_v0_flaws` (about 1 CPU-minute for `test_ostrakon_mark`; `test_v0_flaws` adds about 15 s, 4 tests, all must pass) |

Vector generation (pre-1.0, so regeneration may rewrite until spec v0.2 is accepted at T4.11):

- `cd ostrakon-mark/python && python3 -B gen_vectors.py` writes every v0.2 vector file:
  `context.json`, `kmac.json` (NIST Samples #4–#6 plus a multi-block KAT), `allocate.json`,
  `pattern.json`, `score.json`, `false_match.json`, `ff1.json`, `text.json` (text-form and
  Crockford record-string decoding positives) and `invalid.json` (at least one record per SPEC §10
  code, plus decoder-order, text-form, record-string and range negatives; each `error` is produced
  by replaying the record through `gen_vectors.apply_op`). `test_ostrakon_mark.py` fails if a
  committed file differs from the generator, if the directory holds any other `.json` file (so a
  `*_v0.json` cannot reappear), if any file carries a bare JSON number of `2^53` or more or a
  duplicate record name, or (with `pycryptodome` installed) if a `kmac.json` record disagrees with
  pycryptodome's KMAC256.
- `python3 -B ostrakon-mark/python/analysis.py` prints the SPEC v0.2 §9 coverage table (exact
  integer arithmetic); `--v0` prints the v0 figures with the v0 errors labelled.
- `python3 -B ostrakon-mark/python/test_v0_flaws.py` prints the attack counts against the v0.2
  reference (re-stamp 0/40; v0 was 40/40).

**Conformance harness and CI (TMARK-00015, T4.8).** `tools/conformance/run.sh` feeds every file
in `conformance/vectors/` to the Python, Rust, Go and TypeScript mark runners
(`tools/conformance/python/mark_runner.py`, `tools/conformance/rust/src/bin/ostrakon_mark_runner.rs`,
`tools/conformance/go/ostrakon_mark_runner/main.go` (TMARK-00017),
`tools/conformance/typescript/mark_runner.ts`). The runners only report
(judge protocol, TESS-00061); `judge.py mark-records` decides with the rules in
`tools/conformance/mark_judge.py` (closed enum = the 13 SPEC §10 codes; §5.3 bounds compared as exact
fractions and binary64 bit patterns). Totals are pinned in `tools/conformance/expected.json`; the
Rust runner's three unrepresentable `invalid.json` records (`pattern_segment_2_64`,
`score_segment_2_64`, `score_negative_variant`) are its allow-listed SKIPs; the Go runner's are the
two `2^64` segment records only. While the project is
`[[unfrozen]]`, `expected.py grow` ignores the mark pins, so a vector rewrite needs only a re-pin
(`OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh python rust go typescript`).
A new op needs a rule in `mark_judge.py` and a handler in all four runners.

The unit suites run in the `verdict` gate (`unit:python:ostrakon-mark`, `unit:typescript:ostrakon-mark`,
`unit:go:ostrakon-mark` (TMARK-00017) and the Rust crate through `unit:rust:workspace`). The statistical Python tests (about 80 of the
suite's ~100 CPU-seconds) are marked `slow` in [python/conftest.py](python/conftest.py):
`unit:python:ostrakon-mark` runs `-m "not slow"`, and `slow:python:ostrakon-mark`
(`bash tools/check/all.sh --langs python slow`, CI job `mark-slow`, in `verdict`) runs `-m slow` on
every dispatch of the gate (all workflows are manual-only, TESS-00081).
A renamed slow test fails collection until `conftest.SLOW` is updated. Run all three suites, slow
tests included, and the Go suite, for any change here.

## Files to keep aligned

- [SPEC.md](SPEC.md), [latex/](latex/) (whitepaper source; its `references.bib` and the SPEC
  References list carry the same primary sources, checked against DOI/RFC/NIST records in
  TMARK-00016), [docs/spec-v0.md](docs/spec-v0.md), [RATIONALE.md](RATIONALE.md), [README.md](README.md)
- [python/ostrakon_mark.py](python/ostrakon_mark.py), [python/kmac.py](python/kmac.py), [python/gen_vectors.py](python/gen_vectors.py), [python/analysis.py](python/analysis.py), [python/test_v0_flaws.py](python/test_v0_flaws.py)
- [rust/src/](rust/src/) (`lib.rs`, `mark.rs`, `kmac.rs`, `ff1.rs`, `record.rs`, `profile.rs`, `error.rs`, `bound.rs`, `big.rs`), [rust/tests/vectors.rs](rust/tests/vectors.rs), [rust/tests/hardening.rs](rust/tests/hardening.rs)
- [go/](go/) (`mark.go`, `kmac.go`, `ff1.go`, `bound.go`, `record.go`, `errors.go`, and the tests `vectors_test.go`, `hardening_test.go`, `flaws_test.go`, `fuzz_test.go`)
- [typescript/ostrakon_mark.ts](typescript/ostrakon_mark.ts), [typescript/errors.ts](typescript/errors.ts), [typescript/ff1.ts](typescript/ff1.ts), [typescript/keccak.ts](typescript/keccak.ts), [typescript/test_ostrakon_mark.ts](typescript/test_ostrakon_mark.ts)
- [conformance/vectors/](conformance/vectors/)
- Harness: [../tools/conformance/mark_judge.py](../tools/conformance/mark_judge.py), the mark runners [../tools/conformance/python/mark_runner.py](../tools/conformance/python/mark_runner.py), [../tools/conformance/rust/src/bin/ostrakon_mark_runner.rs](../tools/conformance/rust/src/bin/ostrakon_mark_runner.rs), [../tools/conformance/go/ostrakon_mark_runner/main.go](../tools/conformance/go/ostrakon_mark_runner/main.go), [../tools/conformance/typescript/mark_runner.ts](../tools/conformance/typescript/mark_runner.ts), and [python/conftest.py](python/conftest.py) (`SLOW`)
- Skill: [../.claude/skills/ostrakon-mark-impl/SKILL.md](../.claude/skills/ostrakon-mark-impl/SKILL.md)

## Documentation

Release notes go in [docs/release-notes/](docs/release-notes/CHANGELOG.md), one file per change, with
the umbrella template (Summary, Wire/API changes, Migration guidance, Test plan, Rollback, and
Security considerations for `sec(...)` changes). Any change to a primitive, a tag comparison, the
accusation math or the record is `sec(TMARK-…)`.

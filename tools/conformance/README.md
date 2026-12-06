# tools/conformance — Cross-language KAT harness

Single entrypoint: [`run.sh`](run.sh). It builds every per-language runner and feeds every
`*/conformance/vectors/*.json` file (ostrakon-id, ostrakon-hash, ostrakon-seal; ostrakon-mark to the
languages with a mark runner, see [OstrakonMark](#ostrakonmark-tmark-00015)) to each language,
enforcing exit codes AND a per-file record-count reconciliation (`PASS+FAIL+SKIP == record count`,
TESS-00007 / TP-020) so a crashed or undercounting runner can never contribute a silent `0/0`.

```bash
bash tools/conformance/run.sh                                         # all 8 languages
OSTRAKON_CONFORMANCE_SKIP="cpython java cpp typescript" bash tools/conformance/run.sh   # alpha quick loop
```

## Pinned totals and SKIP allow-list (TESS-00035)

[`expected.json`](expected.json) is the expected result of a green run, pinned per language and per
vector file (repo-relative path):

```json
{"<lang>": {"<project>/conformance/vectors/<file>.json": {"pass": 10, "skip": 1, "skip_ids": ["doc"]}}}
```

After the per-file record-count reconciliation, `run.sh` hands every (language, file) result to
`judge.py totals verify` (which runs [`expected.py verify`](expected.py)) and fails the run when:

- a PASS or SKIP count differs from the pin (an emptied file, a record renamed to `doc`, a runner that
  stopped executing an op);
- a SKIPped record name is not on that file's `skip_ids` allow-list;
- a vector file ran that has no pin, or a pinned file did not run;
- a runner SKIPs a record because it does not know its op (`unsupported op`, `unknown op`, `no op field`)
  — reported as `UNKNOWN OP` and never allow-listable.

FAIL is pinned implicitly at zero. Only the languages selected for the run are verified, so the alpha
quick loop checks python/c/go/rust only.

Re-pin after appending vector records or files (the update refuses when anything FAILed; review the
diff before committing):

```bash
OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh
```

Pins may only grow: [`tools/scripts/check-expected-growth.sh <base-ref>`](../scripts/check-expected-growth.sh)
fails when a language or file pin disappears or a PASS count drops against the base ref; `conformance.yml`
runs it when dispatched by hand before each merge (all workflows are manual-only, TESS-00081). Documentation does not restate the totals — read them from the harness
summary or from `expected.json`.

### Draft vectors: OstrakonSeal v2 (TSEAL-00070)

`run.sh` also feeds `ostrakon-seal/conformance/vectors-v2-draft/*.json` (top level only; `unit/` is never
harness input) to the seal runners of the languages listed in `v2_draft_supported()`: Python
(TSEAL-00070), Go and Rust (TSEAL-00073), and C (TSEAL-00094: [`c/seal_v2_ops.c`](c/seal_v2_ops.c)
over `ostrakon-seal/c/ostrakon_seal_v2.h`, profile `0x01`; like Rust it SKIPs the profile `0x02`
records, allow-listed in `expected.json`, but it does express the wrong-length signer-kid record). The Go handlers are in
[`go/ostrakon_seal_runner/v2.go`](go/ostrakon_seal_runner/v2.go), the Rust ones in
[`rust/src/seal_v2.rs`](rust/src/seal_v2.rs); both use the public v2 API only and keep their own
PASS/FAIL path (never piped to `judge.py`). Both ports implement profiles `0x01` and `0x02`
(Rust `0x02` since TSEAL-00097). Apart from the `doc` pseudo-records, the Rust runner's only SKIP is
`signer_kid_wrong_length` in `seal.json`, whose recipient kid is not 48 bytes (the Rust API types a kid
`[u8; 48]`, so the input cannot be built); `expected.json` allow-lists that name. The ops are prefixed `v2_`
(`v2_open`, `v2_open_should_fail`, `v2_inspect`, `v2_inspect_should_fail`, `v2_rewrap_then_open`,
`v2_rewrap_should_fail`, `v2_seal_open`, `v2_seal_should_fail`, `v2_key_id`, `v2_identity_from_seed`,
`v2_identity_should_fail`, `v2_signer_from_seed`, `v2_recipient_key`, `v2_recipient_key_should_fail`,
`v2_padme`); the Python handlers are in [`python/seal_v2_ops.py`](python/seal_v2_ops.py). A record may
give its envelope as `envelope_segments` (slices of other records' `envelope_hex` in the same file, plus
hex literals) instead of `envelope_hex`; a runner resolves them before dispatch. Schema:
[`ostrakon-seal/conformance/README.md`](../../ostrakon-seal/conformance/README.md#v2-draft-vectors-tseal-00070).

The draft files are **unfrozen** until V2.12: they sit outside the freeze glob (`check_vector_freeze.py`
reads only `conformance/vectors/`), and their pins live in a separate `"_draft"` section of
`expected.json`, `{"_draft": {"<lang>": {"<path>": {...}}}}`, which `verify` checks like any pin,
`update` writes, and `grow` (`check-expected-growth.sh`) holds to the no-shrink rule since TSEAL-00103:
records may still be rewritten or removed, but a draft pin that shrinks needs a `[[draft_shrink]]` entry
(language, file, decision, reason) in [`freeze-exceptions.toml`](freeze-exceptions.toml). A language may
drop out only if all its files are listed; only an entry that is new against the base ref's `freeze-exceptions.toml` excuses a shrink, and a new entry whose pin did not shrink fails as stale; an entry already present at the base excuses nothing and only warns, so `main` compared with itself stays green.

**Cross-port matrix (TSEAL-00073).** [`seal_v2_matrix.py`](seal_v2_matrix.py) has every v2 port
(Python, Go, Rust, and C since TSEAL-00094) seal and every one of them open: each seal runner seals the `v2_seal_open` cases of
`seal.json` that name an identity (`<runner> --v2-seal <cases.json>` prints `SEALED <name> <hex>`), and
the driver feeds each port's envelopes to every port's ordinary runner as `v2_open` records whose
expected results (recipient kid, signer kid, header fields) it computes with the Python reference.
Profile `0x02` cases run among Python, Go and Rust (TSEAL-00103; C has no profile `0x02`), and every
sealer seals each case twice: the file key (recovered by the Python reference), the payload salt and
every HPKE_ENC must differ (sealer freshness, TSEAL-00103). Two pairwise checks also cover `0x02`: Go ↔ Rust in
[`ostrakon-seal/rust/tests/v2_go_interop.sh`](../../ostrakon-seal/rust/tests/v2_go_interop.sh) (check
`matrix:seal-v2-go-rust-p384`, TSEAL-00097) and Go ↔ Python in the Go interop test
(`matrix:seal-v2-go-interop`, which swaps seeds of both profiles). `bash tools/check/all.sh matrix` runs the matrix and both checks, the Go ↔
Python one with `OSTRAKON_SEAL_V2_INTEROP=require`; CI job `seal-v2-matrix` (in `verdict`) runs
it on every dispatch of the gate (all workflows are manual-only, TESS-00081).

### Scratch state

Each run creates a private `mktemp -d` work directory under `$TMPDIR` (default `/tmp`) holding the build
logs, per-language results, the record-count table and the C/C++/Go/Rust runner binaries (copied there
after building; the Rust target directory is taken from `cargo metadata`, so `CARGO_TARGET_DIR` is
honoured). It is removed on exit. Two concurrent runs therefore never read each other's results. Every
build step is `&&`-chained, so any failing step fails the language; the Rust runner binaries and the
CPython extension `.so` are deleted before building so a failed build cannot leave a stale artefact under
test.

## Vector record counts (frozen append-only; see `tools/scripts/check-vector-freeze.sh`)

| project | file | records |
|---------|------|--------:|
| ostrakon-id | decode.json | 10 |
| ostrakon-id | encode_b64url.json / decode_b64url.json | 10 / 10 |
| ostrakon-id | encode_crockford.json / decode_crockford.json | 10 / 28 |
| ostrakon-id | invalid.json | 45 |
| ostrakon-id | hlc_overflow.json | 4 |
| ostrakon-id | hlc_drift.json | 3 |
| ostrakon-id | hlc_merge.json | 41 |
| ostrakon-id | min_timestamp.json | 6 |
| ostrakon-hash | tessera_hash_hash_only.json | 8 |
| ostrakon-hash | tessera_hash_decode.json | 16 |
| ostrakon-hash | tessera_hash_encode_b64.json / tessera_hash_decode_b64.json | 15 / 15 |
| ostrakon-hash | tessera_hash_encode_crockford.json / tessera_hash_decode_crockford.json | 15 / 30 |
| ostrakon-hash | tessera_hash_invalid.json | 24 |
| ostrakon-hash | tessera_hash_verify.json | 15 |
| ostrakon-seal | decrypt.json | 9 |
| ostrakon-seal | peek_header.json | 5 |
| ostrakon-seal | invalid.json | 32 |
| ostrakon-seal | kyberslash_regression.json | 1 |
| ostrakon-seal | ad_binding.json | 6 |
| ostrakon-seal | commitment.json | 3 |
| ostrakon-seal | min_timestamp.json | 4 |
| ostrakon-seal | hybrid_decrypt.json / hybrid_ad_binding.json / hybrid_peek_header.json | 4 / 4 / 1 |
| ostrakon-seal | encrypt.json / hybrid_encrypt.json (TSEAL-00063) | 16 / 10 |

Totals: ostrakon-id 97, ostrakon-hash 138, ostrakon-seal 68 (58 standard + 9 hybrid + 1 kyberslash).
Hybrid `hybrid_*.json` files are filtered per language by `hybrid_supported()` in `run.sh`
(python/go/rust/c today).

## Encrypt direction: runners report, the judge decides (TSEAL-00063)

For `encrypt` records in `encrypt.json` / `hybrid_encrypt.json` a seal runner does not decide:
it encrypts the inputs twice through its port's public API and prints
`ENC <name> <envelope1_hex> <envelope2_hex>`. `run.sh` pipes such a file's runner output through
[`seal_encrypt_judge.py`](seal_encrypt_judge.py), which checks the header fields against the
inputs, the envelope length and on-wire AD, that the two KEM ciphertexts differ, and that the
Python reference decrypts both, and replaces each `ENC` line with PASS or FAIL before the counts
are reconciled. A runner printing `PASS` for an `encrypt` record itself is a FAIL. Byte-exact
encrypt KATs (`ostrakon-seal/conformance/vectors/unit/encrypt_kat.json`) are not harness input:
they need fixed KEM randomness, which only each port's private unit-test seam may take. See
[ostrakon-seal/conformance/README.md](../../ostrakon-seal/conformance/README.md#encrypt-direction-tseal-00063).

## Runners report, the library decides (TESS-00058)

A runner hands every input to the library under test and reports what came back; it never decides
a reject itself. Binary reject records go to the port's binary entry point with the bytes as given
(C++ `from_bytes`, TypeScript `decode()`, Java constructors, CPython `validate()` /
`ostrakon_hash_validate()`), with no runner-side length or variant test. Text-form reject records
go to the text decoder alone, never chained into `decode()`. A missing record key is a FAIL, never
a skipped comparison. The CPython runner exits 2 unless the compiled `ostrakon_id_ext` is loaded.
The C runner still pre-checks lengths because the C ABI takes fixed-size buffers with no length
argument (binary inputs and the OstrakonHash text decoders; the OstrakonID text decoders go through
the length-checked `_n` variants): it reports a wrong length as `err INVALID_ENCODING runner length
check ...`. Error classes (`expected_error`) are compared for every OstrakonID/OstrakonHash runner
(next section).

## Runners report, the judge decides (TESS-00061, TESS-00068)

For OstrakonID and OstrakonHash vector files no runner prints PASS/FAIL (Python, Go and Rust since
TESS-00061; C, C++, TypeScript, Java and the CPython extension since TESS-00068). Each prints one
report line per record and exits 0 (2 on a usage, read or JSON error):

```text
<name> ok <value>...         the library returned (decoded fields, hex, string or true/false)
<name> err <CLASS> [detail]  the library refused
<name> unsupported <why>     the runner cannot execute the record (doc pseudo-records)
```

`run.sh` pipes that output through [`judge.py records <vectors.json>`](judge.py), which owns the
expected values and the error classes and prints the PASS/FAIL/SKIP lines the harness counts. The
closed error enum for OstrakonID and OstrakonHash follows the Python reference's exception classes:
`INVALID_ENCODING` (length, alphabet, pad bits, non-ASCII; a port's separate "invalid length" error
maps here), `UNKNOWN_VARIANT` and `HLC_DRIFT`. The vector's `expected_error` (`InvalidEncoding`,
`UnknownVariant`) or `expects_error` (`HLC_DRIFT`) must equal the reported class. A runner reports
any other library error as `err UNMAPPED ...` and a broken record (missing key, bad hex) as
`err HARNESS ...`; neither is in the enum, so both FAIL. A runner that prints PASS/FAIL/SKIP for a
record itself, a second line for a record, a line for a name that is not in the file, or no line
for a record are FAILs too. For `hlc_overflow` the runner reports the generated 41-byte ID and the
judge decodes it with the Python reference (variant `0x02`, `l`, `c`).

**The C, C++ and Java runners read no JSON** (harness-core-12). Their old string-search readers
did not unescape JSON and the C one skipped a comparison when a key was missing. `run.sh` now
pipes [`judge.py feed <vectors.json>`](judge.py) into them (invoked with `-` for stdin): Python's
`json` module parses the file and emits one line of inputs per record,

```text
<name> <op> key=value ...      e.g.  drift_60001ms_rejected hlc_overflow start.l_old=i:1700000000000 ...
```

with `s:<hex of the UTF-8 bytes>` for strings, `i:<decimal>` for integers, `true`/`false`/`null`,
dotted keys for nested objects, `-` for a record without `op`, and **no** key starting with
`expect`, so a fed runner has nothing to compare against. A missing input field is reported as
`err HARNESS no <key>`. `judge.py feed` exits 2 on a record it cannot express (a name or op with
whitespace, a non-identifier key, a float).

Each runner maps its port's errors onto the enum through the library's typed errors. Three
library gaps surfaced and were fixed in TESS-00068: the C++ (`ostrakon_hash::OstrakonHashError`)
and Java (`IllegalArgumentException`) OstrakonHash ports threw one class for every failure, and the
CPython extension raised the bare `OstrakonIdError` base for every OstrakonHash failure. They now
throw `InvalidEncodingError` / `UnknownVariantError` (C++ also `RangeError` for `hash_at`; Java
keeps a plain `IllegalArgumentException` for `hashAt` range errors), each a subclass of the old
type, so existing catch sites still work.

Run one file by hand:

```bash
python3 tools/conformance/python/python_runner.py ostrakon-id/conformance/vectors/invalid.json |
    python3 tools/conformance/judge.py records ostrakon-id/conformance/vectors/invalid.json
# fed runners (C shown; C++ and Java take the same `-` argument)
python3 tools/conformance/judge.py feed ostrakon-id/conformance/vectors/invalid.json |
    tools/conformance/c/conformance_runner - |
    python3 tools/conformance/judge.py records ostrakon-id/conformance/vectors/invalid.json
```

`judge.py totals verify|update` is the pinned-totals step `run.sh` calls (it runs `expected.py`'s
verify/update; `expected.py grow` stays the pin-growth check). `test_judge.py`
(`validator:conformance-judge` in `tools/check/all.sh`) plants wrong reports and checks each one
FAILs, and checks the feed format. Still on the self-judging path: every OstrakonSeal runner
(which already compares `error_kind`; `encrypt` records go through `seal_encrypt_judge.py`) and
the v2 draft ops.

## OstrakonMark (TMARK-00015)

`run.sh` feeds `ostrakon-mark/conformance/vectors/*.json` (spec v0.2, experimental, pre-1.0) to the
languages listed in `mark_runner_cmd()`: **Python** (the reference,
[`python/mark_runner.py`](python/mark_runner.py)), **Rust** (Tier 1,
[`rust/src/bin/ostrakon_mark_runner.rs`](rust/src/bin/ostrakon_mark_runner.rs)), **Go** (Tier 1,
[`go/ostrakon_mark_runner/main.go`](go/ostrakon_mark_runner/main.go), TMARK-00017, T4.10) and
**TypeScript** (conformance-only, [`typescript/mark_runner.ts`](typescript/mark_runner.ts)); C, C++,
Java and the CPython extension have no OstrakonMark port and skip the directory.
The mark runners follow the report protocol above, and `run.sh` always pipes them through
[`judge.py mark-records <vectors.json>`](judge.py), whose rules live in
[`mark_judge.py`](mark_judge.py):

- the closed error enum is the 13 SPEC §10 codes (taken from the Python reference); a record with
  `error` must be refused with exactly that code, any `ok` for it FAILs, and `err UNMAPPED` /
  `err HARNESS` always FAIL;
- `ok` values are fixed per op (see the `mark_judge.py` docstring): an `allocate` record also reports
  the round trip through `index_of`, the record, both record strings, the text form,
  `mark_for_record`, and `verify_binding` on the right tag and on a tag with one bit flipped; a
  `pattern` record reports the range call and one `pattern_bit` call per segment; every §5.3 bound
  is reported as the exact fraction plus the 16 hex digits of its IEEE 754 binary64 encoding, so no
  port's float formatting is involved;
- records name no key: each runner derives the asset key with its own `derive_asset_key` from the
  `asset_key` record of the sibling `context.json`, and `invalid.json` records default to profile
  MS40, MODE `0x01`, epoch 1, as `gen_vectors.apply_op` does.

The Rust runner reports `unsupported` for the three `invalid.json` records whose input the Rust API
types cannot hold (`pattern_segment_2_64`, `score_segment_2_64`: a segment of `2^64` for `u64`;
`score_negative_variant`: a variant of `-1` for `u8`); the Go runner reports `unsupported` for the
two `2^64` segment records only (its `Observation.Variant` is an `int`, so the library itself refuses
`-1` with `BAD_OBSERVATION`). `expected.json` allow-lists exactly those names per language. A decoded or scored mark is still not evidence (SPEC §5.5 is suspended).

The OstrakonMark vectors are **unfrozen** until spec v0.2 is accepted (T4.11): the freeze check
reports their differences without failing (`[[unfrozen]]` in `freeze-exceptions.toml`), and
`expected.py grow` ignores the pins of every `[[unfrozen]]` project, so a rewrite of the mark vectors
only needs a re-pin. Deleting the `[[unfrozen]]` entry at the freeze turns both checks on.

Run one file by hand:

```bash
python3 tools/conformance/python/mark_runner.py ostrakon-mark/conformance/vectors/invalid.json |
    python3 tools/conformance/judge.py mark-records ostrakon-mark/conformance/vectors/invalid.json
```

## Coverage added by TESS-00009 (2026-06-10)

- **String-form unknown-variant records** (TP-027/TP-028/TP-029): `invalid.json` (+10) and
  `tessera_hash_invalid.json` (+10) now carry Base64URL and Crockford encodings of reserved
  variant bytes (0x00, 0x05, 0xFF) plus binary mid-range reserved bytes (0x05, 0x10, 0x7F, 0xFE,
  TP-044). Text decoders MUST reject these at decode; the cpython runner now calls the
  extension's own `validate()` / string decoders instead of reimplementing the check (TP-027).
- **HLC drift KATs** (TP-043): new `hlc_drift.json`. Boundary semantics pinned: a peer EXACTLY
  `+60_000 ms` ahead is ACCEPTED (strict `>` comparison); `+60_001 ms` MUST fail with the
  language's HLC drift error. Records with `"expects_error": "HLC_DRIFT"` use the existing
  `hlc_overflow` op; every runner treats generation success on such a record as FAIL.
- **OstrakonSeal truncation + boundary KATs** (TP-045/TP-046): `invalid.json` (+4: mid-KEM_CT,
  mid-AEAD_CT, one byte short of the commit tag, and a wrong-`KEM_CT_LEN`-with-valid-header
  record — all `INVALID_LEN`), `decrypt.json` (+2: 64 KiB plaintext, `MAX_AD_LEN` = 65536 AD),
  `peek_header.json` (+1: `ctr=0xFFFF`).

## Regenerating vectors

Each project has one generator script; all three take `--write` (TP-113) and default to a
**dry run** that only reports what would change:

```bash
python3 ostrakon-id/conformance/scripts/generate.py [--write]
python3 ostrakon-hash/conformance/scripts/generate_ostrakon_hash.py [--write]
python3 ostrakon-seal/conformance/scripts/generate.py [--write]
```

After any `--write`, run `bash tools/scripts/check-vector-freeze.sh` — committed records are
frozen append-only (see [Vector freeze](#vector-freeze)). The OstrakonSeal generator also takes `--check`, which regenerates in memory
and fails unless every shipped record reproduces byte for byte (77/77 since TSEAL-00056; run by
`conformance.yml`).

## Vector freeze

`tools/scripts/check-vector-freeze.sh` (TESS-00041) enforces the append-only contract on every
`<project>/conformance/vectors/**/*.json` file. It compares a **base ref** with a **target** (the
working tree, or a commit given with `--target`):

```bash
bash tools/scripts/check-vector-freeze.sh                    # base = merge-base(HEAD, origin/main)
bash tools/scripts/check-vector-freeze.sh origin/main        # base = that ref, as given
bash tools/scripts/check-vector-freeze.sh --merge-base main  # base = merge-base(HEAD, main)
bash tools/scripts/check-vector-freeze.sh --last-tag         # base = last tag reachable from HEAD (release check)
bash tools/scripts/check-vector-freeze.sh --merge-base origin/main --target HEAD   # committed state only
bash tools/scripts/tests/test-check-vector-freeze.sh         # self-test (throwaway repo, 37 cases)
```

Exit status: `0` OK, `1` freeze violation, `2` usage or configuration error (for example
`--last-tag` with no tag yet). Needs Python 3.11+.

- **Keys, not paths.** A record is keyed by project, file stem and record `name` (`name~2` for a
  repeated name, `#<index>` for a record without a name). Top-level object members are records too
  (`$.<member>`), so dict-shaped files such as `ostrakon-mark/conformance/vectors/context.json` are
  covered. A file may move anywhere inside its project's `conformance/vectors/` tree; two files with
  the same stem in one project are ambiguous and fail.
- **Byte-identical.** Records compare as canonical JSON: members sorted and whitespace ignored, but
  numbers keep their exact source text (`1` is not `1.0`) and duplicate keys fail. Changing a file's
  shape (list to `{"records": [...]}` or back) fails.
- **Exceptions.** [`freeze-exceptions.toml`](freeze-exceptions.toml) is the only way to relax the
  freeze. `[[exception]]` lets a listed record (or a whole file, `record = "*"`) be absent; every
  entry needs a decision-record link. Mutations are never exempt: correct an erratum by withdrawing
  the old record there and appending a corrected one under a new name. `[[project_move]]` maps
  pre-rename directories (`tessera-*` to `ostrakon-*`, TESS-00039) so history from before the rename
  still compares. `[[unfrozen]]` marks projects whose vectors are not frozen yet: OstrakonMark is
  **pre-1.0, unfrozen until spec v0.2 is accepted (T4.11)**; its differences are printed as `unfrozen-change` and never fail.

See also: [.claude/skills/ostrakon-conformance/SKILL.md](../../.claude/skills/ostrakon-conformance/SKILL.md),
[ostrakon-id/conformance/README.md](../../ostrakon-id/conformance/README.md),
[ostrakon-seal/conformance/README.md](../../ostrakon-seal/conformance/README.md).

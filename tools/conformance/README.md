# tools/conformance — Cross-language KAT harness

Single entrypoint: [`run.sh`](run.sh). It builds every per-language runner and feeds every
`*/conformance/vectors/*.json` file (tessera-id, tessera-hash, tessera-seal) to each language,
enforcing exit codes AND a per-file record-count reconciliation (`PASS+FAIL+SKIP == record count`,
TESS-00007 / TP-020) so a crashed or undercounting runner can never contribute a silent `0/0`.

```bash
bash tools/conformance/run.sh                                         # all 8 languages
TESSERA_CONFORMANCE_SKIP="cpython java cpp typescript" bash tools/conformance/run.sh   # alpha quick loop
```

## Pinned totals and SKIP allow-list (TESS-00035)

[`expected.json`](expected.json) is the expected result of a green run, pinned per language and per
vector file (repo-relative path):

```json
{"<lang>": {"<project>/conformance/vectors/<file>.json": {"pass": 10, "skip": 1, "skip_ids": ["doc"]}}}
```

After the per-file record-count reconciliation, `run.sh` hands every (language, file) result to
[`expected.py verify`](expected.py) and fails the run when:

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
TESSERA_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh
```

Pins may only grow: [`tools/scripts/check-expected-growth.sh <base-ref>`](../scripts/check-expected-growth.sh)
fails when a language or file pin disappears or a PASS count drops against the base ref; `conformance.yml`
runs it on every pull request. Documentation does not restate the totals — read them from the harness
summary or from `expected.json`.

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
| tessera-id | decode.json | 10 |
| tessera-id | encode_b64url.json / decode_b64url.json | 10 / 10 |
| tessera-id | encode_crockford.json / decode_crockford.json | 10 / 21 |
| tessera-id | invalid.json | 23 |
| tessera-id | hlc_overflow.json | 4 |
| tessera-id | hlc_drift.json | 3 |
| tessera-id | min_timestamp.json | 6 |
| tessera-hash | tessera_hash_hash_only.json | 8 |
| tessera-hash | tessera_hash_decode.json | 16 |
| tessera-hash | tessera_hash_encode_b64.json / tessera_hash_decode_b64.json | 15 / 15 |
| tessera-hash | tessera_hash_encode_crockford.json / tessera_hash_decode_crockford.json | 15 / 30 |
| tessera-hash | tessera_hash_invalid.json | 24 |
| tessera-hash | tessera_hash_verify.json | 15 |
| tessera-seal | decrypt.json | 9 |
| tessera-seal | peek_header.json | 5 |
| tessera-seal | invalid.json | 32 |
| tessera-seal | kyberslash_regression.json | 1 |
| tessera-seal | ad_binding.json | 6 |
| tessera-seal | commitment.json | 3 |
| tessera-seal | min_timestamp.json | 4 |
| tessera-seal | hybrid_decrypt.json / hybrid_ad_binding.json / hybrid_peek_header.json | 4 / 4 / 1 |

Totals: tessera-id 97, tessera-hash 138, tessera-seal 68 (58 standard + 9 hybrid + 1 kyberslash).
Hybrid `hybrid_*.json` files are filtered per language by `hybrid_supported()` in `run.sh`
(python/go/rust/c today).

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
- **TesseraSeal truncation + boundary KATs** (TP-045/TP-046): `invalid.json` (+4: mid-KEM_CT,
  mid-AEAD_CT, one byte short of the commit tag, and a wrong-`KEM_CT_LEN`-with-valid-header
  record — all `INVALID_LEN`), `decrypt.json` (+2: 64 KiB plaintext, `MAX_AD_LEN` = 65536 AD),
  `peek_header.json` (+1: `ctr=0xFFFF`).

## Regenerating vectors

Each project has one generator script; all three take `--write` (TP-113) and default to a
**dry run** that only reports what would change:

```bash
python3 tessera-id/conformance/scripts/generate.py [--write]
python3 tessera-hash/conformance/scripts/generate_tessera_hash.py [--write]
python3 tessera-seal/conformance/scripts/generate.py [--write]
```

After any `--write`, run `bash tools/scripts/check-vector-freeze.sh` — committed records are
frozen append-only. The TesseraSeal generator also takes `--check`, which regenerates in memory
and fails unless every shipped record reproduces byte for byte (69/69 since TSEAL-00053; run by
`conformance.yml`).

See also: [.claude/skills/tessera-conformance/SKILL.md](../../.claude/skills/tessera-conformance/SKILL.md),
[tessera-id/conformance/README.md](../../tessera-id/conformance/README.md),
[tessera-seal/conformance/README.md](../../tessera-seal/conformance/README.md).

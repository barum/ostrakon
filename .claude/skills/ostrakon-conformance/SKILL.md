---
name: ostrakon-conformance
description: This skill should be used when the user wants to "run the conformance harness", "regenerate KAT vectors", "add a new conformance test", "debug a cross-language mismatch", "fix a failing conformance runner", "skip a language in conformance", "update conformance for a new variant", "add a hybrid_*.json vector", "flip a language to hybrid-supported", or any task that touches tools/conformance/, the per-language runners, or the JSON KAT vectors under ostrakon-id/conformance/vectors/, ostrakon-hash/conformance/vectors/, and ostrakon-seal/conformance/vectors/.
version: 1.4.0
created: 2026-05-20T00:00:00Z
updated: 2026-12-04T19:00:00Z
---

# ostrakon-conformance — Cross-language KAT harness

The conformance harness is the single quality signal that catches polyglot drift. It's part of the merge gate: `.github/workflows/conformance.yml` runs on every pull_request and push to main, its `cross-language` job runs the full eight-language harness via `bash tools/check/all.sh harness` (blocking, no `continue-on-error`), and the `verdict` job — the one required check — aggregates it with lint, validators and every port's unit suite (TESS-00040) and should be the first thing you run when changing wire/encoding/generator behavior. See umbrella discipline in [../../../CLAUDE.md](../../../CLAUDE.md).

## Layout

- **Entrypoint**: [tools/conformance/run.sh](../../../tools/conformance/run.sh)
- **Runners**: [tools/conformance/<lang>/](../../../tools/conformance/) — one per language: python, c, cpp, go, rust, typescript, java, cpython. OstrakonSeal has dedicated per-language runners **only** for python, c, go, rust at `tools/conformance/<lang>/ostrakon_seal_runner*`. C++/TypeScript/Java/CPython ext have **no** ostrakon-seal runner, so the harness **skips** the OstrakonSeal vector directory for them (they run ostrakon-id/ostrakon-hash only). There is no Python-runner fallback for OstrakonSeal.
- **Vectors**:
  - OstrakonID: [ostrakon-id/conformance/vectors/](../../../ostrakon-id/conformance/vectors/)
    - `decode.json` — 41-byte hex → field decomposition
    - `encode_b64url.json`, `decode_b64url.json` — Base64URL round-trip
    - `encode_crockford.json`, `decode_crockford.json` — Crockford Base32 round-trip
    - `invalid.json` — malformed inputs, expected per-impl errors (includes OstrakonSeal `0x04` cross-rejection). Since TID-00024 it also carries non-ASCII Crockford records (U+0131, U+017F, U+00DF) in two shapes — 66 code points and 66 UTF-8 bytes — so both code-point-counting and byte-counting ports reach their character check. This file is written as **raw UTF-8** (`ensure_ascii=False`) because the C/C++ runners' minimal JSON scanners do not decode `\uXXXX`; runners must read it as UTF-8 (the Python runners pass `encoding="utf-8"`).
    - `hlc_overflow.json` — HLC counter saturation regression (OSTRAKON_ID-00001)
    - `min_timestamp.json` — `MIN_TIMESTAMP_MS` helper vectors (OSTRAKON_ID-00013)
  - OstrakonHash: [ostrakon-hash/conformance/vectors/](../../../ostrakon-hash/conformance/vectors/) — analogous coverage. Includes OstrakonSeal `0x04` cross-rejection in `tessera_hash_invalid.json`.
  - OstrakonSeal: [ostrakon-seal/conformance/vectors/](../../../ostrakon-seal/conformance/vectors/)
    - `decrypt.json` — KAT round-trip for suites 0x01/0x02
    - `ad_binding.json` — positive + negative AD binding
    - `peek_header.json` — structural header parsing
    - `invalid.json` — bad variant, bad suite, truncated, AD mismatch
    - `commitment.json` — UtC tag KATs
    - `min_timestamp.json` — shape-based helper vector
    - `kyberslash_regression.json` (1 record, append-only) — KyberSlash-class ML-KEM decaps negative KAT; timing flatness is `timing-histogram.py`'s job
    - `hybrid_decrypt.json` (4 records) — KAT round-trip for hybrid suite `0x06`
    - `hybrid_ad_binding.json` (4 records) — hybrid AD binding positive + negative
    - `hybrid_peek_header.json` (1 record) — hybrid header parse
    - `key_interchange.json` (8 records, TSEAL-00056) — seed → public key (0x01/0x02/0x06), one seed-only envelope every port must open, `BAD_KEY` for expanded-only keys and for a seed paired with a foreign public key, the 86-byte seed-only PKCS#8. Not a `hybrid_*` file: every seal runner must handle its suite-`0x06` records. Runners load private keys from `private_key_seed_hex`; the expanded `private_key_hex` is legacy material
- **Agent guard-rail (TESS-00043)**: the committed [.claude/settings.json](../../settings.json) denies the Edit/Write/NotebookEdit tools on `/*/conformance/vectors/**`. Append records by running the project's generator script, never by hand-editing a vector file. The rule binds only Claude's file tools, not shell commands; `tools/scripts/check-vector-freeze.sh` and the `verdict` merge gate in `conformance.yml` remain the controls.
- **Schema docs**: [ostrakon-id/conformance/README.md](../../../ostrakon-id/conformance/README.md), [ostrakon-seal/conformance/README.md](../../../ostrakon-seal/conformance/README.md).

## Hybrid suite `0x06` skip logic

`tools/conformance/run.sh` filters `hybrid_*.json` vector files per language via [`hybrid_supported()`](../../../tools/conformance/run.sh):

```bash
hybrid_supported() {
    case "$1" in
        python) return 0 ;;   # TSEAL-00021, v1.2
        rust)   return 0 ;;   # TSEAL-00028, v1.3
        go)     return 0 ;;   # TSEAL-00029, v1.3
        c)      return 0 ;;   # TSEAL-00030, v1.4
        *)      return 1 ;;   # C++/TS/Java/CPython ext — no seal runner
    esac
}
```

Languages without hybrid skip the `hybrid_*.json` files entirely and must reject suite `0x06` as `UNKNOWN_SUITE` for non-hybrid envelopes. When porting hybrid to a new language: (1) implement hybrid in the language, (2) update the language's conformance runner to accept 96-byte seeds (the standard runners hard-coded `len(seed) != 64`), (3) flip the language's `hybrid_supported()` entry, (4) re-pin with `OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1` and check that the only `expected.json` change is the three new `hybrid_*.json` entries for that language.

## Expected totals (pinned, not prose)

The harness pins its own totals in [`tools/conformance/expected.json`](../../../tools/conformance/expected.json) (TESS-00035): per language and vector file, the exact PASS and SKIP counts and the `skip_ids` allow-list. `run.sh` fails when a count differs, a SKIP is not allow-listed, a runner SKIPs an unknown op, or a vector file is unpinned/missing. Do **not** write PASS totals into docs, skills or whitepapers — point at the harness output or `expected.json`.

C++, TypeScript, Java, CPython ext have no ostrakon-seal runner, so they **skip the OstrakonSeal vector directory entirely** (they run ostrakon-id/ostrakon-hash only). Only python/c/go/rust run OstrakonSeal conformance.

After appending vectors: `OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh`, review the `expected.json` diff (only the new records' files should move, and only upward), commit it with the vectors. `tools/scripts/check-expected-growth.sh <base>` (run on PRs by `conformance.yml`) rejects any pin that shrinks.

## Run it

```bash
# Full harness (8 languages × 3 projects: ostrakon-id + ostrakon-hash + ostrakon-seal)
bash tools/conformance/run.sh

# Skip slow toolchains locally — useful when CPython ext or Java JDK isn't installed
OSTRAKON_CONFORMANCE_SKIP="cpython java" bash tools/conformance/run.sh

# Per-language manual run (after building the runner)
tools/conformance/python/run.py ostrakon-id/conformance/vectors/decode.json
```

Exit code 0 = all languages green and every count matches `expected.json`. 1 = a runner failed or a pin mismatched (`EXPECTED MISMATCH` / `UNKNOWN OP` lines name the language, file and records). 2 = a build failed (the build log is printed on stderr). Each run uses a private `mktemp -d` work directory, so concurrent runs are safe.

## When to update vectors

You **regenerate vectors** when:

- A new variant byte is allocated ([[variant-bytes]] in memory).
- A new encoding length / form is added.
- An error message or error-code mapping changes for `invalid.json`.
- A new property is being asserted (e.g., monotonicity under a specific clock pattern).

You **don't** regenerate when fixing a per-language bug that brings an outlier back to the spec — the vectors are already right; the outlier was wrong.

### Regeneration workflow

1. Land the change in the Python reference first (`ostrakon-id/python/ostrakon_id.py` or `ostrakon-hash/python/ostrakon_hash.py`).
2. Use the Python reference to emit fresh JSON vectors. Each vector file has a `tools/`-side generator under `ostrakon-id/conformance/` or a script noted in `ostrakon-id/conformance/README.md`.
3. Commit the regenerated JSON **verbatim** — don't reformat. Vector files are byte-pinned by design. Then run `bash tools/scripts/check-vector-freeze.sh` (base = merge-base with `origin/main`; `--last-tag` for releases). It keys records by project + file stem + `name` (dict-shaped files by top-level member), so moving a file inside its project's `vectors/` tree is fine but editing, reshaping or removing a record fails. Removal needs an `[[exception]]` with a decision link in `tools/conformance/freeze-exceptions.toml`; edits are never exempt (withdraw + append under a new name). OstrakonMark is `[[unfrozen]]` (pre-1.0) until T4.7. Self-test: `bash tools/scripts/tests/test-check-vector-freeze.sh`.
4. Run `bash tools/conformance/run.sh` until all languages pass against the new vectors.
5. Re-pin the totals: `OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 bash tools/conformance/run.sh`, then commit `tools/conformance/expected.json` with the vectors (pins may only grow).
5. If a language can't pass without a port: do the port. Don't widen the vector to accept the outlier's output.

## When to add a new vector

For any bug fix or new feature: add at least one positive and one negative KAT entry that would have caught the bug. Specifically:

- **Variant byte work** → entry in `invalid.json` for each newly-reserved byte (OstrakonID and OstrakonHash decoders both).
- **Encoding work** → entry in the relevant encode/decode file with the exact string and 41/73-byte payload.
- **Generator work (timing, locking, drift)** → entry in `hlc_overflow.json` or a new file documented in the conformance README.
- **Helper functions** (`min_timestamp` style) → dedicated vector file, indexed in the conformance README.

## Schema reminder

Each vector file is a JSON array of records. Common fields:

```json
{
  "name": "human-readable id, must be unique within the file",
  "op": "decode | encode_b64url | encode_crockford | ...",
  "input_hex": "...",          // for decode-from-bytes
  "input_str": "...",          // for decode-from-encoded
  "expected": { ... },         // op-specific
  "should_fail": false,
  "error_kind": "UNKNOWN_VARIANT | BAD_LENGTH | ..."   // when should_fail
}
```

OstrakonHash op-name strings in the `op` field are `tessera_hash_*` (e.g. `tessera_hash_decode`, `tessera_hash_encode_b64`); these must match the dispatch keys in every runner exactly. The op names and the `tessera_hash_*.json` vector file names keep their pre-rename prefix on purpose: they are frozen vector content (TESS-00039 renamed the project to Ostrakon but moved vector files only with their directory, byte-identical). `tools/scripts/check-vector-freeze.sh` maps the old project directories to the new ones (the `[[project_move]]` entries in `tools/conformance/freeze-exceptions.toml`) when the base ref predates the move. Refer to [ostrakon-id/conformance/README.md](../../../ostrakon-id/conformance/README.md) for the authoritative schema.

## Debugging a red runner

1. `bash tools/conformance/run.sh 2>&1 | tee /tmp/conf.log`
2. Find the first failing record — runners print `FAIL <file>#<index>: <name>` then a diff.
3. Open the offending vector. Compare against the Python reference output for the same input.
4. If Python disagrees with the vector: the vector is out of date — regenerate.
5. If Python matches the vector but another language disagrees: fix that language. Per [[authority-order]], Python is right.
6. After the fix, re-run the full harness — don't trust a single-language pass.

## Skipping locally

`OSTRAKON_CONFORMANCE_SKIP="lang1 lang2 ..."` — space-separated language ids matching subdirs of `tools/conformance/`. Useful when:

- CPython extension isn't built (`cpython`).
- Java toolchain not installed (`java`).
- TypeScript deps not installed (`typescript`).

**CI skip shape.** `.github/workflows/conformance.yml` runs the harness with **no** skips: all eight languages, blocking (TESS-00040 removed the old alpha step and the `continue-on-error` full-8 step). Never add `OSTRAKON_CONFORMANCE_SKIP` to CI; a language that cannot be green yet goes in `tools/check/known_red.txt` with a ticket and an expiry. Locally, `OSTRAKON_CONFORMANCE_SKIP` or `bash tools/check/all.sh --langs "python go" harness` narrow a quick loop. Unknown skip tokens produce a WARNING. The summary table has a SKIP column (doc pseudo-records + records a runner cannot execute).

## When you're done

In the PR / commit summary, name:

- Vector files touched (path + brief).
- New positive/negative records added.
- Output of `bash tools/conformance/run.sh` (paste the green tail).
- Whether the Python reference was the source of the new vectors (it should be).

If a PR changes vectors but doesn't touch Python first, that's a process bug — block on it.

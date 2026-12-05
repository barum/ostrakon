# TESS-00079 — Differential fuzzer: the claimed mutations exist, an OstrakonSeal leg, and a gated CI run (fix)

Date: 2026-12-05 · Type: `fix` · Branch: `fix/tess-00079-differential-fuzz` ·
Remediation plan: T7.9 · Closes: `harness-core-11`, `harness-seal-scripts-13`

## Summary

`tools/conformance/DIFFERENTIAL.md` and the header of `tools/scripts/differential-fuzz.sh` said the
generator produced Crockford confusable-folding (`I/L → 1`, `O → 0`) and bad-alphabet inputs. It
produced neither, and the fuzzer had no OstrakonSeal coverage. Both are fixed by implementing what
the documentation claimed and adding the seal leg:

- **Generator moved to a file.** The inline Python heredoc is now
  [tools/scripts/differential_fuzz_gen.py](../../tools/scripts/differential_fuzz_gen.py) (SPDX
  header, `argparse`), with two legs, `idhash` and `seal`.
- **Confusable folding.** A canonical Crockford OstrakonID or OstrakonHash string rewritten with
  `I`/`i`/`L`/`l` for `1`, `O`/`o` for `0` and random lower case; the Python reference decodes it to
  the original bytes, so every port must (`decode_crockford` / `tessera_hash_decode_crockford`
  records).
- **Bad alphabet.** One character replaced by one outside the alphabet: Crockford `U`/`u`,
  punctuation, and the non-ASCII characters whose case mapping lands on a Crockford letter (U+0131,
  U+017F, U+00DF, U+0130) or that look like one (fullwidth `I`/`L`/`O`); Base64URL `+`, `/`, `=`,
  punctuation and non-ASCII. Every port must reject (`validate_invalid` records, with the
  reference's error class).
- **Gaps closed along the way:** OstrakonHash now also gets non-canonical Base64URL pad bits and
  over-long binary; the variant mutations include `0x05` and `0x06`.
- **OstrakonSeal leg (decrypt side).** Seed envelopes are the valid `decrypt` records of the frozen
  `decrypt.json`, `hybrid_decrypt.json`, `ad_binding.json` and `hybrid_ad_binding.json` (suites
  `0x01`, `0x02`, `0x06`). Each record applies one structural mutation (random or boundary
  truncation, trailing bytes, variant byte, suite byte including a key/suite mismatch,
  `kem_ct_len` and `ad_len` fields, bit flips, random byte runs, header bit flips, a different
  expected AD, a different key of the same suite, or none). The Python reference decides each one:
  `decrypt` with the plaintext, or `decrypt_should_fail` with the reference's `error_kind`. The
  records go to the seal runners of the Tier 1 ports (Python, Go, Rust) by default; the C seal
  runner can be added with `OSTRAKON_DIFF_SEAL_LANGS`.
- **Stricter verdict.** A `SKIP`, or a result count different from the record count, is now a
  divergence (a record that was not checked is not agreement). Runner stderr goes to its own log:
  merged into stdout, Python's `base64` `FutureWarning` landed inside a result line on one large run
  and produced a false divergence.
- **Builds like `run.sh`.** Native runners are built into the run's private work directory, Rust
  through `cargo metadata`'s target directory (the script used to run `$ROOT/target/release`, which
  ignores `CARGO_TARGET_DIR`), and the work directory honours `TMPDIR`.
- **Gated in CI with a bounded run.** New check `harness:differential-fuzz` in the `harness` stage
  of `tools/check/all.sh` (so the `cross-language` job and `verdict` gate on it): 200
  OstrakonID/OstrakonHash inputs for the selected ports, 150 OstrakonSeal mutations for the
  selected Tier 1 ports, seed = `HEAD` commit, capped at 900 s (`timeout 900`; a
  `perl` alarm where GNU `timeout` is missing, as on the macOS platform legs). It runs after `harness:conformance`,
  so its builds are incremental; locally both legs take about a minute.

The same seed now reproduces the same files byte for byte (seed envelopes come from frozen vectors,
every choice from the seed). The generator seeds its RNG with `"<leg>:<seed>"`, so seeds printed by
earlier versions produce different inputs.

## Wire/API changes

None. No library code, no runner, no vector record changes. The differential vectors are written to
a private temporary directory and never to a `conformance/vectors/` directory.

## Migration guidance

- New environment variables: `OSTRAKON_DIFF_SEAL_N` (seal records, default 100),
  `OSTRAKON_DIFF_LEGS` (`idhash seal`), `OSTRAKON_DIFF_SEAL_LANGS` (default `python go rust`; set to
  the empty string for no seal leg). `N`, `OSTRAKON_DIFF_SEED`, `OSTRAKON_DIFF_LANGS` and
  `OSTRAKON_DIFF_SKIP` keep their meaning (`OSTRAKON_DIFF_SKIP` applies to both legs).
- The repro file is now `repro_idhash.json` / `repro_seal.json` instead of `repro.json`.
- A red `harness:differential-fuzz` prints the seed (the `HEAD` commit) and the diverging records;
  rerun with `OSTRAKON_DIFF_SEED=<sha>` and fix the port that disagrees with Python
  ([DIFFERENTIAL.md](../../tools/conformance/DIFFERENTIAL.md)).

## Test plan

- `bash tools/scripts/differential-fuzz.sh` (defaults, random seed): clean; idhash 200/200 PASS on
  all eight languages, seal 100/100 PASS on Python, Go, Rust; about 68 s including builds.
- `N=2000 OSTRAKON_DIFF_SEAL_N=1500 OSTRAKON_DIFF_SEAL_LANGS="python go rust c"` with seeds 1, 2
  and 3: clean on all eight languages and all four seal runners (seed 2 first exposed the
  stderr-interleave problem fixed above).
- The `harness:differential-fuzz` command from `all.sh`, with `CHECK_HARNESS_LANGS` set to all
  eight and to `cpp` alone: clean (the second runs the idhash leg only).
- Planted faults, reverted afterwards: Go OstrakonID no longer folding `l` → two
  `*_id_crockfold` records diverge; Go seal runner reporting `BAD_KEY` as `DECRYPT_FAILED` → five
  `*_suite_*` records diverge.
- Generator determinism: two runs with the same seed write identical files.
- `bash tools/check/all.sh lint validators`; `bash tools/scripts/check-vector-freeze.sh origin/main`.
- The full `tools/conformance/run.sh` was not run locally (shared machine); CI runs it.

## Rollback

Revert the commit. The fuzzer returns to the inline generator without the new mutations or the seal
leg, and `harness:differential-fuzz` disappears from `all.sh`. Nothing else depends on it.

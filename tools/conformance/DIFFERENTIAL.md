# Differential fuzzing across the conformance runners

`tools/scripts/differential-fuzz.sh` (TESS-00016 / TP-097, extended by
TESS-00079) is a cryptofuzz-style differential oracle layered on top of the
cross-language conformance runners. Ostrakon has several first-party
implementations of the same normative wire formats; feed the same structured
input to all of them and any disagreement is, by definition, a bug in at least
one of them.

## What it does

1. **Generate** random *structured* inputs with
   `tools/scripts/differential_fuzz_gen.py`, which asks the **Python
   reference** (the repo authority after the whitepaper) for each expected
   result. Two legs, each written to its own throwaway vector file:

   **`idhash`: OstrakonID and OstrakonHash decode surfaces.** Random valid
   binary, Base64URL and Crockford inputs, plus these mutations:
   - wrong or reserved variant byte (any byte the format does not own);
   - truncated and over-long binary buffers;
   - non-canonical Base64URL pad bits (low 2 bits of the final char set), for
     both formats;
   - non-canonical Crockford pad bits, for both formats;
   - **confusable folding:** a canonical Crockford string rewritten with the
     aliases the spec folds (`1` written as `I`, `i`, `L` or `l`; `0` as `O`
     or `o`) and with letters in random lower case. The reference decodes these
     to the original bytes, so every port must as well (`decode_crockford`
     records);
   - **bad alphabet:** one character replaced by a character outside the
     alphabet. For Crockford: `U`/`u`, punctuation, and non-ASCII characters
     whose case mapping lands on a Crockford letter (U+0131 DOTLESS I, U+017F
     LONG S, U+00DF SHARP S, U+0130) or that look like one (fullwidth `I`,
     `L`, `O`). For Base64URL: `+`, `/`, `=`, punctuation and non-ASCII
     look-alikes. Every port must reject these (`validate_invalid` records).

   **`seal`: OstrakonSeal v1 decrypt side.** The seed envelopes are the valid
   `decrypt` records of the frozen `decrypt.json`, `hybrid_decrypt.json`,
   `ad_binding.json` and `hybrid_ad_binding.json` (suites `0x01`, `0x02` and
   `0x06`, with their keys). Each generated record applies one structural
   mutation:
   - truncation at a random length, or at a section boundary ±1 (header,
     KEM ciphertext, AD, last 32 and 16 bytes);
   - trailing random bytes;
   - variant byte (offset 6) set to anything but `0x04`;
   - suite byte (offset 7) set to another assigned suite (a key/suite
     mismatch, `BAD_KEY`) or to any other byte;
   - `kem_ct_len` and `ad_len` header fields (±1, 0, maximum, random);
   - a single bit flip anywhere, a run of random bytes, or a bit flip in the
     timestamp/counter header bytes;
   - a different `expected_ad`;
   - a different key of the same suite (implicit rejection, `DECRYPT_FAILED`);
   - no change (positive control).

   The Python reference decrypts each mutated envelope. A clean decrypt
   becomes a `decrypt` record with the plaintext; a rejection becomes a
   `decrypt_should_fail` record with the reference's `error_kind`
   (`UNKNOWN_VARIANT`, `UNKNOWN_SUITE`, `INVALID_LEN`, `BAD_KEY`,
   `DECRYPT_FAILED`). Every seal runner asserts the error class too, so a port
   that rejects with the wrong class diverges.

2. **Pin the oracle.** The generator checks every record against the Python
   reference before writing it, so a record never claims something Python does
   not do. An OstrakonID/OstrakonHash mutation the reference happens to accept
   is dropped; a seal mutation is labelled with whatever the reference did. A
   reference exception outside its error taxonomy stops the run (exit 2).
3. **Write** the records to a private work directory
   (`${TMPDIR:-/tmp}/ostrakon-differential.XXXXXX/{idhash,seal}.json`). **These
   are never written to a repo `conformance/vectors/` directory.** The shipped
   KAT vectors are the frozen, append-only compatibility contract
   (`tools/scripts/check-vector-freeze.sh`); differential inputs are disposable.
4. **Feed** `idhash.json` to every selected language's general conformance
   runner (`python c cpp go rust typescript java cpython`), through
   `judge.py` exactly as `run.sh` does, and `seal.json` to the selected
   OstrakonSeal runners (default: the Tier 1 ports `python go rust`; `c` also
   has a seal runner and can be added). Runner stderr goes to its own log so a
   warning cannot split a result line.
5. **Diff.** Because *expected* is the Python oracle, any `FAIL` line is a
   divergence from Python (different decoded bytes or plaintext, accept versus
   reject, or a different error class). A `SKIP` (the record was not checked),
   a result count different from the record count, or a crash (non-zero exit
   with no `FAIL` line) is also a divergence.

A clean run exits `0`. Any divergence writes `repro_<leg>.json` (only the
diverging records) and exits `1`, leaving the work directory in place.

## Surface covered

| leg | op | what it differentiates |
|-----|----|------------------------|
| idhash | `decode` / `tessera_hash_decode` | binary wire-form field parsing |
| idhash | `decode_b64` / `tessera_hash_decode_b64` | Base64URL decode |
| idhash | `decode_crockford` / `tessera_hash_decode_crockford` | Crockford decode, including confusable folding and lower case |
| idhash | `validate_invalid` / `tessera_hash_validate_invalid` | reject-path agreement and error class (variant, length, pad bits, bad alphabet) |
| seal | `decrypt` | accepted envelopes decrypt to the same plaintext |
| seal | `decrypt_should_fail` | reject-path agreement and `error_kind` for structurally mutated envelopes |

The seal leg covers the v1 decrypt side only, with the ports that have an
OstrakonSeal conformance runner. C++, TypeScript, Java and the CPython
extension have none (they are conformance-only for OstrakonSeal and consume the
frozen vectors in their own unit suites). The seal v2 draft is covered by the
cross-port matrix (`tools/conformance/seal_v2_matrix.py`), not here. The
per-language structured fuzzers (`ostrakon-seal/{rust/fuzz,go/fuzz_test.go,c/fuzz_decrypt.c}`,
TP-096) remain the coverage-guided complement.

## Usage

```bash
# Both legs, default sizes (200 idhash inputs, 100 seal inputs)
bash tools/scripts/differential-fuzz.sh

# More inputs
N=2000 OSTRAKON_DIFF_SEAL_N=1500 bash tools/scripts/differential-fuzz.sh

# Reproducible: pin the seed (printed on every run)
OSTRAKON_DIFF_SEED=20261205 bash tools/scripts/differential-fuzz.sh

# Subset of languages (quick local loop)
OSTRAKON_DIFF_LANGS="python go rust" bash tools/scripts/differential-fuzz.sh

# Seal leg only, with the C seal runner as well
OSTRAKON_DIFF_LEGS=seal OSTRAKON_DIFF_SEAL_LANGS="python go rust c" bash tools/scripts/differential-fuzz.sh

# Skip slow toolchains (both legs)
OSTRAKON_DIFF_SKIP="cpython java" bash tools/scripts/differential-fuzz.sh
```

The seed is **logged on every run** and is the only state needed to reproduce a
campaign: seed envelopes come from the frozen vectors and every random choice
from the seed, so the same seed writes the same files byte for byte. Re-run
with `OSTRAKON_DIFF_SEED=<printed value>`. (TESS-00079 changed the generator,
so seeds printed by earlier versions produce different inputs.)

## When it finds a divergence

The script writes `repro_idhash.json` and/or `repro_seal.json` (the diverging
records only) into the work dir and prints the path. To reproduce one language
in isolation, feed that file to the language's runner the same way `run.sh`
does, e.g.:

```bash
# OstrakonID/OstrakonHash: every runner only reports; judge.py decides (TESS-00061, TESS-00068)
python3 tools/conformance/python/python_runner.py "$W/repro_idhash.json" |
    python3 tools/conformance/judge.py records "$W/repro_idhash.json"
node tools/conformance/typescript/dist/conformance_runner.js "$W/repro_idhash.json" |
    python3 tools/conformance/judge.py records "$W/repro_idhash.json"
# C, C++ and Java read pre-parsed lines from judge.py feed (no JSON parser)
python3 tools/conformance/judge.py feed "$W/repro_idhash.json" | "$W/bin/c_conformance_runner" - |
    python3 tools/conformance/judge.py records "$W/repro_idhash.json"

# OstrakonSeal: the seal runners assert each record themselves
python3 tools/conformance/python/python_runner.py "$W/repro_seal.json"
"$W/bin/go_ostrakon_seal_runner" "$W/repro_seal.json"
"$W/bin/rust_ostrakon_seal_runner" "$W/repro_seal.json"
```

(`$W` is the work directory the script printed; the native runners it built are
in `$W/bin`.)

Invalid-input records carry the Python reference's error class
(`expected_error` for OstrakonID/OstrakonHash, `error_kind` for OstrakonSeal),
so a runner that rejects with the wrong class diverges too.

Then resolve per the repo authority order (whitepaper → Python → the rest):
the implementation that disagrees with Python is the one to fix. **Never**
change the spec or the Python reference to match an outlier.

If the divergence is a genuine, newly discovered edge case, promote the
minimized input into the **frozen KAT vectors** as a *new appended record*
(append-only freeze discipline, `check-vector-freeze.sh`), so the regression is
locked in. The differential files stay in the work dir; only the curated record
graduates into `conformance/vectors/`.

## CI

The `harness` stage of `tools/check/all.sh` runs it as the check
`harness:differential-fuzz` (TESS-00079), so the `cross-language` job, and
therefore `verdict`, gates on it. The CI run is bounded: 200 OstrakonID/
OstrakonHash inputs for the selected ports (`--langs`, default all eight), 150
OstrakonSeal decrypt mutations for the selected Tier 1 ports, the seed set to
the `HEAD` commit (reproducible from the log, different on every commit), and a
900-second cap (`timeout 900`, or a `perl` alarm where GNU `timeout` is
missing, as on the macOS platform legs). It runs after `harness:conformance`, so the
builds are incremental; on the development machine both legs take about one
minute in total. Run larger campaigns (`N=2000 OSTRAKON_DIFF_SEAL_N=1500`) by
hand before releases and after any change to a decoder or validation path.

## Latest local run

2026-12-05, TESS-00079: seeds `1`, `2` and `3` with `N=2000`,
`OSTRAKON_DIFF_SEAL_N=1500`, idhash on all eight languages and seal on
`python go rust c`: clean. Seed `2` first reported a Python-runner failure
caused by the harness itself (a `FutureWarning` from `base64.urlsafe_b64decode`
on stderr landed inside a stdout result line); the script now keeps runner
stderr separate. Planted faults are caught: Go OstrakonID no longer folding
`l` (two `crockfold` records diverge), and the Go seal runner mapping `BAD_KEY`
to `DECRYPT_FAILED` (five `suite` records diverge).

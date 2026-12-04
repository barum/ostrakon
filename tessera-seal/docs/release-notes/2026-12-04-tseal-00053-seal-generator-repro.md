# 2026-12-04 — TSEAL-00053 — Seal vector generator runs again and reproduces all 69 shipped records

**Type:** `fix(TSEAL-00053)`. Tooling only.
**Scope:** `tessera-seal/conformance/scripts/generate.py`, its README, the two conformance READMEs,
and one new step in `.github/workflows/conformance.yml`. No library code, no vector file, no wire
change.
**Closes:** audit finding `harness-seal-scripts-6` (remediation plan task T2.6).

## Summary

`tessera-seal/conformance/scripts/generate.py` crashed at HEAD, and even before the crash 16 of the 69
shipped seal records could not be regenerated from it. Two of those records reproduced only by
accident: the script copied them back out of the shipped file. This change repairs the generator and adds
a `--check` mode, so the seal vectors are reproducible from the Python reference again.

What was wrong:

1. **Stale assert.** `make_invalid_vectors()` asserted that `peek_header()` *accepts* the
   `wrong_kem_ct_len_valid_header` envelope (KEM_CT_LEN = 4096). TSEAL-00049 made `peek_header()` pin
   KEM_CT_LEN to the suite's ciphertext size, so the assert raised `InvalidLength` and the script died.
   It now checks the raw header field and that `peek_header()` rejects the header with `InvalidLength`.
2. **Hand-appended record.** `kem_ct_len_too_small_valid_header` (TSEAL-00049) was added to
   `invalid.json` by hand. The generator now produces it.
3. **Implicit sender counters.** Several `encrypt()` calls took their counter from the module-level
   `SenderContext`. When `bad_key_suite_mismatch` (PQCK-00035) added an implicit encrypt earlier in
   the run, the counter of every later implicit record shifted by one. That shift changed the nonce,
   tag and commit of all 6 `ad_binding.json` records and of the hybrid records. Every `encrypt()` now
   passes an explicit `sender_counter` equal to the counter in the shipped header.
4. **Unrecorded X25519 ephemerals.** Hybrid suite `0x06` draws its X25519 ephemeral from the OS CSPRNG,
   and the scalars behind the 8 shipped hybrid envelopes were never recorded. Their ephemeral
   **public keys** are now pinned in the generator (`_PINNED_HYBRID_EPH_PK`, 6 distinct keys). The
   generator runs the reference `encrypt()` with a KEM step that keeps ML-KEM-1024 encapsulation on the
   seeded DRBG and computes the X25519 shared secret as `DH(recipient_sk, eph_pk)`, the value the
   sender computed. The combiner, keys, nonce, AEAD ciphertext, tag and commit are all re-derived.
   The ephemeral public key is a captured input, like the seeds. Nothing else is copied from the
   shipped files.
5. **`kyberslash_regression.json` was copied, not generated.** The function copied existing records
   from the shipped file and generated only missing ones, so it could never detect drift. It now
   regenerates every case, with an explicit counter.

The three files previously documented as "not reproducible" (`ad_binding.json`, `hybrid_decrypt.json`,
`hybrid_ad_binding.json`) now reproduce, so the caveat is removed from the READMEs and from `--help`.

`--check` regenerates every file in memory and compares it with the shipped file record by record and
byte for byte. It exits 1 if a record differs, if the generator makes a record that was not
shipped, if a shipped `*.json` is not produced by the generator, or if the file text differs. At
this commit it reports `69/69 shipped records reproduced byte for byte`. The new
`conformance.yml` step runs it on every PR.

## Wire/API changes

None. No library code changed. No vector file changed: `--write` rewrites all ten files with
identical bytes, and `tools/scripts/check-vector-freeze.sh origin/main` passes.

Generator CLI: new `--check` flag, mutually exclusive with `--write`. The script now exits with
`main()`'s return code.

## Migration guidance

None for consumers. If you add seal vectors:

- give every `encrypt()` an explicit `sender_counter`;
- append new cases at the end of a function's case list, so earlier DRBG draws are unchanged;
- pin an X25519 ephemeral for new hybrid envelopes (for example the public key of a fixed scalar);
- run `python3 tessera-seal/conformance/scripts/generate.py --check` before committing.

## Test plan

- `python3 tessera-seal/conformance/scripts/generate.py --check` → `69/69 shipped records reproduced
  byte for byte`, `check: OK`, exit 0.
- Negative check: one hex digit of `hybrid_decrypt.json` was edited by hand (then reverted).
  `--check` reported `68/69`, `MISMATCH hybrid_short`, `check: FAILED`, exit 1.
- `generate.py` (dry run): all ten files `unchanged`. `generate.py --write`: ten files rewritten,
  `git status` clean afterwards.
- `bash tools/scripts/check-vector-freeze.sh origin/main` → OK.
- `tools/conformance/python/python_runner.py` over all ten seal vector files → 69 PASS, 0 FAIL.
- `pytest tessera-seal/python/test_tessera_seal.py` → 70 passed.
- The harness (`tools/conformance/run.sh`) was not run locally because parallel agents share its
  fixed `/tmp` paths. The vectors are byte-identical, so its results cannot change.

## Rollback

Revert the commit. The vectors are unchanged, so a revert affects only the generator, the READMEs
and the CI step. After a revert the generator crashes again at `make_invalid_vectors()`.

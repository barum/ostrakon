# TSEAL-00109 — OstrakonSeal v2: constant-time evidence for random-access opening

**Date:** 2026-12-06 · **Type:** `sec` · **Spec:** SPEC-v2.md §9.2, §11 (steps 5–8, "Random access") ·
**Status:** v2 is a draft; nothing here is frozen.

## Summary

The random-access path (SPEC-v2 §11 "Random access") shipped in Python, Go and Rust (TSEAL-00099),
TypeScript (TSEAL-00105), C (TSEAL-00104) and Java (TSEAL-00106) with a recorded gap, stated in the
TSEAL-00104 note: no canary mutant in any port and no `tools/ct/memcheck.sh` coverage. Its checks
were pinned only by unit tests and `range.json`. This change closes that gap for the ports the
canaries job and the constant-time evidence cover. The earlier release notes stay as written; this
note supersedes their gap statement.

**Canaries (`tools/invariants/canaries.toml`, 28 new, 104 in all).** One mutant per (port,
invariant) for Python, Go, Rust and C, in a block at the end of the manifest:

| Invariant | Mutant | Killed by |
|-----------|--------|-----------|
| `v2-ra-mac-first` | random-access open pre-reads the last payload byte before the header MAC | new killer tests: a source that records its furthest read offset; with the MAC flipped nothing past the header may be read (Python, Go, Rust killer files; C `test_random_access` already had the check) |
| `v2-ra-expected-ad` | AD comparison skipped | `range.json` `ad_mismatch` through the port's seal runner (C also its unit test) |
| `v2-ra-commitment` | payload commitment comparison skipped | `range.json` `commitment_flip` |
| `v2-ra-final-chunk` | final chunk not verified at open (zero plaintext substituted) | `range.json` `final_chunk_flip`, `extended_*`, `truncated_one_byte` |
| `v2-ra-chunk-tag` | on a chunk-tag failure the ciphertext is returned as plaintext | `range.json` `middle_chunk_flip`, `reorder_chunks_0_1`; the chunk-tamper unit tests |
| `v2-ra-padding-zero` | padding check on read removed | `range.json` `crafted_padding_nonzero_middle_chunk` (TSEAL-00108) |
| `v2-ra-spent-reader` | a failed read no longer spends the reader | every runner's `fail_read` check (a later read of offset 0 must fail); the chunk-tamper unit tests |

The header-MAC check itself and the no-retry-after-MAC-failure rule are the same code as the full
open (`open_header` / `_open_header` / `openHeader`), so the existing `v2-header-mac` and
`v2-mac-failure-stop` canaries already cover them on this path. The "swap for a variable-time
comparison" mutants named in the ticket are not canaries: such a mutant keeps the check functionally
correct, so no test, runner or vector can kill it, and a manifest entry claiming otherwise would be
false. For the C port that property is what `tools/ct/memcheck.sh` measures (below); every
random-access canary's `does_not_show` says so. `MAX_ENTRIES` in `run_canaries.py` rises from 80 to
110.

**Memcheck (`tools/ct/memcheck.sh`, `tools/ct/ct_harness_v2.c`).** Three steps for the C
random-access open and read:

- **1c** runs `ct_harness_v2 ra-memcheck` under Memcheck with the same secrets undefined as the full
  open (every candidate's KEM shared secret and the file key, hence every key derived from it).
  `ostrakon_seal_v2_open_random_access_buffer` and `ostrakon_seal_v2_random_access_read` are run for
  every failure class: header MAC, stanza, AD, payload commitment and final chunk at open, and a
  tampered middle chunk on read followed by the spent-reader read. Each runs at 1 KiB and 40 KiB
  (three chunks), plain, signed + padded and anonymous. The only verdicts declassified are the ones
  the code already marks: the commitment, each chunk tag, and a chunk's plaintext once its tag
  verified. The harness prints how many opens (39) and reads (18) it made, and the script requires
  that exact line. A harness that skipped work is therefore red, not vacuously green.
- **2c** plants three leaks in a copy of `ostrakon_seal_v2.c`. Each must be reported or the run
  fails:
  - an early return on the random-access commitment before its verdict is declassified
    (`ra_open_impl`);
  - `memcmp` on that commitment;
  - a branch on a chunk's plaintext before the tag verdict, in `ra_chunk`, reported under
    `ostrakon_seal_v2_random_access_read`.

  New anchors: `unsigned ra_commit_match = ct_eq(head + SALT_LEN, ra->k.commitment, COMMIT_LEN);`
  and `OSTRAKON_CT_DECLASSIFY(out, n - GCM_TAG);`.
- **3b** runs `ct_harness_v2 ra-callgrind` and records instruction counts, each in its own collection
  window. Four classes are measured at open: header MAC, AD, payload commitment and final chunk. One
  class is measured on read: a middle chunk, timing only the read call. Within a class only the
  position of the fault changes (first byte, last byte, every byte; ciphertext or tag), on one
  envelope and one key. The spread must stay within `CT_TOLERANCE_PCT` (0.5 %). The script requires
  exactly 48 dumps in 18 groups, with at least two positions per group.

**What 3b deliberately does not do.** The ticket asked for callgrind counts *across* failure classes
(AD mismatch vs commitment mismatch vs bad final chunk vs bad middle chunk) within 0.5 %. That cannot
hold: SPEC-v2 §11 stops at the first failing step. An AD mismatch fails before the salt is read, a
commitment mismatch fails after the payload-key derivation, and a bad final chunk fails after
decrypting up to 16 KiB. The work differs by class by design. This is the reason v2 had no callgrind
step (stated in `memcheck.sh` since TSEAL-00094), and a cross-class gate would be red on correct
code. The failing step depends only on public data (the envelope bytes the sender chose and the
expected AD the caller passed). What must not vary is the work inside a step as a function of secret
data, so 3b gates that. Each group's counts are still printed, so the cross-class differences are
visible.

## Wire/API changes

- **Wire:** none.
- **API:** none in any port. `ct_harness_v2` (a test tool, not shipped) gains the modes
  `ra-memcheck` and `ra-callgrind`; `memcheck` is unchanged.
- **Tests:** new killer tests
  `test_random_access_reads_no_payload_byte_before_the_header_mac` (Python),
  `TestCanaryKillerRandomAccessMACBeforePayload` (Go) and
  `random_access_reads_no_payload_byte_before_the_header_mac` (Rust).
- **Manifest:** 28 canaries, 10 killers and 7 invariant ids (`v2-ra-*`); `MAX_ENTRIES` 80 → 110.

## Migration guidance

None. Keep the two new memcheck anchor lines in `ostrakon_seal_v2.c` verbatim, as with the existing
ones; when random-access code moves, update the canary anchors in the same PR.

## Test plan

- `python3 -B tools/invariants/run_canaries.py --check`: 104 canaries, 104 required cells, every
  anchor exactly once.
- `python3 -B tools/invariants/run_canaries.py --all-killers --id <each of the 28>`: 28 of 28
  killed, each by every listed killer.
- `bash tools/check/all.sh --langs "python go rust c" canaries`: all 104 canaries killed (see the PR
  for the run).
- `bash tools/check/all.sh validators` and
  `bash tools/check/all.sh --langs "python go rust c" unit`.
- `shellcheck -S warning tools/ct/memcheck.sh`: clean (`-S info` shows only the SC2016 notes that
  the existing planted-leak lines already carry).
- **Not run locally (no Valgrind on the development host):** `bash tools/ct/memcheck.sh`. Checked
  without Valgrind instead:
  - `ct_harness_v2` built with no-op stand-ins for `memcheck.h` / `callgrind.h` runs all three modes
    natively and reports the expected counts (`ra-memcheck` 39 opens / 18 reads, `ra-callgrind` 48 /
    8);
  - `memcheck.sh`'s own `plant_v2` lines, replayed by a scratch script, each change the source; every
    planted copy builds with `-Werror` and still passes the harness functionally, so under Valgrind
    the only possible difference is the reported error;
  - the step 3b gate, fed the harness's real 48 labels with synthetic counts, passes uniform counts,
    fails a 10 % spread in one group, and fails a truncated set (missing groups, a group with one
    position).

  The `ct-evidence` job of `ostrakon-seal.yml` (manual dispatch) is the real run and must be green
  before merge.

## Rollback

Revert the PR. Only test tooling, killer tests, the manifest and docs change; no library code.

## Security considerations

- **Before:** a regression on the random-access path, such as releasing a chunk whose tag failed,
  skipping the AD or commitment check, not verifying the final chunk, not spending the reader, or
  reading payload bytes before the header MAC verified, would fail only if a unit test or a
  `range.json` record happened to cover it. No mutation run proved that one did. A variable-time
  comparison or a branch on secret data on that path in C was not measured at all.
- **After:** each of those regressions in Python, Go, Rust or C turns the `canaries` job (counted by
  `verdict`) red. A secret-dependent branch or memory index in the C random-access open or read is
  reported by Memcheck, and the planted leaks prove the check can fail there. A fault-position
  dependency large enough to show in callgrind counts fails step 3b.
- **Limits, stated plainly:**
  - Step 3b's 0.5 % tolerance is coarse. A `memcmp` early exit over a 32-byte value is far below it
    and is caught only by Memcheck (step 2c's `memcmp` leak shows that).
  - Python, Go and Rust random-access code is still **not measured** for constant time; Go and Rust
    follow the rule unmeasured, and Python is not verified constant-time.
  - TypeScript and Java are not canaried (the canaries job runs the Tier 1 ports of the canary
    manifest only) and are not verified constant-time.
  - The C++ wrapper inherits the C evidence because it calls the same code.
  - The memcheck steps have not been run on Valgrind as of this note; until the `ct-evidence` job is
    green on this commit they are written, not demonstrated.
- No wire, key, error-class or randomness behaviour changes.

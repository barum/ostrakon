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

**Memcheck and callgrind (`tools/ct/memcheck.sh`, `tools/ct/ct_harness_v2.c`).** Four steps for the
C random-access open and read:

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
  - a branch on a verified chunk's plaintext in `ra_chunk`, reported under
    `ostrakon_seal_v2_random_access_read`. It sits after the chunk-tag verdict is declassified
    but before the plaintext itself is. This is not a leak SPEC-v2 forbids, because the plaintext
    is authenticated by then. It proves that the secret marking reaches the read path, so a real
    secret-dependent branch there would be reported.

  New anchors: `unsigned ra_commit_match = ct_eq(head + SALT_LEN, ra->k.commitment, COMMIT_LEN);`
  and `OSTRAKON_CT_DECLASSIFY(out, n - GCM_TAG);`.
- **3b** records callgrind instruction counts per fault position (first byte, last byte, every
  byte; ciphertext or tag). It runs one case per Valgrind process: `ct_harness_v2
  ra-callgrind-list` lists the 48 cases, and `ct_harness_v2 ra-callgrind <index>` measures one.
  Each process does the same key setup and one seal per size and variant, then only the measured
  call. Every case of one size and variant therefore meets the same allocator and OpenSSL
  error-queue state, while the envelope's secrets (file key, salt, KEM ciphertext) are fresh in each
  process. Three classes are gated at open (header MAC, payload commitment, final chunk) and one on
  read (a middle chunk, measuring only the read call). The counts within a class must be equal to
  within `CT_RA_TOLERANCE_IR`, which defaults to 0, i.e. exact equality. Not gated, printed for
  reference: the AD class, which compares public data, and a successful read, which is public work.
  Stanza failures are covered by 1c only. The script requires exactly 48 dumps in 18 groups, with
  at least two positions per group.
- **3c** calibrates 3b. A planted early-exit byte compare on the random-access commitment (a
  `volatile` loop that stops at the first differing byte) must push every commitment group past the
  tolerance, or the run is red. Only the commitment class is calibrated; the other classes rely on
  the same mechanism.
- The case index is passed zero-padded (`%03d`), so argv has the same length for every case of a
  group, and the child's stdin is `/dev/null`. Nothing else in a case's command line or environment
  varies, so the history before the measured call stays identical.

**Why one process per case (review of the first push).** The first version measured every case in
one process with a relative 0.5 % gate. It passed in CI, but within-class spreads of 59 to 1 020 Ir
showed up in the header-MAC and final-chunk groups. A per-function diff of the callgrind dumps
(Valgrind 3.22) put all of it in glibc's allocator (`_int_malloc`, `_int_free`, `unlink_chunk`)
and about 10 Ir in OpenSSL's `ERR_new`, i.e. heap history from earlier cases, not the fault
position. A warm-up call per case reduced the noise but did not remove it. Fresh processes do: in
the local run every gated group was exact (spread 0), and the planted early-exit compare added 248 Ir
to every commitment group. A relative gate over a window of about 10^6 Ir could never have seen a
compare that exits early over 32 bytes (tens to a few hundred Ir); the absolute gate does.

**What 3b cannot see.**
- Positions it does not test. The equality holds for the tested positions: first byte, last byte,
  every byte, and ciphertext vs tag.
- Work that depends on secret values in a way its few samples miss. Fresh secrets per process give
  only 2 to 3 samples per group.
- A compare whose cost does not depend on where the first difference is. glibc's vectorised `memcmp`
  over 32 bytes is one: swapping `ct_eq` for `memcmp` on the random-access commitment left the three
  positions at the same count (1 310 791 Ir each, local run).

For compares, Memcheck is the evidence: step 2c's `memcmp` plant is reported there.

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
  `ra-memcheck`, `ra-callgrind-list` and `ra-callgrind <index>`; `memcheck` is unchanged.
  `memcheck.sh` gains `CT_RA_TOLERANCE_IR` (step 3b, default 0).
- **Tests:** new killer tests
  `test_random_access_reads_no_payload_byte_before_the_header_mac` (Python),
  `TestCanaryKillerRandomAccessMACBeforePayload` (Go) and
  `random_access_reads_no_payload_byte_before_the_header_mac` (Rust).
- **Manifest:** 28 canaries, 10 killers and 7 invariant ids (`v2-ra-*`); `MAX_ENTRIES` 80 → 110.

## Migration guidance

None. Keep the two new memcheck anchor lines in `ostrakon_seal_v2.c` verbatim, as with the existing
ones (steps 2c and 3c plant on them); when random-access code moves, update the canary anchors in the
same PR.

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
- `bash tools/ct/memcheck.sh`, first push (`3cd38cc`): green in the `ct-evidence` job (run
  47594529806): 1c clean with 39 opens and 18 reads, all three 2c plants reported, 3b green under its
  first, relative gate. The review then found that gate too coarse (above).
- `bash tools/ct/memcheck.sh`, this revision: green locally on Valgrind 3.22 (Ubuntu package
  extracted without root; OpenSSL 4.1.0). Every step passes: 1, 2, 1b, 2b, 1c (39 / 18), 2c (three
  plants reported), 3, 3b (every gated group spread 0 Ir) and 3c (the early-exit plant adds 248 Ir
  to all four commitment groups). The `ct-evidence` job must be re-run on this commit before merge.
- `ct_harness_v2` built with no-op stand-ins for `memcheck.h` / `callgrind.h` under gcc and clang
  `-Werror` runs every mode natively; `memcheck.sh`'s own `plant_v2` lines each change the source and
  build.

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
  reported by Memcheck, and the planted leaks prove the check can fail there. Any instruction-count
  dependence on where a fault sits in the header MAC, commitment, final chunk or a read chunk fails
  step 3b, and step 3c proves an early-exit byte compare is caught.
- **Limits, stated plainly:**
  - Step 3b sees only position-dependent work. A compare whose cost does not depend on where the
    first difference is (glibc's vectorised `memcmp` over 32 bytes) passes it; Memcheck catches
    that (step 2c's `memcmp` plant). The AD class is public data and stanza failures are covered by
    1c only.
  - Python, Go and Rust random-access code is still **not measured** for constant time; Go and Rust
    follow the rule unmeasured, and Python is not verified constant-time.
  - TypeScript and Java are not canaried (the canaries job runs the Tier 1 ports of the canary
    manifest only) and are not verified constant-time.
  - The C++ wrapper inherits the C evidence because it calls the same code.
  - The revised 3b/3c ran on Valgrind locally; CI's `ct-evidence` job has run only the first
    version so far.
- No wire, key, error-class or randomness behaviour changes.

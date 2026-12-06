# tools/invariants/

Mechanical evidence that the Tier 1 ports' security invariants are tested (TESS-00052, remediation
task T7.6). Not part of any project's normative surface.

| File | What it does | Runs in |
|------|--------------|---------|
| [canaries.toml](canaries.toml) | One anchored mutant per (project, Tier 1 port, invariant): the smallest edit that breaks the invariant, the build that must still pass, the tests or vectors that must kill it, and what a kill does **not** show | — |
| [run_canaries.py](run_canaries.py) | Applies each mutant in a scratch copy of the tree and requires a listed killer to fail | `all.sh canaries` (CI job `canaries`, counted by `verdict`) |
| [check_csprng_apis.py](check_csprng_apis.py) | Bans userspace PRNG APIs (`random`, `math/rand`, `thread_rng`, `rand()`, `Math.random`, `java.util.Random`, …) in every tracked source file of every port | `all.sh validators` as `validator:csprng-apis` |
| [csprng-allowlist.txt](csprng-allowlist.txt) | Test/fuzz/simulation files allowed to use a seeded PRNG, each with a reason; a stale entry fails | — |

## Invariants covered

Tier 1 sets follow owner decision D4: OstrakonID and OstrakonHash — Python, Go, Rust, C; OstrakonSeal —
Python, Go, Rust (v1); OstrakonSeal v2 draft — Python, Go, Rust, C (below). The runner refuses a
manifest that drops a required cell.

| Invariant | Cells | Typical killer |
|-----------|-------|----------------|
| `variant-rejection` (binary decoder) | ID × 4, Hash × 4, Seal × 3 | `invalid.json` through the port's conformance runner; the port's unknown-variant unit test |
| `csprng-not-constant` | ID × 4 | the per-port "two IDs have different 32-byte tails" test |
| `full-digest-verify` (all 64 bytes) | Hash × 4 | `tessera_hash_verify.json` (`tail_last_byte_flipped__*`) |
| `commitment-check` | Seal × 4 (Python, Go, Rust, C; one shared pure/hybrid path each) | commit-tag flip tests on every suite; `invalid.json` `flip_commit_last` |
| `encrypt-suite-key` | Seal × 3 | encrypt with a key tagged for another suite → `BadKey` |
| `single-error-class` | Seal × 3 | the commit-flip tests assert exactly `DecryptionError` / `ErrDecrypt` / `DecryptFailed`; the seal runners compare `error_kind` |

### OstrakonSeal v2 draft (TSEAL-00103)

Gap 3 of the [v2 internal AI review](../../docs/reviews/2026-12-05-v2-internal-ai-review.md): one canary
per v2 invariant in each port the canaries job runs — Python, Go, Rust and C. 47 cells at first (C had
no profile `0x02`, so no `v2-p384-point` cell; the v1 plan capped the file at about 40); 48 since
TSEAL-00114 added profile `0x02` and its `v2-p384-point` cell to C.
Anchors sit on the full-open path; random-access opening has its own cells since TSEAL-00109 (below);
rewrap repeats some checks in its own code and is not canaried. The vectors are unfrozen until V2.12:
after regenerating `vectors-v2-draft/`, re-run these canaries with `--all-killers`.

| Invariant | SPEC-v2 | Typical killer |
|-----------|---------|----------------|
| `v2-header-mac` | §7, §11 step 5 | `open_should_fail.json` `tamper_header_mac_*` through the port's seal runner |
| `v2-commitment` | §11 step 7 | `tamper_payload_commitment` |
| `v2-final-chunk` | §11 step 8 | `tamper_truncate_drop_final_chunk` (end of input after a full chunk) |
| `v2-trailing-data` | §11 step 8 | the canary-killer unit tests (C: `test_trailing_byte_after_eof`): a source that reports end of input once, then yields a byte (an in-memory envelope never reaches this check: trailing bytes fail the final chunk's tag first) |
| `v2-p384-point` vectors | §11 step 4 | in Rust also `p2_invalid_point_*` through the runner (the mutant surfaces a non-`DecryptionError`); in Python and Go a skipped point check still ends in a failed HPKE open, so only the call-counting unit tests kill it there |
| `v2-expected-ad` | §11 step 6 | `tamper_wrong_expected_ad`, `tamper_expected_ad_shorter` |
| `v2-padding-zero` | §9.2 | `padding_nonzero_pad` |
| `v2-signer-binding` | §9.3 step 3 | `signer_forwarded_unlisted_trusted` |
| `v2-epoch-pinned` | §13 | `epoch.json` `signature_flipped`, `not_after_extended`, `epoch_key_swapped` |
| `v2-p384-point` | §11 step 4 (I2) | the ports' invalid-point unit tests (no custodian or KEM call); Python, Go, Rust, C (TSEAL-00114: in C the mutant also fails the `p2_invalid_point_*` runner records) |
| `v2-mac-failure-stop` | §11 step 5 | `open_should_fail.json` `mac_failure_stop_*` (stanzas `[A(fk2), B(fk1)]`, opened with `[A, B]`) |
| `v2-tagged-bound` | §6.5 | `tagged_bound_fifth_not_attempted` |
| `v2-seal-epoch-window` | §10 step 1 | the ports' seal-time window unit tests (the sealing clock is not expressible as a vector) |

Killer test files written for these canaries: `ostrakon-seal/python/test_ostrakon_seal_v2_canary_killers.py`,
`ostrakon-seal/go/v2/canary_killers_test.go`, `ostrakon-seal/rust/tests/v2_canary_killers.rs`.

### OstrakonSeal v2 draft: random-access opening (TSEAL-00109)

The random-access path (SPEC-v2 §11 "Random access") shares steps 1–5 with the full open, so
`v2-header-mac` and `v2-mac-failure-stop` cover its MAC check; it repeats the rest in its own code. Seven
invariants × Python, Go, Rust and C: 28 cells, 104 canaries in all, so `MAX_ENTRIES` is 110. No canary
here tests constant time: a mutant that keeps a check but makes it variable-time is invisible to every
functional killer. For C that is what `tools/ct/memcheck.sh` steps 1c/2c (Memcheck) and 3b/3c (callgrind) measure; Python, Go and Rust
are not measured.

| Invariant | SPEC-v2 | Typical killer |
|-----------|---------|----------------|
| `v2-ra-mac-first` | §11 step 5 | a source that records its furthest read offset: with the MAC flipped, nothing past the header is read (killer tests above; C `test_random_access`). The mutant pre-reads the last payload byte |
| `v2-ra-expected-ad` | §11 step 6 | `range.json` `ad_mismatch` through the port's seal runner |
| `v2-ra-commitment` | §11 step 7 | `range.json` `commitment_flip` |
| `v2-ra-final-chunk` | §11 "Random access" step 2 | `range.json` `final_chunk_flip`, `extended_*`, `truncated_one_byte` (the mutant skips verifying the final chunk at open) |
| `v2-ra-chunk-tag` | §11 step 8 | `range.json` `middle_chunk_flip`, `reorder_chunks_0_1` (the mutant returns the ciphertext as plaintext on a tag failure) |
| `v2-ra-padding-zero` | §9.2 | `range.json` `crafted_padding_nonzero_middle_chunk` (a read touches a non-final chunk with a non-zero padding byte) |
| `v2-ra-spent-reader` | §11 "Random access" | the runners' `fail_read` check (a later read of offset 0 must fail) and the ports' chunk-tamper unit tests |

Appendix B of the plan also lists conformance-only ports (C++, TypeScript, Java) where some of these
mutants survived. They are not canaried here: new tests land in Tier 1 ports first (D4).

## Usage

```bash
python3 tools/invariants/run_canaries.py --check        # static: manifest, coverage, anchors (seconds)
python3 tools/invariants/run_canaries.py --list         # every canary with its killers and limits
python3 tools/invariants/run_canaries.py --port go      # run one port's canaries
python3 tools/invariants/run_canaries.py --id seal-go-commitment-check --all-killers --keep
bash tools/check/all.sh --langs "python go rust c" canaries
python3 tools/invariants/check_csprng_apis.py           # the PRNG ban (and --self-test)
```

Each run copies the tree (tracked and untracked-not-ignored files) to a private `mktemp -d` directory,
so concurrent runs do not collide. It first requires every needed build and killer to pass on the
unmodified copy, then for each canary: applies the mutant, requires the build to pass (a compile error is
never counted as a kill), runs the killers until one fails, restores the file. `--all-killers` runs every
listed killer and fails if any listed one does not kill — use it when editing the manifest. Rust builds
use the debug profile and a private `CARGO_TARGET_DIR` inside the scratch directory (an inherited one
is ignored: cargo tracks workspace sources by relative path and mtime, so a shared target directory
could serve one run's mutated artifacts to another as up to date).

## When the code moves

An anchor must occur exactly once in its file; `validator:canary-manifest` fails on every PR otherwise.
Update the anchor and mutant together so the mutant still breaks the same invariant, then run that
canary with `--all-killers`. Never delete a canary to make the check pass, and never point `killed_by` at
a check that is red on `main`.

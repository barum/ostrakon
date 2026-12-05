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
Python, Go, Rust. The runner refuses a manifest that drops a required cell.

| Invariant | Cells | Typical killer |
|-----------|-------|----------------|
| `variant-rejection` (binary decoder) | ID × 4, Hash × 4, Seal × 3 | `invalid.json` through the port's conformance runner; the port's unknown-variant unit test |
| `csprng-not-constant` | ID × 4 | the per-port "two IDs have different 32-byte tails" test |
| `full-digest-verify` (all 64 bytes) | Hash × 4 | `tessera_hash_verify.json` (`tail_last_byte_flipped__*`) |
| `commitment-check` | Seal × 4 (Python, Go, Rust, C; one shared pure/hybrid path each) | commit-tag flip tests on every suite; `invalid.json` `flip_commit_last` |
| `encrypt-suite-key` | Seal × 3 | encrypt with a key tagged for another suite → `BadKey` |
| `single-error-class` | Seal × 3 | the commit-flip tests assert exactly `DecryptionError` / `ErrDecrypt` / `DecryptFailed`; the seal runners compare `error_kind` |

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

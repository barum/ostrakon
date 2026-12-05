# 2026-12-05 — TESS-00070 — Generator state setters out of the production API

Date: 2026-12-05 · Type: `sec` · Branch: `sec/tess-00070-state-setters` · Remediation task: T8.5 (follow-up)

## Summary

Follow-up to [TESS-00062](2026-12-05-tess-00062-test-hooks.md), which moved the clock-override
hooks behind per-language test mechanisms and listed the generator state setters as the remaining
gap. The setters now sit behind the same mechanisms:

| Port | OstrakonID | OstrakonHash |
|------|------------|--------------|
| Rust | `StandardGenerator::set_state_for_testing`, `HlcGenerator::set_state_for_testing` behind Cargo feature `test-hooks` (or `cfg(test)`) | `OstrakonHashGenerator::set_state_for_testing` behind `test-hooks` (or `cfg(test)`) |
| Go | `HLCGenerator.SetHLCStateForTesting` only with `-tags ostrakon_testhooks` (`testhooks.go`); in-package tests use unexported `setHLCStateForTesting` | unexported `setStateForTesting` |
| C++ | `HLCGenerator::set_state_for_testing` only with `-DOSTRAKON_ID_TEST_HOOKS` (the C++ runner sets it) | `Generator::set_state_for_testing` only with `-DOSTRAKON_HASH_TEST_HOOKS` |
| TypeScript | the method is keyed by an unexported symbol; tests and the runner call `setStateForTesting(g, a, b)` from the internal `testhooks.ts`, which the package `exports` map does not expose | same |
| Java | `HLCGenerator.setStateForTesting` package-private; the runner calls it reflectively | `OstrakonHashGenerator.setStateForTesting` package-private |

C and Python never had a state setter (the C generator structs are ABI; Python tests set private
attributes). OstrakonSeal has no generator state setter in any port.

The conformance runners keep working: the Go runner is already built with
`-tags ostrakon_testhooks`, the Rust runner already enables `test-hooks`, the C++ runner Makefile
already defines `OSTRAKON_ID_TEST_HOOKS`, the Java runner reaches the setter reflectively like the
clock hook, and the TypeScript runner loads `testhooks.js` next to the resolved `ostrakon-id`
entry point, as it does `clock.js`.

## Wire/API changes

No wire change; every conformance record generates and decodes as before.

API removals (all were documented as test-only):

- Rust: `ostrakon_id::StandardGenerator::set_state_for_testing`,
  `ostrakon_id::HlcGenerator::set_state_for_testing`,
  `ostrakon_hash::OstrakonHashGenerator::set_state_for_testing` exist only with `test-hooks`.
- Go: `ostrakonid.(*HLCGenerator).SetHLCStateForTesting` only with `-tags ostrakon_testhooks`;
  `ostrakonhash.(*Generator).SetStateForTesting` is gone (unexported).
- C++: `ostrakon_id::HLCGenerator::set_state_for_testing` and
  `ostrakon_hash::Generator::set_state_for_testing` only under their test macros.
- TypeScript: `StandardGenerator.setStateForTesting`, `HLCGenerator.setStateForTesting`
  (`ostrakon-id`) and `Generator.setStateForTesting` (`ostrakon-hash`) are no longer public methods.
- Java: `HLCGenerator.setStateForTesting` and `OstrakonHashGenerator.setStateForTesting` are no
  longer public.

## Migration guidance

Production callers never needed these setters. A test that forced generator state:

- Rust: enable `features = ["test-hooks"]` on the dependency in `[dev-dependencies]` only.
- Go (OstrakonID): build or test with `-tags ostrakon_testhooks`.
- C++: compile the test with `-DOSTRAKON_ID_TEST_HOOKS` / `-DOSTRAKON_HASH_TEST_HOOKS`.
- TypeScript: import `setStateForTesting` from the package's `dist/testhooks.js` by path.
- Java: put the test in the generator's package.

## Security considerations

Before: any code holding a generator could rewind or advance its `(last_ts, counter)` or `(l, c)`
state through a public, documented-as-test-only method: making it emit IDs or hashes that collide
with or sort before earlier ones, forcing counter exhaustion and the `last_ts + 1` borrow, or
pushing an HLC generator's logical clock far ahead so its peers reject it under the 60 s drift
bound.

After: no production build of the Rust, Go, C++ or Java ports contains a state setter callable by
consumers; in TypeScript the method is reachable only through a symbol that the public entry point
does not export (reflection on the prototype can still find it, as Java reflection can find a
package-private method — the guarantee is "not public API", not isolation). Remaining caveat from
TESS-00062: a Cargo workspace build unifies the `test-hooks` feature.

## Deviations

- Root `CLAUDE.md` (security invariant 6), `.claude/skills/ostrakon-security/SKILL.md` (checklist
  item 4) and `.claude/skills/ostrakon-id-impl/SKILL.md` (item 7) still say the state setters are
  public; not edited under the merge-conflict discipline. Facts are in `ostrakon-id/CLAUDE.md` and
  `ostrakon-hash/CLAUDE.md`; the root docs and skills need a one-line follow-up.
- To stay clear of the never-stall changes (TID-00034 / THASH-00016) in C++, TypeScript and Java,
  only the setter declarations, imports and their callers were touched.

## Test plan

- Go: `go test ./...` in `ostrakon-id/go` and `ostrakon-hash/go`; `go vet -tags ostrakon_testhooks`;
  the Go runner builds with the tag and fails to build without it.
- Rust: `cargo test --release` and `cargo build --release` in `ostrakon-id/rust` and
  `ostrakon-hash/rust`; `tools/conformance/rust` builds.
- C++: `make test` in `ostrakon-id/cpp` and `ostrakon-hash/cpp`; a call to
  `set_state_for_testing` fails to compile without the macro and compiles with it.
- TypeScript: `npm test` in `ostrakon-id/typescript` and `ostrakon-hash/typescript`; the
  TypeScript runner builds.
- Java: `make test` in `ostrakon-id/java` and `ostrakon-hash/java`; the Java runner builds.
- Go, Rust, C++, TypeScript and Java runners over `hlc_overflow.json` and `hlc_drift.json`
  (the records that use the setter): all PASS (3 + 2 per language, doc records SKIP).
- `bash tools/check/all.sh lint validators`; `check-vector-freeze.sh origin/main`.

## Rollback

Revert the commit. No vectors, wire bytes or persisted state are involved.

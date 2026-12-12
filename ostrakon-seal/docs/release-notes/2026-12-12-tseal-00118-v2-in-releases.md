# TSEAL-00118 — ship the OstrakonSeal v2 draft in every release artefact

**Date:** 2026-12-12 · **Type:** `feat` · **Spec:** none changed (SPEC-v2.md stays draft-00) ·
**Status:** v2 is a draft; nothing here is frozen.

## Summary

Owner decision of 2026-12-12 ([docs/decisions/2026-12-12-seal-v2-in-releases.md](../../../docs/decisions/2026-12-12-seal-v2-in-releases.md)):
every OstrakonSeal release artefact carries the v2 draft code, marked draft and unfrozen. This closes
the T10.7 open item in the
[distribution-posture record](../../../docs/decisions/2026-06-10-distribution-posture.md) by its
"state that they are draft and unfrozen" branch; T10.7 itself (the first tag and any registry
publication) stays owner-gated.

| Artefact | Before | After |
|----------|--------|-------|
| Rust crate `ostrakon-seal` | `ostrakon_seal::v2` already inside | unchanged; module docs and README say it ships as draft, outside semver |
| Go module `ostrakon-seal/go` (source) | package `go/v2` already inside | unchanged; package doc and README say the same |
| npm `ostrakon-seal-X.Y.Z.tgz` | v2 neither in `files` nor `exports` | subpath export **`ostrakon-seal/v2`** (`dist/ostrakon_seal_v2.{js,d.ts}`); `dist/ostrakon_seal_v2_core.{js,d.ts}` ships as a file but stays outside the `exports` map (it holds the test seams, like `clock.js`) |
| Python sdist and wheel | `py-modules = ["ostrakon_seal"]` | adds `ostrakon_seal_v2` and `ostrakon_seal_migrate` (library functions, no CLI); same `cryptography>=51.0.1` dependency |
| Maven | v1 jar only | new classifier jar **`ostrakon-seal-X.Y.Z-v2-draft.jar`** (`io.github.barum:ostrakon-seal:X.Y.Z:v2-draft`), v2 classes only, used beside the v1 jar |
| C, C++, CPython ext | no release artefact | no release artefact (unchanged) |

**Java.** The v2 code needs JDK 25+ (KDF API, JEP 510) and the v1 jar's floor is JDK 24. Folding v2
into the v1 jar would raise that floor or ship classes a JDK 24 runtime cannot load (a multi-release
jar would put v2-only public classes under `META-INF/versions/25/`, which that format does not intend).
So the pom gains a profile `v2-draft`, active on JDK 25+, which compiles `src/v2` with `--release 25`
against the v1 classes (javac called directly, as the Makefile does, so the v1 compiler configuration
is untouched), runs `OstrakonSealV2Test` in the `test` phase and packages the v2 classes as the
classifier jar. On JDK 24 `mvn package` builds v1 only, as before. The release runs on JDK 27, and
`build-artifacts.sh` fails if the v2-draft jar is missing.

## Wire/API changes

- **Wire:** none. Variant `0x06` stays *draft* in REGISTRY.md; every v1 decoder still rejects it.
- **API:** new public entry points only, all draft: npm `import … from "ostrakon-seal/v2"`; Python
  `import ostrakon_seal_v2` / `import ostrakon_seal_migrate` from an installed wheel; Java
  `com.ostrakon.seal.OstrakonSealV2` from the v2-draft jar. The v2 API is **not covered by the
  packages' semver** (docs/versioning.md §4) and may change or disappear in any release until the
  V2.12 freeze. The v1 API of every artefact is unchanged.
- **Vectors:** none touched. The v2 draft vectors stay outside the frozen vector kit.

## Migration guidance

- Nothing to do for v1 users: the v1 entry points, jar contents and dependencies are unchanged.
- To try the v2 draft from an artefact: npm `ostrakon-seal/v2`; Python `ostrakon_seal_v2`; Java put
  `ostrakon-seal-X.Y.Z-v2-draft.jar` beside `ostrakon-seal-X.Y.Z.jar` on a JDK 25+ class path; Rust
  `ostrakon_seal::v2`; Go `github.com/barum/ostrakon/ostrakon-seal/go/v2`. Do not seal data you need
  to keep with it: a draft envelope may not open with a frozen v2 decoder.

## Test plan

- `bash tools/check/all.sh packaging` — `build-artifacts.sh` builds the v2-draft jar (running the v2
  Java suite inside `mvn package`), the npm tarball with `ostrakon-seal/v2`, the sdist and wheel with
  the two v2 modules; `lint_artifacts.py` expects the new jar, accepts the new members, and smoke-tests
  the v2 draft from each artefact in a clean environment (Python and npm: seal and open once per
  profile `0x01`/`0x02`; Java: `OstrakonSealV2` loads from the v2-draft jar beside the v1 jar).
- `bash tools/check/all.sh lint validators`.
- `bash tools/check/all.sh --langs "typescript java python" unit`.
- `conformance.yml` dispatched on the PR branch (`verdict`).

## Rollback

Revert the PR: the npm `files`/`exports` entries, the two Python `py-modules`, the pom profile and the
lint/build changes go back, and artefacts return to the previous contents. No wire format, vector or
key material is involved.

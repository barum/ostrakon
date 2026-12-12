# TSEAL-00118 — ship the OstrakonSeal v2 draft in every release artefact

**Date:** 2026-12-12 · **Type:** `sec` · **Spec:** none changed (SPEC-v2.md stays draft-00) ·
**Status:** v2 is a draft; nothing here is frozen.

## Summary

Owner decision of 2026-12-12 ([docs/decisions/2026-12-12-seal-v2-in-releases.md](../../../docs/decisions/2026-12-12-seal-v2-in-releases.md)):
every OstrakonSeal release artefact carries the v2 draft code, marked draft and unfrozen. This closes
the T10.7 open item in the
[distribution-posture record](../../../docs/decisions/2026-06-10-distribution-posture.md) by its
"state that they are draft and unfrozen" branch; T10.7 itself (the first tag and any registry
publication) stays owner-gated. Nothing is published to a registry.

| Artefact | Before | After |
|----------|--------|-------|
| Rust crate `ostrakon-seal` | `ostrakon_seal::v2` already inside | unchanged; module docs and README say it is packaged as draft, outside semver |
| Go module `ostrakon-seal/go` (source) | package `go/v2` already inside | unchanged; package doc and README say the same |
| npm `ostrakon-seal-X.Y.Z.tgz` | v2 neither in `files` nor `exports` | subpath export **`ostrakon-seal/v2`** (`dist/ostrakon_seal_v2.{js,d.ts}`); `dist/ostrakon_seal_v2_core.{js,d.ts}` ships as a file but stays outside the `exports` map (it holds the test seams, like `clock.js`) |
| Python sdist and wheel | `py-modules = ["ostrakon_seal"]` | adds `ostrakon_seal_v2` and `ostrakon_seal_migrate` (library functions, no CLI); same `cryptography>=51.0.1` dependency |
| Maven | v1 jar only | new classifier jar **`ostrakon-seal-X.Y.Z-v2-draft.jar`** (`io.github.barum:ostrakon-seal:X.Y.Z:v2-draft`): a self-contained superset of the v1 jar (v1 classes, the `common/java` Keccak, the v2 classes) whose manifest seals every package (`Sealed: true`, `Java-Version: 25`); used **instead of** the v1 jar |
| C, C++, CPython ext | no release artefact | no release artefact (unchanged) |

**Java.** The v2 code needs JDK 25+ (KDF API, JEP 510) and the v1 jar's floor is JDK 24. Folding v2
into the v1 jar would raise that floor or ship classes a JDK 24 runtime cannot load (a multi-release
jar would put v2-only public classes under `META-INF/versions/25/`, which that format does not intend).
So the pom gains a profile `v2-draft`, active on JDK 25+: it compiles `src/v2` with `--release 25`
against the v1 classes (javac called directly, as the Makefile does, so the v1 compiler configuration
is untouched), runs `OstrakonSealV2Test` in the `test` phase, and packages the sealed superset jar. On
JDK 24 `mvn package` builds v1 only, as before; the v1 jar is unchanged. The release runs on JDK 27,
and `build-artifacts.sh` fails if the v2-draft jar is missing. Why a sealed superset rather than a
v2-only jar or a separate package: see Security considerations.

## Wire/API changes

- **Wire:** none. Variant `0x06` stays *draft* in REGISTRY.md; every v1 decoder still rejects it.
- **API:** new public entry points only, all draft: npm `import … from "ostrakon-seal/v2"`; Python
  `import ostrakon_seal_v2` / `import ostrakon_seal_migrate` from an installed wheel; Java
  `com.ostrakon.seal.OstrakonSealV2` from the v2-draft jar. The v2 API is **not covered by the
  packages' semver** (docs/versioning.md §4) and may change or disappear in any release until the
  V2.12 freeze. The v1 API of every artefact is unchanged.
- **Vectors:** none touched. The v2 draft vectors stay outside the frozen vector kit.

## Security considerations

Shipping the v2 draft code in release artefacts puts its test seams (fixed randomness, a fixed clock)
inside the artefacts too, which touches umbrella invariant 6 ("test hooks are not production API",
TESS-00062) and the TSEAL-00063 rule that no fixed randomness may be reachable (a fixed file key and
salt reuse the chunk nonces). What each artefact carries and how it is fenced:

- **Java:** `OstrakonSealV2.Seams` (file key, salt, shuffle, stanza, signing), `sealStreamWith` /
  `rewrapStreamWith` and `setEpochNowForTesting` are package-private in `com.ostrakon.seal`. A jar
  holding only the v2 classes beside the unsealed v1 jar would have let any consumer compile a class
  into that package and call them (review of PR #169). The v2-draft jar is therefore self-contained
  and its manifest seals every package: the JVM refuses to load a class of `com.ostrakon.seal` from any
  other class-path entry, in either order ("sealing violation"), which `lint_artifacts.py` checks with
  a planted class that calls `setEpochNowForTesting`. A separate `com.ostrakon.seal.v2` package was
  rejected because it would turn six v1 internals into public v1 API, among them `OneShotRandom`, a
  fixed-bytes `SecureRandom`. **Residual:** deep reflection (`setAccessible`) on the class path still
  reaches any non-public member of any library; no OstrakonSeal jar is a named module. The v1 jar keeps
  its existing package-private `setNowMsForTesting` clock hook, unsealed, as before.
- **TypeScript:** `dist/ostrakon_seal_v2_core.js` (with `setEpochNowForTesting` and
  `onMlkemDecapsulateForTesting`) ships as a file outside the `exports` map, so a bare-specifier import
  (`ostrakon-seal/dist/ostrakon_seal_v2_core.js`) fails with `ERR_PACKAGE_PATH_NOT_EXPORTED`
  (`lint_artifacts.py` checks it). **Residual:** an import by file URL or absolute path still reaches
  it, exactly as for the already-shipped `dist/clock.js` (TESS-00062 precedent). The TypeScript v2 port
  has no derandomisation seam (TSEAL-00063): the reachable hooks fix the epoch clock and observe ML-KEM
  calls, not randomness.
- **Python:** the module-private names `_random_file_key`, `_random_salt`, `_shuffle`,
  `_make_stanza`, `SignerKey._sign` and `_epoch_now_unix` ship in `ostrakon_seal_v2.py`. They are
  private by Python convention only; a caller can monkeypatch them, as it can any Python module. This
  is the accepted Python-private style of TESS-00062 and of the v1 `_set_now_ms_for_testing`.
- **Rust and Go:** unchanged; the Rust `v2::derand` seam is `#[cfg(test)]` only and Go's helpers are
  unexported test code.
- **Not verified constant-time:** the TypeScript, Python and Java v2 code is **not verified
  constant-time** ([side-channel-disclaimer.md](../side-channel-disclaimer.md)); shipping it does not
  change that, and long-term ML-DSA-87 signer and epoch identity keys are the most exposed.
- **Draft, not for keeping data:** the v2 wire format may change until V2.12; envelopes sealed with a
  draft release may not open with a frozen v2 decoder.

## Migration guidance

- Nothing to do for v1 users: the v1 entry points, the v1 jar and every dependency are unchanged.
- To try the v2 draft from an artefact: npm `ostrakon-seal/v2`; Python `ostrakon_seal_v2`; Java put
  `ostrakon-seal-X.Y.Z-v2-draft.jar` **instead of** `ostrakon-seal-X.Y.Z.jar` on a JDK 25+ class path
  (it contains the v1 API too; never put both jars on the class path: with the v1 jar first the JVM reports a sealing violation; with the v2-draft jar first the v1 jar is silently shadowed (harmless: the classes are identical and the package stays sealed));
  Rust `ostrakon_seal::v2`; Go `github.com/barum/ostrakon/ostrakon-seal/go/v2`. Do not seal data you
  need to keep with it.

## Test plan

- `bash tools/check/all.sh packaging` — `build-artifacts.sh` builds the v2-draft jar (running the v2
  Java suite inside `mvn package`), the npm tarball with `ostrakon-seal/v2`, the sdist and wheel with
  the two v2 modules; `lint_artifacts.py` expects the new jar, allow-lists its members (no test class
  or test helper), requires its v1 classes and Keccak to be byte-identical to the v1 jar's (both
  ways), checks its manifest (`Sealed: true`, `Java-Version: 25`), and smoke-tests the v2
  draft from each artefact in a clean environment: Python and npm seal and open once per profile
  `0x01`/`0x02`; npm refuses a bare import of `dist/ostrakon_seal_v2_core.js`; Java loads
  `OstrakonSeal` and `OstrakonSealV2` from the v2-draft jar alone and refuses a planted
  `com.ostrakon.seal` class in both class-path orders.
- `bash tools/check/all.sh lint validators`.
- `bash tools/check/all.sh --langs "typescript java python" unit`.
- `conformance.yml` dispatched on the PR branch (`verdict`).

## Rollback

Revert the PR: the npm `files`/`exports` entries, the two Python `py-modules`, the pom profile and the
lint/build changes go back, and artefacts return to the previous contents. No wire format, vector or
key material is involved.

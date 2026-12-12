# Decision record: every OstrakonSeal release artefact carries the v2 draft

- **Date:** 2026-12-12
- **Ticket:** TSEAL-00118
- **Status:** ACCEPTED. **Owner decision.**
- **Owner:** Bahram Samani
- **Closes:** the T10.7 open item in
  [2026-06-10-distribution-posture.md](2026-06-10-distribution-posture.md) ("OstrakonSeal v2 … gate
  them … or state in the release notes that they are draft and unfrozen"), by its *state it* branch.
  T10.7 itself (the publication gate) stays open.
- **Unchanged:** D15 and the V2.12 freeze gate in the
  [OstrakonSeal v2 decision record](2026-12-04-ostrakon-seal-v2.md); variant `0x06` stays *draft* in
  [REGISTRY.md](../../REGISTRY.md); the vector freeze; the OstrakonMark "unpublishable until Phase 4"
  rule.
- **Related:** [docs/versioning.md](../versioning.md) §3–§4;
  [ostrakon-seal/SPEC-v2.md](../../ostrakon-seal/SPEC-v2.md);
  [tools/release/build-artifacts.sh](../../tools/release/build-artifacts.sh),
  [tools/release/lint_artifacts.py](../../tools/release/lint_artifacts.py).

## Context

The OstrakonSeal v2 draft code lives beside v1 in every port. Until now the release artefacts were
inconsistent about it: the Rust crate (`ostrakon_seal::v2`) and the Go module (package
`ostrakon-seal/go/v2`) carried it because it sits inside them, while the npm tarball left it out of
its `exports` and `files`, the Python sdist and wheel left `ostrakon_seal_v2.py` out of
`py-modules`, and the Maven jar held v1 only. The distribution-posture record left this open for
T10.7: either gate the v2 code out of the v1 packages, or state that it is draft and unfrozen.

## Decision

**Every OstrakonSeal release artefact carries the v2 draft code, marked draft and unfrozen.**

| Artefact | v2 draft content |
|----------|------------------|
| Rust crate `ostrakon-seal` | module `ostrakon_seal::v2` (unchanged; it was already in the crate) |
| Go module `ostrakon-seal/go` (consumed from source) | package `github.com/barum/ostrakon/ostrakon-seal/go/v2` (unchanged) |
| npm tarball `ostrakon-seal` | subpath export `ostrakon-seal/v2` (`dist/ostrakon_seal_v2.js`); the internal primitive layer `dist/ostrakon_seal_v2_core.js` ships as a file, outside the `exports` map |
| Python sdist and wheel `ostrakon_seal` | modules `ostrakon_seal_v2` and `ostrakon_seal_migrate` (the v1 → v2 re-seal helper; library functions, no CLI) |
| Maven | separate classifier jar `ostrakon-seal-X.Y.Z-v2-draft.jar` (coordinates `io.github.barum:ostrakon-seal:X.Y.Z:v2-draft`), used beside the v1 jar |
| C, C++, CPython ext | no release artefact exists for them; nothing changes |

What "draft and unfrozen" means for every one of them:

1. Variant `0x06` stays *draft* in REGISTRY.md and every v1 decoder keeps rejecting it.
2. The v2 wire format may change until the V2.12 freeze; an envelope sealed with a draft release may
   not open with a frozen v2 decoder. Do not seal data you need to keep with it.
3. The v2 API is **not covered by the package's semver**: a patch or minor release may change or
   remove it.
4. The v2 draft vectors (`ostrakon-seal/conformance/vectors-v2-draft/`) stay out of the frozen
   vector kit.
5. Every draft release body says so (release.yml), and each module's own documentation carries a
   DRAFT banner.

### Java: why a separate jar

The v2 Java code needs JDK 25+ (the KDF API, JEP 510); the v1 jar's floor is JDK 24 (JEP 452). Putting
the v2 classes into the v1 jar would either raise the v1 floor to 25 or ship class files a JDK 24
runtime cannot load (a multi-release jar would need v2-only public classes under
`META-INF/versions/25/`, which the multi-release format does not intend). The least disruptive option
is a classifier jar: the pom's `v2-draft` profile, active on JDK 25+, compiles `src/v2` with
`--release 25` against the v1 classes, runs the v2 test suite in the `test` phase and packages the v2
classes alone. On JDK 24 `mvn package` builds v1 only, exactly as before. The release builds on JDK 27,
and `build-artifacts.sh` fails if the v2-draft jar is missing.

## Consequences

- `tools/release/lint_artifacts.py` expects the v2-draft jar, accepts the v2 members of the npm
  tarball and the wheel, and smoke-tests the v2 draft from each artefact (Python and npm: a seal and
  open per profile; Java: `OstrakonSealV2` loads from the v2-draft jar beside the v1 jar).
- Gating the v2 code out (a Cargo feature, a separate Go module) is not done. If the owner later wants
  a v1-only artefact, that is a new decision.
- Freezing v2 (V2.12) is still what makes it stable; this decision only ships the draft.

# Versioning

One version story for the Ostrakon family (TESS-00069, remediation task T10.3). Four things carry a
version, and they move independently. None of them is derived from another, and a reader must never
infer one from the other: OstrakonSeal **spec** v1.3 is implemented by OstrakonSeal **packages** 0.9.1,
and both write **wire** variant `0x04`.

| Axis | Form | Where it lives | Moves when |
|------|------|----------------|------------|
| 1. Wire byte | one byte (`0x01`…`0x06`) | [REGISTRY.md](../REGISTRY.md) | never: an assigned byte is immutable; a new construction gets a new byte |
| 2. Specification | `vMAJOR.MINOR` (draft: `draft-NN` or `v0.x`) | each project's whitepaper title page / `SPEC*.md` | the normative text changes |
| 3. Package | semver `MAJOR.MINOR.PATCH`, per language | [tools/release/versions.toml](../tools/release/versions.toml), checked into every manifest | a release ships different code |
| 4. Vector kit | `kit-N` | `[vector_kit]` in the same file | a release adds conformance records |

## 1. Wire byte — immutable

The variant byte (and, for OstrakonSeal v1, the suite byte) *is* the wire version. An assigned value
never changes meaning; a change to the bytes on the wire is a new allocation in
[REGISTRY.md](../REGISTRY.md), never an edit of an old one. Frozen conformance records pin every
assigned value (`tools/scripts/check-vector-freeze.sh`). Draft allocations (OstrakonSeal v2 variant
`0x06`) become *assigned* only at their freeze gate (remediation task V2.12).

## 2. Specification — `vMAJOR.MINOR`

Each format's normative document carries its own version. MINOR moves for clarifications, errata
and additive text that leave every frozen record valid; MAJOR moves only together with a new wire
allocation. Current versions (2026-12-05):

| Format | Spec version | Document |
|--------|--------------|----------|
| OstrakonID | v1.1 | [ostrakon-id/latex/](../ostrakon-id/latex/) |
| OstrakonHash | v1.0 | [ostrakon-hash/latex/](../ostrakon-hash/latex/) |
| OstrakonSeal v1 | v1.3 | [ostrakon-seal/latex/](../ostrakon-seal/latex/) |
| OstrakonSeal v2 | draft-00 (not frozen) | [ostrakon-seal/SPEC-v2.md](../ostrakon-seal/SPEC-v2.md) |
| OstrakonMark | v0.2 draft (experimental) | [ostrakon-mark/SPEC.md](../ostrakon-mark/SPEC.md) |

## 3. Package — semver per language, 0.9.x until an external review

Every package of OstrakonID, OstrakonHash and OstrakonSeal — Python, Rust, TypeScript, Java, C
(`Makefile` `VERSION`, `OSTRAKON_SEAL_VERSION_*`), the CPython extensions and `common/c` — was
**reset from 1.3.1 to 0.9.0** by TESS-00069:

- No package was ever published to a registry under either name (distribution posture record), and
  the hub `barum/ostrakon` has no tags. The only `v1.3.x` tags are on the retired, pre-rename mirrors
  (`barum/tessera-rust`, `tessera-python`, `tessera-typescript`: `v1.3.1`; `barum/tessera-vectors`:
  `v1.3.1`, `v1.3.2`; checked 2026-12-05). Those repositories publish different names (`tessera-*`)
  and are archived under owner decision D3, so 0.9.0 under the `ostrakon-*` names collides with
  nothing.
- 1.3.1 was also wrong on its own terms: public API was added after it was frozen without a bump
  (audit finding `packaging-api-4`).
- A `1.x` package version claims a stability nobody outside the project has checked. Packages stay
  `0.9.x` until an outside review of the format (gate condition 3 of the
  [distribution posture](decisions/2026-06-10-distribution-posture.md)); the first `1.0.0` of a
  format follows that review.

Semver applies per language: a Rust-only fix may ship as Rust 0.9.2 while every other language stays
0.9.1. Today every language of a project moves in lockstep, so
[versions.toml](../tools/release/versions.toml) has one `version` per project; a language that
diverges gets an entry under `[projects.<project>.lang]`. `python3 -B tools/release/versions.py
--write` rewrites every manifest, lockfile, header and `__version__` constant from that table, and
`--check` (`validator:release-metadata` in `tools/check/all.sh`) fails the merge gate on any drift.

OstrakonMark stays `0.x` (today 0.1.0) until the Phase 4 exit (T4.11) and is never built by the
release workflow. The internal conformance runners are versioned `0.0.0` and never published.

## 4. Vector kit — `kit-N`

The frozen `ostrakon-{id,hash,seal}/conformance/vectors/` trees, their READMEs, LICENSE and NOTICE,
with a `KIT` file naming the source commit and a `SHA256SUMS`, are released as
`ostrakon-vectors-kit-N.tar.gz` (built by [tools/release/build-artifacts.sh](../tools/release/build-artifacts.sh)).
Kits are append-only: kit N+1 contains every record of kit N byte for byte. N increases by one in
the first release after records are appended. OstrakonMark vectors (pre-1.0) and the OstrakonSeal v2
draft vectors are not frozen and are in no kit. The OstrakonSeal v2 draft *code* does ship, inside
every OstrakonSeal package (Rust `ostrakon_seal::v2`, Go `ostrakon-seal/go/v2`, npm `ostrakon-seal/v2`,
Python `ostrakon_seal_v2` / `ostrakon_seal_migrate`, the classifier jar
`ostrakon-seal-X.Y.Z-v2-draft.jar`; TSEAL-00118,
[owner decision](decisions/2026-12-12-seal-v2-in-releases.md)), marked draft and unfrozen: it is not
covered by the package's semver (§3), and its wire format may change until the V2.12 freeze. Kit 1 is the first kit published from the hub; it
supersedes the retired `tessera-vectors` `v1.3.1`/`v1.3.2` tags, whose records it contains.

## Tags (hub only, path-prefixed)

Per the [hub-and-mirrors amendment](decisions/2026-06-13-hub-and-mirrors.md) (D3), each published unit
has its own tag in `barum/ostrakon`:

| Unit | Tag |
|------|-----|
| Language package | `<project>/<lang>/vX.Y.Z`, e.g. `ostrakon-seal/rust/v0.9.0` |
| Go module | `<project>/go/vX.Y.Z` (Go's nested-module convention) |
| Vector kit | `vectors/kit-N` |
| Draft release bundle | `release/vX.Y.Z` — the GitHub release that carries the artefacts of one dispatch of `release.yml` |

`python3 -B tools/release/versions.py --tags` prints the unit tags for the current table. The release
workflow ([.github/workflows/release.yml](../.github/workflows/release.yml)) creates only a **draft**
release, which creates no tag; tags are cut when the draft is published, which waits for the
publication gate and remediation task T10.7. Nothing has been tagged.
Each draft carries `SHA256SUMS`, GitHub build-provenance attestations (classical) and, once the
owner has provisioned the release key, an ML-DSA-87 signature `SHA256SUMS.mldsa87.sig`
([release-signing.md](release-signing.md), TESS-00072).

## Where versions are not

- The C++ headers carry no version (they are installed from the tagged source).
- Whitepaper PDFs carry the spec version (axis 2), not a package version.
- `CITATION.cff` cites the repository; it gains a `version` with the first tag (T10.7).

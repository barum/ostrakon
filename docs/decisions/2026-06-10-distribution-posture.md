# Decision record — distribution posture: publish-ready, NOT published

- **Date:** 2026-06-10
- **Ticket:** TESS-00014 (resolves TP-085 `distribution-posture-decision`; depends on TP-006)
- **Status:** Decided 2026-06-10; **publication gate replaced 2026-12-04** (TESS-00034, remediation task T0.6 —
  see "Gating decision" below). The "what exists" table is stale in two places (see "Known stale facts").
  **Versions and artefacts amended 2026-12-05** (TESS-00069, remediation tasks T10.2 + T10.3 — see the
  amendment directly below). **Posture restated 2026-12-05** (TESS-00073, remediation task T10.6 — the
  section directly below is the current record; everything after it is history plus the amendments
  it cites). The known stale facts are resolved. **Release-signing row corrected 2026-12-09** (TESS-00086):
  the key exists, so that row is closed.
- **Owner:** Bahram Samani

## Current posture (2026-12-05, TESS-00073) — read this first

Closes audit finding `packaging-api-5`. This section is the one statement of what is published where.

### What is published, and where

| Channel | What | State |
|---------|------|-------|
| Source: the hub `github.com/barum/ostrakon` (public) | Everything in this repository | **The only publisher** (owner decision D3, 2026-12-04; [hub-and-mirrors amendment](2026-06-13-hub-and-mirrors.md)). The generated satellite mirrors are retired; archiving them is an owner action ([go-live checklist](2026-06-13-go-live-checklist.md) item 4). |
| Draft GitHub releases from [release.yml](../../.github/workflows/release.yml) | Checksummed artefacts of one dispatch: Rust crates, Python sdists and wheels, npm tarballs, jars, the conformance-vector kit; Tier 1 ones attested | **Drafts only**; un-drafting one is a publication and needs the gate below |
| Git tags | — | **None.** First tag is `0.9.0` for Tier 1 packages, under T10.7 |
| crates.io, PyPI | Tier 1 packages `ostrakon-id`, `ostrakon-hash`, `ostrakon-seal` | **Not published, names not reserved.** Planned channel, through trusted publishing (commented stanzas in `release.yml`) once the gate holds |
| Go module proxy | `github.com/barum/ostrakon/<project>/go` (the hub path; the `go.mod` files declare it) | **Not consumable by version** until a path-prefixed tag (`<project>/go/vX.Y.Z`) exists; `go get …@<commit>` works today because the hub is public. Since TID-00037 no module requires an unresolvable sibling (`ostrakon-hash/go` used to require `ostrakon-id/go v0.0.0` for one test), and `packaging:go-consumption` installs all three from a clean directory (see below) |
| npm | TypeScript packages (conformance-only ports) | **Not planned.** Consume the tarball (see below); a git-URL install does not work (TID-00037) |
| Maven Central | Java jars (conformance-only ports), coordinates `io.github.barum:ostrakon-{id,hash,seal}` | **Not planned.** The groupId is `io.github.barum` (name-clearance §5) since TESS-00073; the Java package names stay `com.ostrakon.*` |
| PyPI (CPython extensions) | — | **Not planned**; build-from-checkout only |

### How to consume today (each path checked from a clean directory)

Corrected 2026-12-05 (TID-00037, remediation T8.11; findings `ci-release-supply-9`,
`namespace-architecture-11`). These are the only documented ways to depend on the Go and npm ports
from outside this repository; CI installs each one in a new directory with no `go.work` and no
repository `node_modules`.

- **Go.** `go get github.com/barum/ostrakon/<project>/go@<commit>` today, `@vX.Y.Z` once the
  path-prefixed tag `<project>/go/vX.Y.Z` exists. The three modules have no requirement on each other
  (each module's tests resolve with `GOWORK=off`), so `go mod tidy` in a consumer resolves.
  To build against a local checkout instead, add
  `replace github.com/barum/ostrakon/<project>/go => /path/to/checkout/<project>/go` to the consumer's
  `go.mod`. Check: `packaging:go-consumption`
  ([tools/release/check_go_consumption.py](../../tools/release/check_go_consumption.py)) publishes the
  checkout's modules to a throwaway `file://` module proxy at the `versions.toml` version, then
  `go get`, `go mod tidy`, `go build`, `go run` and `go vet` a consumer of each module alone and of all
  three together; it also runs `go vet ./...` with `GOWORK=off` in every module.
- **npm.** Install the tarball: the `ostrakon-{id,hash,seal}-X.Y.Z.tgz` of a draft release, or one
  built from a checkout with `cd <project>/typescript && npm ci && npm pack` (the `prepare` script
  compiles `dist/`), then `npm install /path/to/<project>-X.Y.Z.tgz`. `npm install <git url>` does not
  work: the repository root has no `package.json` and npm cannot install a subdirectory of a git
  repository. Installing the package directory itself (`npm install /path/to/<project>/typescript`)
  links it and works only after `npm ci && npm run build` in that directory. Check:
  `packaging:artifacts` (TESS-00069) builds each tarball with `npm ci && npm pack` and installs and
  imports all three in a new directory (OstrakonSeal: one round trip, plus one round trip per profile
  through the v2 draft subpath `ostrakon-seal/v2`, TSEAL-00118).

### What is not published, on purpose

- **OstrakonMark** (variant `0x05`, experimental): unpublishable until the Phase 4 exit (T4.11) —
  the Rust crate is `publish = false`, the npm package is `"private": true`, there is no Python
  package, and `release.yml` builds no OstrakonMark artefact. A decoded mark must not be used as
  evidence ([admission record](2026-12-04-tesseramark-admission.md)).
- **OstrakonSeal v2** (variant `0x06`, **draft**): no separate v2 package, no v2 tag, draft vectors in
  no kit ([docs/versioning.md](../versioning.md) §4). Since TSEAL-00118 the v2 draft code **ships
  inside every OstrakonSeal artefact**, marked draft and unfrozen and not covered by the package's
  semver (owner decision [2026-12-12-seal-v2-in-releases.md](2026-12-12-seal-v2-in-releases.md)): the
  Rust crate's `ostrakon_seal::v2`, the Go package `ostrakon-seal/go/v2`, the npm subpath export
  `ostrakon-seal/v2`, the Python modules `ostrakon_seal_v2` and `ostrakon_seal_migrate`, and the Maven
  classifier jar `ostrakon-seal-X.Y.Z-v2-draft.jar` (JDK 25+). Every draft release body states it.
  *The former open item for T10.7* (the v2 code inside the v1 crate and Go module: gate it, or state
  that it is draft and unfrozen) **is closed by TSEAL-00118 through the "state it" branch**; T10.7
  itself stays open.
- **Registry name reservations** (stub uploads): not done; they wait for the trademark search.

### Gate and owner-only items still open

The publication gate is the three-condition table under "Gating decision" below (all audit highs
closed; IP record closed — **met 2026-12-04**, D1; one outside reviewer or adopter), plus the T10.7
release conditions. Items only the owner can close:

| Item | State 2026-12-05 | Record |
|------|------------------|--------|
| Counsel's export-control determination (15 CFR 742.15(b)) | **Pending counsel**; no notification sent | [docs/export-control.md](../export-control.md) |
| Trademark search for "Ostrakon" (software and security classes) | **Outstanding** (D2 decided the name, not its clearance). A preliminary knockout search (TESS-00085, 2026-12-05) found no identical class 9/42 US mark but several obstacles (OSTRACON US Reg. 6891914, Ostrakon Software GmbH, an `ostrakon` encryption CLI); counsel's full clearance search remains | [knockout](2026-12-05-ostrakon-trademark-knockout.md), [rename record](2026-12-04-rename-to-ostrakon.md), [name-clearance](2026-06-10-name-clearance.md) |
| Release-signing key | **Closed. Exists since 2026-12-05** (TESS-00083, key id `634b413a1b2de49d…`; corrected 2026-12-09, TESS-00086). `release.yml` signs each draft release's `SHA256SUMS` with ML-DSA-87 (TESS-00072, TPQ.4), next to the classical GitHub build-provenance attestations; the unpublished draft release `release/v0.9.0` (created 2026-12-09) carries `SHA256SUMS.mldsa87.sig`. Nothing is published, tagged or on a registry; git tag signatures stay classical | [SECURITY.md](../../SECURITY.md) (release provenance row), [docs/release-signing.md](../release-signing.md) |
| Outside reviewer or adopter (gate condition 3) | Not met | table under "Gating decision" |

### Licensing

Apache-2.0 everywhere: `LICENSE` and `NOTICE` at the root and inside every built artefact
(TESS-00069), the manifests' licence fields, and since TESS-00073 an `SPDX-License-Identifier:
Apache-2.0` header in every tracked source file, enforced by
[tools/scripts/check_spdx_headers.py](../../tools/scripts/check_spdx_headers.py)
(`validator:spdx-headers`). NOTICE states the provenance of every Keccak-f[1600] permutation in
the tree. *(Corrected 2026-12-09, TESS-00086.)* There is no exception any more: until THASH-00017
(2026-12-05) the permutation in `common/c/hkdf_sha3.c` was treated as derived from tiny_sha3 (MIT,
Markku-Juhani O. Saarinen) and that file was tagged `Apache-2.0 AND MIT`; THASH-00017 removed that
copy (one C permutation remains, `common/c/keccak_f1600.h`), the file is now `Apache-2.0`, and NOTICE
states that no MIT-licensed code remains in the source tree (releases made before THASH-00017 carry
the MIT notice in their own NOTICE file).

## Amendment 2026-12-05 — one version story and correct artefacts (TESS-00069)

- **Version.** Every id/hash/seal package is **0.9.0**, not 1.3.1; the table in
  [tools/release/versions.toml](../../tools/release/versions.toml) is the single source and
  `tools/release/versions.py --check` enforces it in the merge gate. The axes (wire byte, spec
  version, package version, vector kit) are defined in [docs/versioning.md](../versioning.md). Where
  this record says 1.3.1 below, read 0.9.0.
- **Artefacts.** `release.yml` now builds with verification (`cargo package` without `--no-verify`,
  `mvn package` running the test suite, no `-DskipTests`, no silent skip when Maven is missing),
  builds each wheel from its sdist, adds the conformance-vector kit, puts LICENSE and NOTICE in every
  crate, npm tarball, sdist, wheel and jar, keeps bench/fuzz/test programs out of all of them, lints
  the set and smoke-tests the console scripts in a clean venv
  ([tools/release/](../../tools/release/); the same check runs as the `packaging` job of the merge
  gate). It releases only a commit on `main` with a green `verdict`, attests the Tier 1 artefacts
  (crates, sdists, wheels, vector kit) with GitHub build provenance, and still creates only a draft.
- **`py.typed` corrected.** The Python packages are flat modules, which cannot carry a PEP 561 marker;
  the `py.typed` files were never installed and were deleted. The table below no longer claims them.
- **Registry stanzas.** The commented publish steps now cover the Tier 1 registries only (crates.io,
  PyPI) through trusted publishing; npm and Maven Central are not planned (conformance-only ports).

## Decision

Tessera ships **publish-ready artifacts in every language at version 1.3.1, but publishes nothing to any
registry**. Registry publication (crates.io, npm, PyPI, Maven Central), public `go get` consumption and any version tag
are **gated on the three conditions in "Gating decision" below** (amended 2026-12-04; the original gate was
name clearance alone). Until all three hold, the only distribution channels are:

1. **Source checkout** of this repository (vendoring, path/git dependencies, `make install`).
2. **DRAFT GitHub releases** produced by [.github/workflows/release.yml](../../.github/workflows/release.yml)
   (manual dispatch, checksummed artifacts, no registry publishing — every publish stanza in that workflow is
   commented out and gated on the name-clearance memo).

## What exists per language at 1.3.1

| Surface | State (all at version 1.3.1) | Consumption today |
|---------|------------------------------|-------------------|
| Python (×3 reference dirs) | `pyproject.toml` + console scripts `tessera-id` / `tessera-hash` (the seal CLI was deleted, TSEAL-00062), `__version__`; no `py.typed` (flat modules; corrected 2026-12-05) | `pip install -e tessera-id/python` (etc.) from checkout; `python3 <dir>/cli.py` works uninstalled |
| CPython extensions (×2) | `pyproject.toml` metadata coexisting with `setup.py` (extension definition); **build-from-checkout only** — sources reach outside the package dir, so sdists/wheels would be broken (cibuildwheel restructure = TP-092 backlog) | `python3 setup.py build_ext --inplace` from a full checkout |
| Rust (×3 crates) | `license`/`description`/`repository`/`readme`/`keywords`/`categories` metadata; shared `[profile.release]` at the workspace root; `cargo package` (verified, 2026-12-05) clean; conformance runner is `publish = false` | path or git dependency (see per-crate READMEs) |
| TypeScript (×3 packages) | `license`/`repository`/`files`/`exports` + `prepare` script (git installs build `dist/`); conformance runner is `"private": true` | ~~`npm install <git url>`~~ (never worked: no root `package.json`; corrected by TID-00037) or vendored checkout; `npm pack` produces working tarballs |
| Java (×3) | Maven `pom.xml` (groupId `com.tessera` at the time; `io.github.barum` since TESS-00073; jar packaging, Apache-2.0); raw-javac Makefiles still work | `mvn -q package` (runs the tests since 2026-12-05) → local jar; no Central coordinates published |
| C (×3 + common) | `make install` targets (headers → `$(PREFIX)/include/tessera`, static libs, pkg-config `.pc` generated from `.pc.in`) | `make install PREFIX=... [DESTDIR=...]` then `pkg-config --cflags --libs tessera-id` (etc.) |
| C++ (×3) | header `make install` into `$(PREFIX)/include/tessera` (links the sibling C static libs where needed) | install or vendor the single header |
| Go (×3 modules) | repo-rooted module paths `github.com/barum/tessera/<project>/go` (TESS-00013); `go.work` for local dev | local workspace / vendoring; `go get` requires the repo to be public + tagged — blocked by the gate |

## Gating decision

**Amended 2026-12-04 (TESS-00034, remediation task T0.6).** Publication — any registry upload, any
version tag, public `go get` consumption, un-drafting a GitHub release, or submitting a spec to an
outside venue — requires **all three** of the following, each checked and recorded with a date in this
section before the first publish:

| # | Condition | How it is checked | State 2026-12-04 |
|---|-----------|-------------------|------------------|
| 1 | **All audit highs closed.** Every high-severity finding of the 2026-12-03/04 audit (13 highs; register in [docs/remediation-plan-2026-12-04.md](../remediation-plan-2026-12-04.md) Appendix A) is closed by a merged PR. | Appendix A shows no open `high` row. | **Not met** |
| 2 | **IP record closed.** [2026-06-10-ip-provenance.md](2026-06-10-ip-provenance.md) carries status `CLOSED` with date and outcome (owner decision D1, task T0.1). | Read the record's status line. | **Not met** (status `OPEN`) |
| 3 | **One outside reviewer or adopter.** At least one person outside the maintainer has reviewed a format's specification or code, or uses a port, and that is recorded here with name/handle (or a link), date and scope. | Entry in the table below. | **Not met** |

Outside reviewers / adopters (append rows):

| Date | Who | Scope (format, port, spec section) | Link |
|------|-----|------------------------------------|------|
| — | — | — | — |

Further prerequisites that are not part of the gate but must also be settled before the first publish:
the final name (owner decision D2, [name-clearance §6](2026-06-10-name-clearance.md)), counsel's export-control determination (task T0.2), and the release
pipeline conditions of task T10.7. The publisher is decided (D3, 2026-12-04, TESS-00042): everything is
published from the hub `barum/ostrakon` with path-prefixed tags, and the generated mirrors are retired
([hub-and-mirrors amendment](2026-06-13-hub-and-mirrors.md)). Name clearance is therefore still required, but it is no longer
*sufficient*: the 2026-06-10 version of this section said "nothing else blocks publication", which the
2026-12-04 audit showed to be wrong.

**Superseded text (2026-06-10), kept for the record:** "The gate is name clearance (TP-006): trademark
search + registry-name reservation + keep-or-rename decision. Nothing else blocks publication — every
manifest above is publish-ready. When that memo records clearance (or the post-rename names), the commands
below publish 1.3.1 as-is." A second, softer prerequisite was version tags (TP-086).

### Known stale facts (audit finding `packaging-api-5`, fixed by task T10.6 — all resolved)

- **Java groupId.** ~~The table above says `com.tessera`; the name-clearance decision (§5) and the
  hub-and-mirrors record chose `io.github.barum` for Maven coordinates. The hub `pom.xml` files still say
  `com.tessera`. Alignment waits for T10.6.~~ **Resolved 2026-12-05 (TESS-00073):** the three `pom.xml`
  files declare groupId `io.github.barum` (the rename had made it `com.ostrakon`, a domain the project
  does not control); the Java package names stay `com.ostrakon.*`.
- **Go import paths.** ~~The hub-and-mirrors record re-roots them to `github.com/barum/tessera-go/<project>`
  in the mirror; which path is canonical depends on D3.~~ **Resolved 2026-12-04 (D3 = hub, TESS-00042):**
  the canonical path is the hub's, `github.com/barum/ostrakon/<project>/go` after the rename
  (TESS-00039), and the `go.mod` files already declare it. The mirror path is retired.
- The version in the table (1.3.1) and the publish commands below predate the 2026-12-04 plan, whose
  first tag is `0.9.0` for Tier 1 packages (T10.7). Do not run the commands below until T10.7 revises them.
  **Version resolved 2026-12-05 (TESS-00069):** every manifest reads 0.9.0 ([docs/versioning.md](../versioning.md));
  the commands below still name the pre-rename directories and are superseded by the commented
  trusted-publishing stanzas in `release.yml`.

## Exact publish commands (2026-06-10; revise under T10.7 before use)

Run from the repo root on a clean checkout of the release tag, after `bash tools/conformance/run.sh` is green.

```bash
# 1. crates.io (no inter-crate dependencies; any order). Prefer wiring
#    crates.io Trusted Publishing into release.yml instead of local tokens.
(cd tessera-id/rust   && cargo publish)
(cd tessera-hash/rust && cargo publish)
(cd tessera-seal/rust && cargo publish)

# 2. npm (prepare script builds dist/ automatically; --provenance gives SLSA
#    attestation when run from GitHub Actions).
(cd tessera-id/typescript   && npm publish --access public --provenance)
(cd tessera-hash/typescript && npm publish --access public --provenance)
(cd tessera-seal/typescript && npm publish --access public --provenance)

# 3. PyPI (reference implementations only — NEVER the two cpython dirs, which
#    are build-from-checkout only). Prefer PyPI Trusted Publishing from
#    release.yml over local twine credentials.
python3 -m pip install --upgrade build twine
for d in tessera-id/python tessera-hash/python tessera-seal/python; do
  (cd "$d" && python3 -m build && twine upload dist/*)
done

# 4. Go: no registry — make the repo public and push the release tags; module
#    paths github.com/barum/tessera/<project>/go then resolve via the Go proxy.
#    Per-module tags must be of the form tessera-id/go/v1.3.1 (nested-module
#    tag convention) once tagging (TP-086) lands.

# 5. Uncomment the gated publish stanzas in .github/workflows/release.yml and
#    wire trusted publishing so future releases are tag-driven end-to-end
#    (full provenance pipeline = TP-093).
```

**Maven Central is deferred separately**: publication requires central-portal onboarding, a namespace
verification for `com.tessera` (itself name-gated), and GPG signing. `mvn -q package` jars are
attached to draft releases in the meantime.

## SPDX / licensing posture

- Apache-2.0 is declared in every manifest (Cargo.toml, package.json, pyproject.toml, pom.xml) and in the
  `.pc.in` pkg-config templates (header comment).
- ~~**Per-source-file SPDX headers are a deferred decision** (TP-094 remainder): scriptable, low-risk, but
  touches every file in 8 languages and is deliberately left until after the name decision so a rename does
  not churn the headers twice. Revisit when TP-006 closes.~~ **Done 2026-12-05 (TESS-00073, T10.5):**
  every tracked source file carries `SPDX-License-Identifier: Apache-2.0`; `validator:spdx-headers`
  fails the merge gate on a file without it.

## Consequences

- The root README and per-language READMEs describe install-from-checkout as the supported path and label the
  registries "publish-ready, not published".
- `release.yml` can be dispatched at any time to produce a checksummed DRAFT release for internal validation
  without violating the gate.
- Reserving the hyphenated names (`tessera-id`, `tessera-hash`, `tessera-seal`) on npm/PyPI/crates.io as
  placeholders is recommended by TP-006 and remains **not done** — it requires publishing a stub artifact,
  which this posture forbids until the clearance search is recorded. If squatting risk is judged urgent, that
  is a deliberate exception to this record and needs a one-line amendment here.

## Linked records

- [2026-06-10-name-clearance.md](2026-06-10-name-clearance.md) — the original gate; now a prerequisite (D2).
- [docs/remediation-plan-2026-12-04.md](../remediation-plan-2026-12-04.md) — tasks T0.1, T0.6, T10.1, T10.6, T10.7.
- [2026-06-10-ip-provenance.md](2026-06-10-ip-provenance.md) — copyright/IP carve-out (TP-115); gate
  condition 2 since 2026-12-04.
- Release notes: [2026-06-10-tess-00013-go-module-paths.md](../release-notes/2026-06-10-tess-00013-go-module-paths.md),
  [2026-06-10-tess-00014-packaging.md](../release-notes/2026-06-10-tess-00014-packaging.md).

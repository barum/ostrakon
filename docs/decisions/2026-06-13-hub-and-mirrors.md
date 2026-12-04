# Decision: hub-and-mirrors — per-language published repos

- **Date:** 2026-06-13
- **Status:** **SUPERSEDED 2026-12-04 (owner decision D3, TESS-00042): publish from the hub; the
  mirrors are retired and are to be archived.** The 2026-06-13 record below is kept for history and
  no longer describes how the project publishes.
- **Supersedes nothing; complements:** `2026-06-10-distribution-posture.md` (this is the chosen
  realization of "publish canonical artifacts"), `2026-06-10-name-clearance.md` (TP-006),
  `2026-06-10-ip-provenance.md` (TP-115), `export-control.md` (TP-116).

## Amendment 2026-12-04 — D3: publish from the hub (TESS-00042, remediation tasks T1.6 + T10.1)

**Decision.** Every published artifact — registry packages, Go modules, GitHub releases, the
conformance-vector kit, the specifications — comes from the hub repository
[`barum/ostrakon`](https://github.com/barum/ostrakon) (formerly `barum/tessera`; renamed under D2,
TESS-00039). There is one publisher and one source of truth. No generated per-language repository
exists any more.

**Why.** The mirrors were a second publisher that had to be kept byte-identical with the hub by a
script nobody ran in CI. The 2026-12-04 audit found that:

- `.github/workflows/mirror.yml` advertised a "conformance gate" that was two `echo` statements and
  ran nothing (`harness-seal-scripts-3`). The text below that says `mirror.yml` "runs the
  cross-language gate before propagating any `v*` tag" was never true.
- `tools/mirror/sync-mirrors.sh` copied the vendored CPython and Java sources from the working tree,
  not from the `<ref>` it recorded as provenance (`harness-seal-scripts-4`); deleted the target
  directory — `.git` and hand-added release gating included — before validating its arguments
  (`harness-seal-scripts-9`, `ci-release-supply-8`); and emitted mirrors without lockfiles or
  provenance attestation (`ci-release-supply-8`).
- The mirrors still carry the pre-rename `tessera-*` names, re-rooted Go import paths
  (`github.com/barum/tessera-go/...`) that no hub module declares, and vectors pinned at
  `tessera-vectors@v1.3.2` while the hub has moved on.

Fixing the generator (the plan's "D3 = mirrors" branch) would have meant building and attesting nine
derived trees on every tag. Publishing from the hub removes the class of drift instead.

**What changed in the hub (this PR).**

- `.github/workflows/mirror.yml` is **deleted** (T1.6): no workflow claims a gate it does not run.
- `tools/mirror/` (`sync-mirrors.sh` and its README) is **deleted** (T10.1).
- Package metadata already points at the hub (Rust `repository`, npm `repository`, Maven `<url>`,
  Go module paths `github.com/barum/ostrakon/<project>/go`), so no manifest changes.
- Documents that pointed readers at a mirror now point at the hub: the go-live checklist,
  [distribution-posture.md](2026-06-10-distribution-posture.md),
  [export-control.md](../export-control.md),
  [repository-security-settings](2026-12-04-repository-security-settings.md) and TP-141 in
  [strategic-backlog.md](../strategic-backlog.md).

**How the hub publishes (shape; numbers and pipeline are other tasks).** Releases are cut from the
hub with **path-prefixed tags**, one per published unit, so each port and the vector kit version
independently inside one repository:

| Unit | Tag form | Notes |
|------|----------|-------|
| Go module | `<project>/go/vX.Y.Z` (e.g. `ostrakon-id/go/v0.9.0`) | Required by the Go nested-module convention for module path `github.com/barum/ostrakon/<project>/go`. |
| Other language packages | `<project>/<lang>/vX.Y.Z` (e.g. `ostrakon-seal/rust/v0.9.0`) | Registry upload from `release.yml` on the hub. |
| Conformance-vector kit | `vectors/kit-N` | The frozen `*/conformance/vectors/` trees plus schema and runner protocol, attached to a hub release; replaces the `tessera-vectors` repository. |

Version numbers follow `docs/versioning.md` (T10.3); the release pipeline (`release.yml` fixes,
attestations, trusted publishing) is T10.2/T10.7. Neither is changed here.

**Satellite repositories to archive (lead action after merge; not done by this PR).** All nine
repositories generated under the 2026-06-13 record are retired: `barum/tessera-vectors`,
`barum/tessera-rust`, `barum/tessera-python`, `barum/tessera-typescript`, `barum/tessera-go`,
`barum/tessera-c`, `barum/tessera-cpp`, `barum/tessera-java`, `barum/tessera-cpython`. For each, the
lead replaces the README with a pointer to `https://github.com/barum/ostrakon`, then archives the
repository. The vector-kit repository `tessera-vectors` is archived too: the plan does not keep it as
a separate artifact, and T10.3's "vector kit: kit-N" axis is served by hub tags. An archived
repository that is public still serves its code, so archiving alone does not remove a public URL;
see [export-control.md](../export-control.md) for what that means while counsel's determination is
pending.

## Original decision (2026-06-13, superseded)

This monorepo (`barum/tessera`) remains the **canonical hub** — the normative whitepapers, the
frozen conformance vectors, the reference implementations in all 8 languages, and the cross-language
`tools/conformance/run.sh` harness that enforces byte-identity. We additionally publish **one
per-language repository**, generated from the hub as a publish-ready **mirror**:

| Repo | Contents | Local verification |
|------|----------|--------------------|
| [`tessera-vectors`](https://github.com/barum/tessera-vectors) | frozen KAT vectors + schema + runner-protocol + freeze enforcer; the **byte-identity contract** (TP-141) | n/a (data) |
| [`tessera-rust`](https://github.com/barum/tessera-rust) | Cargo workspace, 3 crates + conformance runner | harness green |
| [`tessera-python`](https://github.com/barum/tessera-python) | 3 flat-module packages + console scripts | harness green + 129 unit/property |
| [`tessera-typescript`](https://github.com/barum/tessera-typescript) | 3 npm packages | id+hash harness green; seal via package KAT |
| [`tessera-go`](https://github.com/barum/tessera-go) | 3 modules (re-rooted) + runners | harness green |
| [`tessera-c`](https://github.com/barum/tessera-c) | 3 static libs + pkg-config; vendored `common/c` | harness green |
| [`tessera-cpp`](https://github.com/barum/tessera-cpp) | header-only wrappers + the C reference | id+hash harness green; seal via package KAT |
| [`tessera-java`](https://github.com/barum/tessera-java) | Maven reactor (groupId `io.github.barum`); vendored Keccak | generated; CI-verified on GitHub (no local JDK) |
| [`tessera-cpython`](https://github.com/barum/tessera-cpython) | `tessera_id_ext` + `tessera_seal_ext`, C sources **vendored in-tree** (fixes TP-092) | id_ext 31 + seal_ext 70 tests |

"Harness green" means the run matched the pinned per-file totals in
[`tools/conformance/expected.json`](../../tools/conformance/expected.json); the counts are not restated
here (TESS-00035).

All repos are **private** initially (going public triggers the per-URL export notification, TP-116).
Publishing to registries is **wired but inert** (see Gating).

## Why this shape

- **The hub stays the single source of truth.** Cross-language byte-identity (the core value) is
  enforced centrally by the 8-language harness. Mirrors are *derived*; they never redefine the wire
  format. Authority order in every mirror's `SPEC.md`: hub whitepaper > hub frozen vectors > mirror
  snapshot > mirror code.
- **Each mirror is self-contained and self-verifying.** It carries a `_vectors` git submodule pinned
  to `tessera-vectors@v1.3.1` and a `conformance/replay.sh` (or native KAT tests) asserting the exact
  per-language PASS/FAIL/SKIP counts. The frozen vectors are the byte-identity contract that keeps
  the polyrepo from drifting (the Wycheproof/CCTV model).
- **Mirrors are generated, not history-split.** `git filter-repo` would carry the hub's ~20 MB of
  dead-blob history into every mirror; generating from tracked files at a tag yields clean repos and
  never rewrites `origin/main` (honoring the no-history-rewrite policy). Provenance is recorded in
  each mirror's `SOURCE` file and a `Tessera-Hub-SHA` commit trailer.

## Per-language de-coupling recipe (what `tools/mirror/sync-mirrors.sh` encodes)

- **Rust / Python / TypeScript:** already self-contained; assemble the aggregation layout (workspace
  Cargo.toml / side-by-side packages), fix `repository` URLs, repoint the seal crate/test `KAT_DIR`
  to `_vectors`.
- **Go:** re-root module paths `github.com/barum/tessera/<p>/go` → `github.com/barum/tessera-go/<p>`;
  `tessera-hash` requires `tessera-id` via a dev `replace => ../tessera-id` (dropped at publish;
  per-module tags resolve `go get`).
- **C:** vendor `common/c` → `_vendor/common/c`; repoint `COMMON`; the one source edit
  `tessera_id.c:42` (`#include "../../common/c/random.h"` → `#include "random.h"`); seal needs OpenSSL 3.5+.
- **C++:** vendor `common/c` + the C reference; repoint `COMMON`/`REPO_ROOT`.
- **Java:** vendor `common/java/Keccak.java` into the hash module; remove the build-helper add-source;
  groupId `com.tessera` → `io.github.barum` (Maven coords only; `package com.tessera.*` unchanged).
- **CPython:** vendor the needed C sources in-tree (`vendor/`) so `setup.py`/cibuildwheel build
  standalone — this **fixes the hub's build-from-checkout / broken-sdist limitation (TP-092)**.

## Sync (hub → mirror)

`tools/mirror/sync-mirrors.sh <lang> <tag>` regenerates a mirror from a hub tag (stage tracked files
→ apply the rewrites above → write hygiene + `SOURCE`/`SPEC.md` + `_vectors` submodule + CI/release →
commit with `Tessera-Hub-SHA` trailer → push). `.github/workflows/mirror.yml` runs the cross-language
gate (`tools/conformance/run.sh`) **before** propagating any `v*` tag. *(Correction 2026-12-04,
TESS-00042: it did not — the step was two `echo` lines; the workflow and the script are now deleted.)* Mirrors carry read-only
snapshots; the hub's `check-vector-freeze.sh` + a `--check` drift mode are the guardrails.

## Gating (the publish is inert until these clear — maintainer/legal actions)

Each mirror's `release.yml` has a `build` job (always: artifacts + checksums + draft release) and a
`publish` job locked behind a `PUBLISH_ENABLED` repo variable + a `publish` Environment + commented
publish lines. To go live per repo: (1) close **TP-006** name clearance, (2) close **TP-115** IP
carve-out, (3) **send the BIS/NSA export email for that mirror's URL** (TP-116 — per public URL),
(4) make the repo public, (5) configure registry trusted publishing, (6) flip `PUBLISH_ENABLED` +
uncomment. Each mirror's `docs/PUBLISH-GATE.md` has the exact steps. Java groupId is `io.github.barum`.

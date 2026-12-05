# Go-live checklist — publishing Ostrakon from the hub

**Status:** revised 2026-12-04 (TESS-00042) for owner decision **D3: publish from the hub**. The
2026-06-13 version of this runbook took ten repositories public (the hub plus `tessera-vectors` and
eight generated language mirrors); that model is retired — see the amendment in
[hub-and-mirrors](2026-06-13-hub-and-mirrors.md). There is now **one** repository to publish from:
[`barum/ostrakon`](https://github.com/barum/ostrakon). Publishing is wired but inert, and the steps
below are legal or credentialed actions only the maintainer can take.

The publication gate itself (all audit highs closed, IP record closed, one outside reviewer) lives in
[distribution-posture.md § Gating decision](2026-06-10-distribution-posture.md); this checklist is the
runbook for after that gate opens.

## A. One-time, before anything is published (maintainer only)

1. **IP record (TP-115, owner decision D1).** Closed 2026-12-04 on the owner's statement; see
   [ip-provenance.md](2026-06-10-ip-provenance.md). Confirm the status line still reads `CLOSED`.
2. **Name (owner decision D2).** The project is renamed to Ostrakon (TESS-00039); the trademark
   search is still outstanding ([name-clearance](2026-06-10-name-clearance.md)); a preliminary
   knockout is recorded ([knockout](2026-12-05-ostrakon-trademark-knockout.md)), counsel's full
   clearance is not. Do not reserve or publish registry names until it is recorded.
3. **Reserve the registry names** once the name is cleared — needs your tokens:
   - npm, PyPI and crates.io: `ostrakon-id`, `ostrakon-hash`, `ostrakon-seal`.
   - Maven coordinates: groupId `io.github.barum` (aligned by T10.6, TESS-00073). Maven Central is
     not planned while Java stays a conformance-only port; nothing to reserve there.
4. **Archive the retired satellites** (D3). For each of `barum/tessera-vectors`,
   `barum/tessera-rust`, `barum/tessera-python`, `barum/tessera-typescript`, `barum/tessera-go`,
   `barum/tessera-c`, `barum/tessera-cpp`, `barum/tessera-java`, `barum/tessera-cpython`: replace the
   README with a pointer to `https://github.com/barum/ostrakon`, commit, then
   `GH_HOST=github.com gh repo archive barum/<repo> --yes`. Archiving keeps a public repository
   public; decide with counsel's determination (section B) whether the public ones
   (`tessera-vectors`, `tessera-rust`, `tessera-python`, `tessera-typescript`, `tessera-go` as of
   2026-12-04) should also be made private.

## B. Export determination (TP-116)

The BIS/NSA notification (ECCN 5D002) is needed **only if counsel determines** that the code is
"non-standard cryptography" under 15 CFR 742.15(b)(2); that determination is pending (see
[export-control.md](../export-control.md), amended 2026-12-04, TESS-00033). If a notice is required
it is **per public URL**. With hub publishing the URL is `https://github.com/barum/ostrakon`, plus any
satellite that stays public after archiving.

1. **If counsel requires it, send the export email** to `crypt@bis.doc.gov` and `enc@nsa.gov`
   (template in `docs/export-control.md`); file the sent copy. (Corrected 2026-12-04, TESS-00033:
   an earlier version gave the address as `crypto@` — wrong.)
2. The hub is already public, so there is no visibility step. Verify the `conformance` workflow is
   green on `main` before tagging.

## C. Configure trusted publishing on the hub, then cut tags

Only after A and B. Releases come from the hub's `release.yml` with **path-prefixed tags**
(shape recorded in [hub-and-mirrors § Amendment](2026-06-13-hub-and-mirrors.md); version numbers are
task T10.3, the pipeline fixes and attestations are T10.2/T10.7).

| Unit | Registry setup (on `barum/ostrakon`) | Tag |
|------|---------------------------------------|-----|
| Rust crates | crates.io Trusted Publishing → link `barum/ostrakon` + `release.yml`, per crate | `<project>/rust/vX.Y.Z` |
| Python packages | PyPI Trusted Publishing + attestations, per package | `<project>/python/vX.Y.Z` |
| TypeScript packages | npm OIDC trusted publishing / `--provenance` | `<project>/typescript/vX.Y.Z` |
| CPython extensions | PyPI Trusted Publishing; needs the vendoring restructure (TP-092) first | `<project>/cpython/vX.Y.Z` |
| Go modules | none (module proxy resolves `github.com/barum/ostrakon/<project>/go`) | `<project>/go/vX.Y.Z` (required form) |
| Java | not planned (conformance-only port); if ever: Maven Central onboarding + GPG key, groupId `io.github.barum` | `<project>/java/vX.Y.Z` |
| C / C++ | none (checksummed GitHub release tarballs) | `<project>/c/vX.Y.Z`, `<project>/cpp/vX.Y.Z` |
| Conformance-vector kit | none (GitHub release asset) | `vectors/kit-N` |

## D. After publish

- Add published-package badges to the hub README and the per-language READMEs; flip
  `.github/workflows/scorecard.yml` `publish_results: true`.
- ~~Execute the C2SP submission plan~~ — **amended 2026-12-04 (TESS-00034):** OstrakonSeal v1 is not
  submitted to C2SP; only v2, after its freeze gates (V2.12), is a candidate — see
  [c2sp-submission-plan.md §0](2026-06-10-c2sp-submission-plan.md). Contributing the vector kit to
  CCTV (TP-141) now means the hub's `vectors/kit-N` release, not a separate repository, and like every
  publication waits for the gate in [distribution-posture.md](2026-06-10-distribution-posture.md).
- Recruit an independent implementer against the hub's published vector kit (TP-142).

Until the gate in distribution-posture.md is met and section B is settled, **nothing is published** —
that is the line the automation deliberately will not cross on its own.

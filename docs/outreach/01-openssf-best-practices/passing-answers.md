# OpenSSF Best Practices — Passing answers, ready to paste

TESS-00086, outreach stage 1, part 1. One entry per **Passing** criterion, in the order and with
the exact IDs of the live criteria page. For each: the status to select, the justification to paste
into the text box, and the evidence URL. How to enter them: [GUIDE.md](GUIDE.md). What is unmet and
how to fix it: [gaps.md](gaps.md).

- **Criteria source:** <https://www.bestpractices.dev/en/criteria/0> (67 Passing criteria),
  checked **2026-12-09**. Pass/SHOULD/SUGGESTED rules from the badge's own criteria document,
  <https://github.com/coreinfrastructure/best-practices-badge/blob/main/docs/criteria.md>, checked
  2026-12-09: every MUST met (or N/A where allowed); every SHOULD met, or unmet with a documented
  rationale; every SUGGESTED rated, met or not.
- **Repository facts** checked on 2026-12-09 against `main` at `0e66b05` and the GitHub API
  (`gh repo view`, `gh api`): public repo, Issues on, Discussions off, private vulnerability
  reporting **enabled**, branch protection on `main` requires the `verdict` status with
  `enforce_admins` on and **no required reviews**, **no tags**, no published release (only
  `release.yml` drafts), 0 open Dependabot alerts, 0 secret-scanning alerts, 0 published security
  advisories.
- Evidence links use `https://github.com/barum/ostrakon/blob/main/<path>`.
- Statuses marked **(owner confirms)** depend on something only the owner can see (mailbox, account).

## Tally

| Section | Met | Unmet | N/A |
|---------|-----|-------|-----|
| Basics (13) | 13 | 0 | 0 |
| Change Control (9) | 7 | 1 | 1 |
| Reporting (8) | 7 | 0 | 1 |
| Quality (13) | 9 | 4 | 0 |
| Security (16) | 13 | 1 | 2 |
| Analysis (8) | 5 | 3 | 0 |
| **Total (67)** | **54** | **9** | **4** |

What blocks the badge: **one MUST is Unmet — `warnings_fixed`** (a handful of
compiler and clippy warnings, fixed by TESS-00088 and Met once it is merged, see [gaps.md](gaps.md#g1-warnings_fixed-must--fixed-by-tess-00088)).
The other eight Unmet items are one SHOULD with a rationale (`crypto_pfs`) and seven SUGGESTED, none of
which blocks Passing.

## Basics

### description_good — Met

```text
README: Ostrakon is a specification-first, polyglot monorepo of four post-quantum-era formats: OstrakonID (41-byte sortable identifier), OstrakonHash (73-byte SHAKE-256 content hash), OstrakonSeal (ML-KEM-1024 + AES-256-GCM encryption envelope with key commitment) and OstrakonMark (experimental keyed forensic mark), each with a whitepaper, frozen conformance vectors and reference implementations in up to eight languages.
```

URL: <https://github.com/barum/ostrakon/blob/main/README.md>

### interact — Met

```text
Obtain: clone https://github.com/barum/ostrakon (README "Library usage examples" and per-project install commands, e.g. pip install -e ostrakon-id/python). Feedback: GitHub Issues (bug reports and enhancement requests); security reports via SECURITY.md. Contribute: CONTRIBUTING.md (pull requests, conventions, the verdict gate).
```

URL: <https://github.com/barum/ostrakon/blob/main/CONTRIBUTING.md>

### contribution — Met

```text
CONTRIBUTING.md explains the process: branch from main as <type>/<short-description>, open a GitHub pull request, title <type>(<TICKET>) - <description>, one project per PR, squash merge; the required "verdict" check (tools/check/all.sh) must be green before merge.
```

URL: <https://github.com/barum/ostrakon/blob/main/CONTRIBUTING.md#branch-commit-and-pr-conventions>

### contribution_requirements — Met (SHOULD)

```text
CONTRIBUTING.md states the requirements for acceptable contributions: the lockstep-port rule (spec, Python reference, every Tier 1 port, conformance vectors, harness), the green verdict gate, documentation in the same PR (release note with Summary/Wire-API/Migration/Test plan/Rollback), dependency rules, SPDX header, and a style quick reference (shell, Python, Markdown).
```

URL: <https://github.com/barum/ostrakon/blob/main/CONTRIBUTING.md#the-lockstep-port-rule>

### floss_license — Met

```text
Apache License 2.0 (LICENSE, NOTICE); every tracked source file carries SPDX-License-Identifier: Apache-2.0, enforced by tools/scripts/check_spdx_headers.py in the merge gate.
```

URL: <https://github.com/barum/ostrakon/blob/main/LICENSE>

### floss_license_osi — Met

```text
Apache-2.0 is OSI-approved.
```

URL: <https://opensource.org/license/apache-2-0>

### license_location — Met

```text
LICENSE and NOTICE at the repository root.
```

URL: <https://github.com/barum/ostrakon/blob/main/LICENSE>

### documentation_basics — Met

```text
Root README (projects, supported languages, how to run the conformance gate, usage examples, per-project test commands), a README per project and per language port, and a LaTeX whitepaper per project with the built PDF tracked in <project>/latex/.
```

URL: <https://github.com/barum/ostrakon/blob/main/README.md>

### documentation_interface — Met

```text
Each format's external interface is specified normatively: the project whitepapers (wire layout, encodings, errors), ostrakon-seal/SPEC-v2.md and ostrakon-mark/SPEC.md, the canonical C headers for OstrakonID/OstrakonHash, REGISTRY.md for variant/suite bytes, and per-language READMEs for the APIs.
```

URL: <https://github.com/barum/ostrakon/blob/main/REGISTRY.md>

### sites_https — Met

```text
The project site, repository and downloads are all on GitHub (https://github.com/barum/ostrakon), served only over HTTPS/TLS. There is no separate website.
```

### discussion — Met

```text
GitHub Issues and pull requests: searchable, every issue/comment has a URL, open to anyone with a free GitHub account, usable in any web browser (no proprietary client install).
```

URL: <https://github.com/barum/ostrakon/issues>

### english — Met (SHOULD)

```text
All documentation, code comments and the issue tracker are in English; bug reports in English are accepted.
```

### maintained — Met

```text
Actively maintained: merges on main through December 2026 (e.g. TSEAL-00114, PR #162), release notes per change, the reported bug #3 was answered and fixed within two days.
```

URL: <https://github.com/barum/ostrakon/commits/main>

## Change Control

### repo_public — Met

```text
Public git repository on GitHub.
```

URL: <https://github.com/barum/ostrakon>

### repo_track — Met

```text
Git records every change with author, committer and timestamp; changes land through pull requests.
```

URL: <https://github.com/barum/ostrakon/commits/main>

### repo_interim — Met

```text
All development happens in the public repository: every merged pull request is on main between releases, not only release snapshots.
```

URL: <https://github.com/barum/ostrakon/pulls?q=is%3Apr>

### repo_distributed — Met (SUGGESTED)

```text
Git.
```

### version_unique — Met

```text
Every state is identified by its git commit ID (consumers pin by commit, e.g. Go pseudo-versions). Package versions are semver, single-sourced in tools/release/versions.toml and checked against every manifest by the merge gate (validator:release-metadata); the versioning policy is docs/versioning.md. No release has been tagged yet (all packages are 0.9.x pre-release).
```

URL: <https://github.com/barum/ostrakon/blob/main/docs/versioning.md>

Note: the criterion's details allow commit IDs as the identifier. Once the first release is cut
(see [gaps.md](gaps.md#g2-version_tags-suggested)) change the text to cite the tag.

### version_semver — Met (SUGGESTED)

```text
Packages use Semantic Versioning (MAJOR.MINOR.PATCH, currently 0.9.0; OstrakonMark 0.1.0); specifications carry vMAJOR.MINOR; see docs/versioning.md.
```

URL: <https://github.com/barum/ostrakon/blob/main/docs/versioning.md>

### version_tags — Unmet (SUGGESTED)

```text
No release has been tagged yet. release.yml builds a draft release and lists the per-unit tags to cut (release/vX.Y.Z); tags will be created at the first release.
```

Fix: [gaps.md](gaps.md#g2-version_tags-suggested).

### release_notes — Met

```text
Every behaviour-changing merge adds a human-readable, dated release note per project (<project>/docs/release-notes/YYYY-MM-DD-<slug>.md) with required sections Summary, Wire/API changes, Migration guidance, Test plan and Rollback, plus a "Security considerations" section for security-relevant changes, indexed in each project's CHANGELOG.md. They are written by hand, not git log output. No tagged release exists yet; the first release's notes are the CHANGELOG entries since the start.
```

URL: <https://github.com/barum/ostrakon/blob/main/ostrakon-seal/docs/release-notes/CHANGELOG.md>

### release_notes_vulns — N/A

```text
No publicly known run-time vulnerability with a CVE (or similar, e.g. a published GHSA) has been fixed: the repository has no published security advisories. SECURITY.md commits to a release-notes entry and advisory for every fixed vulnerability.
```

## Reporting

### report_process — Met

```text
Bugs and enhancement requests: GitHub Issues. Security issues: privately, per SECURITY.md.
```

URL: <https://github.com/barum/ostrakon/issues>

### report_tracker — Met (SHOULD)

```text
GitHub Issues.
```

### report_responses — Met

```text
No bug reports were submitted in the 2-12-month window: the only external bug report, issue #3, was filed on 2026-12-02, inside the last two months. It was acknowledged, fixed (PR #15) and closed with an explanation on 2026-12-04, within two days. Every bug report received so far has been acknowledged.
```

URL: <https://github.com/barum/ostrakon/issues/3>

### enhancement_responses — Met (SHOULD)

```text
No enhancement requests were received in the last 2-12 months (the only issue filed is bug report #3, filed 2026-12-02 and answered within two days). Enhancement requests through GitHub Issues get a response; deliberate refusals are recorded with reopen conditions in docs/NOT-DOING.md.
```

URL: <https://github.com/barum/ostrakon/blob/main/docs/NOT-DOING.md>

Owner's call: if you prefer not to rate a vacuous case as Met, select Unmet with the same text; as a
SHOULD with a rationale it does not block Passing.

### report_archive — Met

```text
GitHub Issues and pull requests are public and searchable, open and closed.
```

URL: <https://github.com/barum/ostrakon/issues?q=is%3Aissue>

### vulnerability_report_process — Met

```text
SECURITY.md, "Reporting a vulnerability": GitHub private vulnerability reporting (canonical) or e-mail to the maintainer (fallback), with what to include, the scope and the disclosure SLA.
```

URL: <https://github.com/barum/ostrakon/blob/main/SECURITY.md#reporting-a-vulnerability>

### vulnerability_report_private — Met

```text
Private reports go through GitHub private vulnerability reporting (enabled; HTTPS web form under the Security tab) or, as a fallback, the maintainer's e-mail address given in SECURITY.md.
```

URL: <https://github.com/barum/ostrakon/security/advisories/new>

### vulnerability_report_response — N/A (owner confirms)

```text
No vulnerability reports were received in the last 6 months (no private advisories, no e-mail reports). The published SLA (SECURITY.md) is acknowledgement within 72 hours and triage within 14 days.
```

URL: <https://github.com/barum/ostrakon/blob/main/SECURITY.md#disclosure-sla>

Owner: confirm the fallback mailbox received no `[OSTRAKON SECURITY]` report since 2026-06-09.
If one arrived, select Met (if acknowledged within 14 days) and say so.

## Quality

### build — Met

```text
Every port builds from source with its language's standard tool (make for C/C++/Java, cargo, go build, npm, pip/setuptools); tools/check/all.sh builds and tests all of them in one command, and tools/release/build-artifacts.sh builds every release artefact.
```

URL: <https://github.com/barum/ostrakon/blob/main/tools/check/all.sh>

### build_common_tools — Met (SUGGESTED)

```text
make, cargo, go, npm, pip/setuptools, javac via make, LaTeX (latexmk).
```

### build_floss_tools — Met (SHOULD)

```text
Builds need only FLOSS: GCC/Clang, Rust, Go, Node.js, CPython, OpenJDK (Temurin), OpenSSL, TeX Live.
```

### test — Met

```text
Every port has an automated unit suite, plus the cross-language conformance harness over frozen JSON vectors (tools/conformance/run.sh), mutation canaries and a differential fuzzer. One command runs them all: bash tools/check/all.sh (documented in README, CONTRIBUTING.md and CLAUDE.md).
```

URL: <https://github.com/barum/ostrakon/blob/main/CONTRIBUTING.md#the-verdict-must-be-green>

### test_invocation — Met (SHOULD)

```text
Each port uses its language's standard invocation: pytest, go test ./..., cargo test, npm test, make test (C, C++, Java); tools/check/all.sh wraps them.
```

URL: <https://github.com/barum/ostrakon/blob/main/README.md#per-project-test-commands>

### test_most — Unmet (SUGGESTED)

```text
Not demonstrated: coverage is measured only informationally (pytest-cov, go -cover, cargo-llvm-cov in manual per-language workflows) and no figure is published. Functional coverage is broad (every port replays the shared conformance vectors; canaries prove tests catch planted security faults), but we do not claim branch coverage.
```

Fix: [gaps.md](gaps.md#g4-test_most-suggested).

### test_continuous_integration — Met (SUGGESTED)

```text
GitHub Actions workflow conformance.yml runs every port's unit suite, the 8-language conformance harness, lint, static checks, canaries and advisory scans; its "verdict" job is the single required status check on main (branch protection, admins included), so every change is tested before it is integrated. By owner rule the workflow is dispatched by hand on each PR branch rather than triggered automatically, and it is run again on main before any release.
```

URL: <https://github.com/barum/ostrakon/blob/main/.github/workflows/conformance.yml>

Honesty note: this is Met in substance (no merge without a green run), but the run is on the PR
head, not on the squash-merged result, and is manually dispatched. If a reviewer reads
"continuous" strictly, switch to Unmet; it is SUGGESTED, so nothing changes for Passing.

### test_policy — Met

```text
Policy: new behaviour lands with tests. The lockstep-port rule (CONTRIBUTING.md) requires conformance vectors regenerated from the Python reference and a green cross-language harness for every observable change, every release note must carry a "Test plan" section, and every security invariant must have a canary that a test kills (tools/invariants/canaries.toml).
```

URL: <https://github.com/barum/ostrakon/blob/main/CONTRIBUTING.md#the-lockstep-port-rule>

### tests_are_added — Met

```text
Recent major changes added tests: e.g. TSEAL-00114 (PR #162, profile 0x02 in C) added unit tests and conformance coverage; TSEAL-00113 pinned the draft-ietf-hpke-pq KATs; see each release note's Test plan.
```

URL: <https://github.com/barum/ostrakon/pull/162>

### tests_documented_added — Unmet (SUGGESTED)

```text
The test requirement is implied (vectors + harness + "Test plan" section) but CONTRIBUTING.md has no explicit sentence "add tests for new functionality".
```

Fix: [gaps.md](gaps.md#g5-tests_documented_added-suggested).

### warnings — Met

```text
C/C++: -Wall -Wextra -Wpedantic -Wshadow in the Makefiles of ostrakon-id/c, ostrakon-id/cpp, ostrakon-hash/c, ostrakon-hash/cpp, ostrakon-seal/c and the tools/conformance/c and tools/conformance/cpp runners (C++ flags; their C compile uses -Wall); -Wall -Wextra -Wpedantic without -Wshadow in common/c and ostrakon-seal/cpp; the ostrakon-seal/c and ostrakon-seal/cpp ILP32 checks add -Werror (ostrakon-seal/cpp also -Wconversion -Wsign-conversion); Rust: cargo clippy -D warnings over the whole Cargo workspace in the merge gate (TESS-00088); Go: go vet (ostrakon-mark, release signer); shell: shellcheck; workflows: actionlint.
```

URL: <https://github.com/barum/ostrakon/blob/main/ostrakon-id/c/Makefile>

### warnings_fixed — Met once TESS-00088 is merged

```text
Every build is warning-free; the merge gate fails on new warnings (clippy -D warnings over the whole Cargo workspace). TESS-00088 fixed the three -Wshadow warnings in ostrakon-id/c/test_ostrakon_id.c, the duplicate Cargo target in ostrakon-id and ten clippy lints, and widened the gate's clippy check from ostrakon-seal to the workspace.
```

URL: <https://github.com/barum/ostrakon/blob/main/tools/check/all.sh>

Until TESS-00088 is on `main`, keep it Unmet. -Werror is not used in the gate's C/C++ builds
(optional in G1, see G8). See
[gaps.md](gaps.md#g1-warnings_fixed-must--fixed-by-tess-00088).

### warnings_strict — Unmet (SUGGESTED)

```text
Warnings are not maximally strict: -Werror is not used in normal C/C++ builds, go vet covers two Go modules, and there is no Python/TypeScript linter in the gate.
```

## Security

### know_secure_design — Met

```text
The maintainer designs the formats around explicit security principles documented in the repo: fail-closed decoding of every unowned variant byte (REGISTRY.md), one indistinguishable DecryptionError class, constant-time comparison of secrets, OS CSPRNG only, test hooks excluded from production builds, least-privilege CI (permissions: contents: read), pinned dependencies. See SECURITY.md and CLAUDE.md "Security invariants".
```

URL: <https://github.com/barum/ostrakon/blob/main/SECURITY.md>

### know_common_errors — Met

```text
The maintainer knows the common errors for this kind of software and the code mitigates them: memory-safety bugs in C (ASan/UBSan, and TSan for the HLC generator, in the gate's test targets of common/c and the OstrakonID and OstrakonHash C/C++ ports; Valgrind evidence for the OstrakonSeal C library in a manual job), timing side channels (constant-time rule, memcheck-based CT evidence), decryption oracles (single error class), weak randomness (CSPRNG-only, userspace-PRNG ban check), non-canonical encodings (Crockford pad-bit guard), supply-chain attacks (pins, lockfiles, advisory scans).
```

URL: <https://github.com/barum/ostrakon/blob/main/ostrakon-seal/docs/side-channel-disclaimer.md>

### crypto_published — Met

```text
Only published, reviewed algorithms: ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204), AES-256-GCM (SP 800-38D), SHAKE-256/SHA3 (FIPS 202), cSHAKE256/KMAC256 (SP 800-185), FF1 (SP 800-38G), HKDF (RFC 5869), HPKE (RFC 9180), X25519 (RFC 7748) only in a hybrid with ML-KEM, P-384 only in the draft-ietf-hpke-pq MLKEM1024-P384 hybrid. The constructions over them are specified in each project's whitepaper; OstrakonMark is explicitly experimental and not externally reviewed.
```

URL: <https://github.com/barum/ostrakon/blob/main/SECURITY.md#post-quantum-statement-per-feature>

### crypto_call — N/A

```text
The software's primary purpose is cryptographic formats (encryption envelope, content hash, keyed mark), so this SHOULD does not apply. Where possible primitives still come from dedicated libraries (OpenSSL 3.5+, pyca/cryptography, RustCrypto, Go stdlib crypto, @noble, JDK SunJCE); the few primitives written in-tree (a Keccak permutation for C/Java, cSHAKE/KMAC for Python and TypeScript, the HPKE key schedule in some ports) are listed in NOTICE/CLAUDE.md and checked against NIST/Wycheproof vectors.
```

URL: <https://github.com/barum/ostrakon/blob/main/NOTICE>

### crypto_floss — Met

```text
All crypto comes from FLOSS: OpenSSL, pyca/cryptography, RustCrypto crates, Go standard library, @noble/*, OpenJDK, and the project's own Apache-2.0 code.
```

### crypto_keylength — Met

```text
Defaults exceed NIST minimums through 2030: all symmetric keys are 256-bit (AES-256, KMAC256, HMAC-SHA3-256/SHA-512), ML-KEM-1024 and ML-DSA-87 (NIST category 5), classical X25519/P-384 only inside hybrids with ML-KEM-1024. No shorter option exists; check-pq-invariant.sh fails the gate on keys below 32 bytes or AES-128/192.
```

URL: <https://github.com/barum/ostrakon/blob/main/tools/scripts/check-pq-invariant.sh>

### crypto_working — Met

```text
No broken algorithms or modes: no MD5, SHA-1, DES/3DES, RC4, ECB or CBC-without-MAC; AEAD is AES-256-GCM with deterministic HKDF-derived nonces (never random, never caller-supplied) plus a key commitment.
```

### crypto_weaknesses — Met (SHOULD)

```text
No algorithm or mode with known serious weaknesses is used by default; classical-only key exchange is banned by the post-quantum invariant (tools/scripts/check-pq-invariant.sh).
```

### crypto_pfs — Unmet (SHOULD, rationale)

```text
OstrakonSeal is a non-interactive public-key envelope, not a session protocol: v1 has no forward secrecy by design and says so (ostrakon-seal/docs/forward-secrecy.md). The draft v2 adds short-lived epoch keys for bounded exposure. Users needing forward secrecy rotate recipient keys.
```

URL: <https://github.com/barum/ostrakon/blob/main/ostrakon-seal/docs/forward-secrecy.md>

### crypto_password_storage — N/A

```text
The software stores no passwords; it has no key-on-disk format and no passphrase wrapping (owner decision D5).
```

### crypto_random — Met

```text
All keys, seeds, salts, KEM encapsulation randomness and random ID tails come from the OS CSPRNG (getrandom/getentropy/BCryptGenRandom, os.urandom, crypto.getRandomValues, SecureRandom) or an OS-seeded DRBG in the pinned crypto library (OpenSSL RAND_priv_bytes/RAND_bytes); no userspace PRNG fallback, enforced by tools/invariants/check_csprng_apis.py in the gate.
```

URL: <https://github.com/barum/ostrakon/blob/main/tools/invariants/check_csprng_apis.py>

### delivery_mitm — Met

```text
Delivered only through GitHub over HTTPS (git clone over https or ssh). No release is published yet; release.yml prepares release assets with a SHA256SUMS signed with ML-DSA-87 (verified with OpenSSL in the workflow) and GitHub build-provenance attestations, also served over HTTPS.
```

URL: <https://github.com/barum/ostrakon/blob/main/docs/release-signing.md>

### delivery_unsigned — Met

```text
No hash is fetched over HTTP. Release SHA256SUMS is signed (ML-DSA-87) and fetched over HTTPS; CI downloads (e.g. the OpenSSL tarball) are checked against SHA-256 digests committed in the repository.
```

### vulnerabilities_fixed_60_days — Met

```text
No unpatched vulnerability of medium or higher severity has been publicly known for more than 60 days: no published advisories, 0 open Dependabot alerts, and the blocking "advisories" job (pip-audit, cargo audit, govulncheck, npm audit over every lockfile) is green.
```

### vulnerabilities_critical_fixed — Met (SHOULD)

```text
SECURITY.md commits to acknowledgement in 72 hours, triage in 14 days and fixes in every Tier 1 port before disclosure; no critical vulnerability has been reported.
```

URL: <https://github.com/barum/ostrakon/blob/main/SECURITY.md#disclosure-sla>

### no_leaked_credentials — Met

```text
No valid private credentials in the repository: the release-signing seed is only a GitHub Actions secret, only the public key is committed (tools/release/keys/); GitHub secret scanning reports no alerts. Test keys in vectors are published test data.
```

## Analysis

### static_analysis — Met

```text
Before every merge, and so before any release, the required verdict gate runs cargo clippy -D warnings (whole Cargo workspace), go vet (ostrakon-mark, release signer), shellcheck -S warning over every shell script, actionlint over workflows, and project-specific static checks: check-pq-invariant.sh (bans classical public-key APIs and short keys outside an allow-list), check_csprng_apis.py (bans userspace PRNGs), vector-freeze and pin checks.
```

URL: <https://github.com/barum/ostrakon/blob/main/tools/check/all.sh>

### static_analysis_common_vulnerabilities — Unmet (SUGGESTED)

```text
No general-purpose security SAST (CodeQL, gosec, Bandit, Semgrep) runs yet; the project-specific checks target its own vulnerability classes (weak randomness, classical-only crypto, short keys).
```

Fix: [gaps.md](gaps.md#g6-static_analysis_common_vulnerabilities-suggested).

### static_analysis_fixed — Met

```text
Static-analysis findings fail the merge gate and are fixed before merge; no confirmed medium-or-higher finding is open.
```

### static_analysis_often — Met (SUGGESTED)

```text
Static analysis runs in the required verdict gate on every pull request before merge (manually dispatched by owner rule, but no change merges without it).
```

### dynamic_analysis — Met (SUGGESTED)

```text
Before release: AddressSanitizer + UndefinedBehaviorSanitizer builds (plus ThreadSanitizer for the OstrakonID HLC generator) of common/c and the OstrakonID and OstrakonHash C/C++ ports in the gate's unit stage; Go tests with -race for OstrakonID, OstrakonHash and OstrakonMark; a seeded cross-language differential fuzzer in the harness stage; Go native fuzzing and randomized decode replay in the manual per-language workflows. The OstrakonSeal C and C++ test targets run without sanitizers; the OstrakonSeal C library has Valgrind Memcheck constant-time evidence (tools/ct/memcheck.sh) in the manual ct-evidence job, and an ASan+UBSan libFuzzer target (make fuzz) that no workflow runs.
```

URL: <https://github.com/barum/ostrakon/blob/main/tools/ct/memcheck.sh>

### dynamic_analysis_unsafe — Unmet (SUGGESTED)

```text
Partly: make test in common/c, ostrakon-id/c, ostrakon-hash/c, ostrakon-id/cpp and ostrakon-hash/cpp builds and runs the suites under -fsanitize=address,undefined (and thread for the OstrakonID HLC generator) in every verdict run. But the OstrakonSeal C library and its C++ wrapper - the most security-critical C code - are tested without sanitizers: make test in ostrakon-seal/c and ostrakon-seal/cpp builds without -fsanitize, Valgrind Memcheck runs only in the manual ct-evidence job, and the ASan+UBSan fuzz target (make fuzz) is not run by any workflow. So memory-safety checking is not routine for all C/C++ code.
```

Fix: [gaps.md](gaps.md#g9-dynamic_analysis_unsafe-suggested).

### dynamic_analysis_enable_assertions — Unmet (SUGGESTED)

```text
The libraries use few run-time assertions (the C sources have almost no assert()), and the Rust workspace tests run in --release, so debug assertions and overflow checks are off during testing. Sanitizers provide run-time checking in C/C++ only.
```

Fix: [gaps.md](gaps.md#g7-dynamic_analysis_enable_assertions-suggested).

### dynamic_analysis_fixed — Met

```text
Sanitizer, race-detector and fuzzer findings fail the gate and are fixed before merge; no confirmed medium-or-higher finding is open.
```

# TESS-00073 — SPDX licence headers and the distribution posture record (docs)

Date: 2026-12-05 · Type: `docs` · Branch: `docs/tess-00073-licence-and-distribution` ·
Remediation plan: T10.5, T10.6 · Closes: `docs-governance-10`, `packaging-api-5`

## Summary

**Licence headers (T10.5).** Every tracked source file (Python, shell, C, C++, Go, Rust, TypeScript,
Java: 254 files, plus the new checker) now carries `SPDX-License-Identifier: Apache-2.0` as a comment:
after a shebang (and a Python coding cookie), followed by a blank line, so Go package doc comments,
Go build constraints, Rust inner attributes and Python module docstrings are unchanged. The insertion
was done by the new [tools/scripts/check_spdx_headers.py](../../tools/scripts/check_spdx_headers.py)
`--fix`, which only adds lines: no code line, string constant or frozen wire label is edited, and no
file under any `conformance/vectors*` directory is in scope (vector JSON has no source extension;
the checker also excludes those directories explicitly) nor any file marked as generated
(`Code generated … DO NOT EDIT`, `@generated`; there are none today). The checker without flags is
the new merge-gate check **`validator:spdx-headers`** in `tools/check/all.sh` (after its
`--self-test` of the placement rules), and `tools/check/selftest.sh` plants a new fault
(`spdx-missing`: the header removed from `ostrakon-id/python/ostrakon_id.py`) that must turn
`validators` red.

Six shell scripts print their own header comment as `--help` text by line range
(`tools/check/all.sh`, `tools/ct/memcheck.sh`, `tools/release/build-artifacts.sh`,
`tools/scripts/check-advisories.sh`, `tools/scripts/check-pq-invariant.sh`,
`tools/scripts/latest-leg.sh`); their ranges moved with the inserted lines.
`build-artifacts.sh` used to cut the last line of its environment note; its range now includes it.

**Keccak provenance (T10.5).** NOTICE pointed at "common/c/ source headers for provenance", which
said only "Public-domain. FIPS-202 reference". NOTICE now states the provenance itself: the
Keccak/SHAKE-256 code in `common/c/keccak.{c,h}` (first commit `b63a6ed`, 2026-05-20),
`common/java/com/ostrakon/common/Keccak.java` (`da73a59`) and `ostrakon-mark/typescript/keccak.ts`
(`298f8dd`) was written for this repository from FIPS 202 / SP 800-185, copies no third-party source,
and is Apache-2.0 like every other file; the file headers say the same instead of "public-domain".
NOTICE lists all five Keccak-f[1600] permutations in the tree, not only those three. The minimal
sponge in `ostrakon-mark/python/kmac.py` was also written here, transcribing the FIPS 202 round
pseudo-code. The second C permutation in `common/c/hkdf_sha3.c` (the one `seed_hash-3` flagged) uses
the table names `keccakf_rndc` / `keccakf_rotc` / `keccakf_piln` and the combined rho+pi loop of
Markku-Juhani O. Saarinen's MIT-licensed tiny_sha3, and nothing records an independent origin, so it
is treated as derived: NOTICE and the file header now carry the tiny_sha3 copyright and MIT
permission notice, and the file's tag is `SPDX-License-Identifier: Apache-2.0 AND MIT`. T8.13
(one Keccak permutation in `common/c`) removes that copy and with it the MIT entry.
The nine package copies of NOTICE are re-synced (`versions.py --check`).

**Distribution posture (T10.6).** [docs/decisions/2026-06-10-distribution-posture.md](../decisions/2026-06-10-distribution-posture.md)
opens with a current-posture section: the hub is the only publisher (D3); draft GitHub releases are
the only artefacts; no tags; crates.io and PyPI are the planned Tier 1 registries (not published,
names not reserved); the Go module path is the hub path; npm, Maven Central and the CPython
extensions are not planned. It lists what is unpublished on purpose — OstrakonMark until T4.11, the
OstrakonSeal v2 draft — and the owner-only items still open: counsel's export determination, the
trademark search for "Ostrakon", the release-signing key (none exists; TPQ.4), and the outside
reviewer. Its "known stale facts" are all resolved.

The **Java groupId** moves from `com.ostrakon` to **`io.github.barum`** in the three `pom.xml` files,
as the name-clearance record (§5) decided; the rename had produced `com.ostrakon`, a namespace the
project cannot verify on Maven Central. Java package names stay `com.ostrakon.*`.

## Wire/API changes

None on the wire; no vector changed. Maven coordinates of the locally built jars change from
`com.ostrakon:ostrakon-{id,hash,seal}:0.9.0` to `io.github.barum:ostrakon-{id,hash,seal}:0.9.0`
(nothing was ever published under either). Jar file names and Java packages are unchanged.

## Migration guidance

- Anyone who ran `mvn install` and depends on the jar from the local Maven repository: change the
  dependency's groupId to `io.github.barum`.
- New source files need the header: run `python3 -B tools/scripts/check_spdx_headers.py --fix`
  (or write it by hand). `all.sh validators` reports any file without it.
- Line numbers in historical release notes and reviews that cite source lines are now off by two;
  they are history and were not edited. The two live references in `ostrakon-id/CLAUDE.md` (already
  stale before this change) now point at the current lines.

## Test plan

- `python3 -B tools/scripts/check_spdx_headers.py --self-test` and the check itself (green after
  `--fix`; red with 254 misses before).
- `bash tools/check/all.sh lint validators`.
- Unit suites of every language touched by header insertion; per-language conformance runners;
  `tools/release/versions.py --check` (NOTICE copies). Counts are in the PR description.
- `bash tools/scripts/check-vector-freeze.sh origin/main` (no vector touched).

## Rollback

Revert the commit. The headers are comments; removing them changes no behaviour. Reverting the
groupId restores `com.ostrakon` coordinates.

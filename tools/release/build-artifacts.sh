#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# tools/release/build-artifacts.sh — build every release artefact the hub publishes (TESS-00069, T10.2).
#
# Usage: bash tools/release/build-artifacts.sh OUTDIR
#
# Builds, from the current checkout, into OUTDIR (which must be empty or absent):
#
#   Rust     ostrakon-{id,hash,seal}-V.crate        cargo package (verified: the packaged crate is built)
#   npm      ostrakon-{id,hash,seal}-V.tgz          npm ci + npm pack (the prepare script runs tsc)
#   Java     ostrakon-{id,hash,seal}-V.jar          mvn package (runs the test suite; no -DskipTests)
#            ostrakon-seal-V-v2-draft.jar           the OstrakonSeal v2 DRAFT classes (JDK 25+, the pom's
#                                                   `v2-draft` profile; TSEAL-00118): a sealed, self-contained
#                                                   superset of the JDK 24 v1 jar, used instead of it
#   Python   ostrakon_{id,hash,seal}-V.tar.gz       sdist, then the wheel built from the unpacked sdist
#            ostrakon_{id,hash,seal}-V-py3-none-any.whl
#   Vectors  ostrakon-vectors-kit-N.tar.gz          the frozen */conformance/vectors/ trees (vector kit N)
#
# V and N come from tools/release/versions.toml. Go, C and C++ are consumed from the tagged hub source
# and have no artefact (the Go v2 draft package ships in the ostrakon-seal/go source like the Rust
# crate's `v2` module; the OstrakonSeal npm and Python artefacts carry the v2 draft too, TSEAL-00118,
# marked draft and unfrozen); OstrakonMark is unpublishable until the Phase 4 exit and is never built here;
# the CPython extensions are build-from-checkout only. Whitepaper PDFs are built by release.yml.
#
# Then run tools/release/lint_artifacts.py OUTDIR. The Python builds use setuptools from the caller's
# environment (no build isolation, no extra download): install tools/check/python/requirements-ci-lock.txt.
#
# Environment:
#   ALLOW_DIRTY=1   pass --allow-dirty to cargo package (local runs with uncommitted changes only;
#                   release.yml and CI never set it)
set -euo pipefail

[ $# -eq 1 ] || { sed -n '4,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "$1"
OUT="$(cd "$1" && pwd)"
if [ -n "$(ls -A "$OUT")" ]; then
  echo "build-artifacts.sh: $OUT is not empty" >&2
  exit 2
fi
cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1

python3 -B tools/release/versions.py --check
PROJECTS="ostrakon-id ostrakon-hash ostrakon-seal"
version_of() { python3 -B -c 'import sys, tomllib; print(tomllib.load(open("tools/release/versions.toml","rb"))["projects"][sys.argv[1]]["version"])' "$1"; }
KIT="$(python3 -B tools/release/versions.py --kit)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ostrakon_release.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "== Rust crates (cargo package, verified)"
dirty=()
[ "${ALLOW_DIRTY:-0}" = "1" ] && dirty=(--allow-dirty)
target="${CARGO_TARGET_DIR:-$ROOT/target}"
pkgs=()
for p in $PROJECTS; do pkgs+=(-p "$p"); done
cargo package --locked "${dirty[@]}" "${pkgs[@]}"
for p in $PROJECTS; do
  cp "$target/package/$p-$(version_of "$p").crate" "$OUT/"
done

echo "== npm tarballs (npm ci + npm pack)"
for p in $PROJECTS; do
  (cd "$p/typescript" && npm ci --no-audit --no-fund --silent && npm pack --silent --pack-destination "$OUT" >/dev/null)
done

echo "== Java jars (mvn package, tests included)"
command -v mvn >/dev/null || { echo "build-artifacts.sh: mvn not on PATH" >&2; exit 1; }
for p in $PROJECTS; do
  (cd "$p/java" && mvn -B -q clean package)
  cp "$p/java/target/$p-$(version_of "$p").jar" "$OUT/"
done
# The OstrakonSeal v2 draft jar: built only on JDK 25+ (pom profile `v2-draft`); a release needs it.
v2jar="ostrakon-seal/java/target/ostrakon-seal-$(version_of ostrakon-seal)-v2-draft.jar"
[ -f "$v2jar" ] || { echo "build-artifacts.sh: $v2jar not built (the OstrakonSeal v2 draft jar needs JDK 25+)" >&2; exit 1; }
cp "$v2jar" "$OUT/"

echo "== Python sdists and wheels (setuptools.build_meta, wheel built from the sdist)"
for p in $PROJECTS; do
  src="$WORK/py-$p"
  mkdir -p "$src"
  (cd "$p/python" && python3 -B -c 'import sys; from setuptools import build_meta as b; print(b.build_sdist(sys.argv[1]))' "$OUT")
  sdist="$OUT/${p//-/_}-$(version_of "$p").tar.gz"
  tar -xzf "$sdist" -C "$src"
  (cd "$src/${p//-/_}-$(version_of "$p")" && python3 -B -c 'import sys; from setuptools import build_meta as b; print(b.build_wheel(sys.argv[1]))' "$OUT")
  rm -rf "$p/python/build" "$p/python/"*.egg-info
done

echo "== Conformance-vector kit $KIT"
kit="ostrakon-vectors-kit-$KIT"
stage="$WORK/$kit"
mkdir -p "$stage"
cp LICENSE NOTICE "$stage/"
for p in $PROJECTS; do
  mkdir -p "$stage/$p/conformance"
  git ls-files -z "$p/conformance/vectors" "$p/conformance/README.md" | xargs -0 -I{} cp --parents {} "$stage/"
done
{
  echo "Ostrakon conformance-vector kit $KIT (docs/versioning.md)"
  echo "source: https://github.com/barum/ostrakon @ $(git rev-parse HEAD)"
  echo "contents: the frozen ostrakon-{id,hash,seal}/conformance/vectors/ trees (append-only; kit N+1"
  echo "contains every record of kit N byte for byte). OstrakonMark and OstrakonSeal v2 draft vectors"
  echo "are not frozen and are not part of any kit."
} >"$stage/KIT"
(cd "$stage" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS)
epoch="$(git log -1 --format=%ct)"
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -C "$WORK" -cf - "$kit" | gzip -n >"$OUT/$kit.tar.gz"

echo "== built into $OUT"
ls -1 "$OUT"

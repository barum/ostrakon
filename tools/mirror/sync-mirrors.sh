#!/usr/bin/env bash
# sync-mirrors.sh — generate a per-language publish-ready mirror from this hub.
#
# Usage:  tools/mirror/sync-mirrors.sh <lang> [<ref>] [<outdir>]
#   <lang>   one of: rust python typescript go c cpp java cpython
#   <ref>    hub git ref to generate from (default: HEAD)
#   <outdir> where to write the mirror tree (default: ../ostrakon-<lang>)
#
# It stages only git-tracked files from <ref> (clean by construction — no build artifacts,
# none of the dead-blob history), applies the per-language identifier/path rewrites, wires the
# ostrakon-vectors submodule, writes provenance (SOURCE) + SPEC.md, and prints next steps. It does
# NOT push or create repos (do that explicitly) and does NOT modify the hub. See
# docs/decisions/2026-06-13-hub-and-mirrors.md for the full recipe and rationale.
set -euo pipefail
shopt -s nullglob

HUB="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LANG_="${1:?usage: sync-mirrors.sh <lang> [ref] [outdir]}"
REF="${2:-HEAD}"
OUT="${3:-$HUB/../ostrakon-$LANG_}"
HUBSHA="$(git -C "$HUB" rev-parse "$REF")"
VECTORS_REPO="git@github.com:barum/ostrakon-vectors.git"
VECTORS_TAG="v1.3.2"

stage() {  # stage <hub-subpath> <dest> <strip>
  mkdir -p "$2"; git -C "$HUB" archive "$REF" "$1" | tar -x -C "$2" --strip-components="$3"
}
add_vectors() { ( cd "$OUT" && git init -q -b main 2>/dev/null || true
  git submodule add -q "$VECTORS_REPO" _vectors 2>/dev/null || true
  cd _vectors && git checkout -q "$VECTORS_TAG" ); }
write_source() { cat > "$OUT/SOURCE" <<EOF
hub_repo=github.com/barum/ostrakon
hub_sha=$HUBSHA
generated=$LANG_ mirror
vectors=ostrakon-vectors @ $VECTORS_TAG (git submodule _vectors)
EOF
}

echo ">> generating ostrakon-$LANG_ from hub $HUBSHA into $OUT"
rm -rf "$OUT"; mkdir -p "$OUT"

case "$LANG_" in
  rust)
    for p in id hash seal; do stage "ostrakon-$p/rust" "$OUT/ostrakon-$p" 2; rm -rf "$OUT/ostrakon-$p/fuzz"
      perl -pi -e 's{github\.com/barum/ostrakon"}{github.com/barum/ostrakon-rust"}' "$OUT/ostrakon-$p/Cargo.toml"; done
    stage tools/conformance/rust "$OUT/conformance" 3; rm -rf "$OUT/conformance/target" "$OUT/conformance/Cargo.lock"
    perl -pi -e 's{\.\./\.\./\.\./ostrakon-(id|hash|seal)/rust}{../ostrakon-$1}g' "$OUT/conformance/Cargo.toml"
    perl -pi -e 's{const KAT_DIR: &str = "\.\./conformance/vectors";}{const KAT_DIR: \&str = "../_vectors/vectors/ostrakon-seal";}' "$OUT/ostrakon-seal/tests/integration.rs"
    printf '[workspace]\nresolver = "3"\nmembers = ["ostrakon-id","ostrakon-hash","ostrakon-seal","conformance"]\n\n[profile.release]\nopt-level = 3\nlto = true\ncodegen-units = 1\n' > "$OUT/Cargo.toml" ;;
  python)
    for p in id hash seal; do stage "ostrakon-$p/python" "$OUT/ostrakon-$p" 2
      rm -rf "$OUT/ostrakon-$p/__pycache__" "$OUT/ostrakon-$p"/*.egg-info "$OUT/ostrakon-$p/fuzz"
      perl -pi -e 's{github.com/barum/ostrakon"}{github.com/barum/ostrakon-python"}g' "$OUT/ostrakon-$p/pyproject.toml" 2>/dev/null || true; done
    stage tools/conformance/python/python_runner.py "$OUT/conformance" 3
    perl -0pi -e 's{REPO_ROOT = HERE\.parent\.parent\.parent.*}{REPO_ROOT = HERE.parent}' "$OUT/conformance/python_runner.py"
    perl -pi -e 's{REPO_ROOT / "ostrakon-(id|hash|seal)" / "python"}{REPO_ROOT / "ostrakon-$1"}g' "$OUT/conformance/python_runner.py"
    perl -pi -e 's{"\.\.", "conformance", "vectors",}{"..", "_vectors", "vectors", "ostrakon-seal",}g' "$OUT/ostrakon-seal/test_ostrakon_seal.py" ;;
  typescript)
    for p in id hash seal; do stage "ostrakon-$p/typescript" "$OUT/ostrakon-$p" 2
      rm -rf "$OUT/ostrakon-$p/node_modules" "$OUT/ostrakon-$p/dist" "$OUT/ostrakon-$p/fuzz"
      perl -pi -e 's{github\.com/barum/ostrakon(\.git)?}{github.com/barum/ostrakon-typescript}g; s{"directory": "ostrakon-\w+/typescript"}{"directory": "ostrakon-$1"}g' "$OUT/ostrakon-$p/package.json" 2>/dev/null || true; done
    stage tools/conformance/typescript "$OUT/conformance" 3; rm -rf "$OUT/conformance/node_modules" "$OUT/conformance/dist"
    perl -pi -e 's{file:\.\./\.\./\.\./ostrakon-(id|hash)/typescript}{file:../ostrakon-$1}g' "$OUT/conformance/package.json"
    perl -pi -e 's{const KAT_DIR = "\.\./conformance/vectors";}{const KAT_DIR = "../_vectors/vectors/ostrakon-seal";}' "$OUT/ostrakon-seal/test_ostrakon_seal.ts" ;;
  go)
    for p in id hash seal; do stage "ostrakon-$p/go" "$OUT/ostrakon-$p" 2; rm -rf "$OUT/ostrakon-$p/testdata/fuzz"; done
    stage tools/conformance/go "$OUT/conformance" 3
    find "$OUT" -type f \( -name '*.go' -o -name 'go.mod' \) -print0 | while IFS= read -r -d '' f; do
      perl -pi -e 's{github\.com/barum/ostrakon/ostrakon-(id|hash|seal)/go}{github.com/barum/ostrakon-go/ostrakon-$1}g' "$f"; done
    for g in "$OUT/conformance/go.mod" "$OUT/conformance/ostrakon_seal_runner/go.mod"; do [ -f "$g" ] && perl -0pi -e 's{^replace\s*\([^)]*\)\n}{}mg; s{^replace .*=>.*\n}{}mg' "$g"; done
    printf '\nreplace github.com/barum/ostrakon-go/ostrakon-id => ../ostrakon-id\n' >> "$OUT/ostrakon-hash/go.mod"
    printf '\nreplace (\n\tgithub.com/barum/ostrakon-go/ostrakon-id => ../ostrakon-id\n\tgithub.com/barum/ostrakon-go/ostrakon-hash => ../ostrakon-hash\n)\n' >> "$OUT/conformance/go.mod"
    printf '\nreplace github.com/barum/ostrakon-go/ostrakon-seal => ../../ostrakon-seal\n' >> "$OUT/conformance/ostrakon_seal_runner/go.mod" ;;
  c|cpp)
    stage common/c "$OUT/_vendor" 0
    for p in id hash seal; do stage "ostrakon-$p/c" "$OUT/ostrakon-$p" 1
      [ "$LANG_" = cpp ] && stage "ostrakon-$p/cpp" "$OUT/ostrakon-$p" 1
      for mk in "$OUT/ostrakon-$p/c/Makefile" "$OUT/ostrakon-$p/cpp/Makefile"; do [ -f "$mk" ] && perl -pi -e 's{\.\./\.\./common/c}{../../_vendor/common/c}g' "$mk"; done; done
    perl -pi -e 's{#include "\.\./\.\./common/c/random\.h"}{#include "random.h"}' "$OUT/ostrakon-id/c/ostrakon_id.c"
    perl -pi -e 's{\.\./conformance/vectors}{../../_vectors/vectors/ostrakon-seal}g' "$OUT/ostrakon-seal/${LANG_}/test_ostrakon_seal.${LANG_/cpp/cpp}" 2>/dev/null || true
    perl -pi -e 's{\.\./conformance/vectors}{../../_vectors/vectors/ostrakon-seal}g' "$OUT/ostrakon-seal/c/test_ostrakon_seal.c" 2>/dev/null || true
    stage "tools/conformance/$LANG_" "$OUT/conformance" 3
    [ -f "$OUT/conformance/Makefile" ] && perl -pi -e 's{^(REPO_ROOT\s*:=\s*)\.\./\.\./\.\.\s*$}{${1}..\n}; s{\$\(REPO_ROOT\)/common/c}{\$(REPO_ROOT)/_vendor/common/c}g; s{\.\./\.\./\.\./ostrakon-(id|hash)/cpp}{../ostrakon-$1/cpp}g' "$OUT/conformance/Makefile"
    ( cd "$OUT/_vendor/common/c" && { echo "hub_sha=$HUBSHA"; for f in *.c *.h; do printf '%s  %s\n' "$(shasum -a256 "$f"|cut -d' ' -f1)" "$f"; done; } > "$OUT/_vendor/VENDOR.lock" ) ;;
  java)
    for p in id hash seal; do stage "ostrakon-$p/java" "$OUT/ostrakon-$p" 1
      perl -pi -e 's{<groupId>com\.ostrakon</groupId>}{<groupId>io.github.barum</groupId>}g' "$OUT/ostrakon-$p/java/pom.xml"; done
    # OstrakonHash and (since TSEAL-00052) OstrakonSeal both compile common/java Keccak.
    for p in hash seal; do
      mkdir -p "$OUT/ostrakon-$p/java/src/main/java/com/ostrakon/common"
      cp "$HUB/common/java/com/ostrakon/common/Keccak.java" "$OUT/ostrakon-$p/java/src/main/java/com/ostrakon/common/Keccak.java"
      perl -0pi -e 's{\n  <build>\s*\n(?:.*\n)*?  </build>\n}{\n}' "$OUT/ostrakon-$p/java/pom.xml"; done
    perl -pi -e 's{^(COMMON_SRC\s*:=\s*)\.\./\.\./common/java\s*$}{${1}src/main/java\n}' "$OUT/ostrakon-seal/java/Makefile"
    perl -pi -e 's{\.\./conformance/vectors}{../../_vectors/vectors/ostrakon-seal}g' "$OUT/ostrakon-seal/java/src/test/java/com/ostrakon/seal/OstrakonSealTest.java" 2>/dev/null || true
    stage tools/conformance/java "$OUT/conformance" 3
    [ -f "$OUT/conformance/Makefile" ] && perl -pi -e 's{^(REPO_ROOT\s*:=\s*)\.\./\.\./\.\.\s*$}{${1}..\n}; s{\$\(REPO_ROOT\)/common/java}{\$(REPO_ROOT)/ostrakon-hash/java/src/main/java}g' "$OUT/conformance/Makefile" ;;
  cpython)
    mkdir -p "$OUT/ostrakon-id-ext/vendor" "$OUT/ostrakon-seal-ext/vendor"
    stage ostrakon-id/cpython "$OUT/ostrakon-id-ext" 2; rm -rf "$OUT/ostrakon-id-ext"/{build,fuzz,common,ostrakon-hash,__pycache__}
    cp "$HUB"/ostrakon-id/c/ostrakon_id.{c,h} "$HUB"/ostrakon-hash/c/ostrakon_hash.{c,h} "$HUB"/common/c/{keccak,random}.{c,h} "$HUB"/common/c/ostrakon_header.h "$OUT/ostrakon-id-ext/vendor/"
    perl -pi -e 's{#include "\.\./\.\./common/c/random\.h"}{#include "random.h"}' "$OUT/ostrakon-id-ext/vendor/ostrakon_id.c"
    perl -pi -e 's{"\.\./c/(\w+\.c)"}{"vendor/$1"}g; s{"\.\./\.\./ostrakon-hash/c/(\w+\.c)"}{"vendor/$1"}g; s{"\.\./\.\./common/c/(\w+\.c)"}{"vendor/$1"}g; s{include_dirs=\[[^\]]*\]}{include_dirs=["vendor"]}' "$OUT/ostrakon-id-ext/setup.py"
    stage ostrakon-seal/cpython "$OUT/ostrakon-seal-ext" 2; rm -rf "$OUT/ostrakon-seal-ext"/{build,common,__pycache__}
    cp "$HUB"/ostrakon-seal/c/ostrakon_seal.{c,h} "$HUB"/common/c/hkdf_sha3.{c,h} "$HUB"/common/c/ostrakon_header.h "$OUT/ostrakon-seal-ext/vendor/"
    perl -pi -e 's{"\.\./c/(\w+\.c)"}{"vendor/$1"}g; s{"\.\./\.\./common/c/(\w+\.c)"}{"vendor/$1"}g; s{"\.\./c"}{"vendor"}g; s{"\.\./\.\./common/c"}{"vendor"}g' "$OUT/ostrakon-seal-ext/setup.py"
    perl -pi -e 's{HERE\.parent / "conformance" / "vectors"}{HERE.parent / "_vectors" / "vectors" / "ostrakon-seal"}' "$OUT/ostrakon-seal-ext/test_ostrakon_seal_ext.py" ;;
  *) echo "unknown lang: $LANG_"; exit 2 ;;
esac

add_vectors
write_source
echo ">> done. Hygiene files (LICENSE/NOTICE/SPEC.md/README/CI/release) are added per the template"
echo "   in docs/decisions/2026-06-13-hub-and-mirrors.md. Verify with the mirror's conformance/replay.sh,"
echo "   then: git add -A && commit (trailer: Ostrakon-Hub-SHA: $HUBSHA) && push to barum/ostrakon-$LANG_."

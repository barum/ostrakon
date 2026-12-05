#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# latest-leg.sh — build and test the tree against the newest dependency releases
# the manifests allow, ignoring the committed lockfiles (TESS-00065 / T10.4a).
#
# The merge gate builds from the lockfiles (reproducible). This leg answers the
# other question — "does today's newest release still work?" — so a breaking
# upstream release is seen when this leg runs instead of at the next manual
# refresh. It runs non-blocking in the `latest` job of conformance.yml, on the
# newest toolchains that job installs.
#
# It never touches the working tree: it copies the tracked files into a private
# mktemp -d directory, refreshes every lock there, and runs
#   tools/check/all.sh --base HEAD <stages>
# in that copy. Refreshes:
#   rust    cargo update (newest semver-compatible versions, root workspace)
#   npm     package-lock.json removed, npm install (newest within each range)
#   go      go get -u ./... && go mod tidy in every go.work module
#   python  pip install --upgrade -r tools/check/python/requirements-ci.in
#           (unlocked floors -> newest releases) into the current environment
#           — pass --no-python to skip (e.g. when not in a throwaway venv/CI)
#
# Exact pins (crypto sources per root CLAUDE.md invariant 7, e.g. =0.4.3,
# @noble/* 2.4.0) and major-version moves are not exercised here: they need a
# reviewed `sec(...)` PR, and tools/scripts/check-latest.sh reports them.
#
# Usage: tools/scripts/latest-leg.sh [--no-python] [--keep] [stage...]
#   stages default to "unit harness"; --keep leaves the scratch copy in place.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PY=1
KEEP=0
STAGES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --no-python) PY=0; shift ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '4,33p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) STAGES+=("$1"); shift ;;
  esac
done
[ ${#STAGES[@]} -gt 0 ] || STAGES=(unit harness)

S="$(mktemp -d "${TMPDIR:-/tmp}/ostrakon_latest.XXXXXX")"
if [ "$KEEP" = 1 ]; then echo "latest-leg: scratch copy kept at $S"; else trap 'rm -rf "$S" "$S.Cargo.lock.committed"' EXIT; fi

echo "=== copying tracked files to $S"
(cd "$ROOT" && git ls-files -z | tar --null -T - -cf -) | tar -xf - -C "$S"
cd "$S"

echo "=== rust: cargo update (root workspace)"
cp Cargo.lock "$S.Cargo.lock.committed"
cargo update 2>&1 | tail -n 60

echo "=== npm: drop package-lock.json, npm install"
while IFS= read -r lock; do
  d="$(dirname "$lock")"
  echo "--- $d"
  rm -f "$lock"
  (cd "$d" && npm install --no-audit --no-fund --silent)
done < <(cd "$ROOT" && git ls-files -- '*package-lock.json')

echo "=== go: go get -u ./... && go mod tidy"
# `go get` resolves through the module proxy, not go.work, so every module first
# gets a replace directive for each sibling workspace module (scratch copy only).
mapfile -t GOMODS < <(sed -n 's#^[[:space:]]*\./\(.*\)$#\1#p' go.work)
for mod in "${GOMODS[@]}"; do
  for other in "${GOMODS[@]}"; do
    [ "$other" = "$mod" ] && continue
    path="$(sed -n 's/^module[[:space:]]\{1,\}//p' "$other/go.mod")"
    (cd "$mod" && go mod edit -replace "$path=$S/$other")
  done
done
for mod in "${GOMODS[@]}"; do
  echo "--- $mod"
  (cd "$mod" && GOWORK=off go get -u -t ./... && GOWORK=off go mod tidy)
  grep -E '^\s*(require )?golang\.org/' "$mod/go.mod" || true
done

if [ "$PY" = 1 ]; then
  echo "=== python: pip install --upgrade (unlocked)"
  (cd tools/check/python && python3 -m pip install --upgrade -r requirements-ci.in)
  python3 -m pip list --format=freeze
fi

echo "=== Cargo.lock: versions that moved"
diff -u "$S.Cargo.lock.committed" Cargo.lock | grep -E '^[-+](name|version) ' | head -n 80 || true
rm -f "$S.Cargo.lock.committed"

# all.sh resolves --base with git, so the scratch copy is a one-commit repository.
git -c init.defaultBranch=latest init -q
git add -A
git -c user.name=latest-leg -c user.email=latest-leg@invalid commit -q -m "latest-leg snapshot"

echo "=== tools/check/all.sh --base HEAD ${STAGES[*]}"
bash tools/check/all.sh --base HEAD "${STAGES[@]}"

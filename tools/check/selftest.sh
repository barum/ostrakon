#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# tools/check/selftest.sh — prove the merge verdict can fail (TESS-00040 / T1.5).
#
# Copies the working tree (tracked and untracked-but-not-ignored files) into a private
# scratch repository, then plants one fault at a time and requires tools/check/all.sh to
# exit 1 (red) for each. A self-test that is green means every planted fault was caught.
#
# Each fault runs the all.sh stages and languages that cover it, not the whole gate: all.sh
# fails when any selected check fails, so a fault that turns a subset red turns the full run
# red too. Before any fault is planted, every stage/language combination used below must be
# GREEN on the unmodified copy; otherwise detection would prove nothing and the self-test fails.
#
# Faults planted (each reverted before the next):
#   doc-rename        every record of a vector file renamed to `doc` (runner SKIPs) -> harness
#   empty-vectors     a vector file emptied to []                                  -> harness
#   flipped-byte      one expected byte flipped in a vector record                 -> harness
#   freeze-edit       the same flipped byte, caught by the freeze validator        -> validators
#   mark-flipped-bit  one expected pattern bit flipped in an OstrakonMark vector
#                     (unfrozen, so only the mark judge can catch it; TMARK-00015)  -> harness
#   go-syntax         a Go syntax error in the conformance runner                  -> harness (go)
#   cpp-accept-all    the C++ OstrakonID decoders stop throwing (accept anything)  -> harness (cpp)
#   run-sh-and        `&&` removed after the first Go build in run.sh, with that
#                     build broken, so the second build masks it                   -> harness (go)
#   red-unit-suite    a failing test added to a Go unit suite                      -> unit (go)
#   workflow-lint     an invalid key in a workflow                                 -> lint
#   shell-lint        a shellcheck warning in a tracked script                     -> lint
#   known-red-bad     a malformed known_red.txt entry                              -> validators
#   known-red-stale   a known_red.txt entry for a check that is green              -> validators
#   pq-classical      an ECDSA use added to a non-hybrid source file               -> validators
#   csprng-ban        `import random` added to the OstrakonID Python reference     -> validators
#   canary-anchor     the code a canary anchors on edited, so the anchor is gone   -> validators
#   unpinned-action   a workflow `uses:` moved from a commit SHA to a tag          -> validators
#   spdx-missing      the SPDX licence header removed from a tracked source file   -> validators
#
# Usage: bash tools/check/selftest.sh            (needs python3, go, a C++ compiler,
#                                                 actionlint and shellcheck, like all.sh)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ostrakon_selftest.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
S="$WORK/tree"
mkdir -p "$S"

# Copy the tree as the developer sees it (uncommitted edits included), minus ignored files.
git ls-files -z --cached --others --exclude-standard |
  while IFS= read -r -d '' f; do [ -e "$f" ] && printf '%s\0' "$f"; done |
  tar --null -T - -cf - | tar -xf - -C "$S"
git -C "$S" init -q
git -C "$S" add -A
git -C "$S" -c user.name=selftest -c user.email=selftest@invalid -c commit.gpgsign=false \
  commit -q --no-verify -m "selftest baseline"

reset_tree() { git -C "$S" reset -q --hard && git -C "$S" clean -fdq; }

# all.sh in the scratch tree; base = the scratch baseline commit.
run_all() { bash "$S/tools/check/all.sh" --base HEAD "$@" >"$WORK/last.log" 2>&1; }

FAIL=0
summary=""

echo "=== baseline: the unmodified copy must be green for every combination used ==="
for combo in "lint" "validators" "--langs python harness" "--langs go harness" \
             "--langs cpp harness" "--langs go unit"; do
  # shellcheck disable=SC2086  # combo is a deliberately word-split argument list
  if run_all $combo; then
    echo "baseline ok:   all.sh $combo"
  else
    echo "baseline RED:  all.sh $combo — the self-test would be vacuous"
    tail -n 60 "$WORK/last.log" | sed 's/^/  | /'
    FAIL=1
  fi
done
if [ "$FAIL" -ne 0 ]; then
  echo "SELFTEST: RED (baseline not green)"
  exit 1
fi

# py_edit FILE CODE — run CODE with `d` = the parsed JSON of FILE, then write `d` back.
py_edit() {
  python3 - "$S/$1" "$2" <<'PY'
import json, sys
path, code = sys.argv[1], sys.argv[2]
with open(path) as f:
    d = json.load(f)
exec(code)
with open(path, "w") as f:
    json.dump(d, f, indent=2)
    f.write("\n")
PY
}

VEC=ostrakon-id/conformance/vectors/decode.json

plant() {
  case "$1" in
    doc-rename)      py_edit "$VEC" 'for r in d: r["name"] = "doc"' ;;
    empty-vectors)   py_edit "$VEC" 'd.clear()' ;;
    flipped-byte|freeze-edit)
                     py_edit "$VEC" 'r = d[1]["expected"]; h = r["random_hex"]; r["random_hex"] = ("b" if h[0] != "b" else "c") + h[1:]' ;;
    mark-flipped-bit) py_edit ostrakon-mark/conformance/vectors/pattern.json \
                       'r = d[0]; r["expected"] = ("1" if r["expected"][0] == "0" else "0") + r["expected"][1:]' ;;
    go-syntax)       printf '\nfunc selftestPlanted( {\n' >>"$S/tools/conformance/go/main.go" ;;
    cpp-accept-all)  sed -i.bak -E 's/throw (InvalidEncodingError|UnknownVariantError)\([^;]*\);/(void)0;/' \
                       "$S/ostrakon-id/cpp/ostrakon_id.hpp" && rm -f "$S/ostrakon-id/cpp/ostrakon_id.hpp.bak"
                     ! grep -qE 'throw (InvalidEncodingError|UnknownVariantError)\(' "$S/ostrakon-id/cpp/ostrakon_id.hpp" ;;
    run-sh-and)      python3 - "$S/tools/conformance/run.sh" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old = 'go build -tags ostrakon_testhooks -o "$BIN/go_conformance_runner" . &&'
assert s.count(old) == 1, "run.sh no longer has the chained Go build this fault edits"
open(p, "w").write(s.replace(old, 'go build -tags ostrakon_testhooks -o "$BIN/go_conformance_runner" . ;'))
PY
                     printf '\nfunc selftestPlanted( {\n' >>"$S/tools/conformance/go/main.go" ;;
    red-unit-suite)  printf '\nfunc TestSelftestPlanted(t *testing.T) { t.Fatal("planted by tools/check/selftest.sh") }\n' \
                       >>"$S/ostrakon-id/go/ostrakon_id_test.go" ;;
    workflow-lint)   printf 'name: selftest-planted\non: workflow_dispatch\npermissions:\n  contents: read\njobs:\n  planted:\n    runs-on: ubuntu-latest\n    stepz:\n      - run: "true"\n' \
                       >"$S/.github/workflows/selftest-planted.yml" ;;
    shell-lint)      printf '\ncd "$(dirname "$0")"/selftest_planted\necho "$selftest_never_assigned"\n' \
                       >>"$S/tools/scripts/run-examples.sh" ;;
    known-red-bad)   printf 'validator:md-links NOT-A-TICKET someday planted by selftest\n' >>"$S/tools/check/known_red.txt" ;;
    known-red-stale) printf 'validator:md-links TESS-00040 2099-12-31 planted by selftest (check is green)\n' \
                       >>"$S/tools/check/known_red.txt" ;;
    pq-classical)    printf '\n# selftest planted: sign with ECDSA\n' >>"$S/ostrakon-id/python/ostrakon_id.py" ;;
    csprng-ban)      printf '\nimport random  # selftest planted\n' >>"$S/ostrakon-id/python/ostrakon_id.py" ;;
    canary-anchor)   sed -i.bak 's/return hmac.compare_digest(raw\[9:73\], expected)/return hmac.compare_digest(expected, raw[9:73])/' \
                       "$S/ostrakon-hash/python/ostrakon_hash.py" && rm -f "$S/ostrakon-hash/python/ostrakon_hash.py.bak"
                     grep -q 'compare_digest(expected, raw\[9:73\])' "$S/ostrakon-hash/python/ostrakon_hash.py" ;;
    unpinned-action) sed -i.bak -E '0,/uses: actions\/checkout@[0-9a-f]{40}/s//uses: actions\/checkout@v7/' \
                       "$S/.github/workflows/conformance.yml" && rm -f "$S/.github/workflows/conformance.yml.bak"
                     grep -q 'uses: actions/checkout@v7 ' "$S/.github/workflows/conformance.yml" ;;
    spdx-missing)    sed -i.bak '/^# SPDX-License-Identifier: Apache-2.0$/d' "$S/ostrakon-id/python/ostrakon_id.py" \
                       && rm -f "$S/ostrakon-id/python/ostrakon_id.py.bak"
                     ! grep -q 'SPDX-License-Identifier' "$S/ostrakon-id/python/ostrakon_id.py" ;;
    dangling-cite)   printf '\nSee \\citep{selftest_planted_no_such_entry}.\n' >>"$S/ostrakon-mark/latex/sec09_open_items.tex" ;;
    *) echo "unknown fault $1" >&2; return 1 ;;
  esac
}

stages_for() {
  case "$1" in
    doc-rename|empty-vectors|flipped-byte|mark-flipped-bit) echo "--langs python harness" ;;
    freeze-edit|known-red-bad|known-red-stale|pq-classical|csprng-ban|canary-anchor|unpinned-action|spdx-missing|dangling-cite) echo "validators" ;;
    go-syntax|run-sh-and) echo "--langs go harness" ;;
    cpp-accept-all) echo "--langs cpp harness" ;;
    red-unit-suite) echo "--langs go unit" ;;
    workflow-lint|shell-lint) echo "lint" ;;
  esac
}

FAULTS="doc-rename empty-vectors flipped-byte freeze-edit mark-flipped-bit go-syntax cpp-accept-all run-sh-and
        red-unit-suite workflow-lint shell-lint known-red-bad known-red-stale pq-classical
        csprng-ban canary-anchor unpinned-action spdx-missing dangling-cite"

echo
echo "=== planted faults: all.sh must exit 1 for each ==="
for fault in $FAULTS; do
  reset_tree
  if ! plant "$fault"; then
    echo "$(printf '%-16s' "$fault") ERROR: could not plant the fault (the code it edits moved?)"
    FAIL=1; summary="$summary$fault=not-planted "; continue
  fi
  args="$(stages_for "$fault")"
  rc=0
  # shellcheck disable=SC2086  # args is a deliberately word-split argument list
  run_all $args || rc=$?
  if [ "$rc" -eq 1 ]; then
    echo "$(printf '%-16s' "$fault") caught (all.sh $args -> red)"
    summary="$summary$fault=caught "
  else
    echo "$(printf '%-16s' "$fault") MISSED (all.sh $args exited $rc, expected 1)"
    tail -n 40 "$WORK/last.log" | sed 's/^/  | /'
    FAIL=1; summary="$summary$fault=MISSED "
  fi
done
reset_tree

echo
if [ "$FAIL" -eq 0 ]; then
  echo "SELFTEST: GREEN — every planted fault turned all.sh red"
  exit 0
fi
echo "SELFTEST: RED — $summary"
exit 1

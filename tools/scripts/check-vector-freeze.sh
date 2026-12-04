#!/usr/bin/env bash
# check-vector-freeze.sh — enforce the append-only conformance-vector contract (TP-023 / TESS-00007).
#
# Shipped vectors under */conformance/vectors/*.json are FROZEN: regeneration may append new records or add
# new files, but MUST NOT change or remove any existing record. This script diffs every vector file in the
# working tree against a git ref (default HEAD) record-by-record (keyed by the record's "name" field) and
# fails if any record present at the ref has different bytes now, or has disappeared.
set -euo pipefail

REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# Project-directory moves: the vector files moved with their project directory, contents and file names
# unchanged (explicit freeze exception "paths moved, contents identical"). When REF predates a move, a
# vector at <new>/... is compared with <old>/... at REF, and every vector file shipped at REF must still
# exist at its mapped path. TESS-00039 (2026-12-04): the Tessera -> Ostrakon rename.
DIR_MOVES=(
  "ostrakon-id:tessera-id"     # pre-rename name kept on purpose
  "ostrakon-hash:tessera-hash" # pre-rename name kept on purpose
  "ostrakon-seal:tessera-seal" # pre-rename name kept on purpose
  "ostrakon-mark:tessera-mark" # pre-rename name kept on purpose
)

# old_path NEW -> the path the file had at REF (NEW itself if it exists there), or "" if it is new.
old_path() {
  local f="$1" m new old cand
  if git cat-file -e "$REF:$f" 2>/dev/null; then echo "$f"; return; fi
  for m in "${DIR_MOVES[@]}"; do
    new="${m%%:*}"; old="${m#*:}"
    case "$f" in
      "$new"/*)
        cand="$old/${f#"$new"/}"
        if git cat-file -e "$REF:$cand" 2>/dev/null; then echo "$cand"; return; fi ;;
    esac
  done
  echo ""
}

# new_path OLD -> where a vector file shipped at REF lives in the working tree after any directory move.
new_path() {
  local f="$1" m new old
  for m in "${DIR_MOVES[@]}"; do
    new="${m%%:*}"; old="${m#*:}"
    case "$f" in "$old"/*) echo "$new/${f#"$old"/}"; return ;; esac
  done
  echo "$f"
}

fail=0

# Every vector file shipped at REF must still exist (at its mapped path).
while IFS= read -r g; do
  if [ ! -f "$(new_path "$g")" ]; then
    echo "FROZEN-VECTOR VIOLATION: $g (shipped at $REF) no longer exists at $(new_path "$g")"
    fail=1
  fi
done < <(git ls-tree -r --name-only "$REF" | grep -E '^[^/]+/conformance/vectors/.*\.json$' || true)

while IFS= read -r f; do
  rf="$(old_path "$f")"
  if [ -z "$rf" ]; then
    continue # new file — always allowed
  fi
  out=$(python3 - "$f" "$REF" "$rf" <<'PYEOF'
import json, subprocess, sys
path, ref, ref_path = sys.argv[1], sys.argv[2], sys.argv[3]
old = json.loads(subprocess.run(["git", "show", f"{ref}:{ref_path}"], capture_output=True, check=True).stdout)
new = json.load(open(path))

def records(doc):
    if isinstance(doc, list):
        recs = doc
    else:
        recs = doc.get("records", doc.get("vectors", []))
    out = {}
    for i, r in enumerate(recs):
        key = r.get("name", f"<unnamed-{i}>") if isinstance(r, dict) else f"<scalar-{i}>"
        out[key] = json.dumps(r, sort_keys=True)
    return out

o, n = records(old), records(new)
problems = []
for k, v in o.items():
    if k not in n:
        problems.append(f"REMOVED record '{k}'")
    elif n[k] != v:
        problems.append(f"MUTATED record '{k}'")
for p in problems:
    print(p)
sys.exit(1 if problems else 0)
PYEOF
  ) || { echo "FROZEN-VECTOR VIOLATION in $f:"; echo "$out" | sed 's/^/  /'; fail=1; }
done < <(git ls-files '*/conformance/vectors/*.json')

if [ "$fail" -ne 0 ]; then
  echo ""
  echo "Existing conformance records are frozen (append-only). If a record is genuinely wrong, that is a"
  echo "spec-level erratum: document it in release notes and bump the vector file's schema/version field"
  echo "rather than silently rewriting bytes. See CLAUDE.md 'Polyglot discipline' item 4."
  exit 1
fi
echo "vector freeze check OK (ref: $REF)"

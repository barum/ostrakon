#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# test-check-vector-freeze.sh — self-test for tools/scripts/check-vector-freeze.sh (TESS-00041).
#
# Builds a throwaway git repository (under a fresh mktemp dir, removed on exit) whose history mirrors the
# real one: vectors shipped under tessera-* directories, then renamed to ostrakon-*. Each case resets the
# working tree, applies one change and asserts the checker's exit status (0 OK, 1 violation, 2 config error).
#
# Usage: bash tools/scripts/tests/test-check-vector-freeze.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK="$HERE/../check-vector-freeze.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/vector-freeze-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
R="$WORK/repo"

pass=0
failed=0

g() { git -C "$R" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }

write() { mkdir -p "$(dirname "$R/$1")"; printf '%s\n' "$2" > "$R/$1"; }

# ----------------------------------------------------------------------------------- fixture history
mkdir -p "$R"
g init -q -b main
write tessera-id/conformance/vectors/decode.json '[
  {"name": "a", "op": "decode", "input_hex": "01", "expected": {"ms": 1}},
  {"name": "b", "op": "decode", "input_hex": "02", "expected": {"ms": 2.5}}
]'
write tessera-id/conformance/vectors/invalid.json '[{"name": "bad", "op": "decode", "expected_error": "X"}]'
write tessera-seal/conformance/vectors/commitment.json '[{"op": "c", "k": "00"}, {"op": "c", "k": "01"}]'
write tessera-seal/conformance/vectors/invalid.json '[{"name": "bad", "op": "decrypt", "error_kind": "Y"}]'
write tessera-hash/conformance/vectors/context.json '{"key_hex": "aa", "tenant": "t"}'
write tessera-mark/conformance/vectors/context.json '{"master_key_hex": "40", "tenant": "demo"}'
write tessera-mark/conformance/vectors/ff1.json '[{"name": "f0", "code": 5}]'
g add -A && g commit -qm "base: vectors under tessera-*"
prerename="$(g rev-parse HEAD)"

for p in id hash seal mark; do g mv "tessera-$p" "ostrakon-$p"; done
# OstrakonSeal v2 draft vectors (TSEAL-00070): a sibling of vectors/, outside the freeze until V2.12.
write ostrakon-seal/conformance/vectors-v2-draft/open.json '[{"name": "o", "op": "v2_open", "envelope_hex": "00"}]'
write docs/decisions/rename.md '# rename'
write docs/decisions/erratum.md '# erratum'
write tools/conformance/freeze-exceptions.toml '
[[project_move]]
old = "tessera-id"
new = "ostrakon-id"
decision = "docs/decisions/rename.md"
[[project_move]]
old = "tessera-hash"
new = "ostrakon-hash"
decision = "docs/decisions/rename.md"
[[project_move]]
old = "tessera-seal"
new = "ostrakon-seal"
decision = "docs/decisions/rename.md"
[[project_move]]
old = "tessera-mark"
new = "ostrakon-mark"
decision = "docs/decisions/rename.md"
[[unfrozen]]
project = "ostrakon-mark"
status = "pre-1.0"
until = "T4.7"
decision = "https://example.invalid/plan"'
g add -A && g commit -qm "rename to ostrakon"
postrename="$(g rev-parse HEAD)"

reset() { g checkout -q main; g reset -q --hard "$postrename"; g clean -qfdx; g tag -d v1.0 >/dev/null 2>&1 || true; }

# expect <rc> <label> <check-args...>   (runs after the case's mutation)
expect() {
  local want="$1" label="$2"; shift 2
  local got=0 out
  out="$(bash "$CHECK" --root "$R" "$@" 2>&1)" || got=$?
  if [ "$got" = 1 ] && ! printf '%s' "$out" | grep -q 'FROZEN-VECTOR VIOLATION'; then
    got="1 without a FROZEN-VECTOR VIOLATION line"
  fi
  if [ "$got" = "$want" ]; then
    pass=$((pass + 1)); echo "ok   - $label"
  else
    failed=$((failed + 1)); echo "FAIL - $label (want rc=$want, got rc=$got)"; echo "$out" 
  fi
  LAST_OUT="$out"
}

py() { python3 -B - "$R"; }

# ------------------------------------------------------------------------------------------- cases
reset; expect 0 "unchanged tree vs pre-rename base (project_move map)" "$prerename"
reset; expect 0 "unchanged tree vs post-rename base" "$postrename"

reset
py <<'EOF'
import json, sys
p = sys.argv[1] + "/ostrakon-id/conformance/vectors/decode.json"
d = json.load(open(p)); d.append({"name": "c", "op": "decode", "input_hex": "03"}); json.dump(d, open(p, "w"))
EOF
expect 0 "append a record" "$prerename"

reset; write ostrakon-id/conformance/vectors/new_file.json '[{"name": "n"}]'
expect 0 "add a new file" "$prerename"

reset; mkdir -p "$R/ostrakon-id/conformance/vectors/v1"
g mv ostrakon-id/conformance/vectors/decode.json ostrakon-id/conformance/vectors/v1/decode.json
expect 0 "move a file within the project's vectors tree" "$prerename"

reset; write ostrakon-id/conformance/vectors/decode.json '[{"op":"decode","name":"a","expected":{"ms":1},"input_hex":"01"},
{"expected":{"ms":2.5},"input_hex":"02","name":"b","op":"decode"}]'
expect 0 "reformat whitespace and reorder keys" "$prerename"

reset; sed -i 's/"02"/"03"/' "$R/ostrakon-id/conformance/vectors/decode.json"
expect 1 "edit a record value" "$prerename"

reset; sed -i 's/"ms": 1}/"ms": 1.0}/' "$R/ostrakon-id/conformance/vectors/decode.json"
expect 1 "change a number's lexical form (1 -> 1.0)" "$prerename"

reset; sed -i 's/"op": "decode", "input_hex": "01"/"op": "decode", "op": "decode", "input_hex": "01"/' \
  "$R/ostrakon-id/conformance/vectors/decode.json"
expect 1 "duplicate object key" "$prerename"

reset; write ostrakon-id/conformance/vectors/decode.json '[{"name": "a", "op": "decode", "input_hex": "01", "expected": {"ms": 1}}]'
expect 1 "delete a record" "$prerename"

reset; write ostrakon-id/conformance/vectors/decode.json '[{"name": "a", "op": "decode", "input_hex": "01", "expected": {"ms": 1}}]'
cat >> "$R/tools/conformance/freeze-exceptions.toml" <<'EOF'
[[exception]]
project = "ostrakon-id"
file = "decode"
record = "b"
decision = "docs/decisions/erratum.md"
reason = "test"
EOF
expect 0 "delete a record listed in freeze-exceptions.toml" "$prerename"

reset; write ostrakon-id/conformance/vectors/decode.json '[{"name": "a", "op": "decode", "input_hex": "01", "expected": {"ms": 1}}]'
cat >> "$R/tools/conformance/freeze-exceptions.toml" <<'EOF'
[[exception]]
project = "ostrakon-id"
file = "decode"
record = "b"
reason = "no decision link"
EOF
expect 2 "exception without a decision link is a config error" "$prerename"

reset; cat >> "$R/tools/conformance/freeze-exceptions.toml" <<'EOF'
[[exception]]
project = "ostrakon-id"
file = "decode"
record = "b"
decision = "docs/decisions/missing.md"
reason = "dangling decision path"
EOF
expect 2 "exception whose decision file does not exist is a config error" "$prerename"

reset; sed -i 's/"02"/"03"/' "$R/ostrakon-id/conformance/vectors/decode.json"
cat >> "$R/tools/conformance/freeze-exceptions.toml" <<'EOF'
[[exception]]
project = "ostrakon-id"
file = "decode"
record = "b"
decision = "docs/decisions/erratum.md"
reason = "exceptions cover removal, never mutation"
EOF
expect 1 "an exception does not permit editing a record" "$prerename"

reset; g rm -q ostrakon-id/conformance/vectors/invalid.json
expect 1 "delete a whole file" "$prerename"

reset; g rm -q ostrakon-id/conformance/vectors/invalid.json
cat >> "$R/tools/conformance/freeze-exceptions.toml" <<'EOF'
[[exception]]
project = "ostrakon-id"
file = "invalid"
record = "*"
decision = "docs/decisions/erratum.md"
reason = "file retired"
EOF
expect 0 "delete a whole file listed with record = \"*\"" "$prerename"

reset; write ostrakon-id/conformance/vectors/decode.json '[{"name": "a", "op": "decode", "input_hex": "01", "expected": {"ms": 1}}]'
write ostrakon-id/conformance/vectors/decode_more.json '[{"name": "b", "op": "decode", "input_hex": "02", "expected": {"ms": 2.5}}]'
expect 1 "move a record into another file" "$prerename"

reset; mkdir -p "$R/ostrakon-hash/conformance/vectors"
g mv ostrakon-id/conformance/vectors/invalid.json ostrakon-hash/conformance/vectors/invalid.json
expect 1 "move a file into another project" "$prerename"

reset; mkdir -p "$R/ostrakon-id/conformance/vectors/v2"
cp "$R/ostrakon-id/conformance/vectors/invalid.json" "$R/ostrakon-id/conformance/vectors/v2/invalid.json"
expect 1 "two files with one stem in one project are ambiguous" "$prerename"

reset; write ostrakon-id/conformance/vectors/invalid.json '{"records": [{"name": "bad", "op": "decode", "expected_error": "X"}]}'
expect 1 "reshape a list file into an object wrapper" "$prerename"

reset; write ostrakon-hash/conformance/vectors/context.json '{"key_hex": "ab", "tenant": "t"}'
expect 1 "edit a member of a dict-shaped file" "$prerename"

reset; write ostrakon-hash/conformance/vectors/context.json '{"tenant": "t"}'
expect 1 "delete a member of a dict-shaped file" "$prerename"

reset; write ostrakon-hash/conformance/vectors/context.json '{"key_hex": "aa", "tenant": "t", "extra": 1}'
expect 0 "add a member to a dict-shaped file" "$prerename"

reset; write ostrakon-seal/conformance/vectors/commitment.json '[{"op": "c", "k": "00"}, {"op": "c", "k": "02"}]'
expect 1 "edit an unnamed record (keyed by index)" "$prerename"

reset; printf '[{"name": "bad",' > "$R/ostrakon-seal/conformance/vectors/invalid.json"
expect 1 "invalid JSON at the target" "$prerename"

reset; write ostrakon-mark/conformance/vectors/context.json '{"master_key_hex": "41"}'
g rm -q ostrakon-mark/conformance/vectors/ff1.json
expect 0 "unfrozen project (mark): edits and deletions are reported, not failed" "$prerename"
case "$LAST_OUT" in
  *"unfrozen-change"*"master_key_hex"*) pass=$((pass + 1)); echo "ok   - unfrozen change is printed" ;;
  *) failed=$((failed + 1)); echo "FAIL - unfrozen change is printed"; echo "$LAST_OUT"  ;;
esac

reset; write ostrakon-mark/conformance/vectors/context.json '{"master_key_hex": "41"}'
py <<'EOF'
import re, sys
p = sys.argv[1] + "/tools/conformance/freeze-exceptions.toml"
s = open(p).read(); open(p, "w").write(s[: s.index("[[unfrozen]]")])
EOF
expect 1 "once the [[unfrozen]] entry is removed, a mark edit fails (context.json is visible)" "$prerename"

reset; py <<'EOF'
import sys
p = sys.argv[1] + "/tools/conformance/freeze-exceptions.toml"
s = open(p).read(); open(p, "w").write(s.split("[[project_move]]")[0] + "[[unfrozen]]" + s.split("[[unfrozen]]")[1])
EOF
expect 1 "without the project_move map, pre-rename files count as removed" "$prerename"

reset; write ostrakon-seal/conformance/vectors-v2-draft/open.json '[{"name": "o", "op": "v2_open", "envelope_hex": "01"}]'
expect 0 "draft directory vectors-v2-draft/: editing a record is not a freeze violation" "$postrename"

reset; g rm -q ostrakon-seal/conformance/vectors-v2-draft/open.json
expect 0 "draft directory vectors-v2-draft/: deleting a file is not a freeze violation" "$postrename"

reset; mkdir -p "$R/ostrakon-seal/conformance/vectors-v2-draft"
g mv ostrakon-seal/conformance/vectors/invalid.json ostrakon-seal/conformance/vectors-v2-draft/invalid.json
expect 1 "moving a frozen file into the draft directory counts as removing it" "$prerename"

# Committed changes: the check must not be vacuous once the change is in HEAD.
reset; g switch -q -c feature
sed -i 's/"02"/"03"/' "$R/ostrakon-id/conformance/vectors/decode.json"
g commit -qam "edit a frozen record"
expect 1 "committed edit vs default base (merge-base with main)"
expect 1 "committed edit vs --merge-base main" --merge-base main
expect 1 "committed edit, --target HEAD vs --merge-base main" --merge-base main --target HEAD
expect 0 "--target main vs --merge-base main" --merge-base main --target main
expect 2 "--last-tag with no tag reachable is an error" --last-tag

reset; g tag v1.0 "$postrename"; g switch -q -C feature2
sed -i 's/"X"/"Z"/' "$R/ostrakon-id/conformance/vectors/invalid.json"
g commit -qam "edit after the tag"
expect 1 "committed edit vs --last-tag" --last-tag
expect 0 "--last-tag against a clean target" --last-tag --target v1.0

expect 2 "positional ref and --merge-base together is a usage error" "$postrename" --merge-base main

echo
echo "check-vector-freeze self-test: $pass passed, $failed failed"
[ "$failed" -eq 0 ]

#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# check-expected-growth.sh — the pinned conformance totals may only grow (TESS-00035).
#
# tools/conformance/expected.json pins the PASS/SKIP count per language and vector file. A PR may add
# pins or raise PASS counts (new records, a SKIP turned into a PASS); it must not drop a language, drop a
# vector file's pin, or lower a PASS count against the base ref. Shrinking the contract needs an explicit
# owner decision and an edit to this rule, not a quiet re-pin.
#
# Usage: tools/scripts/check-expected-growth.sh [BASE_REF]   (default: origin/main)
set -euo pipefail

REF="${1:-origin/main}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PIN="tools/conformance/expected.json"
if ! git cat-file -e "$REF:$PIN" 2>/dev/null; then
  echo "check-expected-growth: $PIN does not exist at $REF — nothing to compare (first pin)"
  exit 0
fi

tmp="$(mktemp "${TMPDIR:-/tmp}/ostrakon_expected_base.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
git show "$REF:$PIN" >"$tmp"
# [[draft_shrink]] entries already present at the base ref only warn (TSEAL-00103).
EXC="tools/conformance/freeze-exceptions.toml"
exc_tmp="$(mktemp "${TMPDIR:-/tmp}/ostrakon_freeze_exc_base.XXXXXX")"
trap 'rm -f "$tmp" "$exc_tmp"' EXIT
base_exc=()
if git show "$REF:$EXC" >"$exc_tmp" 2>/dev/null; then
  base_exc=(--base-exceptions "$exc_tmp")
fi
python3 tools/conformance/expected.py grow "$tmp" "$PIN" ${base_exc[@]+"${base_exc[@]}"}

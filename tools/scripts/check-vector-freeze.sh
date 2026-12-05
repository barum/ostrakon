#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# check-vector-freeze.sh — enforce the append-only conformance-vector contract (TESS-00007; rewritten as a
# path-independent record-set check in TESS-00041).
#
# Every record in <project>/conformance/vectors/**/*.json at the base ref (keyed by project + file stem +
# record name, any JSON shape including top-level objects) must exist with identical canonical bytes at
# the target, wherever its file moved inside the project's vectors tree. Mutating or reshaping a record
# always fails; removing one fails unless tools/conformance/freeze-exceptions.toml lists it with a
# decision-record link. Projects listed there as [[unfrozen]] (OstrakonMark, pre-1.0, until T4.7) are
# reported but never fail. Pre-rename history (tessera-* directories) maps through [[project_move]].
#
# Usage:
#   bash tools/scripts/check-vector-freeze.sh                     # base = merge-base(HEAD, origin/main)
#   bash tools/scripts/check-vector-freeze.sh origin/main         # base = that ref exactly
#   bash tools/scripts/check-vector-freeze.sh --merge-base main   # base = merge-base(HEAD, main)
#   bash tools/scripts/check-vector-freeze.sh --last-tag          # base = last tag reachable from HEAD
#   bash tools/scripts/check-vector-freeze.sh --target HEAD ...   # check a commit, not the working tree
#
# Exit status: 0 = OK, 1 = freeze violation, 2 = usage/config error. Needs Python 3.11+ (tomllib).
# Self-test: bash tools/scripts/tests/test-check-vector-freeze.sh
set -euo pipefail

exec python3 -B "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check_vector_freeze.py" "$@"

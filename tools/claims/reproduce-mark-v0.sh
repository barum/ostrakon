#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Reproduce the OstrakonMark v0 figures quoted in SPEC.md and the whitepaper (claim C-MARK-019,
# TESS-00091/TESS-00092): one-cycle re-stamp frames the victim 40/40, 29/150 miscalibrated
# innocents, 44 innocent accusations over 5 trials. No current port implements v0, so this runs
# the flaw harness at a3352dd, the last commit with the Python v0 reference, in a throwaway
# detached worktree. Needs a Python with pytest, hypothesis and cryptography (PYTHON=...).
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
py="${PYTHON:-python3}"
tmp="$(mktemp -d)"
trap 'git -C "$root" worktree remove --force "$tmp/v0" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT

git -C "$root" worktree add --quiet --detach "$tmp/v0" a3352dd
out="$(cd "$tmp/v0/ostrakon-mark/python" && "$py" -B test_v0_flaws.py)"
printf '%s\n' "$out"

v0="$(printf '%s\n' "$out" | sed -n '/^v0 (/,/^v0.2/p')"
grep -q 'frames the victim: 40/40' <<<"$v0"
grep -q 'innocents accused (total over trials): 44' <<<"$v0"
echo "reproduce-mark-v0: v0 figures reproduced (40/40, 44)"

#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# SessionStart hook (TESS-00043, remediation task T1.7). Prints one line with
# the result of the latest `conformance` workflow run on `main`, so a session
# starts knowing whether main is green. Claude Code adds this hook's stdout to
# the session context.
#
# This is a guard-rail, not a control: it only informs. The merge gate is the
# `conformance` workflow itself. The hook must never fail or stall a session,
# so every failure path prints a short note and exits 0, and `gh` is bounded
# by a timeout.

workflow="conformance.yml"
prefix="ostrakon: last conformance run on main:"

if ! command -v gh >/dev/null 2>&1; then
  echo "${prefix} unknown (gh CLI not installed)"
  exit 0
fi

# Bound gh so an unreachable network cannot stall session start. macOS has
# no `timeout` by default; there the hook entry's `timeout` in settings applies.
run_gh() {
  if command -v timeout >/dev/null 2>&1; then
    timeout 15 gh "$@"
  else
    gh "$@"
  fi
}

cd "${CLAUDE_PROJECT_DIR:-.}" 2>/dev/null || true

# Latest run, then the latest completed run (they differ while a run is in
# progress). Tab-separated: status, conclusion, short SHA, created-at, URL.
# An empty conclusion (run not finished) becomes "-": `read` collapses
# adjacent tabs, so an empty field would shift the ones after it.
fields='[.status, (if (.conclusion // "") == "" then "-" else .conclusion end), .headSha[0:7], .createdAt, .url] | @tsv'
if ! runs="$(run_gh run list --branch main --workflow "$workflow" \
      --limit 10 --json status,conclusion,headSha,createdAt,url \
      --jq ".[] | ${fields}" 2>/dev/null)"; then
  echo "${prefix} unknown (gh unavailable, unauthenticated or offline)"
  exit 0
fi

if [[ -z "$runs" ]]; then
  echo "${prefix} none found"
  exit 0
fi

latest="$(printf '%s\n' "$runs" | head -n 1)"
completed="$(printf '%s\n' "$runs" | awk -F'\t' '$1 == "completed"' | head -n 1)"

describe() {
  local status conclusion sha created url
  IFS=$'\t' read -r status conclusion sha created url <<<"$1"
  if [[ "$status" == "completed" ]]; then
    printf '%s at %s (%s) %s' "${conclusion:-unknown}" "$sha" "$created" "$url"
  else
    printf '%s at %s (%s) %s' "$status" "$sha" "$created" "$url"
  fi
}

if [[ -n "$completed" && "$completed" != "$latest" ]]; then
  echo "${prefix} $(describe "$completed"); newer run $(describe "$latest")"
elif [[ -n "$completed" ]]; then
  echo "${prefix} $(describe "$completed")"
else
  echo "${prefix} $(describe "$latest") (no completed run in the last 10)"
fi
exit 0

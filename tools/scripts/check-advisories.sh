#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# check-advisories.sh — known-vulnerability scan of every committed lockfile
# (TESS-00065 / remediation T10.4). Blocking in the merge gate (`advisories`
# stage of tools/check/all.sh, `advisories` job of conformance.yml).
#
# Usage: tools/scripts/check-advisories.sh <ecosystem>...
#   python  pip-audit over every hash-pinned requirements lock (no install:
#           --require-hashes --disable-pip resolves nothing, it audits the pins)
#   rust    cargo audit over every committed Cargo.lock, denying warnings
#           (vulnerabilities, unsound, unmaintained and yanked crates)
#   go      govulncheck -tags ostrakon_testhooks ./... in every go.work module
#           (reachability-based: reports only vulnerable code the module calls,
#           including the Go standard library of the toolchain in use)
#   npm     npm audit --package-lock-only over every package-lock.json
#   all     every ecosystem above
#
# Java has no third-party runtime dependency (only Maven build plugins) and the
# C/C++ ports depend only on the OpenSSL release built by
# .github/actions/setup-openssl; tools/scripts/check-latest.sh reports that
# release against upstream.
#
# Accepted advisories: tools/check/advisory-ignores.txt, one per line:
#   <ecosystem> <advisory-id> <TICKET> <YYYY-MM-DD expiry> <reason...>
# An entry is honoured until its expiry; an expired or malformed entry fails.
#
# Tools: pip-audit (tools/check/python/requirements-audit-lock.txt), cargo-audit,
# govulncheck and npm must be on PATH; a missing tool fails the check. Every
# scanner fetches its advisory database over the network.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IGNORES="$ROOT/tools/check/advisory-ignores.txt"
cd "$ROOT"

need() { command -v "$1" >/dev/null 2>&1 || { echo "check-advisories: '$1' not on PATH ($2)" >&2; exit 1; }; }

# ignored_ids <ecosystem>: print the unexpired ignored advisory ids, one per line;
# exit 1 on a malformed or expired entry.
ignored_ids() {
  local eco="$1" today line e id ticket expiry reason bad=0
  today="$(date -u +%Y-%m-%d)"
  [ -f "$IGNORES" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    read -r e id ticket expiry reason <<<"$line"
    if [ -z "${reason:-}" ] || ! [[ "$ticket" =~ ^(TID|THASH|TSEAL|TESS|TMARK)-[0-9]{5}$ ]] ||
       ! [[ "$expiry" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
      echo "advisory-ignores.txt: malformed entry: $line" >&2; bad=1; continue
    fi
    [ "$e" = "$eco" ] || continue
    if [[ "$expiry" < "$today" ]]; then
      echo "advisory-ignores.txt: entry EXPIRED on $expiry: $line" >&2; bad=1; continue
    fi
    echo "$id"
  done <"$IGNORES"
  return "$bad"
}

tracked() { git ls-files -- "$@"; }

scan_python() {
  need pip-audit "pip install --require-hashes -r tools/check/python/requirements-audit-lock.txt"
  local ids args=() rc=0 lock
  ids="$(ignored_ids python)" || return 1
  for id in $ids; do args+=(--ignore-vuln "$id"); done
  while IFS= read -r lock; do
    echo "== pip-audit $lock"
    pip-audit --progress-spinner off --require-hashes --disable-pip -r "$lock" "${args[@]}" || rc=1
  done < <(tracked '*requirements*lock*.txt')
  return "$rc"
}

scan_rust() {
  need cargo-audit "cargo install --locked cargo-audit"
  local ids args=() rc=0 lock fetch=()
  ids="$(ignored_ids rust)" || return 1
  for id in $ids; do args+=(--ignore "$id"); done
  while IFS= read -r lock; do
    echo "== cargo audit $lock"
    cargo audit "${fetch[@]}" --file "$lock" --deny warnings "${args[@]}" || rc=1
    fetch=(--no-fetch)  # the advisory DB was fetched by the first run
  done < <(tracked 'Cargo.lock' '*/Cargo.lock')
  return "$rc"
}

scan_go() {
  need govulncheck "go install golang.org/x/vuln/cmd/govulncheck@latest"
  local ids rc=0 mod out
  ids="$(ignored_ids go)" || return 1
  while IFS= read -r mod; do
    echo "== govulncheck $mod"
    if out="$(cd "$mod" && govulncheck -tags ostrakon_testhooks -format text ./... 2>&1)"; then
      echo "$out" | tail -n 3
      continue
    fi
    echo "$out"
    # govulncheck has no ignore flag: accept the run only when every reported
    # vulnerability id is listed in advisory-ignores.txt.
    local found unlisted=""
    found="$(echo "$out" | grep -oE 'GO-[0-9]{4}-[0-9]+' | sort -u)"
    if [ -z "$found" ]; then rc=1; continue; fi
    for v in $found; do
      grep -qx "$v" <<<"$ids" || unlisted="$unlisted $v"
    done
    if [ -n "$unlisted" ]; then
      echo "govulncheck: unaccepted vulnerabilities in $mod:$unlisted"; rc=1
    else
      echo "govulncheck: every finding in $mod is listed in advisory-ignores.txt"
    fi
  done < <(sed -n 's#^[[:space:]]*\./\(.*\)$#\1#p' go.work)
  return "$rc"
}

scan_npm() {
  need npm "install Node.js"
  local ids rc=0 lock dir
  ids="$(ignored_ids npm)" || return 1
  if [ -n "$ids" ]; then
    echo "check-advisories: npm audit has no per-advisory ignore; fix or remove the npm entries" >&2
    return 1
  fi
  while IFS= read -r lock; do
    dir="$(dirname "$lock")"
    echo "== npm audit $dir"
    (cd "$dir" && npm audit --package-lock-only --audit-level=low) || rc=1
  done < <(tracked '*package-lock.json')
  return "$rc"
}

[ $# -gt 0 ] || { sed -n '4,32p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2; }
ecos=()
for a in "$@"; do
  case "$a" in
    all) ecos+=(python rust go npm) ;;
    python|rust|go|npm) ecos+=("$a") ;;
    *) echo "check-advisories: unknown ecosystem '$a'" >&2; exit 2 ;;
  esac
done
status=0
for e in "${ecos[@]}"; do
  "scan_$e" || { echo "check-advisories: $e FAILED"; status=1; }
done
[ "$status" -eq 0 ] && echo "check-advisories: clean (${ecos[*]})"
exit "$status"

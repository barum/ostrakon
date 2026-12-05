#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# capture.sh — run one benchmark harness and write a self-describing capture file.
#
# Every published benchmark number in this repository must come from a file written
# by this script (TID-00036, remediation task T11.1). A capture file holds:
#
#   1. a provenance block: UTC time, git commit (and whether the tree was dirty),
#      OS and kernel, CPU model, logical CPU count, virtualisation hint, load average
#      at the start, and the version line of every toolchain named with --tool;
#   2. the harness's stdout, verbatim (stderr is not captured);
#   3. a CPU-time block: wall, user and sys seconds of the whole harness process as
#      measured by the shell's `time` keyword, and the (user+sys)/wall ratio. A
#      single-threaded harness that got the CPU to itself shows a ratio close to 1.00;
#      a markedly lower ratio means the host was contended and the wall-clock rows
#      above it are pessimistic.
#
# Usage:
#   bash tools/bench/capture.sh --out FILE [--tool 'CMD']... [--note TEXT] -- HARNESS [ARGS...]
#
# Build the harness first; only the harness run is timed. The command runs in the
# current directory. Example (from ostrakon-id/c):
#   make bench_ostrakon_id
#   bash ../../tools/bench/capture.sh --out ../benchmarks/c.txt --tool 'cc --version' -- ./bench_ostrakon_id
#
# Captures are never hand-edited: to change a number, re-run and overwrite the file.
set -euo pipefail

usage() {
    sed -n '4,25p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

out=""
note=""
tools=()
while [ $# -gt 0 ]; do
    case "$1" in
        --out) out="${2:?--out needs a file}"; shift 2 ;;
        --tool) tools+=("${2:?--tool needs a command}"); shift 2 ;;
        --note) note="${2:?--note needs text}"; shift 2 ;;
        --) shift; break ;;
        -h|--help) usage ;;
        *) echo "capture.sh: unknown argument: $1" >&2; usage ;;
    esac
done
[ -n "$out" ] || { echo "capture.sh: --out is required" >&2; usage; }
[ $# -gt 0 ] || { echo "capture.sh: no harness command after --" >&2; usage; }

cpu_model() {
    if [ -r /proc/cpuinfo ]; then
        grep -m1 -E '^(model name|Hardware|cpu model)' /proc/cpuinfo | sed 's/^[^:]*:[[:space:]]*//' && return
    fi
    sysctl -n machdep.cpu.brand_string 2>/dev/null && return
    uname -p
}

ncpu() {
    getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo unknown
}

virt() {
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        systemd-detect-virt 2>/dev/null || true
    elif [ "$(uname -s)" = Darwin ]; then
        if [ "$(sysctl -n kern.hv_vmm_present 2>/dev/null || echo 0)" = 1 ]; then echo vm; else echo none; fi
    else
        echo unknown
    fi
}

loadavg() {
    if [ -r /proc/loadavg ]; then cut -d' ' -f1-3 /proc/loadavg; else sysctl -n vm.loadavg 2>/dev/null | tr -d '{}' | sed 's/^ *//;s/ *$//'; fi
}

commit="$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
if [ "$commit" != unknown ] && [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
    commit="$commit (dirty tree)"
fi

tmp_out="$(mktemp)"
tmp_time="$(mktemp)"
trap 'rm -f "$tmp_out" "$tmp_time"' EXIT

{
    echo "# capture: tools/bench/capture.sh (methodology: ostrakon-id/benchmarks/methodology.md)"
    echo "# date-utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# commit: $commit"
    echo "# os: $(uname -srm)"
    echo "# cpu: $(cpu_model)"
    echo "# logical-cpus: $(ncpu)"
    echo "# virtualisation: $(virt)"
    echo "# load-average-at-start: $(loadavg)"
    for t in "${tools[@]+"${tools[@]}"}"; do
        # first non-empty line of the tool's version output
        v="$(bash -c "$t" 2>&1 | grep -m1 -v '^[[:space:]]*$' || true)"
        echo "# tool: $t => ${v:-unavailable}"
    done
    if [ -n "$note" ]; then echo "# note: $note"; fi
    echo "# harness: $*"
    echo "#"
} > "$tmp_out"

TIMEFORMAT='%R %U %S'
{ time "$@" >> "$tmp_out" 2>&3; } 3>&2 2> "$tmp_time"
read -r wall user sys < <(tail -n 1 "$tmp_time")

{
    echo "#"
    echo "# cpu-time: wall ${wall} s, user ${user} s, sys ${sys} s"
    awk -v w="$wall" -v u="$user" -v s="$sys" \
        'BEGIN { if (w > 0) printf "# cpu-time: (user+sys)/wall = %.2f\n", (u + s) / w; else print "# cpu-time: (user+sys)/wall = n/a" }'
} >> "$tmp_out"

chmod 644 "$tmp_out"
mv "$tmp_out" "$out"
trap 'rm -f "$tmp_time"' EXIT
echo "capture.sh: wrote $out (wall ${wall} s, user ${user} s, sys ${sys} s)" >&2

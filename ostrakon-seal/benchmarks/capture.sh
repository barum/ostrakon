#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# capture.sh — run an OstrakonSeal bench harness and write its committed
# capture, ostrakon-seal/benchmarks/<lang>.txt (TSEAL-00089).
#
# Every capture starts with a provenance block ('#' lines: date, commit,
# host, CPU, load, toolchain) followed by the harness's stdout, verbatim. A
# capture is replaced only when the harness exits 0.
#
# Usage (from anywhere in the repo):
#   bash ostrakon-seal/benchmarks/capture.sh python c go rust   # all four
#   bash ostrakon-seal/benchmarks/capture.sh --stdout rust      # print, write nothing
#
# Environment:
#   PYTHON            interpreter for the Python harness (default python3);
#                     needs the reference's dependencies (cryptography >= 51)
#   CARGO_TARGET_DIR  honoured by the Rust build
#   OPENSSL_PREFIX    honoured by the C Makefile (OpenSSL >= 3.5)
#
# Each harness takes about one minute; captures from a shared or virtualized
# host are noisy, so read the CPU column next to the wall column.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
seal="$(cd "$here/.." && pwd)"
py="${PYTHON:-python3}"

to_stdout=0
langs=()
for a in "$@"; do
    case "$a" in
        --stdout) to_stdout=1 ;;
        python|c|go|rust) langs+=("$a") ;;
        -h|--help) sed -n '2,23p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "capture.sh: unknown argument '$a' (languages: python c go rust)" >&2; exit 2 ;;
    esac
done
if [ "${#langs[@]}" -eq 0 ]; then
    echo "usage: capture.sh [--stdout] python|c|go|rust ..." >&2
    exit 2
fi

cpu_model() {
    if [ -r /proc/cpuinfo ]; then
        sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -n 1
    elif command -v sysctl >/dev/null 2>&1; then
        sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unknown
    else
        echo unknown
    fi
}

logical_cpus() {
    if command -v nproc >/dev/null 2>&1; then nproc
    elif command -v sysctl >/dev/null 2>&1; then sysctl -n hw.ncpu
    else echo unknown
    fi
}

virt() {
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        systemd-detect-virt 2>/dev/null || true
    elif [ -r /sys/hypervisor/type ]; then
        cat /sys/hypervisor/type
    else
        echo "unknown (systemd-detect-virt not available)"
    fi
}

load() {
    if [ -r /proc/loadavg ]; then cut -d' ' -f1-3 /proc/loadavg
    elif command -v sysctl >/dev/null 2>&1; then sysctl -n vm.loadavg 2>/dev/null || echo unknown
    else echo unknown
    fi
}

governor() {
    local f=/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor
    if [ -r "$f" ]; then cat "$f"; else echo "n/a (no cpufreq interface)"; fi
}

commit() {
    local rev dirty=""
    rev="$(git -C "$seal" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
    # Only code can change a number: docs, the whitepaper, Markdown and the
    # captures themselves do not mark the tree dirty.
    if ! git -C "$seal" diff --quiet HEAD -- . ':!benchmarks' ':!docs' ':!latex' ':(glob,exclude)**/*.md' 2>/dev/null; then
        dirty=" (uncommitted code changes under ostrakon-seal/)"
    fi
    echo "$rev$dirty"
}

toolchain() {
    case "$1" in
        python)
            "$py" -c 'import sys, cryptography; print(f"Python {sys.version.split()[0]}, cryptography {cryptography.__version__}")' ;;
        c)
            local cc_name openssl_v
            cc_name="$(${CC:-cc} --version 2>/dev/null | head -n 1)"
            openssl_v="$(pkg-config --modversion openssl 2>/dev/null || echo 'see harness header')"
            echo "$cc_name; OpenSSL $openssl_v; CFLAGS from ostrakon-seal/c/Makefile (-O3)" ;;
        go)
            (cd "$seal/go" && go version) ;;
        rust)
            echo "$(rustc --version), $(cargo --version); release profile from the workspace Cargo.toml (opt-level 3, lto, codegen-units 1)" ;;
    esac
}

run_harness() {
    case "$1" in
        python)
            (cd "$seal/python" && "$py" -B bench.py) ;;
        c)
            make -s -C "$seal/c" bench_ostrakon_seal >&2
            "$seal/c/bench_ostrakon_seal" ;;
        go)
            local bin
            bin="$(mktemp -d)/ostrakonseal.test"
            (cd "$seal/go" && go test -c -o "$bin" .) >&2
            (cd "$seal/go" && OSTRAKON_SEAL_BENCH=1 "$bin" -test.run '^TestBenchHarness$' -test.count=1)
            rm -rf "$(dirname "$bin")" ;;
        rust)
            (cd "$seal/rust" && cargo build -q --release --bin ostrakon-seal-bench >&2 \
                && cargo run -q --release --bin ostrakon-seal-bench) ;;
    esac
}

capture() {
    local lang="$1"
    echo "# OstrakonSeal benchmark capture: $lang (ostrakon-seal/benchmarks/capture.sh)"
    echo "# date (UTC):    $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# commit:        $(commit)"
    echo "# host:          $(uname -srm)"
    echo "# cpu:           $(cpu_model); $(logical_cpus) logical CPUs"
    echo "# virtualization: $(virt)"
    echo "# cpu governor:  $(governor); no pinning or isolation applied"
    echo "# load average:  $(load) (at start)"
    echo "# toolchain:     $(toolchain "$lang")"
    echo "#"
    run_harness "$lang"
}

for lang in "${langs[@]}"; do
    if [ "$to_stdout" -eq 1 ]; then
        capture "$lang"
        continue
    fi
    tmp="$(mktemp)"
    if capture "$lang" >"$tmp"; then
        mv "$tmp" "$here/$lang.txt"
        echo "capture.sh: wrote ostrakon-seal/benchmarks/$lang.txt" >&2
    else
        rm -f "$tmp"
        echo "capture.sh: $lang harness failed; $lang.txt left unchanged" >&2
        exit 1
    fi
done

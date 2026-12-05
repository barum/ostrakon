#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# capture-all.sh — build every OstrakonID benchmark harness and (re)write its
# capture file in this directory through tools/bench/capture.sh (TID-00036).
#
# Usage (from anywhere):
#   bash ostrakon-id/benchmarks/capture-all.sh                 # every language
#   bash ostrakon-id/benchmarks/capture-all.sh c go python     # a subset
#
# Languages: python cpython c cpp go rust typescript java aggregate
# ("aggregate" is the cross-format Python comparison, bench_results.txt).
#
# Builds happen before each timed run and are not part of the capture. Run on a
# quiet machine: the capture records the load average and the process CPU time,
# and methodology.md says how to read them. Python is whatever `python3` is on
# PATH; Rust honours CARGO_TARGET_DIR.
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ID_DIR="$(cd "$BENCH_DIR/.." && pwd)"
ROOT="$(cd "$ID_DIR/.." && pwd)"
CAPTURE="$ROOT/tools/bench/capture.sh"

langs=("$@")
if [ ${#langs[@]} -eq 0 ]; then
    langs=(python cpython c cpp go rust typescript java aggregate)
fi

export PYTHONDONTWRITEBYTECODE=1

for lang in "${langs[@]}"; do
    echo "== $lang" >&2
    case "$lang" in
        python)
            (cd "$ID_DIR/python" && bash "$CAPTURE" --out "$BENCH_DIR/python.txt" \
                --tool 'python3 --version' -- python3 bench.py)
            ;;
        cpython)
            (cd "$ID_DIR/cpython" && python3 setup.py -q build_ext --inplace >&2 &&
                bash "$CAPTURE" --out "$BENCH_DIR/cpython.txt" \
                    --tool 'python3 --version' --tool 'cc --version' \
                    -- python3 bench_ostrakon_id_ext.py)
            ;;
        c)
            (cd "$ID_DIR/c" && make -s bench_ostrakon_id >&2 &&
                bash "$CAPTURE" --out "$BENCH_DIR/c.txt" --tool 'cc --version' \
                    --note "CFLAGS from ostrakon-id/c/Makefile (-O3 -std=c11 -DNDEBUG)" \
                    -- ./bench_ostrakon_id)
            ;;
        cpp)
            (cd "$ID_DIR/cpp" && make -s bench_ostrakon_id >&2 &&
                bash "$CAPTURE" --out "$BENCH_DIR/cpp.txt" --tool 'c++ --version' \
                    --note "CXXFLAGS from ostrakon-id/cpp/Makefile (-O3 -DNDEBUG)" \
                    -- ./bench_ostrakon_id)
            ;;
        go)
            tmp_bin="$(mktemp -d)"
            (cd "$ID_DIR/go" && go build -o "$tmp_bin/bench" ./cmd/bench &&
                bash "$CAPTURE" --out "$BENCH_DIR/go.txt" --tool 'go version' \
                    -- "$tmp_bin/bench")
            rm -rf "$tmp_bin"
            ;;
        rust)
            (cd "$ID_DIR/rust" && cargo build -q --release --bin bench >&2)
            target_dir="${CARGO_TARGET_DIR:-$ROOT/target}"
            (cd "$ID_DIR/rust" && bash "$CAPTURE" --out "$BENCH_DIR/rust.txt" \
                --tool 'rustc --version' \
                --note "workspace-root [profile.release]: opt-level 3, lto = true, codegen-units 1" \
                -- "$target_dir/release/bench")
            ;;
        typescript)
            (cd "$ID_DIR/typescript" && npx --no-install tsc >&2 &&
                bash "$CAPTURE" --out "$BENCH_DIR/typescript.txt" --tool 'node --version' \
                    -- node dist/bench.js)
            ;;
        java)
            (cd "$ID_DIR/java" && make -s build >&2 &&
                bash "$CAPTURE" --out "$BENCH_DIR/java.txt" --tool 'java -version' \
                    -- java -cp build com.ostrakon.id.Bench)
            ;;
        aggregate)
            (cd "$BENCH_DIR" && bash "$CAPTURE" --out "$BENCH_DIR/bench_results.txt" \
                --tool 'python3 --version' -- python3 bench.py)
            ;;
        *)
            echo "capture-all.sh: unknown language: $lang" >&2
            exit 2
            ;;
    esac
done

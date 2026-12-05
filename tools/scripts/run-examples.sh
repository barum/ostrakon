#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# run-examples.sh — execute every example under */examples/ so the snippets in
# the READMEs cannot rot.
#
# Covers, per project (ostrakon-id, ostrakon-hash, ostrakon-seal):
#   - examples/python/example.py          library basics (PYTHONPATH form)
#   - examples/go/example.go              library basics (go run via go.work)
#   - python interop emitter | go interop consumer   cross-language byte-identity
#
# Requirements: python3 (ostrakon-seal additionally needs its Python deps —
# `pip install -r ostrakon-seal/python/requirements.txt`) and a Go toolchain
# matching the go.work directive. Run from anywhere; paths resolve from the
# script location.
#
# Exit status: 0 = every example ran green; nonzero = first failure (set -e).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PY=python3
pass=0

run() {
  local desc="$1"
  shift
  echo "==> ${desc}"
  "$@"
  pass=$((pass + 1))
}

run_pipe() {
  # run_pipe <desc> <emitter...> '|' <consumer...> — explicit two-stage pipe so
  # failures in EITHER side fail the script (set -o pipefail).
  local desc="$1"
  shift
  echo "==> ${desc}"
  local emitter=() consumer=() seen_pipe=0
  for a in "$@"; do
    if [[ "$a" == "|" ]]; then
      seen_pipe=1
      continue
    fi
    if [[ $seen_pipe -eq 0 ]]; then emitter+=("$a"); else consumer+=("$a"); fi
  done
  "${emitter[@]}" | "${consumer[@]}"
  pass=$((pass + 1))
}

# --- ostrakon-id -------------------------------------------------------------
run "ostrakon-id python example" \
  env PYTHONPATH=ostrakon-id/python "$PY" ostrakon-id/examples/python/example.py
run "ostrakon-id go example" \
  go run ./ostrakon-id/examples/go
run_pipe "ostrakon-id interop (python encode -> go decode)" \
  env PYTHONPATH=ostrakon-id/python "$PY" ostrakon-id/examples/python/interop_encode.py \
  '|' go run ./ostrakon-id/examples/go/interop

# --- ostrakon-hash -----------------------------------------------------------
run "ostrakon-hash python example" \
  env PYTHONPATH=ostrakon-hash/python "$PY" ostrakon-hash/examples/python/example.py
run "ostrakon-hash go example" \
  go run ./ostrakon-hash/examples/go
run_pipe "ostrakon-hash interop (python hash_at -> go verify+recompute)" \
  env PYTHONPATH=ostrakon-hash/python "$PY" ostrakon-hash/examples/python/interop_encode.py \
  '|' go run ./ostrakon-hash/examples/go/interop

# --- ostrakon-seal -----------------------------------------------------------
run "ostrakon-seal python example" \
  env PYTHONPATH=ostrakon-id/python:ostrakon-seal/python "$PY" ostrakon-seal/examples/python/example.py
run "ostrakon-seal go example" \
  go run ./ostrakon-seal/examples/go
run_pipe "ostrakon-seal interop (python encrypt -> go decrypt)" \
  env PYTHONPATH=ostrakon-id/python:ostrakon-seal/python "$PY" ostrakon-seal/examples/python/interop_encrypt.py \
  '|' go run ./ostrakon-seal/examples/go/interop

echo "run-examples: ${pass}/9 examples green"

#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# v2_interop.sh — live OstrakonSeal v2 DRAFT interop, Python reference <-> Rust
# port (TSEAL-00069). Seals fresh envelopes on each side and opens them on the
# other. Needs Python with cryptography >= 51 (python3 on PATH) and cargo.
#
#   bash ostrakon-seal/rust/tests/v2_interop.sh            # check only
#   bash ostrakon-seal/rust/tests/v2_interop.sh --update   # also refresh tests/data/*.json
#
# The committed fixtures are what `cargo test` (tests/v2_interop.rs) and
# python/test_ostrakon_seal_v2.py::TestRustInterop consume without this script.

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
crate="$(dirname "$here")"
update=0
if [[ "${1:-}" == "--update" ]]; then
  update=1
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

python3 -B "$here/v2_interop.py" gen "$work/python.json"
(cd "$crate" && OSTRAKON_V2_INTEROP_PYTHON="$work/python.json" cargo test --release --test v2_interop)
(cd "$crate" && cargo run --release --example v2_interop -- "$work/rust.json")
python3 -B "$here/v2_interop.py" check "$work/rust.json"

if [[ "$update" -eq 1 ]]; then
  cp "$work/python.json" "$here/data/v2_interop_python.json"
  cp "$work/rust.json" "$here/data/v2_interop_rust.json"
  echo "updated $here/data/v2_interop_{python,rust}.json"
fi
echo "OK: Python -> Rust and Rust -> Python v2 interop"

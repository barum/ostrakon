#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# v2_go_interop.sh — live OstrakonSeal v2 DRAFT profile 0x02 (MLKEM1024-P384)
# interop, Go port <-> Rust port (TSEAL-00097). Go seals fresh envelopes and
# derives public keys from fresh seeds; Rust imports the seeds, compares the
# keys byte for byte and opens the envelopes; then the other way round.
# Needs go (1.27+) and cargo.
#
#   bash ostrakon-seal/rust/tests/v2_go_interop.sh            # check only
#   bash ostrakon-seal/rust/tests/v2_go_interop.sh --update   # also refresh tests/data/*_p384.json
#
# The committed fixtures are what `cargo test` (tests/v2_go_p384.rs) and
# `go test ./v2/` (TestRustP384Interop) consume without this script.

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
crate="$(dirname "$here")"
gomod="$(dirname "$crate")/go"
update=0
if [[ "${1:-}" == "--update" ]]; then
  update=1
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

(cd "$gomod" && OSTRAKON_V2_WRITE_GO_P384="$work/go.json" go test -count=1 -run '^TestWriteGoP384Fixture$' ./v2/)
(cd "$crate" && OSTRAKON_V2_INTEROP_GO="$work/go.json" cargo test --release --test v2_go_p384)
(cd "$crate" && cargo run --release --example v2_p384_interop -- "$work/rust.json")
(cd "$gomod" && OSTRAKON_V2_INTEROP_RUST="$work/rust.json" go test -count=1 -run '^TestRustP384Interop$' ./v2/)

if [[ "$update" -eq 1 ]]; then
  cp "$work/go.json" "$here/data/v2_interop_go_p384.json"
  cp "$work/rust.json" "$here/data/v2_interop_rust_p384.json"
  echo "updated $here/data/v2_interop_{go,rust}_p384.json"
fi
echo "OK: Go -> Rust and Rust -> Go v2 profile 0x02 interop"

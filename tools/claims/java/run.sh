#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# TESS-00091 claim validation, Java leg: build the OstrakonID, OstrakonHash and
# OstrakonSeal Java ports plus common/java Keccak and tools/claims/java/src
# with plain javac (JDK only, no third-party jars) into a scratch directory,
# then run every claim in tools/claims/claims.json whose languages list java.
#
#   bash tools/claims/java/run.sh --out tools/claims/results/java.json   # regenerate
#   bash tools/claims/java/run.sh --check                                # verdicts must match the committed file
#   bash tools/claims/java/run.sh --only C-ID-001,C-SEAL-002             # a subset, JSON on stdout
#
# Needs JDK 26+ (ML-KEM seed-form PKCS#8 import; UUID.ofEpochMillis).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
committed="$root/tools/claims/results/java.json"

args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --check) args+=(--check "$committed"); shift ;;
    --out) args+=(--out "$2"); shift 2 ;;
    --only) args+=(--only "$2"); shift 2 ;;
    *) echo "usage: $0 [--out FILE] [--check] [--only ID,...]" >&2; exit 2 ;;
  esac
done

JAVAC="${JAVAC:-javac}"
JAVA="${JAVA:-java}"
build="$(mktemp -d "${TMPDIR:-/tmp}/ostrakon-claims-java.XXXXXX")"
trap 'rm -rf "$build"' EXIT

mapfile -t sources < <(
  find "$root/common/java/com" \
       "$root/ostrakon-id/java/src/main/java" \
       "$root/ostrakon-hash/java/src/main/java" \
       "$root/ostrakon-seal/java/src/main/java" \
       "$here/src" -name '*.java' | sort
)
"$JAVAC" -d "$build" -implicit:none -Xlint:-options "${sources[@]}"

# A 2 GiB heap holds the 10^6-key sorts.
"$JAVA" -Xmx2g -cp "$build" com.ostrakon.claims.Claims --root "$root" "${args[@]}"

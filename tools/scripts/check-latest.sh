#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# check-latest.sh — current vs latest release for every manifest pin, lockfile,
# toolchain and CI action (TESS-00065 / remediation T10.4a).
#
#   bash tools/scripts/check-latest.sh               # network report, exit 0
#   bash tools/scripts/check-latest.sh --strict      # exit 1 if anything lags
#   bash tools/scripts/check-latest.sh --check-pins  # offline: actions SHA-pinned
#   bash tools/scripts/check-latest.sh --json out.json
#
# The report runs in the non-blocking `latest` job of conformance.yml; the
# offline --check-pins validator runs in the blocking gate. Accepted gaps are
# listed in tools/check/latest-exemptions.txt. Implementation: check_latest.py.
set -euo pipefail
exec python3 -B "$(dirname "${BASH_SOURCE[0]}")/check_latest.py" "$@"

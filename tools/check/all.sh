#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# tools/check/all.sh — the one merge verdict for the monorepo (TESS-00040 / T1.3).
#
# Runs every check the `verdict` status check stands for, in nine stages:
#
#   lint        actionlint (which runs ShellCheck over every workflow `run:` block),
#               then ShellCheck at -S warning over every tracked *.sh file
#   validators  tools/scripts/check-doc-vectors.sh, check-lockfile-registry.sh,
#               check-md-links.sh, check-vector-freeze.sh <base>,
#               check-expected-growth.sh <base>, the OstrakonSeal vector
#               generator's --check (shipped seal vectors reproduce byte for byte),
#               tools/registry/test_variant_registry.py, check-pq-invariant.sh,
#               tools/upstream-vectors/extract.py --verify (pinned upstream subsets),
#               the canary manifest check, the non-CSPRNG API ban (tools/invariants/)
#               the action SHA-pin and Python lock agreement check (check_latest.py --check-pins),
#               the one version story and LICENSE/NOTICE copies (tools/release/versions.py --check),
#               the SPDX licence header on every tracked source file (check_spdx_headers.py),
#               whitepaper \ref labels and \cite keys against references.bib (check-latex-refs.py),
#               the OstrakonID storage rule (check_id_ordering.py: binary and byte-collated
#               Crockford keys sort in generation order, Base64URL text does not; TID-00037)
#   unit       every port's unit suite (python c cpp go rust typescript java cpython)
#               (rust also runs `cargo clippy -D warnings` over the whole Cargo workspace, TESS-00088)
#   harness     the full cross-language conformance harness (tools/conformance/run.sh),
#               then the differential fuzzer (tools/scripts/differential-fuzz.sh, TESS-00079:
#               200 OstrakonID/OstrakonHash inputs for the selected ports, 150 OstrakonSeal
#               decrypt mutations for the selected Tier 1 ports, seed = HEAD commit,
#               capped at 900 s)
#   canaries    canary mutants for the Tier 1 ports (python go rust c): each anchored
#               mutant must be killed by a listed test or vector (TESS-00052 / T7.6)
#   advisories  known-vulnerability scan of every committed lockfile: pip-audit, cargo audit,
#               govulncheck, npm audit (tools/scripts/check-advisories.sh, TESS-00065 / T10.4);
#               needs the scanners on PATH and network access to the advisory databases
#   matrix      OstrakonSeal v2 draft cross-port matrix (TSEAL-00073 / V2.6): Python,
#               Go, Rust and C each seal and all four open (seal_v2_matrix.py; profile
#               0x02 among Python, Go and Rust, each case sealed twice for freshness,
#               TSEAL-00103), plus
#               the Go <-> Python interop test with OSTRAKON_SEAL_V2_INTEROP=require and
#               the live Go <-> Rust profile 0x02 interop (TSEAL-00097), and the
#               self-test of the v2 draft generator's --write --append (planted drifted
#               records must be refused, nothing written; TSEAL-00111)
#   slow        the statistical OstrakonMark Python tests (marked `slow` in
#               ostrakon-mark/python/conftest.py) that `unit` deselects (TMARK-00015)
#   packaging   build every release artefact (tools/release/build-artifacts.sh: verified crates,
#               npm tarballs, jars with their tests run, sdists and wheels, the vector kit), lint
#               them and smoke-test them in clean environments (tools/release/lint_artifacts.py),
#               TESS-00069 / T10.2; needs cargo, npm, mvn, a JDK and the CI Python lock; cargo
#               package refuses uncommitted changes unless ALLOW_DIRTY=1. Also the documented Go
#               consumption path from a clean directory (tools/release/check_go_consumption.py:
#               `go get` of each module from a throwaway file:// proxy, tidy, build, run, vet;
#               TID-00037 / T8.11); needs go
#
# Usage:
#   bash tools/check/all.sh                        # every stage, every language
#   bash tools/check/all.sh unit harness           # a subset of stages
#   bash tools/check/all.sh --langs go canaries    # one Tier 1 port's canaries
#   bash tools/check/all.sh --langs "go rust" unit # a subset of languages (unit + harness)
#   bash tools/check/all.sh --base origin/main     # ref the freeze/growth checks compare against
#   bash tools/check/all.sh --langs c --skip unit:c:ostrakon-seal unit   # leave named checks out
#   bash tools/check/all.sh --list                 # print every check id and exit
#
# Environment (each overridden by the matching flag):
#   CHECK_LANGS   languages for the unit, harness and canaries stages (default: all eight)
#   CHECK_BASE    base ref for the freeze/growth validators (default: merge-base of
#                 origin/main and HEAD; HEAD when origin/main does not exist)
#   CHECK_SKIP    check ids to leave out, space-separated (default: none); the
#                 platform legs use it to run only the Tier 1 checks (TESS-00078)
#
# Exit status: 0 when every check passed (or failed while listed in known_red.txt
# with an unexpired entry); 1 when any check failed, a known_red entry expired, a
# known_red entry is now green (remove it), or known_red.txt is malformed; 2 on a
# usage error.
#
# Every check runs in a fresh `bash -euo pipefail -c` from the repository root, so
# a failing command inside a check can never be masked by a later one. Logs live in
# a private mktemp -d directory; the log of every failed check is printed.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
KNOWN_RED="$HERE/known_red.txt"

ALL_STAGES="lint validators unit harness canaries advisories matrix slow packaging"
ALL_LANGS="python c cpp go rust typescript java cpython"

usage() { sed -n '4,69p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

STAGES=""
LANGS="${CHECK_LANGS:-$ALL_LANGS}"
BASE="${CHECK_BASE:-}"
SKIP="${CHECK_SKIP:-}"
LIST_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --langs)  [ $# -ge 2 ] || { usage >&2; exit 2; }; LANGS="$2"; shift 2 ;;
    --base)   [ $# -ge 2 ] || { usage >&2; exit 2; }; BASE="$2"; shift 2 ;;
    --skip)   [ $# -ge 2 ] || { usage >&2; exit 2; }; SKIP="$SKIP $2"; shift 2 ;;
    --list)   LIST_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    lint|validators|unit|harness|canaries|advisories|matrix|slow|packaging) STAGES="$STAGES $1"; shift ;;
    *) echo "all.sh: unknown argument '$1'" >&2; usage >&2; exit 2 ;;
  esac
done
[ -n "$STAGES" ] || STAGES="$ALL_STAGES"
for l in $LANGS; do
  case " $ALL_LANGS " in
    *" $l "*) ;;
    *) echo "all.sh: unknown language '$l' (expected some of: $ALL_LANGS)" >&2; exit 2 ;;
  esac
done

cd "$ROOT"
export PYTHONDONTWRITEBYTECODE=1

# OpenSSL 3.5+ for the C-family seal builds. The Makefiles honour OPENSSL_PREFIX
# (else pkg-config); the CPython seal extension's setup.py reads OPENSSL_INCLUDE /
# OPENSSL_LIB, and the C binaries carry no rpath. Fill whatever the caller left
# unset from OPENSSL_PREFIX or pkg-config so a local run builds what CI builds.
if [ -n "${OPENSSL_PREFIX:-}" ]; then
  : "${OPENSSL_INCLUDE:=$OPENSSL_PREFIX/include}"
  : "${OPENSSL_LIB:=$OPENSSL_PREFIX/lib}"
elif command -v pkg-config >/dev/null 2>&1 && pkg-config --exists openssl; then
  : "${OPENSSL_INCLUDE:=$(pkg-config --variable=includedir openssl)}"
  : "${OPENSSL_LIB:=$(pkg-config --variable=libdir openssl)}"
fi
if [ -n "${OPENSSL_LIB:-}" ]; then
  export OPENSSL_INCLUDE OPENSSL_LIB
  case ":${LD_LIBRARY_PATH:-}:" in
    *":$OPENSSL_LIB:"*) ;;
    *) export LD_LIBRARY_PATH="$OPENSSL_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" ;;
  esac
fi

# --- Check table -------------------------------------------------------------
# One line per check: <stage> <lang|-> <check-id> <command>. The command runs
# under `bash -euo pipefail -c` from the repository root. $BASE and the npm
# install policy are substituted at run time.
NPM_INSTALL='if [ -n "${CI:-}" ] || [ ! -d node_modules ]; then npm ci --no-audit --no-fund --silent; fi'
check_table() {
  cat <<'EOF'
lint - lint:actionlint command -v shellcheck >/dev/null || { echo "shellcheck not on PATH (actionlint needs it for run: blocks)"; exit 1; }; command -v actionlint >/dev/null || { echo "actionlint not on PATH: go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.12"; exit 1; }; actionlint
lint - lint:shellcheck git ls-files -z '*.sh' | xargs -0 shellcheck -S warning
validators - validator:doc-vectors bash tools/scripts/check-doc-vectors.sh
validators - validator:lockfile-registry bash tools/scripts/check-lockfile-registry.sh
validators - validator:md-links bash tools/scripts/check-md-links.sh
validators - validator:vector-freeze bash tools/scripts/check-vector-freeze.sh "$BASE"
validators - validator:expected-growth bash tools/scripts/check-expected-growth.sh "$BASE"
validators - validator:seal-generator python3 ostrakon-seal/conformance/scripts/generate.py --check
validators - validator:seal-v2-draft-vectors python3 -B ostrakon-seal/conformance/scripts/generate_v2_draft.py --check
validators - validator:variant-registry python3 -B tools/registry/test_variant_registry.py
validators - validator:pq-invariant bash tools/scripts/check-pq-invariant.sh
validators - validator:upstream-vectors python3 -I -B tools/upstream-vectors/extract.py --verify
validators - validator:canary-manifest python3 -B tools/invariants/run_canaries.py --check
validators - validator:conformance-judge python3 -B tools/conformance/test_judge.py
validators - validator:csprng-apis python3 -B tools/invariants/check_csprng_apis.py --self-test && python3 -B tools/invariants/check_csprng_apis.py
validators - validator:pins python3 -B tools/scripts/check_latest.py --check-pins
validators - validator:release-metadata python3 -B tools/release/versions.py --check
validators - validator:spdx-headers python3 -B tools/scripts/check_spdx_headers.py --self-test && python3 -B tools/scripts/check_spdx_headers.py
validators - validator:latex-refs python3 -B tools/scripts/check-latex-refs.py
validators - validator:claims python3 -B tools/claims/summarize.py --check
validators - validator:id-ordering python3 -B tools/scripts/check_id_ordering.py
unit python unit:python:ostrakon-id cd ostrakon-id/python && python3 -m pytest -q -p no:cacheprovider test_ostrakon_id.py test_properties.py
unit python unit:python:ostrakon-hash cd ostrakon-hash/python && python3 -m pytest -q -p no:cacheprovider test_ostrakon_hash.py test_properties.py
unit python unit:python:ostrakon-seal cd ostrakon-seal/python && python3 -m pytest -q -p no:cacheprovider test_ostrakon_seal.py test_properties.py test_ostrakon_seal_v2.py test_ostrakon_seal_v2_epoch.py test_ostrakon_seal_v2_decapsulator.py test_ostrakon_seal_v2_random_access.py test_ostrakon_seal_v2_canary_killers.py test_ostrakon_seal_v2_coverage.py test_ostrakon_seal_migrate.py
unit python unit:python:ostrakon-seal-kms-examples cd ostrakon-seal/examples/kms && python3 -m pytest -q -p no:cacheprovider test_kms_examples.py
unit python unit:python:ostrakon-mark cd ostrakon-mark/python && python3 -m pytest -q -p no:cacheprovider -m "not slow" test_ostrakon_mark.py test_v0_flaws.py
unit c unit:c:common make -s -C common/c test
unit c unit:c:ostrakon-id make -s -C ostrakon-id/c test
unit c unit:c:ostrakon-hash make -s -C ostrakon-hash/c test
unit c unit:c:ostrakon-seal make -s -C ostrakon-seal/c test
unit cpp unit:cpp:ostrakon-id make -s -C ostrakon-id/cpp test
unit cpp unit:cpp:ostrakon-hash make -s -C ostrakon-hash/cpp test
unit cpp unit:cpp:ostrakon-seal make -s -C ostrakon-seal/cpp test
unit go unit:go:ostrakon-id cd ostrakon-id/go && go test -race -count=1 ./...
unit go unit:go:ostrakon-hash cd ostrakon-hash/go && go test -race -count=1 ./...
unit go unit:go:ostrakon-seal cd ostrakon-seal/go && go test -count=1 -timeout 600s ./...
unit go unit:go:ostrakon-mark cd ostrakon-mark/go && go vet ./... && go test -race -count=1 ./...
unit go unit:go:release-pqsign cd tools/release/pqsign && go vet ./... && go test -count=1 ./...
unit rust unit:rust:workspace cargo test --workspace --release --locked --quiet
unit rust unit:rust:clippy cargo clippy --workspace --all-targets --all-features --locked --quiet -- -D warnings
unit typescript unit:typescript:ostrakon-id cd ostrakon-id/typescript && @NPM_INSTALL@ && npm test --silent
unit typescript unit:typescript:ostrakon-hash cd ostrakon-hash/typescript && @NPM_INSTALL@ && npm test --silent
unit typescript unit:typescript:ostrakon-seal cd ostrakon-seal/typescript && @NPM_INSTALL@ && npm test --silent
unit typescript unit:typescript:ostrakon-mark cd ostrakon-mark/typescript && @NPM_INSTALL@ && npm test --silent
unit java unit:java:common make -s -C common/java test
unit java unit:java:ostrakon-id make -s -C ostrakon-id/java test
unit java unit:java:ostrakon-hash make -s -C ostrakon-hash/java test
unit java unit:java:ostrakon-seal make -s -C ostrakon-seal/java test
unit cpython unit:cpython:ostrakon-id cd ostrakon-id/cpython && rm -f ostrakon_id_ext*.so && python3 setup.py -q build_ext --inplace && python3 test_ostrakon_id_ext.py
unit cpython unit:cpython:ostrakon-seal cd ostrakon-seal/cpython && rm -f ostrakon_seal_ext*.so && python3 setup.py -q build_ext --inplace && python3 test_ostrakon_seal_ext.py
harness - harness:conformance bash tools/conformance/run.sh $CHECK_HARNESS_LANGS
harness - harness:differential-fuzz if command -v timeout >/dev/null 2>&1; then cap="timeout 900"; else cap="perl -e alarm(shift);exec(@ARGV) 900"; fi; seal=""; for l in python go rust; do case " $CHECK_HARNESS_LANGS " in *" $l "*) seal="$seal $l" ;; esac; done; OSTRAKON_DIFF_SEED="$(git rev-parse HEAD)" OSTRAKON_DIFF_LANGS="$CHECK_HARNESS_LANGS" OSTRAKON_DIFF_SEAL_LANGS="$seal" N=200 OSTRAKON_DIFF_SEAL_N=150 $cap bash tools/scripts/differential-fuzz.sh
canaries python canaries:python python3 -B tools/invariants/run_canaries.py --port python
canaries go canaries:go python3 -B tools/invariants/run_canaries.py --port go
canaries rust canaries:rust python3 -B tools/invariants/run_canaries.py --port rust
canaries c canaries:c python3 -B tools/invariants/run_canaries.py --port c
advisories - advisories:python bash tools/scripts/check-advisories.sh python
advisories - advisories:rust bash tools/scripts/check-advisories.sh rust
advisories - advisories:go bash tools/scripts/check-advisories.sh go
advisories - advisories:npm bash tools/scripts/check-advisories.sh npm
matrix - matrix:seal-v2 python3 -B tools/conformance/seal_v2_matrix.py
matrix - matrix:seal-v2-go-interop cd ostrakon-seal/go/v2 && OSTRAKON_PYTHON="$(command -v python3)" OSTRAKON_SEAL_V2_INTEROP=require go test -count=1 -run '^TestInteropPython$' .
matrix - matrix:seal-v2-go-rust-p384 bash ostrakon-seal/rust/tests/v2_go_interop.sh
matrix - matrix:seal-v2-draft-append python3 -B ostrakon-seal/conformance/scripts/test_generate_v2_draft.py
packaging - packaging:artifacts d="$(mktemp -d "${TMPDIR:-/tmp}/ostrakon_pkg.XXXXXX")"; trap 'rm -rf "$d"' EXIT; bash tools/release/build-artifacts.sh "$d/out" && python3 -B tools/release/lint_artifacts.py "$d/out"
packaging - packaging:go-consumption python3 -B tools/release/check_go_consumption.py
slow python slow:python:ostrakon-mark cd ostrakon-mark/python && python3 -m pytest -q -p no:cacheprovider -m slow test_ostrakon_mark.py test_v0_flaws.py
EOF
}

if [ "$LIST_ONLY" = "1" ]; then
  check_table | awk '{ print $3 }'
  exit 0
fi

# Every --skip id must name a check, so a typo cannot silently run it.
for s in $SKIP; do
  case " $(check_table | awk '{ print $3 }' | tr '\n' ' ') " in
    *" $s "*) ;;
    *) echo "all.sh: --skip '$s' is not a check id (see all.sh --list)" >&2; exit 2 ;;
  esac
done

# Merge base for the freeze and growth validators.
if [ -z "$BASE" ]; then
  if git rev-parse --verify -q origin/main >/dev/null; then
    BASE="$(git merge-base origin/main HEAD)"
  else
    BASE="HEAD"
    echo "all.sh: origin/main not found; freeze/growth checks compare against HEAD only" >&2
  fi
fi
git rev-parse --verify -q "$BASE^{commit}" >/dev/null || {
  echo "all.sh: base ref '$BASE' does not resolve to a commit" >&2; exit 2; }
export BASE
export CHECK_HARNESS_LANGS="$LANGS"

# --- known_red.txt -------------------------------------------------------------
# Format (one entry per line, '#' comments): <check-id> <TICKET> <YYYY-MM-DD expiry> <reason...>
TODAY="$(date -u +%Y-%m-%d)"
KR_ERRORS=0
KR_IDS=" "
VALID_IDS=" $(check_table | awk '{ print $3 }' | tr '\n' ' ')"
if [ -f "$KNOWN_RED" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    read -r id ticket expiry _reason <<<"$line"
    if [ -z "${_reason:-}" ] || ! [[ "$ticket" =~ ^(TID|THASH|TSEAL|TESS|TMARK)-[0-9]{5}$ ]] ||
       ! [[ "$expiry" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
      echo "known_red.txt: malformed entry (need: <check-id> <TICKET> <YYYY-MM-DD> <reason>): $line"
      KR_ERRORS=$((KR_ERRORS + 1)); continue
    fi
    case "$VALID_IDS" in
      *" $id "*) ;;
      *) echo "known_red.txt: '$id' is not a check id (see all.sh --list)"; KR_ERRORS=$((KR_ERRORS + 1)); continue ;;
    esac
    KR_IDS="$KR_IDS$id|$ticket|$expiry "
  done <"$KNOWN_RED"
fi
known_red_entry() {  # prints "ticket expiry" for a check id, or nothing
  local e
  for e in $KR_IDS; do
    case "$e" in "$1|"*) echo "$e" | awk -F'|' '{ print $2, $3 }'; return ;; esac
  done
}

# --- Run -------------------------------------------------------------------------
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ostrakon_check.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
SUMMARY="$WORK/summary"
: >"$SUMMARY"
FAILED=0
n=0

while IFS= read -r row; do
  read -r stage lang id cmd <<<"$row"
  case " $STAGES " in *" $stage "*) ;; *) continue ;; esac
  if [ "$lang" != "-" ]; then
    case " $LANGS " in *" $lang "*) ;; *) continue ;; esac
  fi
  case " $SKIP " in *" $id "*) printf '%-40s skipped (--skip)\n' "$id"; continue ;; esac
  cmd="${cmd//@NPM_INSTALL@/$NPM_INSTALL}"
  n=$((n + 1))
  log="$WORK/$n.log"
  printf '%-40s ' "$id"
  start=$(date +%s)
  if bash -euo pipefail -c "$cmd" >"$log" 2>&1; then rc=0; else rc=$?; fi
  secs=$(( $(date +%s) - start ))
  kr="$(known_red_entry "$id")"
  if [ "$rc" -eq 0 ]; then
    if [ -n "$kr" ]; then
      status="STALE-KNOWN-RED"; FAILED=1
      echo "$status (${secs}s) — passes but is listed in known_red.txt ($kr); remove the entry"
    else
      status="ok"; echo "ok (${secs}s)"
    fi
  else
    if [ -n "$kr" ] && [[ "${kr#* }" > "$TODAY" || "${kr#* }" == "$TODAY" ]]; then
      status="known-red"
      echo "known-red (${secs}s, rc=$rc; ${kr% *} until ${kr#* })"
    else
      status="FAIL"; FAILED=1
      if [ -n "$kr" ]; then
        echo "FAIL (${secs}s, rc=$rc; known_red entry ${kr% *} EXPIRED ${kr#* })"
      else
        echo "FAIL (${secs}s, rc=$rc)"
      fi
      echo "----- $id: command: $cmd"
      tail -n 80 "$log" | sed 's/^/  | /'
      echo "----- end $id"
    fi
  fi
  printf '%s\t%s\t%s\n' "$id" "$status" "$secs" >>"$SUMMARY"
done < <(check_table)

if [ "$n" -eq 0 ]; then
  echo "all.sh: no checks selected (stages:$STAGES; languages: $LANGS)" >&2
  exit 2
fi

echo
echo "=== verdict summary (base: $BASE) ==="
awk -F'\t' '{ printf "%-40s %-16s %5ss\n", $1, $2, $3 }' "$SUMMARY"
if [ "$KR_ERRORS" -gt 0 ]; then
  echo "known_red.txt has $KR_ERRORS invalid entr(y/ies) (see above)"
  FAILED=1
fi
if [ "$FAILED" -eq 0 ]; then
  echo "VERDICT: GREEN"
  exit 0
fi
echo "VERDICT: RED"
exit 1

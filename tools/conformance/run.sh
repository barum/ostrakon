#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Cross-language Ostrakon conformance harness.
#
# Builds every per-language runner and runs every vectors/*.json against
# each. Vectors come from ostrakon-id/conformance/vectors/,
# ostrakon-hash/conformance/vectors/, ostrakon-seal/conformance/vectors/ and
# ostrakon-mark/conformance/vectors/ (OstrakonMark, pre-1.0, TMARK-00015: fed
# only to the languages listed in mark_runner_cmd()), plus the OstrakonSeal v2
# DRAFT vectors in
# ostrakon-seal/conformance/vectors-v2-draft/ for the languages listed in
# v2_draft_supported() (TSEAL-00070). The draft files are unfrozen and their
# pins live in the "_draft" section of expected.json.
#
# Usage:
#   bash tools/conformance/run.sh                            # all langs, all projects
#   bash tools/conformance/run.sh python go                  # subset of languages
#   OSTRAKON_CONFORMANCE_SKIP="java cpython" run.sh           # skip languages
#   OSTRAKON_CONFORMANCE_SKIP="cpp typescript java cpython" run.sh   # OstrakonSeal v1 alpha set
#
# Portable bash 3.2 compatible — no associative arrays.
#
# Each OstrakonID/OstrakonHash runner emits one report line per JSON record
# that judge.py turns into PASS/FAIL/SKIP (TESS-00061, TESS-00068; the C, C++
# and Java runners read pre-parsed lines from `judge.py feed` instead of the
# JSON file); each seal runner emits exactly one PASS/FAIL/SKIP line per
# record ('doc' pseudo-records and unexecutable records emit SKIP). The harness checks every
# runner invocation's exit code AND reconciles PASS+FAIL+SKIP against the
# file's record count, so a crashed, missing, or silently-undercounting
# runner turns the run red instead of contributing 0/0 (TESS-00007 / TP-020).
#
# On top of that, tools/conformance/expected.json pins the exact PASS and SKIP
# count per language and vector file plus the allow-list of record names that
# may SKIP, and a runner that SKIPs a record because it does not know its op
# fails the run (TESS-00035). The harness output is the source of truth for
# totals; documentation does not restate them.
#
#   OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 run.sh   # re-pin after adding vectors
#
# All scratch state (build logs, results, Go/C/C++/Rust runner binaries) lives
# in a private mktemp -d directory per run, so concurrent runs do not collide.
#
# set -u: undefined variables are bugs. `set -e` is DELIBERATELY omitted
# (TP-024): runners exit nonzero whenever a vector record fails, and the
# harness must keep aggregating per-language results rather than abort at the
# first red file — every exit status below is checked explicitly instead.
set -u -o pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"             # tools/conformance/
TOOLS="$(cd "$HERE/.." && pwd)"                   # tools/
ROOT="$(cd "$TOOLS/.." && pwd)"                   # repo root
OSTRAKON_SEAL_V2_DRAFT_DIR="$ROOT/ostrakon-seal/conformance/vectors-v2-draft"
OSTRAKON_MARK_VEC_DIR="$ROOT/ostrakon-mark/conformance/vectors"
VECTOR_DIRS="$ROOT/ostrakon-id/conformance/vectors $ROOT/ostrakon-hash/conformance/vectors $ROOT/ostrakon-seal/conformance/vectors $OSTRAKON_SEAL_V2_DRAFT_DIR $OSTRAKON_MARK_VEC_DIR"

ALL_LANGS="python c cpp go rust typescript java cpython"

# Every run works in its own private scratch directory (TESS-00035 / T1.1):
# build logs, per-language results, the record-count table and the Go/C/C++/
# Rust runner binaries all live under $WORK, so two concurrent runs (or another
# user's run) cannot overwrite each other's summary or block each other's build
# on a fixed /tmp path. Removed on exit.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ostrakon_conformance.XXXXXX")" || {
    echo "FATAL: cannot create a private work directory" >&2
    exit 2
}
trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/bin"
mkdir -p "$BIN"
RESULTS="$WORK/results.tsv"
: >"$RESULTS"
EXPECTED_JSON="$HERE/expected.json"

runner_cmd() {
    case "$1" in
        python)     echo "python3 $HERE/python/python_runner.py" ;;
        c)          echo "$BIN/c_conformance_runner" ;;
        cpp)        echo "$BIN/cpp_conformance_runner" ;;
        go)         echo "$BIN/go_conformance_runner" ;;
        rust)       echo "$BIN/rust_conformance_runner" ;;
        typescript) echo "node $HERE/typescript/dist/conformance_runner.js" ;;
        java)       echo "java -cp $HERE/java/build com.ostrakon.conformance.ConformanceRunner" ;;
        cpython)    echo "python3 $HERE/cpython/conformance_runner.py" ;;
        *)          return 1 ;;
    esac
}

# Per-language OstrakonSeal-only runner. The ostrakon-id/ostrakon-hash vectors are
# the historical scope of `runner_cmd`; the ostrakon-seal vector dir is consumed
# by these dedicated binaries (TSEAL-00015). Languages that do not have a
# ostrakon-seal runner yet (cpp, typescript, java, cpython) skip the seal vector
# dir entirely via the empty-case (there is no Python-runner fallback).
ostrakon_seal_runner_cmd() {
    case "$1" in
        python)     echo "python3 $HERE/python/python_runner.py" ;;
        c)          echo "$BIN/c_ostrakon_seal_runner" ;;
        go)         echo "$BIN/go_ostrakon_seal_runner" ;;
        rust)       echo "$BIN/rust_ostrakon_seal_runner" ;;
        *)          return 1 ;;  # cpp/typescript/java/cpython: skip seal vectors for now
    esac
}

# Per-language OstrakonMark runner (TMARK-00015, remediation T4.8). OstrakonMark
# ports exist in Python (reference), Rust and Go (Tier 1; Go since TMARK-00017,
# T4.10) and TypeScript (conformance-only). Every other language skips the mark
# vector directory. Mark runners only REPORT (judge protocol, TESS-00061) and
# their output always goes through `judge.py mark-records` (rules and value
# formats: mark_judge.py).
mark_runner_cmd() {
    case "$1" in
        python)     echo "python3 $HERE/python/mark_runner.py" ;;
        go)         echo "$BIN/go_ostrakon_mark_runner" ;;
        rust)       echo "$BIN/rust_ostrakon_mark_runner" ;;
        typescript) echo "node $HERE/typescript/dist/mark_runner.js" ;;
        *)          return 1 ;;
    esac
}

# Cargo's target directory honours CARGO_TARGET_DIR, CARGO_BUILD_TARGET_DIR and
# .cargo/config; ask cargo rather than assume $ROOT/target, so the harness never
# runs a stale binary from a directory this build did not write.
cargo_target_dir() {
    ( cd "$ROOT" && cargo metadata --format-version 1 --no-deps ) |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])'
}

# Every step is chained with && inside one subshell, so the first failing step
# fails the language (TESS-00035: a failed first `go build` used to be masked by
# the second one succeeding). Artefacts a failed build could leave behind (Rust
# release binaries, the CPython extension .so) are deleted before building, and
# freshly built native runners are copied into this run's private $BIN.
build_lang() {
    case "$1" in
        python)     return 0 ;;
        c)          ( cd "$HERE/c" && make -s &&
                      cp conformance_runner "$BIN/c_conformance_runner" &&
                      cp ostrakon_seal_runner "$BIN/c_ostrakon_seal_runner" ) ;;
        cpp)        ( cd "$HERE/cpp" && make -s &&
                      cp conformance_runner "$BIN/cpp_conformance_runner" ) ;;
        go)         ( cd "$HERE/go" && go build -tags ostrakon_testhooks -o "$BIN/go_conformance_runner" . &&
                      cd "$HERE/go/ostrakon_seal_runner" &&
                      go build -o "$BIN/go_ostrakon_seal_runner" . &&
                      cd "$HERE/go/ostrakon_mark_runner" &&
                      go build -o "$BIN/go_ostrakon_mark_runner" . ) ;;
        rust)       ( tdir="$(cargo_target_dir)" && [ -n "$tdir" ] &&
                      rm -f "$tdir/release/conformance_runner" "$tdir/release/ostrakon_seal_runner" \
                            "$tdir/release/ostrakon_mark_runner" &&
                      cd "$HERE/rust" &&
                      cargo build --release --bin conformance_runner --bin ostrakon_seal_runner \
                            --bin ostrakon_mark_runner --quiet &&
                      cp "$tdir/release/conformance_runner" "$BIN/rust_conformance_runner" &&
                      cp "$tdir/release/ostrakon_seal_runner" "$BIN/rust_ostrakon_seal_runner" &&
                      cp "$tdir/release/ostrakon_mark_runner" "$BIN/rust_ostrakon_mark_runner" ) ;;
        typescript) (
                        cd "$ROOT/ostrakon-id/typescript" && { [ -d node_modules ] || npm install --silent; } && npx tsc &&
                        cd "$ROOT/ostrakon-hash/typescript" && { [ -d node_modules ] || npm install --silent; } && npx tsc &&
                        cd "$ROOT/ostrakon-mark/typescript" && { [ -d node_modules ] || npm install --silent; } && npx tsc &&
                        cd "$HERE/typescript" && { [ -d node_modules ] || npm install --silent; } && npx tsc
                    ) ;;
        java)       ( cd "$HERE/java" && make -s build ) ;;
        cpython)    ( cd "$ROOT/ostrakon-id/cpython" &&
                      rm -f ostrakon_id_ext*.so ostrakon_id_ext*.pyd &&
                      python3 setup.py build_ext --inplace &&
                      ls ostrakon_id_ext*.so >/dev/null 2>&1 ) ;;
        *)          return 1 ;;
    esac
}

if [ $# -gt 0 ]; then
    LANGS="$*"
else
    LANGS="$ALL_LANGS"
fi

SKIP="${OSTRAKON_CONFORMANCE_SKIP:-}"

# Warn loudly on unknown skip tokens (TP-024): a typo'd token would otherwise
# no-op silently while you believe the language was skipped.
for s in $SKIP; do
    known=0
    for l in $ALL_LANGS; do
        [ "$s" = "$l" ] && known=1
    done
    if [ "$known" = "0" ]; then
        echo "WARNING: OSTRAKON_CONFORMANCE_SKIP token '$s' is not a known language (expected one of: $ALL_LANGS)" >&2
    fi
done

FILTERED=""
for l in $LANGS; do
    skip=0
    for s in $SKIP; do
        [ "$l" = "$s" ] && skip=1
    done
    [ "$skip" = "0" ] && FILTERED="$FILTERED $l"
done
LANGS=$(echo "$FILTERED" | sed 's/^ *//')

if [ -z "$LANGS" ]; then
    echo "no languages selected" >&2
    exit 2
fi

echo "=== ostrakon conformance harness ==="
echo "vectors: $VECTOR_DIRS"
echo "languages: $LANGS"
echo

for lang in $LANGS; do
    printf "build %s ... " "$lang"
    if build_lang "$lang" >"$WORK/build_${lang}.log" 2>&1; then
        echo "ok"
    else
        echo "FAILED (build log follows on stderr)"
        cat "$WORK/build_${lang}.log" >&2
        exit 2
    fi
done
echo

overall_fail=0
OSTRAKON_SEAL_VEC_DIR="$ROOT/ostrakon-seal/conformance/vectors"

# --- Record-count enforcement (TP-020) -------------------------------------
# Precompute the record count of every vector file once. Runners must emit
# exactly one PASS/FAIL/SKIP line per record; any shortfall or excess means a
# crash mid-file, a silently-dropped record, or double counting — all hard
# failures. python3 is a hard prerequisite of the harness (the python runner
# needs it anyway).
COUNTS_FILE="$WORK/vector_counts"
if ! python3 - $VECTOR_DIRS >"$COUNTS_FILE" <<'PYEOF'
import glob
import json
import os
import sys

for d in sys.argv[1:]:
    for p in sorted(glob.glob(os.path.join(d, "*.json"))):
        with open(p) as f:
            print(p, len(json.load(f)))
PYEOF
then
    echo "FATAL: cannot count vector records (python3 + valid JSON required)" >&2
    exit 2
fi

expected_count() {
    awk -v f="$1" '$1 == f { print $2 }' "$COUNTS_FILE"
}

# Languages whose ostrakon-seal CONFORMANCE RUNNER consumes the hybrid_*.json
# (suite 0x06) vectors. Vectors matching hybrid_*.json are only fed to these.
# Runner-hybrid: Python (PQCK-00021), Rust (PQCK-00028), Go (PQCK-00029),
# and C (TSEAL-00030). C++/TS/Java/CPython ext have no ostrakon-seal runner, so
# the harness skips hybrid_*.json (and all seal vectors) for them. The LIBRARY
# axis differs: C++ (TSEAL-00031), TS (TSEAL-00032), and the CPython ext
# (TSEAL-00034) now implement 0x06 at the library level; only Java (TSEAL-00033)
# still rejects 0x06 as UNKNOWN_SUITE.
hybrid_supported() {
    case "$1" in
        python) return 0 ;;
        rust)   return 0 ;;
        go)     return 0 ;;
        c)      return 0 ;;
        *)      return 1 ;;
    esac
}

# Languages whose OstrakonID/OstrakonHash runner only REPORTS (remediation
# T7.1: Python, Go, Rust in TESS-00061; C, C++, TypeScript, Java, CPython in
# TESS-00068): one `<name> ok <value>... | err <CLASS> | unsupported <why>`
# line per record, never a verdict. Their output is piped through judge.py,
# which owns the expected values and the closed error enum and turns each
# report into PASS/FAIL/SKIP. Seal runners keep their own path
# (seal_encrypt_judge.py for `encrypt` records), and so do the v2 DRAFT ops
# below (their runner prints PASS/FAIL itself; never piped to judge.py).
judged_lang() {
    case "$1" in
        python|c|cpp|go|rust|typescript|java|cpython) return 0 ;;
        *)                                            return 1 ;;
    esac
}

# Judged languages whose OstrakonID/OstrakonHash runner reads no JSON
# (TESS-00068, harness-core-12): `judge.py feed` parses the vector with
# Python's json module and pipes one pre-parsed input line per record into
# the runner, which is invoked with `-` (stdin) instead of the vector path.
fed_lang() {
    case "$1" in
        c|cpp|java) return 0 ;;
        *)          return 1 ;;
    esac
}

# Languages whose seal runner implements the OstrakonSeal v2 DRAFT ops (v2_*)
# and so consumes vectors-v2-draft/*.json (TSEAL-00070, remediation V2.6).
# v2: Python (TSEAL-00070), Go and Rust (TSEAL-00073; Rust profile 0x02 since
# TSEAL-00097), and C (TSEAL-00094, V2.13, profile 0x01 over
# ostrakon-seal/c/ostrakon_seal_v2.h). Apart from the doc pseudo-records, the
# Rust runner's only SKIP is seal.json's signer_kid_wrong_length (a 47-byte kid
# the [u8; 48] Rust API cannot express); the C runner SKIPs the profile 0x02
# records (C has no profile 0x02; it reads range.json through its
# random-access API since TSEAL-00104). Every SKIP is allow-listed by name in
# expected.json.
# The cross-port seal/open matrix is
# tools/conformance/seal_v2_matrix.py. The unit/ subdirectory is never harness
# input.
v2_draft_supported() {
    case "$1" in
        python|go|rust|c) return 0 ;;
        *)                return 1 ;;
    esac
}

for lang in $LANGS; do
    cmd=$(runner_cmd "$lang")
    seal_cmd=$(ostrakon_seal_runner_cmd "$lang" 2>/dev/null || echo "")
    mark_cmd=$(mark_runner_cmd "$lang" 2>/dev/null || echo "")
    pass=0
    fail=0
    skip=0
    for vdir in $VECTOR_DIRS; do
        if [ "$vdir" = "$OSTRAKON_MARK_VEC_DIR" ]; then
            # OstrakonMark: only languages with a mark runner (TMARK-00015).
            if [ -n "$mark_cmd" ]; then
                this_cmd="$mark_cmd"
            else
                continue
            fi
        elif [ "$vdir" = "$OSTRAKON_SEAL_V2_DRAFT_DIR" ]; then
            if [ -n "$seal_cmd" ] && v2_draft_supported "$lang"; then
                this_cmd="$seal_cmd"
            else
                continue
            fi
        elif [ "$vdir" = "$OSTRAKON_SEAL_VEC_DIR" ]; then
            if [ -n "$seal_cmd" ]; then
                this_cmd="$seal_cmd"
            else
                # cpp/typescript/java/cpython have NO ostrakon-seal runner. Skip the
                # seal vector dir entirely for them — feeding seal vectors to
                # their ostrakon-id/ostrakon-hash runner would FAIL with "unknown op".
                # (There is no Python-runner fallback.) These languages run
                # ostrakon-id + ostrakon-hash only until their v1.4 seal ports land.
                continue
            fi
        else
            this_cmd="$cmd"
        fi
        for v in "$vdir"/*.json; do
            base=$(basename "$v")
            # Skip hybrid vector files for languages that don't support hybrid yet.
            case "$base" in
                hybrid_*)
                    if ! hybrid_supported "$lang"; then continue; fi
                    ;;
            esac
            id_hash=0
            if [ "$vdir" != "$OSTRAKON_SEAL_VEC_DIR" ] && [ "$vdir" != "$OSTRAKON_SEAL_V2_DRAFT_DIR" ] \
                    && [ "$vdir" != "$OSTRAKON_MARK_VEC_DIR" ]; then
                id_hash=1
            fi
            if [ "$id_hash" = "1" ] && fed_lang "$lang"; then
                # pipefail: a failing feed or runner makes rc nonzero.
                out=$(python3 "$HERE/judge.py" feed "$v" | $this_cmd - 2>&1)
            else
                out=$($this_cmd "$v" 2>&1)
            fi
            rc=$?
            if [ "$vdir" = "$OSTRAKON_MARK_VEC_DIR" ]; then
                # Every mark runner reports; the mark judge decides (TMARK-00015).
                out=$(printf '%s\n' "$out" | python3 "$HERE/judge.py" mark-records "$v" 2>&1)
                jrc=$?
                [ "$rc" -eq 0 ] && rc=$jrc
            elif [ "$id_hash" = "1" ] && judged_lang "$lang"; then
                out=$(printf '%s\n' "$out" | python3 "$HERE/judge.py" records "$v" 2>&1)
                jrc=$?
                [ "$rc" -eq 0 ] && rc=$jrc
            fi
            # TSEAL-00063: for `encrypt` records a seal runner only reports
            # (ENC <name> <env1> <env2>); the judge decides with the Python
            # reference (header fields, length, fresh KEM randomness, decrypt)
            # and turns each ENC line into PASS/FAIL. A judge that fails
            # without FAIL lines is caught as a hard failure below.
            if [ "$vdir" = "$OSTRAKON_SEAL_VEC_DIR" ] && grep -q '"op": "encrypt"' "$v"; then
                out=$(printf '%s\n' "$out" | python3 "$HERE/seal_encrypt_judge.py" "$v" 2>&1)
                jrc=$?
                [ "$rc" -eq 0 ] && rc=$jrc
            fi
            p=$(echo "$out" | grep -c "^PASS")
            f=$(echo "$out" | grep -c "^FAIL")
            s=$(echo "$out" | grep -c "^SKIP")
            pass=$((pass + p))
            fail=$((fail + f))
            skip=$((skip + s))
            if [ "$f" -gt 0 ]; then
                echo "[$lang] $base:"
                echo "$out" | grep "^FAIL" | sed 's/^/  /'
            fi
            hard=0
            # TP-020: nonzero exit with zero FAIL lines = the runner crashed
            # (segfault, missing binary, unhandled exception) before it could
            # report. Count and report it — never a silent 0/0.
            if [ "$rc" -ne 0 ] && [ "$f" -eq 0 ]; then
                echo "[$lang] $base: HARD FAILURE — runner exited rc=$rc with no FAIL lines"
                echo "$out" | tail -5 | sed 's/^/  /'
                fail=$((fail + 1))
                hard=1
            fi
            # TP-020: reconcile emitted result lines against the record count.
            if [ "$hard" -eq 0 ]; then
                expected=$(expected_count "$v")
                if [ -z "$expected" ]; then
                    echo "[$lang] $base: HARD FAILURE — no record count known for $v"
                    fail=$((fail + 1))
                elif [ $((p + f + s)) -ne "$expected" ]; then
                    echo "[$lang] $base: COUNT MISMATCH — PASS+FAIL+SKIP=$((p + f + s)) but file has $expected records"
                    fail=$((fail + 1))
                fi
            fi
            # TESS-00035: a record whose op the runner does not understand is a
            # harness failure, never a SKIP — otherwise a new op (or a typo'd
            # op) silently drops out of the cross-language contract.
            unknown=$(echo "$out" | grep -E '^SKIP [^ ]+ \((unsupported op|unknown op|no op field)' || true)
            if [ -n "$unknown" ]; then
                echo "[$lang] $base: UNKNOWN OP — runner skipped records it cannot execute:"
                echo "$unknown" | sed 's/^/  /'
                fail=$((fail + 1))
                f=$((f + 1))
            fi
            # Per-file line for the pinned-totals check (judge.py totals).
            skip_ids=$(echo "$out" | awk '/^SKIP /{ printf "%s ", $2 }')
            printf "%s\t%s\t%d\t%d\t%d\t%s\n" "$lang" "${v#"$ROOT"/}" "$p" "$f" "$s" "$skip_ids" >>"$RESULTS"
        done
    done
    printf "%s %d %d %d\n" "$lang" "$pass" "$fail" "$skip" > "$WORK/result_${lang}"
    [ "$fail" -gt 0 ] && overall_fail=1
done

# --- Pinned totals and SKIP allow-list (TESS-00035 / T1.2) -----------------
# Reconciling against the record count proves every record produced a line;
# it does not prove the records were executed. expected.json pins, per
# language and vector file, the PASS count, the SKIP count and the names that
# may SKIP. An emptied vector file, records renamed to `doc`, a new SKIP, or a
# vector file nobody pinned all turn the run red here.
# OSTRAKON_CONFORMANCE_UPDATE_EXPECTED=1 rewrites the pins for the languages of
# this run instead (only when nothing FAILed); review the diff before committing.
echo
# $LANGS is a deliberately word-split list of language ids.
# shellcheck disable=SC2086
if [ "${OSTRAKON_CONFORMANCE_UPDATE_EXPECTED:-0}" = "1" ]; then
    if [ "$overall_fail" = "0" ]; then
        python3 "$HERE/judge.py" totals update "$EXPECTED_JSON" "$RESULTS" $LANGS || overall_fail=1
    else
        echo "not updating expected.json: the run has failures"
    fi
elif python3 "$HERE/judge.py" totals verify "$EXPECTED_JSON" "$RESULTS" $LANGS; then
    echo "pinned totals: match tools/conformance/expected.json"
else
    echo "pinned totals: MISMATCH against tools/conformance/expected.json (see above)"
    overall_fail=1
fi

echo
echo "=== Summary ==="
printf "%-12s %8s %8s %8s\n" "language" "PASS" "FAIL" "SKIP"
for lang in $LANGS; do
    line=$(cat "$WORK/result_${lang}")
    printf "%-12s %8s %8s %8s\n" "$(echo "$line" | awk '{print $1}')" \
        "$(echo "$line" | awk '{print $2}')" \
        "$(echo "$line" | awk '{print $3}')" \
        "$(echo "$line" | awk '{print $4}')"
done

if [ "$overall_fail" = "0" ]; then
    echo
    echo "ALL LANGUAGES GREEN"
    exit 0
else
    echo
    echo "CONFORMANCE FAILURES — see per-language output above"
    exit 1
fi

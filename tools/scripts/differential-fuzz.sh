#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# differential-fuzz.sh — cross-language differential fuzzer (TESS-00016 / TP-097,
# extended by TESS-00079 / remediation T7.9).
#
# A cryptofuzz-style differential oracle built on top of the conformance
# runners. Two legs, each one throwaway vector file:
#
#   idhash  OstrakonID + OstrakonHash decode surfaces, all eight runners
#           (python c cpp go rust typescript java cpython): random valid
#           binary / Base64URL / Crockford inputs plus targeted mutations —
#           wrong variant, truncation, non-canonical Base64URL/Crockford pad
#           bits, Crockford confusable folding (I/i/L/l -> 1, O/o -> 0, lower
#           case) and bad-alphabet characters (ASCII and non-ASCII).
#   seal    OstrakonSeal v1 decrypt side, the seal runners of the Tier 1
#           ports (python go rust; `c` may be added): structural mutations of
#           the frozen valid envelopes for suites 0x01, 0x02 and 0x06.
#
# The inputs come from tools/scripts/differential_fuzz_gen.py, which asks the
# Python reference (the repo authority after the whitepaper) for each record's
# expected result, so a FAIL from any runner is a divergence from Python.
# Vector files live in a private work dir, never in a repo vectors dir (they
# are not part of the frozen append-only KAT contract). Any divergence, crash,
# SKIP or missing result line writes repro_<leg>.json (the diverging records)
# and exits 1, keeping the work dir; a clean run exits 0.
#
# Usage:
#   bash tools/scripts/differential-fuzz.sh                                 # both legs, default sizes
#   N=500 OSTRAKON_DIFF_SEAL_N=300 bash tools/scripts/differential-fuzz.sh   # more inputs
#   OSTRAKON_DIFF_SEED=20260610 bash tools/scripts/differential-fuzz.sh      # pin the seed (reproducible)
#   OSTRAKON_DIFF_LANGS="python go rust" bash tools/scripts/differential-fuzz.sh   # idhash subset
#   OSTRAKON_DIFF_SEAL_LANGS="python go rust c" bash tools/scripts/differential-fuzz.sh
#   OSTRAKON_DIFF_LEGS=seal bash tools/scripts/differential-fuzz.sh          # one leg
#   OSTRAKON_DIFF_SKIP="cpython java" bash tools/scripts/differential-fuzz.sh
#
# Environment:
#   N                        idhash records (default 200)
#   OSTRAKON_DIFF_SEAL_N     seal records (default 100)
#   OSTRAKON_DIFF_SEED       seed (default: time + pid); printed on every run
#   OSTRAKON_DIFF_LEGS       "idhash seal" (default both)
#   OSTRAKON_DIFF_LANGS      idhash languages (default all eight)
#   OSTRAKON_DIFF_SEAL_LANGS seal languages (default the Tier 1 ports: python go rust;
#                            set to "" to run no seal leg)
#   OSTRAKON_DIFF_SKIP       languages dropped from both legs
#
# See tools/conformance/DIFFERENTIAL.md for the design and the repro workflow.
set -u -o pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"             # tools/scripts/
ROOT="$(cd "$HERE/../.." && pwd)"                 # repo root
CONF="$ROOT/tools/conformance"

ALL_LANGS="python c cpp go rust typescript java cpython"
SEAL_RUNNER_LANGS="python c go rust"

N="${N:-200}"
SEAL_N="${OSTRAKON_DIFF_SEAL_N:-100}"
SEED="${OSTRAKON_DIFF_SEED:-$(date +%s)$$}"
LEGS="${OSTRAKON_DIFF_LEGS:-idhash seal}"
LANGS="${OSTRAKON_DIFF_LANGS:-$ALL_LANGS}"
SEAL_LANGS="${OSTRAKON_DIFF_SEAL_LANGS-python go rust}"   # set but empty: no seal leg
SKIP="${OSTRAKON_DIFF_SKIP:-}"

for leg in $LEGS; do
    case "$leg" in idhash|seal) ;; *) echo "unknown leg '$leg' (expected: idhash seal)" >&2; exit 2 ;; esac
done
for l in $LANGS; do
    case " $ALL_LANGS " in *" $l "*) ;; *) echo "unknown language '$l' (expected some of: $ALL_LANGS)" >&2; exit 2 ;; esac
done
for l in $SEAL_LANGS; do
    case " $SEAL_RUNNER_LANGS " in
        *" $l "*) ;;
        *) echo "no OstrakonSeal runner for '$l' (expected some of: $SEAL_RUNNER_LANGS)" >&2; exit 2 ;;
    esac
done

drop_skipped() {
    local out="" l s keep
    for l in $1; do
        keep=1
        for s in $SKIP; do [ "$l" = "$s" ] && keep=0; done
        [ "$keep" = "1" ] && out="$out $l"
    done
    echo "$out" | sed 's/^ *//'
}
LANGS=$(drop_skipped "$LANGS")
SEAL_LANGS=$(drop_skipped "$SEAL_LANGS")
case " $LEGS " in *" idhash "*) ;; *) LANGS="" ;; esac
case " $LEGS " in *" seal "*) ;; *) SEAL_LANGS="" ;; esac
BUILD_LANGS=""
for l in $ALL_LANGS; do
    case " $LANGS $SEAL_LANGS " in *" $l "*) BUILD_LANGS="$BUILD_LANGS $l" ;; esac
done
if [ -z "$BUILD_LANGS" ]; then
    echo "no languages selected" >&2
    exit 2
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ostrakon-differential.XXXXXX")" || {
    echo "FATAL: cannot create a private work directory" >&2
    exit 2
}
BIN="$WORK/bin"
mkdir -p "$BIN"

echo "=== ostrakon differential fuzzer (TP-097, TESS-00079) ==="
echo "seed:      $SEED   (re-run with OSTRAKON_DIFF_SEED=$SEED to reproduce)"
[ -n "$LANGS" ] && echo "idhash:    $N inputs  languages: $LANGS"
[ -n "$SEAL_LANGS" ] && echo "seal:      $SEAL_N inputs  languages: $SEAL_LANGS"
echo "work dir:  $WORK   (throwaway — NOT a repo KAT vector)"
echo

# --- 1. Generate the vectors from the Python reference ----------------------
gen() {  # <leg> <count>
    if ! python3 -B "$HERE/differential_fuzz_gen.py" "$1" "$WORK/$1.json" "$2" "$SEED"; then
        echo "FATAL: $1 vector generation failed" >&2
        rm -rf "$WORK"
        exit 2
    fi
}
[ -n "$LANGS" ] && gen idhash "$N"
[ -n "$SEAL_LANGS" ] && gen seal "$SEAL_N"
echo

# --- 2. Build the runners (mirrors tools/conformance/run.sh: private $BIN) ----
cargo_target_dir() {
    ( cd "$ROOT" && cargo metadata --format-version 1 --no-deps ) |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])'
}

build_lang() {
    case "$1" in
        python)     return 0 ;;
        c)          ( cd "$CONF/c" && make -s &&
                      cp conformance_runner "$BIN/c_conformance_runner" &&
                      cp ostrakon_seal_runner "$BIN/c_ostrakon_seal_runner" ) ;;
        cpp)        ( cd "$CONF/cpp" && make -s &&
                      cp conformance_runner "$BIN/cpp_conformance_runner" ) ;;
        go)         ( cd "$CONF/go" && go build -tags ostrakon_testhooks -o "$BIN/go_conformance_runner" . &&
                      cd "$CONF/go/ostrakon_seal_runner" &&
                      go build -o "$BIN/go_ostrakon_seal_runner" . ) ;;
        rust)       ( tdir="$(cargo_target_dir)" && [ -n "$tdir" ] &&
                      rm -f "$tdir/release/conformance_runner" "$tdir/release/ostrakon_seal_runner" &&
                      cd "$CONF/rust" &&
                      cargo build --release --bin conformance_runner --bin ostrakon_seal_runner --quiet &&
                      cp "$tdir/release/conformance_runner" "$BIN/rust_conformance_runner" &&
                      cp "$tdir/release/ostrakon_seal_runner" "$BIN/rust_ostrakon_seal_runner" ) ;;
        typescript) (
                        cd "$ROOT/ostrakon-id/typescript" && { [ -d node_modules ] || npm install --silent; } && npx tsc &&
                        cd "$ROOT/ostrakon-hash/typescript" && { [ -d node_modules ] || npm install --silent; } && npx tsc &&
                        cd "$ROOT/ostrakon-mark/typescript" && { [ -d node_modules ] || npm install --silent; } && npx tsc &&
                        cd "$CONF/typescript" && { [ -d node_modules ] || npm install --silent; } && npx tsc
                    ) ;;
        java)       ( cd "$CONF/java" && make -s build ) ;;
        cpython)    ( cd "$ROOT/ostrakon-id/cpython" &&
                      rm -f ostrakon_id_ext*.so ostrakon_id_ext*.pyd &&
                      python3 setup.py build_ext --inplace &&
                      ls ostrakon_id_ext*.so >/dev/null 2>&1 ) ;;
        *)          return 1 ;;
    esac
}

for lang in $BUILD_LANGS; do
    printf "build %-10s ... " "$lang"
    if build_lang "$lang" >"$WORK/build_${lang}.log" 2>&1; then
        echo "ok"
    else
        echo "FAILED (see $WORK/build_${lang}.log)"
        cat "$WORK/build_${lang}.log" >&2
        exit 2
    fi
done
echo

runner_cmd() {
    case "$1" in
        python)     echo "python3 -B $CONF/python/python_runner.py" ;;
        c)          echo "$BIN/c_conformance_runner" ;;
        cpp)        echo "$BIN/cpp_conformance_runner" ;;
        go)         echo "$BIN/go_conformance_runner" ;;
        rust)       echo "$BIN/rust_conformance_runner" ;;
        typescript) echo "node $CONF/typescript/dist/conformance_runner.js" ;;
        java)       echo "java -cp $CONF/java/build com.ostrakon.conformance.ConformanceRunner" ;;
        cpython)    echo "python3 -B $CONF/cpython/conformance_runner.py" ;;
    esac
}

seal_runner_cmd() {
    case "$1" in
        python)     echo "python3 -B $CONF/python/python_runner.py" ;;
        c)          echo "$BIN/c_ostrakon_seal_runner" ;;
        go)         echo "$BIN/go_ostrakon_seal_runner" ;;
        rust)       echo "$BIN/rust_ostrakon_seal_runner" ;;
    esac
}

# --- 3+4. Run every language; any FAIL, SKIP, crash or short count diverges ---
divergence=0
: >"$WORK/diverged_idhash.txt"
: >"$WORK/diverged_seal.txt"

check_output() {  # <leg> <lang> <rc> <record-count> <judged output> <runner stderr log>
    local leg="$1" lang="$2" rc="$3" want="$4" out="$5" err="$6" p f s
    p=$(printf '%s\n' "$out" | grep -c "^PASS")
    f=$(printf '%s\n' "$out" | grep -c "^FAIL")
    s=$(printf '%s\n' "$out" | grep -c "^SKIP")
    printf "%-6s %-12s PASS=%-4s FAIL=%-4s SKIP=%-4s rc=%s\n" "$leg" "$lang" "$p" "$f" "$s" "$rc"
    if [ "$f" -gt 0 ] || [ "$s" -gt 0 ]; then
        divergence=1
        echo "  --- $lang diverged from the Python oracle on:"
        printf '%s\n' "$out" | grep -E "^(FAIL|SKIP)" | sed 's/^/    /'
        printf '%s\n' "$out" | grep -E "^(FAIL|SKIP)" | awk '{print $2}' >>"$WORK/diverged_$leg.txt"
    fi
    if [ $((p + f + s)) -ne "$want" ]; then
        divergence=1
        echo "  --- $lang reported $((p + f + s)) results for $want records"
    fi
    if [ "$rc" -ne 0 ] && [ "$f" -eq 0 ]; then
        divergence=1
        echo "  --- $lang HARD FAILURE (rc=$rc, no FAIL lines):"
        printf '%s\n' "$out" | tail -5 | sed 's/^/    /'
        tail -5 "$err" | sed 's/^/    stderr: /'
    fi
}

count_records() {
    python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))))" "$1"
}

if [ -n "$LANGS" ]; then
    vec="$WORK/idhash.json"
    want=$(count_records "$vec")
    for lang in $LANGS; do
        cmd=$(runner_cmd "$lang")
        # Every runner reports and judge.py decides, exactly as in
        # tools/conformance/run.sh (TESS-00061, TESS-00068); the C, C++ and
        # Java runners read pre-parsed lines from `judge.py feed`.
        # Runner stderr goes to its own log: merged into stdout, a warning
        # (e.g. Python's base64 FutureWarning) can land inside a result line.
        err="$WORK/stderr_idhash_$lang.log"
        case "$lang" in
            c|cpp|java) out=$(python3 -B "$CONF/judge.py" feed "$vec" | $cmd - 2>"$err") ;;
            *)          out=$($cmd "$vec" 2>"$err") ;;
        esac
        rc=$?
        out=$(printf '%s\n' "$out" | python3 -B "$CONF/judge.py" records "$vec" 2>&1)
        jrc=$?
        [ "$rc" -eq 0 ] && rc=$jrc
        check_output idhash "$lang" "$rc" "$want" "$out" "$err"
    done
fi

if [ -n "$SEAL_LANGS" ]; then
    vec="$WORK/seal.json"
    want=$(count_records "$vec")
    for lang in $SEAL_LANGS; do
        # Seal runners assert each decrypt / decrypt_should_fail record
        # themselves, error_kind included (as in run.sh).
        err="$WORK/stderr_seal_$lang.log"
        out=$($(seal_runner_cmd "$lang") "$vec" 2>"$err")
        rc=$?
        check_output seal "$lang" "$rc" "$want" "$out" "$err"
    done
fi

echo
if [ "$divergence" -eq 0 ]; then
    echo "DIFFERENTIAL CLEAN — seed $SEED; idhash: ${LANGS:-skipped}; seal: ${SEAL_LANGS:-skipped}"
    rm -rf "$WORK"
    exit 0
fi

# --- Write minimal repro files with only the diverging records ---------------
for leg in idhash seal; do
    [ -f "$WORK/$leg.json" ] || continue
    python3 - "$WORK/$leg.json" "$WORK/repro_$leg.json" "$WORK/diverged_$leg.txt" <<'PYEOF'
import json
import sys
from pathlib import Path

vector, repro, names_file = sys.argv[1], sys.argv[2], sys.argv[3]
names = {ln.strip() for ln in Path(names_file).read_text().splitlines() if ln.strip()}
if names:
    diverging = [r for r in json.load(open(vector)) if r.get("name") in names]
    Path(repro).write_text(json.dumps(diverging, indent=2))
    print(f"wrote {len(diverging)} diverging record(s) to {repro}", file=sys.stderr)
PYEOF
done

echo
echo "DIVERGENCE FOUND — seed $SEED; repro vectors (if any): $WORK/repro_*.json"
echo "Reproduce one language with the commands in tools/conformance/DIFFERENTIAL.md."
echo "The work dir ($WORK) is intentionally NOT removed so you can inspect it."
exit 1

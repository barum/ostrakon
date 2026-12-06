#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# tools/ct/memcheck.sh — constant-time evidence for the OstrakonSeal C decrypt
# path that can fail (TSEAL-00064, remediation task T7.7).
#
# Three steps, each of which turns the run red:
#
#   1. memcheck     Build tools/ct/ct_harness.c against ostrakon-seal/c/ostrakon_seal.c
#                   with the analysis hooks on (the decapsulated shared secrets are
#                   marked "undefined"; only the final verdict is declassified) and
#                   run it under Valgrind Memcheck: ct_eq, decrypt_verdict,
#                   HMAC-SHA3-256 and HKDF-SHA3-256 on secret inputs, then a full
#                   decrypt of every failure class for suites 0x01, 0x02 and 0x06.
#                   Any secret-dependent branch or index in this repository's code
#                   is an error. One OpenSSL-internal site is suppressed
#                   (tools/ct/openssl.supp explains it).
#   2. calibration  Two planted leaks, applied to a copy of ostrakon_seal.c, MUST each
#                   be reported at the planted site (open_after_kem):
#                     early-return  return as soon as the commitment check fails;
#                     memcmp        compare the commitment tag with memcmp().
#                   If either is not reported, step 1 proves nothing and the run fails.
#   1b. v2 memcheck  The same for the OstrakonSeal v2 DRAFT open path (TSEAL-00094):
#                   tools/ct/ct_harness_v2.c against ostrakon-seal/c/ostrakon_seal_v2.c,
#                   the KEM shared secret of every candidate stanza and the file key
#                   marked undefined; only the verdicts SPEC-v2 section 11 branches on
#                   (which stanza opens, header MAC, payload commitment, each chunk
#                   tag) are declassified. Every failure class at 1 KiB and 40 KiB,
#                   plain, signed + padded and anonymous.
#   2b. v2 calibration  Two planted leaks in a copy of ostrakon_seal_v2.c MUST each be
#                   reported: memcmp on the header MAC (open_header) and an early
#                   return on the payload commitment (chunked_open).
#                   v2 has no cross-class callgrind step: SPEC-v2 11 stops at the
#                   first failing step by design, so the work differs by failure class.
#   1c. v2 random-access memcheck (TSEAL-00109)  ct_harness_v2 ra-memcheck:
#                   ostrakon_seal_v2_open_random_access_buffer and
#                   ostrakon_seal_v2_random_access_read for every failure class
#                   (header MAC, stanza, AD, payload commitment, final chunk at open;
#                   a tampered middle chunk on read, then the spent reader) at 1 KiB
#                   and 40 KiB, plain, signed + padded and anonymous, with the same
#                   secrets undefined. The harness must also report exactly the
#                   number of opens and reads it was written to make, so a run that
#                   skipped them is red, not vacuously green.
#   2c. v2 random-access calibration  Three planted leaks in a copy of
#                   ostrakon_seal_v2.c MUST each be reported on the random-access
#                   path: an early return on the commitment (ra_open_impl), memcmp on
#                   the commitment (ra_open_impl), and a branch on a chunk's
#                   plaintext before its tag verdict is declassified (ra_chunk,
#                   reported under ostrakon_seal_v2_random_access_read).
#   3b. v2 random-access callgrind (TSEAL-00109)  ct_harness_v2 ra-callgrind:
#                   instruction counts per failure class (header MAC, AD, payload
#                   commitment, final chunk at open; a middle chunk on read, only the
#                   read measured) at 1 KiB and 40 KiB, plain and signed + padded.
#                   Within a class only the position of the fault inside the
#                   secret-compared value changes (first byte, last byte, every
#                   byte), on one envelope and key, and the spread must stay within
#                   CT_TOLERANCE_PCT. Classes are not compared with each other (see
#                   2b); their counts are printed for reference.
#   3. callgrind    Instruction counts of one decrypt per failure class (bad commit,
#                   bad AEAD tag, bad AEAD ciphertext, bad nonce, bad AD, bad header,
#                   bad ML-KEM ciphertext, bad X25519 ephemeral) at 1 KiB and 1 MiB
#                   per suite. The spread across failure classes must stay within
#                   CT_TOLERANCE_PCT (default 0.5 %) of the smallest count. The
#                   success count is printed for reference (success differs from
#                   failure by public work: failure wipes the output buffer).
#
# Usage:
#   bash tools/ct/memcheck.sh                # every step
#   bash tools/ct/memcheck.sh memcheck       # steps 1, 2, 1b, 2b, 1c, 2c
#   bash tools/ct/memcheck.sh callgrind      # steps 3 and 3b
#
# Environment:
#   VALGRIND          valgrind command (default: `valgrind` on PATH)
#   VALGRIND_INCLUDE  directory holding valgrind/memcheck.h (default: pkg-config
#                     valgrind, else <valgrind prefix>/include)
#   OPENSSL_PREFIX    OpenSSL 3.5+ install prefix (default: pkg-config openssl)
#   CC                C compiler (default: cc)
#   CT_TOLERANCE_PCT  callgrind tolerance in percent (default: 0.5)
#
# Not part of tools/check/all.sh: it needs Valgrind, which is not a baseline
# dependency of the repository. It runs as the manual `ct-evidence` job of
# .github/workflows/ostrakon-seal.yml. Linux x86-64/arm64 only (Valgrind).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
MODE="${1:-all}"
case "$MODE" in
  all|memcheck|callgrind) ;;
  -h|--help) awk 'NR >= 4 && /^set -euo/ { exit } NR >= 4' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "memcheck.sh: unknown mode '$MODE' (all|memcheck|callgrind)" >&2; exit 2 ;;
esac
TOL="${CT_TOLERANCE_PCT:-0.5}"

# --- Tools -------------------------------------------------------------------------
read -r -a VALGRIND_CMD <<<"${VALGRIND:-valgrind}"
command -v "${VALGRIND_CMD[0]}" >/dev/null 2>&1 || {
  echo "memcheck.sh: valgrind not found (install it, or set VALGRIND)" >&2; exit 1; }
if [ -z "${VALGRIND_INCLUDE:-}" ]; then
  if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists valgrind; then
    VALGRIND_INCLUDE="$(pkg-config --variable=includedir valgrind)"
    # Debian/Ubuntu valgrind.pc sets includedir to <prefix>/include/valgrind; we include <valgrind/memcheck.h>.
    [ -f "$VALGRIND_INCLUDE/memcheck.h" ] && VALGRIND_INCLUDE="$(dirname "$VALGRIND_INCLUDE")"
  else
    VALGRIND_INCLUDE="$(cd "$(dirname "$(command -v "${VALGRIND_CMD[0]}")")/.." && pwd)/include"
  fi
fi
[ -f "$VALGRIND_INCLUDE/valgrind/memcheck.h" ] || {
  echo "memcheck.sh: $VALGRIND_INCLUDE/valgrind/memcheck.h not found (set VALGRIND_INCLUDE)" >&2; exit 1; }

if [ -n "${OPENSSL_PREFIX:-}" ]; then
  OSSL_CFLAGS="-I$OPENSSL_PREFIX/include"
  OSSL_LIBDIR="$OPENSSL_PREFIX/lib"
  [ -d "$OSSL_LIBDIR" ] || OSSL_LIBDIR="$OPENSSL_PREFIX/lib64"
else
  OSSL_CFLAGS="$(pkg-config --cflags openssl)"
  OSSL_LIBDIR="$(pkg-config --variable=libdir openssl)"
fi
export LD_LIBRARY_PATH="$OSSL_LIBDIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ostrakon_ct.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
SEAL_C="$ROOT/ostrakon-seal/c/ostrakon_seal.c"
SEAL_V2_C="$ROOT/ostrakon-seal/c/ostrakon_seal_v2.c"

# Production-like optimisation, with debug info for the stack traces.
# -fno-builtin-memcmp keeps the planted memcmp leak a real library call.
build() {  # build <seal source> <output>
  # shellcheck disable=SC2086  # OSSL_CFLAGS is a flag list
  "${CC:-cc}" -O3 -g -std=c11 -Wall -Wextra -Werror -fno-builtin-memcmp \
    -I"$VALGRIND_INCLUDE" -I"$ROOT/ostrakon-seal/c" -I"$ROOT/common/c" $OSSL_CFLAGS \
    -DOSTRAKON_CT_SEAL_SRC="\"$1\"" \
    "$HERE/ct_harness.c" "$ROOT/common/c/hkdf_sha3.c" \
    -o "$2" -L"$OSSL_LIBDIR" -lcrypto
}

build_v2() {  # build_v2 <v2 source> <output>
  # shellcheck disable=SC2086  # OSSL_CFLAGS is a flag list
  "${CC:-cc}" -O3 -g -std=c11 -Wall -Wextra -Werror -fno-builtin-memcmp \
    -I"$VALGRIND_INCLUDE" -I"$ROOT/ostrakon-seal/c" $OSSL_CFLAGS \
    -DOSTRAKON_CT_SEAL_V2_SRC="\"$1\"" \
    "$HERE/ct_harness_v2.c" \
    -o "$2" -L"$OSSL_LIBDIR" -lcrypto
}

run_memcheck() {  # run_memcheck <binary> <log> [harness mode]; prints valgrind's exit code
  local rc=0
  "${VALGRIND_CMD[@]}" --tool=memcheck --error-exitcode=99 --num-callers=30 \
    --suppressions="$HERE/openssl.supp" "$1" "${3:-memcheck}" >"$2" 2>&1 || rc=$?
  echo "$rc"
}

# What ct_harness_v2 prints after its random-access runs (TSEAL-00109). The counts
# are fixed by the harness's loops; a different line means it skipped work.
V2_RA_MEMCHECK_DONE='ct_harness_v2: ra-memcheck OK opens=39 reads=18'
V2_RA_CALLGRIND_DONE='ct_harness_v2: ra-callgrind OK opens=48 reads=8'
V2_RA_CALLGRIND_DUMPS=48    # 2 sizes x 2 variants x 10 open faults + 40 KiB x 2 variants x 4 reads
V2_RA_CALLGRIND_GROUPS=18   # 2 x 2 x 4 open classes + 2 read classes (40 KiB only)

FAILED=0

# --- 1. memcheck --------------------------------------------------------------------
if [ "$MODE" != "callgrind" ]; then
  echo "== 1. memcheck: secrets marked undefined, decrypt verdict declassified"
  build "$SEAL_C" "$WORK/ct_clean"
  rc="$(run_memcheck "$WORK/ct_clean" "$WORK/clean.log")"
  if [ "$rc" = "0" ]; then
    echo "ok   clean build: $(grep -o 'ERROR SUMMARY: .*' "$WORK/clean.log")"
  else
    echo "FAIL clean build: valgrind exit $rc"
    sed 's/^/  | /' "$WORK/clean.log" | tail -n 120
    FAILED=1
  fi

  # --- 2. calibration -----------------------------------------------------------------
  echo "== 2. calibration: planted leaks must be reported"
  ANCHOR='    unsigned commit_match = ct_eq(commit_wire, expected_commit, OSTRAKON_SEAL_COMMIT_BYTES) & commit_compute_ok;'
  [ "$(grep -cxF "$ANCHOR" "$SEAL_C")" = "1" ] || {
    echo "FAIL calibration anchor not found exactly once in $SEAL_C:"
    echo "     $ANCHOR"
    exit 1; }
  plant() {  # plant <name> <awk program>; writes $WORK/<name>.c
    awk -v anchor="$ANCHOR" "$2" "$SEAL_C" >"$WORK/$1.c"
    if cmp -s "$SEAL_C" "$WORK/$1.c"; then
      echo "FAIL planted leak '$1' did not change the source"; exit 1
    fi
  }
  # Leak 1: early return on commitment mismatch.
  plant early-return '{ print } $0 == anchor { print "    if (!commit_match) { *out_len = 0; return OSTRAKON_SEAL_E_DECRYPT_FAILED; }" }'
  # Leak 2: memcmp on the commitment tag.
  plant memcmp '$0 == anchor { sub(/ct_eq\(commit_wire, expected_commit, OSTRAKON_SEAL_COMMIT_BYTES\)/, "(unsigned)(memcmp(commit_wire, expected_commit, OSTRAKON_SEAL_COMMIT_BYTES) == 0)") } { print }'
  for leak in early-return memcmp; do
    build "$WORK/$leak.c" "$WORK/ct_$leak"
    rc="$(run_memcheck "$WORK/ct_$leak" "$WORK/$leak.log")"
    if [ "$rc" = "99" ] && grep -q 'Conditional jump or move depends on uninitialised value' "$WORK/$leak.log" \
       && grep -q 'open_after_kem' "$WORK/$leak.log"; then
      echo "ok   planted leak '$leak' reported: $(grep -o 'ERROR SUMMARY: .*' "$WORK/$leak.log")"
    else
      echo "FAIL planted leak '$leak' NOT reported at open_after_kem (valgrind exit $rc)"
      sed 's/^/  | /' "$WORK/$leak.log" | tail -n 60
      FAILED=1
    fi
  done
fi

# --- 1b / 2b. OstrakonSeal v2 (TSEAL-00094) ---------------------------------------------
if [ "$MODE" != "callgrind" ]; then
  echo "== 1b. v2 memcheck: KEM secrets and file key undefined, open verdicts declassified"
  build_v2 "$SEAL_V2_C" "$WORK/ct_v2_clean"
  rc="$(run_memcheck "$WORK/ct_v2_clean" "$WORK/v2_clean.log")"
  if [ "$rc" = "0" ]; then
    echo "ok   v2 clean build: $(grep -o 'ERROR SUMMARY: .*' "$WORK/v2_clean.log")"
  else
    echo "FAIL v2 clean build: valgrind exit $rc"
    sed 's/^/  | /' "$WORK/v2_clean.log" | tail -n 120
    FAILED=1
  fi

  echo "== 2b. v2 calibration: planted leaks must be reported"
  V2_MAC_ANCHOR='            unsigned mac_ok = ct_eq(mac, h->mac, MAC_LEN);'
  V2_COMMIT_ANCHOR='    unsigned commit_ok = ct_eq(head + SALT_LEN, k.commitment, COMMIT_LEN);'
  for a in "$V2_MAC_ANCHOR" "$V2_COMMIT_ANCHOR"; do
    [ "$(grep -cxF "$a" "$SEAL_V2_C")" = "1" ] || {
      echo "FAIL v2 calibration anchor not found exactly once in $SEAL_V2_C:"
      echo "     $a"
      exit 1; }
  done
  plant_v2() {  # plant_v2 <name> <anchor> <awk program>; writes $WORK/<name>.c
    awk -v anchor="$2" "$3" "$SEAL_V2_C" >"$WORK/$1.c"
    if cmp -s "$SEAL_V2_C" "$WORK/$1.c"; then
      echo "FAIL planted leak '$1' did not change the source"; exit 1
    fi
  }
  # Leak 1: memcmp on the header MAC.
  plant_v2 v2-mac-memcmp "$V2_MAC_ANCHOR" '$0 == anchor { sub(/ct_eq\(mac, h->mac, MAC_LEN\)/, "(unsigned)(memcmp(mac, h->mac, MAC_LEN) == 0)") } { print }'
  # Leak 2: early return on the payload commitment, before its verdict is declassified.
  plant_v2 v2-commit-early-return "$V2_COMMIT_ANCHOR" '{ print } $0 == anchor { print "    if (!commit_ok) { OPENSSL_cleanse(&k, sizeof(k)); return OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; }" }'
  for leak in v2-mac-memcmp:open_header v2-commit-early-return:chunked_open; do
    name="${leak%%:*}"
    site="${leak##*:}"
    build_v2 "$WORK/$name.c" "$WORK/ct_$name"
    rc="$(run_memcheck "$WORK/ct_$name" "$WORK/$name.log")"
    if [ "$rc" = "99" ] && grep -q 'Conditional jump or move depends on uninitialised value' "$WORK/$name.log" \
       && grep -q "$site" "$WORK/$name.log"; then
      echo "ok   planted leak '$name' reported: $(grep -o 'ERROR SUMMARY: .*' "$WORK/$name.log")"
    else
      echo "FAIL planted leak '$name' NOT reported at $site (valgrind exit $rc)"
      sed 's/^/  | /' "$WORK/$name.log" | tail -n 60
      FAILED=1
    fi
  done
fi

# --- 1c / 2c. OstrakonSeal v2 random-access opening (TSEAL-00109) ------------------------
if [ "$MODE" != "callgrind" ]; then
  echo "== 1c. v2 random-access memcheck: open and read, secrets undefined, verdicts declassified"
  [ -x "$WORK/ct_v2_clean" ] || build_v2 "$SEAL_V2_C" "$WORK/ct_v2_clean"
  rc="$(run_memcheck "$WORK/ct_v2_clean" "$WORK/v2_ra_clean.log" ra-memcheck)"
  if [ "$rc" = "0" ] && grep -qxF "$V2_RA_MEMCHECK_DONE" "$WORK/v2_ra_clean.log"; then
    echo "ok   v2 random-access clean build: $(grep -o 'ERROR SUMMARY: .*' "$WORK/v2_ra_clean.log"); $V2_RA_MEMCHECK_DONE"
  else
    echo "FAIL v2 random-access clean build: valgrind exit $rc (want 0 and the line '$V2_RA_MEMCHECK_DONE')"
    sed 's/^/  | /' "$WORK/v2_ra_clean.log" | tail -n 120
    FAILED=1
  fi

  echo "== 2c. v2 random-access calibration: planted leaks must be reported"
  V2_RA_COMMIT_ANCHOR='    unsigned ra_commit_match = ct_eq(head + SALT_LEN, ra->k.commitment, COMMIT_LEN);'
  V2_RA_PT_ANCHOR='    OSTRAKON_CT_DECLASSIFY(out, n - GCM_TAG);'
  for a in "$V2_RA_COMMIT_ANCHOR" "$V2_RA_PT_ANCHOR"; do
    [ "$(grep -cxF "$a" "$SEAL_V2_C")" = "1" ] || {
      echo "FAIL v2 random-access calibration anchor not found exactly once in $SEAL_V2_C:"
      echo "     $a"
      exit 1; }
  done
  # Leak 1: early return on the random-access commitment, before its verdict is declassified.
  plant_v2 v2-ra-commit-early-return "$V2_RA_COMMIT_ANCHOR" '{ print } $0 == anchor { print "    if (!ra_commit_match) { rc = OSTRAKON_SEAL_V2_E_DECRYPT_FAILED; goto done; }" }'
  # Leak 2: memcmp on the random-access commitment.
  plant_v2 v2-ra-commit-memcmp "$V2_RA_COMMIT_ANCHOR" '$0 == anchor { sub(/ct_eq\(head \+ SALT_LEN, ra->k.commitment, COMMIT_LEN\)/, "(unsigned)(memcmp(head + SALT_LEN, ra->k.commitment, COMMIT_LEN) == 0)") } { print }'
  # Leak 3: a branch on a chunk's plaintext before it is declassified (ra_chunk, which every
  # read goes through); the report must name the read entry point.
  plant_v2 v2-ra-read-plaintext-branch "$V2_RA_PT_ANCHOR" '$0 == anchor { print "    if (n > GCM_TAG && out[0] == 0x5A) OPENSSL_cleanse(out, 1);" } { print }'
  # Sites: function names as Valgrind prints them in a stack frame ("by 0x..: name (file:line)").
  for leak in 'v2-ra-commit-early-return:(ra_open_impl|ra_open|ostrakon_seal_v2_open_random_access_buffer) \(' \
              'v2-ra-commit-memcmp:(ra_open_impl|ra_open|ostrakon_seal_v2_open_random_access_buffer) \(' \
              'v2-ra-read-plaintext-branch:ostrakon_seal_v2_random_access_read \('; do
    name="${leak%%:*}"
    site="${leak#*:}"
    build_v2 "$WORK/$name.c" "$WORK/ct_$name"
    rc="$(run_memcheck "$WORK/ct_$name" "$WORK/$name.log" ra-memcheck)"
    if [ "$rc" = "99" ] && grep -q 'Conditional jump or move depends on uninitialised value' "$WORK/$name.log" \
       && grep -qE ": $site" "$WORK/$name.log"; then
      echo "ok   planted leak '$name' reported: $(grep -o 'ERROR SUMMARY: .*' "$WORK/$name.log")"
    else
      echo "FAIL planted leak '$name' NOT reported at a frame matching '$site' (valgrind exit $rc)"
      sed 's/^/  | /' "$WORK/$name.log" | tail -n 60
      FAILED=1
    fi
  done
fi

# --- 3. callgrind -------------------------------------------------------------------
if [ "$MODE" != "memcheck" ]; then
  echo "== 3. callgrind: instruction counts per failure class (tolerance ${TOL} %)"
  [ -x "$WORK/ct_clean" ] || build "$SEAL_C" "$WORK/ct_clean"
  mkdir -p "$WORK/cg"
  if ! "${VALGRIND_CMD[@]}" --tool=callgrind --collect-atstart=no \
       --callgrind-out-file="$WORK/cg/out.%p" "$WORK/ct_clean" callgrind >"$WORK/cg.log" 2>&1; then
    echo "FAIL callgrind run"; sed 's/^/  | /' "$WORK/cg.log" | tail -n 40; exit 1
  fi
  for f in "$WORK"/cg/out.*.*; do
    label="$(sed -n 's/^desc: Trigger: Client Request: //p' "$f" | head -n 1)"
    total="$(awk '/^(summary|totals):/ { print $2; exit }' "$f")"
    [ -n "$label" ] && [ -n "$total" ] && printf '%s %s\n' "$label" "$total"
  done | sort >"$WORK/counts"
  [ -s "$WORK/counts" ] || { echo "FAIL no callgrind dumps parsed"; exit 1; }
  printf '     %-14s %8s %14s %14s %9s %9s\n' "suite/size" "classes" "min Ir" "max Ir" "spread%" "ok-vs-min%"
  if ! awk -v tol="$TOL" '
    { split($1, k, "/"); g = k[1] "/" k[2]; cls = k[3]; n = $2 + 0
      groups[g] = 1
      if (cls == "ok") { okc[g] = n; next }
      cnt[g]++
      if (!(g in mn) || n < mn[g]) { mn[g] = n; mnc[g] = cls }
      if (!(g in mx) || n > mx[g]) { mx[g] = n; mxc[g] = cls } }
    END {
      bad = 0
      for (g in groups) {
        spread = 100 * (mx[g] - mn[g]) / mn[g]
        okd = (g in okc) ? 100 * (okc[g] - mn[g]) / mn[g] : 0
        flag = (spread <= tol) ? "ok  " : "FAIL"
        if (spread > tol) bad = 1
        printf "%s %-14s %8d %14d %14d %9.4f %9.4f  (min %s, max %s)\n", flag, g, cnt[g], mn[g], mx[g], spread, okd, mnc[g], mxc[g]
      }
      exit bad
    }' "$WORK/counts" | sort -k2,2; then
    FAILED=1
  fi
  # 3 suites x 2 sizes x (ok + 7 failure classes), plus bad_x25519 for 0x06 at 2 sizes.
  [ "$(wc -l <"$WORK/counts")" -eq 50 ] || {
    echo "FAIL expected 50 callgrind dumps, got $(wc -l <"$WORK/counts")"; FAILED=1; }
fi

# --- 3b. v2 random-access callgrind (TSEAL-00109) -------------------------------------------
if [ "$MODE" != "memcheck" ]; then
  echo "== 3b. v2 random-access callgrind: counts per fault position within each class (tolerance ${TOL} %)"
  [ -x "$WORK/ct_v2_clean" ] || build_v2 "$SEAL_V2_C" "$WORK/ct_v2_clean"
  mkdir -p "$WORK/cg_ra"
  if ! "${VALGRIND_CMD[@]}" --tool=callgrind --collect-atstart=no \
       --callgrind-out-file="$WORK/cg_ra/out.%p" "$WORK/ct_v2_clean" ra-callgrind >"$WORK/cg_ra.log" 2>&1 \
     || ! grep -qxF "$V2_RA_CALLGRIND_DONE" "$WORK/cg_ra.log"; then
    echo "FAIL v2 random-access callgrind run (want the line '$V2_RA_CALLGRIND_DONE')"
    sed 's/^/  | /' "$WORK/cg_ra.log" | tail -n 40; exit 1
  fi
  for f in "$WORK"/cg_ra/out.*.*; do
    label="$(sed -n 's/^desc: Trigger: Client Request: //p' "$f" | head -n 1)"
    total="$(awk '/^(summary|totals):/ { print $2; exit }' "$f")"
    [ -n "$label" ] && [ -n "$total" ] && printf '%s %s\n' "$label" "$total"
  done | sort >"$WORK/counts_ra"
  n_dumps="$(wc -l <"$WORK/counts_ra")"
  if [ "$n_dumps" -ne "$V2_RA_CALLGRIND_DUMPS" ]; then
    echo "FAIL expected $V2_RA_CALLGRIND_DUMPS random-access callgrind dumps, got $n_dumps"
    sed 's/^/  | /' "$WORK/counts_ra"
    FAILED=1
  fi
  # Labels are ra/<size>/<variant>/<class>/<position>; a group is everything but the
  # position. "ok" (a successful read) is printed for reference and not gated.
  printf '     %-40s %9s %12s %12s %9s %12s\n' "size/variant/class" "positions" "min Ir" "max Ir" "spread%" "ok Ir"
  if ! awk -v tol="$TOL" -v want_groups="$V2_RA_CALLGRIND_GROUPS" '
    { n = split($1, k, "/")
      if (n != 5 || k[1] != "ra") { printf "FAIL unexpected label %s\n", $1; bad = 1; next }
      g = k[2] "/" k[3] "/" k[4]; pos = k[5]; c = $2 + 0
      groups[g] = 1
      if (pos == "ok") { okc[g] = c; next }
      cnt[g]++
      if (!(g in mn) || c < mn[g]) { mn[g] = c; mnp[g] = pos }
      if (!(g in mx) || c > mx[g]) { mx[g] = c; mxp[g] = pos } }
    END {
      ng = 0
      for (g in groups) {
        ng++
        if (cnt[g] < 2) { printf "FAIL %-40s only %d fault position(s): nothing to compare\n", g, cnt[g]; bad = 1; continue }
        spread = 100 * (mx[g] - mn[g]) / mn[g]
        flag = (spread <= tol) ? "ok  " : "FAIL"
        if (spread > tol) bad = 1
        printf "%s %-40s %9d %12d %12d %9.4f %12s  (min %s, max %s)\n", flag, g, cnt[g], mn[g], mx[g], spread,
               (g in okc) ? okc[g] : "-", mnp[g], mxp[g]
      }
      if (ng != want_groups) { printf "FAIL expected %d random-access groups, got %d\n", want_groups, ng; bad = 1 }
      exit bad
    }' "$WORK/counts_ra" | sort -k2,2; then
    FAILED=1
  fi
fi

if [ "$FAILED" -ne 0 ]; then
  echo "memcheck.sh: RED"
  exit 1
fi
echo "memcheck.sh: GREEN"

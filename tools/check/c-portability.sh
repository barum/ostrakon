#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# tools/check/c-portability.sh — build and run the Tier 1 C unit suites
# (common/c, ostrakon-id/c, ostrakon-hash/c) on a non-native target
# (TESS-00078 / remediation task T5.4).
#
# Usage:
#   bash tools/check/c-portability.sh m32     # 32-bit x86 (ILP32) build, run natively
#   bash tools/check/c-portability.sh s390x   # big-endian s390x cross build, run under qemu-user
#   bash tools/check/c-portability.sh cc      # any compiler: CC_PORT="<compiler and flags>"
#
# Environment:
#   CC_M32       compiler for m32        (default: "gcc -m32"; needs gcc-multilib)
#   CC_S390X     compiler for s390x      (default: "s390x-linux-gnu-gcc"; needs gcc-s390x-linux-gnu)
#   QEMU_S390X   qemu-user binary        (default: "qemu-s390x"; needs qemu-user)
#   S390X_SYSROOT  qemu -L sysroot       (default: /usr/s390x-linux-gnu)
#   CC_PORT      compiler for mode cc    (e.g. "clang -std=c11 -pedantic-errors")
#   RUN_PREFIX   command prefix for running the test binaries in mode cc (default: none)
#
# Only the plain unit suites run (the sanitizer builds need host runtimes that a
# cross target does not have; the x86-64 `unit (c)` job runs them). The sources
# are copied to a private mktemp -d tree first, so objects of the host build are
# never reused and the working tree is left untouched. OstrakonSeal C is not
# Tier 1 (SECURITY.md support table) and is not built here.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

mode="${1:-}"
run=()
case "$mode" in
  m32)
    cc="${CC_M32:-gcc -m32}"
    ;;
  s390x)
    cc="${CC_S390X:-s390x-linux-gnu-gcc}"
    read -r -a run <<<"${QEMU_S390X:-qemu-s390x} -L ${S390X_SYSROOT:-/usr/s390x-linux-gnu}"
    ;;
  cc)
    cc="${CC_PORT:?mode cc needs CC_PORT}"
    if [ -n "${RUN_PREFIX:-}" ]; then read -r -a run <<<"$RUN_PREFIX"; fi
    ;;
  *)
    sed -n '4,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ostrakon_cport.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/common" "$WORK/ostrakon-id" "$WORK/ostrakon-hash" "$WORK/tools/upstream-vectors"
cp -R "$ROOT/common/c" "$WORK/common/c"
cp -R "$ROOT/ostrakon-id/c" "$WORK/ostrakon-id/c"
cp -R "$ROOT/ostrakon-hash/c" "$WORK/ostrakon-hash/c"
cp -R "$ROOT/tools/upstream-vectors/data" "$WORK/tools/upstream-vectors/data"
# Never reuse an object or binary from a host build that was copied along.
for d in common/c ostrakon-id/c ostrakon-hash/c; do
  make -s -C "$WORK/$d" clean >/dev/null
done

echo "c-portability ($mode): CC=$cc${run[0]:+ (run via ${run[*]})}"

# The compiler must target the architecture asked for: a silently native build
# would make this check vacuous.
probe="$WORK/probe"
printf '#include <stdint.h>\n#include <stdio.h>\nint main(void){unsigned x=1;printf("%%zu %%s\\n",sizeof(void*)*8,*(unsigned char*)&x?"little":"big");return 0;}\n' >"$probe.c"
# shellcheck disable=SC2086  # $cc is a compiler plus flags
$cc -o "$probe" "$probe.c"
arch="$("${run[@]}" "$probe")"
echo "target: ${arch% *}-bit pointers, ${arch#* }-endian"
case "$mode:$arch" in
  m32:"32 little"|s390x:"64 big"|cc:*) ;;
  *) echo "c-portability: CC built for '$arch', not for $mode" >&2; exit 1 ;;
esac

run_test() {  # <dir> <binary> [args...]
  local dir="$1" bin="$2"; shift 2
  echo "--- $dir/$bin"
  (cd "$WORK/$dir" && "${run[@]}" "./$bin" "$@")
}

make -s -C "$WORK/common/c" CC="$cc" test_common test_upstream_kat
run_test common/c test_common
run_test common/c test_upstream_kat ../../tools/upstream-vectors/data

make -s -C "$WORK/ostrakon-id/c" CC="$cc" test_ostrakon_id test_hlc
run_test ostrakon-id/c test_ostrakon_id
run_test ostrakon-id/c test_hlc

make -s -C "$WORK/ostrakon-hash/c" CC="$cc" test_ostrakon_hash
run_test ostrakon-hash/c test_ostrakon_hash

echo "PASS Tier 1 C unit suites ($mode)"

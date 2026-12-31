#!/usr/bin/env bash
# Deterministic constant-time check (ctgrind.c) of the HQC-256 C, built for
# the host with the WASM build's compiler (see sources.sh) at the WASM build's
# -O2 and the phone's -O3, and again with gcc when it is installed.
#
# Needs valgrind (memcheck and its headers):
#   Debian/Ubuntu: sudo apt-get install valgrind
#   Fedora:        sudo dnf install valgrind valgrind-devel
#   macOS:         not supported by valgrind; run this on Linux.
# VALGRIND=/path/to/valgrind and VALGRIND_INCLUDE=/path/to/include (the
# directory holding valgrind/memcheck.h) point at an unpacked copy.
# There is no skip: without valgrind this fails.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/sources.sh"
VALGRIND="${VALGRIND:-$(command -v valgrind || true)}"
if [ -z "$VALGRIND" ]; then
  echo "valgrind is not installed: the constant-time check cannot run." >&2
  echo "Install it (Debian/Ubuntu: sudo apt-get install valgrind) or set VALGRIND and VALGRIND_INCLUDE." >&2
  exit 1
fi
INC=()
[ -n "${VALGRIND_INCLUDE:-}" ] && INC=(-isystem "$VALGRIND_INCLUDE")
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
status=0
check() { # compiler-name cc [flags...]
  local name="$1" cc="$2"
  shift 2
  for opt in -O2 -O3; do
    "$cc" "$@" -std=c99 "$opt" -g "${INC[@]}" "${HQC_INCLUDES[@]}" \
      -o "$OUT/ctgrind" "$HQC_DIR/timing/ctgrind.c" "${HQC_SOURCES[@]}"
    if "$VALGRIND" --tool=memcheck --error-exitcode=1 --track-origins=yes \
        --errors-for-leak-kinds=none -q "$OUT/ctgrind"; then
      echo "constant-time ($name $opt): no secret-dependent branch or memory index"
    else
      echo "constant-time ($name $opt): FAILED (see the memcheck reports above)" >&2
      status=1
    fi
  done
}
check "$(basename "$HQC_CC")" "$HQC_CC" "${HQC_HOST[@]}"
if [ -z "${CC:-}" ] && command -v gcc >/dev/null; then check gcc gcc; fi
exit $status

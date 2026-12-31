#!/usr/bin/env bash
# Native KAT of the HQC-256 C: test/kat.c over a .rsp (default: the SDK's
# first ten entries of the submission's file), with the compiler sources.sh
# picks, at -O2 and -O3.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../timing/sources.sh"
RSP="${1:-$HQC_DIR/../../tests/vectors/hqc-256-kat10.rsp}"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
for opt in -O2 -O3; do
  "$HQC_CC" "${HQC_HOST[@]}" -std=c99 -D_POSIX_C_SOURCE=200809L "$opt" "${HQC_INCLUDES[@]}" \
    -o "$OUT/kat" "$HQC_DIR/test/kat.c" "${HQC_SOURCES[@]}"
  printf "native %s: " "$opt"
  "$OUT/kat" "$RSP"
done

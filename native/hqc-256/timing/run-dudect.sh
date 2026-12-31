#!/usr/bin/env bash
# Statistical timing test (dudect.c) of native HQC-256 decapsulation, built
# like the phone's library (-O3; sources.sh says which compiler). Slow and
# machine-dependent, so not in the default gate: `npm run test:timing` runs
# this and the same test on the WebAssembly build (scripts/hqc-timing.mjs).
#   run-dudect.sh [measurements per experiment]
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/sources.sh"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
"$HQC_CC" "${HQC_HOST[@]}" -std=c99 -O3 "${HQC_INCLUDES[@]}" \
  -o "$OUT/dudect" "$HQC_DIR/timing/dudect.c" "${HQC_SOURCES[@]}" -lm
echo "native ($(basename "$HQC_CC") -O3):"
"$OUT/dudect" "${1:-20000}"

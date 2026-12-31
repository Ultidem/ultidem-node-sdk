# The C that every build of HQC-256 here compiles (sourced by the scripts
# beside this file; build-wasm.sh lists the same files plus wasm/libc.c).
HQC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HQC_CLEAN="$HQC_DIR/pqclean/crypto_kem/hqc-256/clean"
HQC_SOURCES=(
  "$HQC_CLEAN"/code.c "$HQC_CLEAN"/fft.c "$HQC_CLEAN"/gf.c "$HQC_CLEAN"/gf2x.c "$HQC_CLEAN"/hqc.c
  "$HQC_CLEAN"/kem.c "$HQC_CLEAN"/parsing.c "$HQC_CLEAN"/reed_muller.c "$HQC_CLEAN"/reed_solomon.c
  "$HQC_CLEAN"/shake_ds.c "$HQC_CLEAN"/shake_prng.c "$HQC_CLEAN"/vector.c
  "$HQC_DIR"/pqclean/common/fips202.c
  "$HQC_DIR"/ultidem_hqc256.c
)
HQC_INCLUDES=(-I "$HQC_CLEAN" -I "$HQC_DIR/pqclean/common" -I "$HQC_DIR")
# The compiler: $CC if set (any host compiler: gcc, clang); else the NDK clang
# that builds the WASM and the Android library, for the host; else clang.
NDK_CLANG="$HOME/Android/Sdk/ndk/27.1.12297006/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
if [ -n "${CC:-}" ]; then
  HQC_CC="$CC"
  HQC_HOST=()
elif [ -x "$NDK_CLANG" ]; then
  HQC_CC="$NDK_CLANG"
  HQC_HOST=(--target=x86_64-pc-linux-gnu -fuse-ld=lld)
else
  HQC_CC=clang
  HQC_HOST=()
fi

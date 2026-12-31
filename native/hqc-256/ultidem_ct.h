/*
 * ultidem: a value barrier for PQClean HQC-256's constant-time selections.
 *
 * PQClean writes each secret-dependent selection as arithmetic: a 0/1 bit
 * from a comparison, a mask 0 - bit, then x & mask. Clang 18 at -O2/-O3
 * recognizes the pattern and compiles it back into a conditional: `select` in
 * WebAssembly, `cmov` on x86. Whether that stays constant-time is then up to
 * the engine (a WebAssembly baseline compiler may lower `select` to a branch).
 * The native tests check these paths with Valgrind. The WebAssembly tests
 * check the generated instructions for unexpected selections.
 *
 * ULTIDEM_CT_HIDE(v) passes v through an empty inline assembly statement that
 * claims to change it. Nothing changes at run time, but the compiler can no
 * longer prove v is 0 or 1 (or 0 or all ones), so the masks built from it
 * stay arithmetic. Each patched line in pqclean/ carries "ultidem";
 * pqclean-ultidem.patch is the whole difference from upstream PQClean.
 */
#ifndef ULTIDEM_CT_H
#define ULTIDEM_CT_H
#if defined(__GNUC__) || defined(__clang__)
#define ULTIDEM_CT_HIDE(v) __asm__("" : "+r"(v))
#else
#error "ULTIDEM_CT_HIDE needs GCC or Clang inline assembly"
#endif
#endif

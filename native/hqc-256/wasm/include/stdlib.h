/* Freestanding WASM build of PQClean HQC-256: just what fips202.c uses. */
#ifndef ULTIDEM_WASM_STDLIB_H
#define ULTIDEM_WASM_STDLIB_H
#include <stddef.h>
void *malloc(size_t n);
void free(void *p);
_Noreturn void exit(int status);
#endif

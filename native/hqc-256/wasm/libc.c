/*
 * The few C library functions PQClean HQC-256 calls, for a freestanding WASM
 * module with no imports.
 *
 * fips202.c allocates each SHAKE context (at most 208 bytes) with malloc and
 * releases it with free. HQC never holds more than a handful at once, so a
 * fixed pool of slots is enough, and running out (or any other size) traps
 * instead of returning NULL, which fips202.c would turn into exit().
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SLOTS 16
#define SLOT_BYTES 256

static uint64_t pool[SLOTS][SLOT_BYTES / sizeof(uint64_t)];
static uint8_t used[SLOTS];

void *malloc(size_t n) {
    if (n <= SLOT_BYTES) {
        for (size_t i = 0; i < SLOTS; i++) {
            if (!used[i]) {
                used[i] = 1;
                return pool[i];
            }
        }
    }
    __builtin_trap();
}

void free(void *p) {
    if (p == NULL) {
        return;
    }
    for (size_t i = 0; i < SLOTS; i++) {
        if ((void *)pool[i] == p) {
            used[i] = 0;
            return;
        }
    }
    __builtin_trap();
}

_Noreturn void exit(int status) {
    (void)status;
    __builtin_trap();
}

/* Byte loops: the compiler must not turn these back into calls to themselves. */
void *memcpy(void *dst, const void *src, size_t n) {
    volatile uint8_t *d = dst;
    const uint8_t *s = src;
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    volatile uint8_t *d = dst;
    while (n--) {
        *d++ = (uint8_t)c;
    }
    return dst;
}

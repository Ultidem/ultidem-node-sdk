/*
 * The HQC-256 C as a line-oriented process, for tests that drive the native
 * build from JavaScript (the mobile app installs it as the kem-1 HQC backend
 * in Jest, so the phone's TypeScript runs over the phone's C). One request
 * per input line, hex fields separated by spaces; one response line:
 *   keypair <random112>      -> <pk> <sk>
 *   enc <pk> <random48>      -> <ct> <ss>
 *   dec <ct> <sk>            -> <ss>
 * Any error: "error".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ultidem_hqc256.h"

static int unhex(const char *hex, size_t len, uint8_t *out, size_t n) {
    if (len != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void hex(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

static uint8_t a[ULTIDEM_HQC256_CIPHERTEXTBYTES], b[ULTIDEM_HQC256_SECRETKEYBYTES];
static uint8_t pk[ULTIDEM_HQC256_PUBLICKEYBYTES], sk[ULTIDEM_HQC256_SECRETKEYBYTES];
static uint8_t ct[ULTIDEM_HQC256_CIPHERTEXTBYTES], ss[ULTIDEM_HQC256_BYTES];

int main(void) {
    char *line = NULL;
    size_t cap = 0;
    while (getline(&line, &cap, stdin) > 0) {
        line[strcspn(line, "\r\n")] = 0;
        char *op = strtok(line, " "), *x = strtok(NULL, " "), *y = strtok(NULL, " ");
        int ok = 0;
        if (op && x && strcmp(op, "keypair") == 0 && !unhex(x, strlen(x), a, ULTIDEM_HQC256_KEYGEN_RANDOMBYTES)) {
            ok = ultidem_hqc256_keypair(pk, sk, a) == 0;
            if (ok) { hex(pk, sizeof pk); putchar(' '); hex(sk, sizeof sk); }
        } else if (op && x && y && strcmp(op, "enc") == 0 && !unhex(x, strlen(x), pk, sizeof pk) &&
                   !unhex(y, strlen(y), b, ULTIDEM_HQC256_ENCAPS_RANDOMBYTES)) {
            ok = ultidem_hqc256_enc(ct, ss, pk, b) == 0;
            if (ok) { hex(ct, sizeof ct); putchar(' '); hex(ss, sizeof ss); }
        } else if (op && x && y && strcmp(op, "dec") == 0 && !unhex(x, strlen(x), ct, sizeof ct) &&
                   !unhex(y, strlen(y), sk, sizeof sk)) {
            ok = ultidem_hqc256_dec(ss, ct, sk) != -2;
            if (ok) hex(ss, sizeof ss);
        }
        if (!ok) printf("error");
        putchar('\n');
        fflush(stdout);
    }
    free(line);
    return 0;
}

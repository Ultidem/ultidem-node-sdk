/*
 * Native known-answer test of the HQC-256 C (ultidem_hqc256.c over PQClean):
 * replays every entry of a PQCkemKAT-format .rsp (the submission's
 * hqc-256_kat.rsp, or its first ten entries) through ultidem_hqc256_keypair,
 * _enc and _dec, drawing the randomness from the submission's KAT PRNG
 * (SHAKE-256 over the 48-byte seed then a domain byte 1; PQClean
 * test/common/hqckatrng.c) exactly as it is drawn there.
 *
 *   kat <file.rsp>     prints "kat: N entries match", exit 0; else exit 1
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fips202.h"
#include "ultidem_hqc256.h"

static shake256incctx rng;

static void rng_init(const uint8_t seed[48]) {
    uint8_t domain = 1;
    shake256_inc_init(&rng);
    shake256_inc_absorb(&rng, seed, 48);
    shake256_inc_absorb(&rng, &domain, 1);
    shake256_inc_finalize(&rng);
}

static int unhex(const char *hex, uint8_t *out, size_t n) {
    if (strlen(hex) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2X", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static char *field(FILE *f, const char *name) {
    static char *line = NULL;
    static size_t cap = 0;
    size_t len = strlen(name);
    while (getline(&line, &cap, f) > 0) {
        if (strncmp(line, name, len) == 0 && strncmp(line + len, " = ", 3) == 0) {
            line[strcspn(line, "\r\n")] = 0;
            return line + len + 3;
        }
    }
    return NULL;
}

static uint8_t pk[ULTIDEM_HQC256_PUBLICKEYBYTES], sk[ULTIDEM_HQC256_SECRETKEYBYTES];
static uint8_t ct[ULTIDEM_HQC256_CIPHERTEXTBYTES], ss[ULTIDEM_HQC256_BYTES], ss2[ULTIDEM_HQC256_BYTES];
static uint8_t want_pk[sizeof pk], want_sk[sizeof sk], want_ct[sizeof ct], want_ss[sizeof ss];

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: kat <file.rsp>\n"); return 2; }
    FILE *f = fopen(argv[1], "r");
    if (!f) { perror(argv[1]); return 2; }
    int n = 0;
    char *v;
    while ((v = field(f, "seed")) != NULL) {
        uint8_t seed[48], r112[ULTIDEM_HQC256_KEYGEN_RANDOMBYTES], r48[ULTIDEM_HQC256_ENCAPS_RANDOMBYTES];
        if (unhex(v, seed, 48)) return 1;
        if (!(v = field(f, "pk")) || unhex(v, want_pk, sizeof want_pk)) return 1;
        if (!(v = field(f, "sk")) || unhex(v, want_sk, sizeof want_sk)) return 1;
        if (!(v = field(f, "ct")) || unhex(v, want_ct, sizeof want_ct)) return 1;
        if (!(v = field(f, "ss")) || unhex(v, want_ss, sizeof want_ss)) return 1;
        rng_init(seed);
        shake256_inc_squeeze(r112, sizeof r112, &rng);
        shake256_inc_squeeze(r48, sizeof r48, &rng);
        shake256_inc_ctx_release(&rng);
        if (ultidem_hqc256_keypair(pk, sk, r112) || memcmp(pk, want_pk, sizeof pk) || memcmp(sk, want_sk, sizeof sk)) {
            printf("kat %d: key pair differs\n", n); return 1;
        }
        if (ultidem_hqc256_enc(ct, ss, pk, r48) || memcmp(ct, want_ct, sizeof ct) || memcmp(ss, want_ss, sizeof ss)) {
            printf("kat %d: encapsulation differs\n", n); return 1;
        }
        if (ultidem_hqc256_dec(ss2, ct, sk) != 0 || memcmp(ss2, want_ss, sizeof ss)) {
            printf("kat %d: decapsulation differs\n", n); return 1;
        }
        n++;
    }
    fclose(f);
    if (n == 0) { printf("kat: no entries\n"); return 1; }
    printf("kat: %d entries match\n", n);
    return 0;
}

/*
 * Statistical timing test of HQC-256 decapsulation (dudect style: Reparaz,
 * Balasch, Verbauwhede, "Dude, is my code constant time?", DATE 2017).
 *
 * Two classes of input are decapsulated in random interleaved order and the
 * times compared with Welch's t-test; a |t| that stays small over many
 * samples means no detectable difference. Two experiments:
 *   valid-vs-invalid: honest ciphertexts against tampered ones (one random
 *     bit of u, v or the salt changed: the decoder then works on a different
 *     error, and the re-encryption check rejects), the rejection leak of past
 *     HQC attacks;
 *   fixed-vs-random:  one honest ciphertext over and over, against honest
 *     ciphertexts drawn from a pool.
 * As in dudect the t is also taken over the measurements below several
 * percentiles (cropping the long tail of interrupts); the largest |t| is the
 * result. |t| < 10 passes.
 *
 *   dudect [measurements per experiment]   (default 20000; about 12 ms each natively)
 */
#define _POSIX_C_SOURCE 199309L
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ultidem_hqc256.h"

#if defined(__x86_64__)
#include <x86intrin.h>
static inline uint64_t now(void) {
    unsigned aux;
    _mm_lfence();
    uint64_t t = __rdtscp(&aux);
    _mm_lfence();
    return t;
}
#else
static inline uint64_t now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}
#endif

#define POOL 512
#define CROPS 6
static const double PERCENTILES[CROPS] = { 1.0, 0.99, 0.95, 0.90, 0.75, 0.50 };

typedef struct { double n[2], mean[2], m2[2]; } welch;

static void welch_add(welch *w, int c, double x) {
    w->n[c] += 1;
    double d = x - w->mean[c];
    w->mean[c] += d / w->n[c];
    w->m2[c] += d * (x - w->mean[c]);
}

static double welch_t(const welch *w) {
    if (w->n[0] < 2 || w->n[1] < 2) return 0;
    double v0 = w->m2[0] / (w->n[0] - 1), v1 = w->m2[1] / (w->n[1] - 1);
    return (w->mean[0] - w->mean[1]) / sqrt(v0 / w->n[0] + v1 / w->n[1]);
}

static uint64_t rng_state = 0x9e3779b97f4a7c15u;
static uint64_t rnd(void) { /* xorshift64*: test inputs only */
    rng_state ^= rng_state >> 12; rng_state ^= rng_state << 25; rng_state ^= rng_state >> 27;
    return rng_state * 0x2545f4914f6cdd1du;
}
static void fill(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rnd(); }

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static uint8_t pk[ULTIDEM_HQC256_PUBLICKEYBYTES], sk[ULTIDEM_HQC256_SECRETKEYBYTES];
static uint8_t pool[POOL][ULTIDEM_HQC256_CIPHERTEXTBYTES];
static uint8_t input[ULTIDEM_HQC256_CIPHERTEXTBYTES];

/* experiment 0: valid vs invalid; 1: fixed vs random */
static double run(int experiment, long measurements) {
    uint8_t ss[ULTIDEM_HQC256_BYTES];
    long warm = measurements / 10 < 2000 ? measurements / 10 : 2000;
    uint64_t *first = malloc(sizeof(uint64_t) * (size_t)warm);
    uint64_t cut[CROPS];
    welch w[CROPS];
    memset(w, 0, sizeof w);
    for (long i = 0; i < measurements + warm; i++) {
        int c = (int)(rnd() & 1);
        const uint8_t *src = experiment == 1 && c == 0 ? pool[0] : pool[rnd() % POOL];
        memcpy(input, src, sizeof input);
        if (experiment == 0 && c == 1) {
            size_t at = (size_t)(rnd() % ULTIDEM_HQC256_CIPHERTEXTBYTES);
            input[at] ^= (uint8_t)(1u << (rnd() & 7));
        }
        uint64_t t0 = now();
        ultidem_hqc256_dec(ss, input, sk);
        uint64_t t1 = now();
        uint64_t dt = t1 - t0;
        if (i < warm) {
            first[i] = dt;
            if (i == warm - 1) {
                qsort(first, (size_t)warm, sizeof *first, cmp_u64);
                for (int k = 0; k < CROPS; k++)
                    cut[k] = PERCENTILES[k] >= 1.0 ? UINT64_MAX : first[(size_t)(PERCENTILES[k] * (double)(warm - 1))];
            }
            continue;
        }
        for (int k = 0; k < CROPS; k++)
            if (dt <= cut[k]) welch_add(&w[k], c, (double)dt);
    }
    free(first);
    double worst = 0;
    for (int k = 0; k < CROPS; k++) {
        double t = welch_t(&w[k]);
        printf("    crop %3.0f%%: n=%.0f/%.0f mean=%.0f/%.0f t=%+.2f\n", PERCENTILES[k] * 100,
               w[k].n[0], w[k].n[1], w[k].mean[0], w[k].mean[1], t);
        if (fabs(t) > fabs(worst)) worst = t;
    }
    return worst;
}

int main(int argc, char **argv) {
    long measurements = argc > 1 ? atol(argv[1]) : 20000;
    uint8_t seed[ULTIDEM_HQC256_KEYGEN_RANDOMBYTES], e[ULTIDEM_HQC256_ENCAPS_RANDOMBYTES], ss[64];
    rng_state ^= (uint64_t)time(NULL);
    fill(seed, sizeof seed);
    if (ultidem_hqc256_keypair(pk, sk, seed) != 0) return 2;
    for (int i = 0; i < POOL; i++) {
        fill(e, sizeof e);
        if (ultidem_hqc256_enc(pool[i], ss, pk, e) != 0) return 3;
    }
    const char *names[2] = { "valid-vs-invalid", "fixed-vs-random" };
    int failed = 0;
    for (int x = 0; x < 2; x++) {
        printf("%s (%ld measurements, %s):\n", names[x], measurements,
#if defined(__x86_64__)
               "rdtscp cycles"
#else
               "ns"
#endif
        );
        double t = run(x, measurements);
        int ok = fabs(t) < 10;
        printf("  %s: max |t| = %.2f: %s\n", names[x], fabs(t), ok ? "pass" : "FAIL (|t| >= 10)");
        failed |= !ok;
    }
    return failed;
}

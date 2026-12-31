/*
 * Constant-time check of HQC-256 under valgrind memcheck (ctgrind style).
 *
 * Every secret is marked undefined with VALGRIND_MAKE_MEM_UNDEFINED before it
 * is used: the key-pair randomness that becomes the secret key (sk_seed,
 * sigma), the encapsulation randomness (m, salt), and the secret key going
 * into decapsulation. Memcheck then reports every conditional branch and every
 * memory address that depends on one of them ("Conditional jump or move
 * depends on uninitialised value(s)", "Use of uninitialised value of size
 * N"). Run with --error-exitcode so any report fails the check.
 *
 * Decapsulation runs on an honest ciphertext and on tampered ones (u, v and
 * the salt each changed), so the decoder, the re-encryption comparison and
 * the implicit-rejection select are all exercised on both paths.
 *
 * The public key is public: it is marked defined again once made, and the
 * shared secrets are only compared after being marked defined (the test's own
 * comparison is not the code under test).
 */
#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

#include "ultidem_hqc256.h"

#define SECRET(p, n) VALGRIND_MAKE_MEM_UNDEFINED((p), (n))
#define PUBLIC(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))

static uint8_t pk[ULTIDEM_HQC256_PUBLICKEYBYTES];
static uint8_t sk[ULTIDEM_HQC256_SECRETKEYBYTES];
static uint8_t ct[ULTIDEM_HQC256_CIPHERTEXTBYTES];
static uint8_t bad[ULTIDEM_HQC256_CIPHERTEXTBYTES];
static uint8_t ss_e[ULTIDEM_HQC256_BYTES];
static uint8_t ss_d[ULTIDEM_HQC256_BYTES];

int main(void) {
    uint8_t seed[ULTIDEM_HQC256_KEYGEN_RANDOMBYTES];
    uint8_t entropy[ULTIDEM_HQC256_ENCAPS_RANDOMBYTES];
    int failures = 0;
    for (int round = 0; round < 3; round++) {
        for (size_t i = 0; i < sizeof seed; i++) seed[i] = (uint8_t)(31 * i + 7 * round + 1);
        for (size_t i = 0; i < sizeof entropy; i++) entropy[i] = (uint8_t)(17 * i + 5 * round + 3);

        /* sk_seed (40) and sigma (32) are secret; pk_seed (40) is public. */
        SECRET(seed, 72);
        if (ultidem_hqc256_keypair(pk, sk, seed) != 0) return 2;
        PUBLIC(pk, sizeof pk);
        PUBLIC(sk + 72, sizeof sk - 72); /* the public key appended to sk */

        SECRET(entropy, sizeof entropy);
        if (ultidem_hqc256_enc(ct, ss_e, pk, entropy) != 0) return 3;
        PUBLIC(ct, sizeof ct);

        SECRET(sk, 72);
        ultidem_hqc256_dec(ss_d, ct, sk);
        PUBLIC(ss_d, sizeof ss_d);
        PUBLIC(ss_e, sizeof ss_e);
        if (memcmp(ss_e, ss_d, sizeof ss_d) != 0) { puts("honest decapsulation differs"); failures++; }

        /* Tampered: a bit of u, of v, of the salt. */
        const size_t at[3] = { 11, 7205 + 13, sizeof ct - 3 };
        for (int t = 0; t < 3; t++) {
            memcpy(bad, ct, sizeof ct);
            bad[at[t]] ^= 0x10;
            SECRET(sk, 72);
            ultidem_hqc256_dec(ss_d, bad, sk);
            PUBLIC(ss_d, sizeof ss_d);
            if (memcmp(ss_e, ss_d, sizeof ss_d) == 0) { puts("tampered ciphertext was accepted"); failures++; }
        }
    }
    printf("ctgrind: 3 rounds of keypair, encaps, decaps (1 honest, 3 tampered)%s\n", failures ? ": FAILED" : "");
    return failures ? 1 : 0;
}

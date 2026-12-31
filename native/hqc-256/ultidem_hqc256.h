/*
 * HQC-256 for kem-1: the one C interface the
 * WASM build (SDK, extension, website, IdP, gateway) and the phone's native
 * module (Android JNI, iOS Swift) both compile, over the same PQClean source,
 * changed only by the ULTIDEM_CT_HIDE barriers of pqclean-ultidem.patch
 * (ultidem_ct.h: clang otherwise compiles some secret masks to branches).
 *
 * Source: PQClean (github.com/PQClean/PQClean), commit
 * 0586a824fc0d49df0b6b6e9179d8d15d06d0974f (2026-08-04, the last before the
 * repository was archived), crypto_kem/hqc-256/clean: "hqc-submission_2023-04-30
 * via https://github.com/SWilson4/package-pqclean/tree/9b509aa7/hqc" (META.yml),
 * i.e. the round-4 submission of 2023-04-30 with PQClean's decapsulation fix
 * 99630892b15a1d7af18e057a933b31a8d0ece242 (2024-12-10). Plus PQClean
 * common/fips202.{c,h} and common/randombytes.h from the same commit.
 *
 * The C never draws randomness of its own. Every byte PQClean asks
 * `randombytes` for comes from the caller, in the order PQClean asks for it:
 *   keygen:  sk_seed (40), sigma (32), pk_seed (40)    = 112 bytes
 *   encaps:  m (32), salt (16)                         =  48 bytes
 * so a key pair is reproducible from its 112 bytes (kem-1 keeps those, not
 * the 7,317-byte expanded secret), and the submission's known-answer tests can
 * be replayed by feeding its PRNG's output through the same door.
 */
#ifndef ULTIDEM_HQC256_H
#define ULTIDEM_HQC256_H

#include <stddef.h>
#include <stdint.h>

#define ULTIDEM_HQC256_PUBLICKEYBYTES 7245
#define ULTIDEM_HQC256_SECRETKEYBYTES 7317
#define ULTIDEM_HQC256_CIPHERTEXTBYTES 14421
#define ULTIDEM_HQC256_BYTES 64
#define ULTIDEM_HQC256_KEYGEN_RANDOMBYTES 112
#define ULTIDEM_HQC256_ENCAPS_RANDOMBYTES 48

/* 0 on success; -1 if PQClean asked for a different number of random bytes
 * than the caller supplied (a build that does not match this interface). */
int ultidem_hqc256_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed112);

int ultidem_hqc256_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                       const uint8_t *entropy48);

/* Writes the shared secret, or PQClean's implicit-rejection value when the
 * ciphertext does not re-encrypt. Returns PQClean's result (0 or -1); kem-1
 * ignores it on purpose (the AEAD tag decides), so the two cases are one. */
int ultidem_hqc256_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

#endif

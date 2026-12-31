/*
 * See ultidem_hqc256.h for what this is and where the HQC source comes from.
 *
 * The PQClean files are compiled with only the ULTIDEM_CT_HIDE barriers of
 * pqclean-ultidem.patch; this file supplies the one
 * symbol they expect from outside (PQCLEAN_randombytes) as a tape the caller
 * fills, and checks that each operation consumed exactly the tape it was given.
 */
#include "ultidem_hqc256.h"

#include <string.h>

#include "api.h"
#include "randombytes.h"
#include "ultidem_ct.h"

static const uint8_t *tape;
static size_t tape_len;
static size_t tape_at;
static int tape_overrun;

int randombytes(uint8_t *output, size_t n) {
    if (tape == NULL || n > tape_len - tape_at) {
        /* Never invent bytes: zero the output and fail the operation. */
        memset(output, 0, n);
        tape_overrun = 1;
        return -1;
    }
    memcpy(output, tape + tape_at, n);
    tape_at += n;
    return 0;
}

static void tape_load(const uint8_t *bytes, size_t n) {
    tape = bytes;
    tape_len = n;
    tape_at = 0;
    tape_overrun = 0;
}

static int tape_done(void) {
    int ok = !tape_overrun && tape_at == tape_len;
    tape = NULL;
    tape_len = 0;
    tape_at = 0;
    tape_overrun = 0;
    return ok ? 0 : -1;
}

int ultidem_hqc256_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed112) {
    tape_load(seed112, ULTIDEM_HQC256_KEYGEN_RANDOMBYTES);
    PQCLEAN_HQC256_CLEAN_crypto_kem_keypair(pk, sk);
    return tape_done();
}

int ultidem_hqc256_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                       const uint8_t *entropy48) {
    tape_load(entropy48, ULTIDEM_HQC256_ENCAPS_RANDOMBYTES);
    PQCLEAN_HQC256_CLEAN_crypto_kem_enc(ct, ss, pk);
    return tape_done();
}

int ultidem_hqc256_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    tape_load(NULL, 0);
    int result = PQCLEAN_HQC256_CLEAN_crypto_kem_dec(ss, ct, sk);
    if (tape_done() != 0) {
        return -2;
    }
    return result;
}

#if defined(__wasm__)
/*
 * The WASM exports. One static buffer holds every input and output, so the
 * JavaScript side needs no allocator: it writes inputs at the offsets below,
 * calls, and reads outputs.
 */
#define IO_PK 0
#define IO_SK (IO_PK + ULTIDEM_HQC256_PUBLICKEYBYTES)
#define IO_CT (IO_SK + ULTIDEM_HQC256_SECRETKEYBYTES)
#define IO_SS (IO_CT + ULTIDEM_HQC256_CIPHERTEXTBYTES)
#define IO_RND (IO_SS + ULTIDEM_HQC256_BYTES)
#define IO_SIZE (IO_RND + ULTIDEM_HQC256_KEYGEN_RANDOMBYTES)

static uint8_t io[IO_SIZE];

__attribute__((export_name("io"))) uint8_t *wasm_io(void) {
    return io;
}

__attribute__((export_name("keypair"))) int wasm_keypair(void) {
    return ultidem_hqc256_keypair(io + IO_PK, io + IO_SK, io + IO_RND);
}

__attribute__((export_name("enc"))) int wasm_enc(void) {
    return ultidem_hqc256_enc(io + IO_CT, io + IO_SS, io + IO_PK, io + IO_RND);
}

__attribute__((export_name("dec"))) int wasm_dec(void) {
    return ultidem_hqc256_dec(io + IO_SS, io + IO_CT, io + IO_SK);
}
#endif

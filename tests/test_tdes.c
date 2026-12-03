/* test_tdes.c - Triple DES (EDE) tests. */
#include "des/des.h"
#include "test.h"
#include "vectors/openssl_vectors.h"

static void test_openssl_vectors(void)
{
    size_t n = sizeof OPENSSL_TDES_VECTORS / sizeof OPENSSL_TDES_VECTORS[0];
    for (size_t i = 0; i < n; i++) {
        const tdes_vector *v = &OPENSSL_TDES_VECTORS[i];
        tdes_ctx ctx;
        uint8_t out[8];
        CHECK(tdes_init(&ctx, v->key, v->keylen, 0) == DES_OK);
        tdes_encrypt_block(&ctx, v->pt, out);
        CHECK_BYTES(out, v->ct, 8, v->name);
        tdes_decrypt_block(&ctx, v->ct, out);
        CHECK_BYTES(out, v->pt, 8, v->name);
    }
}

/* The keying options agree with each other and with single DES. */
static void test_keying_options(void)
{
    uint64_t seed = 0x7DE5ULL;
    for (int i = 0; i < 100; i++) {
        uint8_t k[24], k3[24], p[8], a[8], b[8];
        test_rand_bytes(&seed, k, 24);
        test_rand_bytes(&seed, p, 8);

        /* 2-key == 3-key with K3 = K1. */
        memcpy(k3, k, 16);
        memcpy(k3 + 16, k, 8);
        tdes_ctx t2, t3;
        tdes_init(&t2, k, 16, 0);
        tdes_init(&t3, k3, 24, 0);
        tdes_encrypt_block(&t2, p, a);
        tdes_encrypt_block(&t3, p, b);
        CHECK_BYTES(a, b, 8, "2-key == 3-key with K3 = K1");

        /* 1-key == single DES. */
        des_ctx d;
        tdes_ctx t1;
        des_init(&d, k, 0);
        tdes_init(&t1, k, 8, 0);
        des_encrypt_block(&d, p, a);
        tdes_encrypt_block(&t1, p, b);
        CHECK_BYTES(a, b, 8, "1-key TDEA == DES");

        /* Round trip, in place. */
        memcpy(a, p, 8);
        tdes_init(&t3, k, 24, 0);
        tdes_encrypt_block(&t3, a, a);
        tdes_decrypt_block(&t3, a, a);
        CHECK_BYTES(a, p, 8, "TDEA round trip");
    }
}

static void test_errors_and_strict(void)
{
    tdes_ctx c;
    uint8_t k[24];
    uint64_t seed = 0x99ULL;
    test_rand_bytes(&seed, k, 24);

    CHECK(tdes_init(&c, k, 0, 0) == DES_ERR_KEYLEN);
    CHECK(tdes_init(&c, k, 12, 0) == DES_ERR_KEYLEN);
    CHECK(tdes_init(&c, k, 32, 0) == DES_ERR_KEYLEN);
    CHECK(tdes_init(NULL, k, 24, 0) == DES_ERR_NULL);
    CHECK(tdes_init(&c, NULL, 24, 0) == DES_ERR_NULL);

    CHECK(tdes_init(&c, k, 24, DES_FLAG_STRICT) == DES_OK);
    CHECK(tdes_init(&c, k, 16, DES_FLAG_STRICT) == DES_OK);
    CHECK(tdes_init(&c, k, 8, DES_FLAG_STRICT) == DES_ERR_WEAK_KEY);

    /* K1 == K2 (ignoring parity) collapses to single DES. */
    uint8_t d[24];
    memcpy(d, k, 24);
    memcpy(d + 8, k, 8);
    d[9] ^= 0x01;                              /* differ only in a parity bit */
    CHECK(tdes_init(&c, d, 24, 0) == DES_OK);
    CHECK(tdes_init(&c, d, 24, DES_FLAG_STRICT) == DES_ERR_WEAK_KEY);

    /* K2 == K3. */
    memcpy(d, k, 24);
    memcpy(d + 16, k + 8, 8);
    CHECK(tdes_init(&c, d, 24, DES_FLAG_STRICT) == DES_ERR_WEAK_KEY);

    /* A weak key part. */
    memcpy(d, k, 24);
    memset(d + 8, 0x01, 8);
    CHECK(tdes_init(&c, d, 24, DES_FLAG_STRICT) == DES_ERR_WEAK_KEY);

    tdes_init(&c, k, 24, 0);
    tdes_ctx_wipe(&c);
    tdes_ctx zero;
    memset(&zero, 0, sizeof zero);
    CHECK(memcmp(&c, &zero, sizeof c) == 0);
}

void suite_tdes(void)
{
    test_openssl_vectors();
    test_keying_options();
    test_errors_and_strict();
}

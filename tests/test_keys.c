/* test_keys.c - Weak keys, parity helpers, strict mode, API edge cases. */
#include "des/des.h"
#include "test.h"

static const uint8_t WEAK[4][8] = {
    { 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01 },
    { 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE },
    { 0xE0, 0xE0, 0xE0, 0xE0, 0xF1, 0xF1, 0xF1, 0xF1 },
    { 0x1F, 0x1F, 0x1F, 0x1F, 0x0E, 0x0E, 0x0E, 0x0E },
};

static const uint8_t SEMI_WEAK[6][2][8] = {
    { { 0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE }, { 0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01 } },
    { { 0x1F, 0xE0, 0x1F, 0xE0, 0x0E, 0xF1, 0x0E, 0xF1 }, { 0xE0, 0x1F, 0xE0, 0x1F, 0xF1, 0x0E, 0xF1, 0x0E } },
    { { 0x01, 0xE0, 0x01, 0xE0, 0x01, 0xF1, 0x01, 0xF1 }, { 0xE0, 0x01, 0xE0, 0x01, 0xF1, 0x01, 0xF1, 0x01 } },
    { { 0x1F, 0xFE, 0x1F, 0xFE, 0x0E, 0xFE, 0x0E, 0xFE }, { 0xFE, 0x1F, 0xFE, 0x1F, 0xFE, 0x0E, 0xFE, 0x0E } },
    { { 0x01, 0x1F, 0x01, 0x1F, 0x01, 0x0E, 0x01, 0x0E }, { 0x1F, 0x01, 0x1F, 0x01, 0x0E, 0x01, 0x0E, 0x01 } },
    { { 0xE0, 0xFE, 0xE0, 0xFE, 0xF1, 0xFE, 0xF1, 0xFE }, { 0xFE, 0xE0, 0xFE, 0xE0, 0xFE, 0xF1, 0xFE, 0xF1 } },
};

/*
 * Check the defining properties directly, so the key lists above (and the
 * copy in src/util.c) are verified by the cipher itself, not by memory:
 *   weak:      E_k(E_k(x)) = x
 *   semi-weak: E_k2(E_k1(x)) = x
 */
static void test_weak_properties(void)
{
    uint64_t seed = 0xBADC0DEULL;
    uint8_t x[8], y[8];

    for (int i = 0; i < 4; i++) {
        des_ctx c;
        CHECK(des_init(&c, WEAK[i], 0) == DES_OK);
        for (int t = 0; t < 8; t++) {
            test_rand_bytes(&seed, x, 8);
            des_encrypt_block(&c, x, y);
            des_encrypt_block(&c, y, y);
            CHECK_BYTES(y, x, 8, "weak key: E_k(E_k(x)) == x");
        }
        CHECK(des_key_is_weak(WEAK[i]));
    }

    for (int i = 0; i < 6; i++) {
        des_ctx a, b;
        des_init(&a, SEMI_WEAK[i][0], 0);
        des_init(&b, SEMI_WEAK[i][1], 0);
        for (int t = 0; t < 8; t++) {
            test_rand_bytes(&seed, x, 8);
            des_encrypt_block(&a, x, y);
            des_encrypt_block(&b, y, y);
            CHECK_BYTES(y, x, 8, "semi-weak pair: E_k2(E_k1(x)) == x");
        }
        CHECK(des_key_is_weak(SEMI_WEAK[i][0]));
        CHECK(des_key_is_weak(SEMI_WEAK[i][1]));
    }
}

static void test_weak_detection(void)
{
    /* Parity bits do not matter for detection. */
    uint8_t k[8];
    memcpy(k, WEAK[2], 8);
    for (int j = 0; j < 8; j++)
        k[j] ^= 0x01;
    CHECK(des_key_is_weak(k));

    /* Random keys are (almost surely) not weak. */
    uint64_t seed = 0x1234ULL;
    for (int i = 0; i < 200; i++) {
        test_rand_bytes(&seed, k, 8);
        CHECK(!des_key_is_weak(k));
    }
    CHECK(!des_key_is_weak(NULL));
}

static void test_parity(void)
{
    uint64_t seed = 0xABCDEFULL;
    for (int i = 0; i < 100; i++) {
        uint8_t k[8], orig[8];
        test_rand_bytes(&seed, k, 8);
        memcpy(orig, k, 8);
        des_key_set_parity(k);
        CHECK(des_key_check_parity(k));
        for (int j = 0; j < 8; j++)
            CHECK((k[j] & 0xFE) == (orig[j] & 0xFE));   /* only bit 8 changes */
    }
    const uint8_t good[8] = { 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
    const uint8_t bad[8]  = { 0x12, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
    CHECK(des_key_check_parity(good));
    CHECK(!des_key_check_parity(bad));
}

static void test_strict_and_api(void)
{
    des_ctx c;
    const uint8_t key[8] = { 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };

    CHECK(des_init(&c, WEAK[0], 0) == DES_OK);               /* accepted by default */
    CHECK(des_init(&c, WEAK[0], DES_FLAG_STRICT) == DES_ERR_WEAK_KEY);
    CHECK(des_init(&c, SEMI_WEAK[3][1], DES_FLAG_STRICT) == DES_ERR_WEAK_KEY);
    CHECK(des_init(&c, key, DES_FLAG_STRICT) == DES_OK);

    CHECK(des_init(NULL, key, 0) == DES_ERR_NULL);
    CHECK(des_init(&c, NULL, 0) == DES_ERR_NULL);

    /* Wipe zeroes the whole context. */
    des_init(&c, key, 0);
    des_ctx_wipe(&c);
    des_ctx zero;
    memset(&zero, 0, sizeof zero);
    CHECK(memcmp(&c, &zero, sizeof c) == 0);
    des_ctx_wipe(NULL);                                        /* must not crash */

    /* Every status has a string. */
    for (int s = DES_OK; s <= DES_ERR_BUFFER; s++)
        CHECK(strcmp(des_status_str((des_status)s), "unknown status") != 0);
}

void suite_keys(void)
{
    test_weak_properties();
    test_weak_detection();
    test_parity();
    test_strict_and_api();
}

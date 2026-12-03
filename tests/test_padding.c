/* test_padding.c - PKCS#7 padding and mode/stream API edge cases. */
#include "des/des.h"
#include "test.h"

static const uint8_t KEY[8] = { 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
static const uint8_t KEY24[24] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
    0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01,
    0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23 };
static const uint8_t IV[8] = { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7 };

/* ---- des_pkcs7_check on its own ------------------------------------------ */

static void test_check_function(void)
{
    uint8_t blk[8];
    size_t dl;

    CHECK(des_pkcs7_pad_len(0) == 8);
    CHECK(des_pkcs7_pad_len(1) == 7);
    CHECK(des_pkcs7_pad_len(7) == 1);
    CHECK(des_pkcs7_pad_len(8) == 8);
    CHECK(des_pkcs7_pad_len(13) == 3);

    for (unsigned n = 1; n <= 8; n++) {
        memset(blk, 0x5A, 8);
        memset(blk + 8 - n, (int)n, n);
        CHECK(des_pkcs7_check(blk, &dl) == DES_OK);
        CHECK(dl == 8 - n);

        /* Corrupt each pad byte in turn. */
        for (unsigned k = 0; k < n; k++) {
            uint8_t bad[8];
            memcpy(bad, blk, 8);
            bad[7 - k] ^= 0x10;
            CHECK(des_pkcs7_check(bad, &dl) == DES_ERR_PADDING);
        }
    }

    memset(blk, 0, 8);
    CHECK(des_pkcs7_check(blk, &dl) == DES_ERR_PADDING);      /* last byte 0 */
    memset(blk, 9, 8);
    CHECK(des_pkcs7_check(blk, &dl) == DES_ERR_PADDING);      /* 9 > 8 */
    memset(blk, 0xFF, 8);
    CHECK(des_pkcs7_check(blk, &dl) == DES_ERR_PADDING);
    CHECK(des_pkcs7_check(NULL, &dl) == DES_ERR_NULL);
    CHECK(des_pkcs7_check(blk, NULL) == DES_ERR_NULL);
}

/*
 * Encrypt a hand-made last block without padding, then decrypt it with
 * PKCS#7 checking: this is how bad padding reaches the decryptor.
 */
static des_status decrypt_crafted(des_mode mode, const uint8_t last[8],
                                  uint8_t *out, size_t *outlen)
{
    uint8_t pt[16], ct[16];
    size_t clen = sizeof ct;
    memset(pt, 0x33, 8);
    memcpy(pt + 8, last, 8);
    const uint8_t *iv = mode == DES_MODE_ECB ? NULL : IV;
    size_t ivlen = mode == DES_MODE_ECB ? 0 : 8;
    des_crypt(DES_ALG_DES, mode, DES_PAD_NONE, DES_ENCRYPT, KEY, 8, iv, ivlen, pt, 16, ct, &clen, 0);
    return des_crypt(DES_ALG_DES, mode, DES_PAD_PKCS7, DES_DECRYPT, KEY, 8, iv, ivlen,
                     ct, 16, out, outlen, 0);
}

static void test_crafted_padding(void)
{
    static const struct { uint8_t last[8]; des_status want; size_t len; } CASES[] = {
        { { 0xAA, 0xAA, 0xAA, 0x05, 0x05, 0x05, 0x05, 0x05 }, DES_OK, 11 },
        { { 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08 }, DES_OK, 8 },
        { { 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x01 }, DES_OK, 15 },
        { { 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x00 }, DES_ERR_PADDING, 0 },
        { { 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09 }, DES_ERR_PADDING, 0 },
        { { 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x03, 0x02, 0x03 }, DES_ERR_PADDING, 0 },
        { { 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0x01, 0x02 }, DES_ERR_PADDING, 0 },
        { { 0x07, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08 }, DES_ERR_PADDING, 0 },
    };

    for (int m = 0; m < 2; m++) {
        des_mode mode = m ? DES_MODE_CBC : DES_MODE_ECB;
        for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
            uint8_t out[16];
            size_t olen = sizeof out;
            memset(out, 0xEE, sizeof out);
            des_status st = decrypt_crafted(mode, CASES[i].last, out, &olen);
            CHECK(st == CASES[i].want);
            if (st == DES_OK) {
                CHECK(olen == CASES[i].len);
            } else {
                /* On failure the whole output buffer that was used is zeroed. */
                uint8_t zero[16] = { 0 };
                CHECK(olen == 0);
                CHECK_BYTES(out, zero, 16, "output zeroed on padding failure");
            }
        }
    }
}

static void test_lengths(void)
{
    uint8_t in[24] = { 0 }, out[32];
    size_t olen;

    /* PKCS#7 decrypt needs a non-empty whole number of blocks. */
    for (size_t n = 0; n < 24; n++) {
        if (n % 8 == 0 && n > 0)
            continue;
        olen = sizeof out;
        CHECK(des_crypt(DES_ALG_DES, DES_MODE_CBC, DES_PAD_PKCS7, DES_DECRYPT, KEY, 8, IV, 8,
                        in, n, out, &olen, 0) == DES_ERR_LENGTH);
    }
    /* No padding: ECB/CBC need whole blocks in both directions. */
    olen = sizeof out;
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_ECB, DES_PAD_NONE, DES_ENCRYPT, KEY, 8, NULL, 0,
                    in, 5, out, &olen, 0) == DES_ERR_LENGTH);
    olen = sizeof out;
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_CBC, DES_PAD_NONE, DES_DECRYPT, KEY, 8, IV, 8,
                    in, 12, out, &olen, 0) == DES_ERR_LENGTH);
    /* Empty input without padding is fine and gives empty output. */
    olen = sizeof out;
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_CBC, DES_PAD_NONE, DES_ENCRYPT, KEY, 8, IV, 8,
                    NULL, 0, out, &olen, 0) == DES_OK);
    CHECK(olen == 0);
    /* Empty input with PKCS#7 encrypts to one full pad block. */
    olen = sizeof out;
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_CBC, DES_PAD_PKCS7, DES_ENCRYPT, KEY, 8, IV, 8,
                    NULL, 0, out, &olen, 0) == DES_OK);
    CHECK(olen == 8);
    /* Streaming: a PKCS#7 decrypt that never got a full block fails at final. */
    des_stream s;
    CHECK(des_stream_init(&s, DES_ALG_DES, DES_MODE_ECB, DES_PAD_PKCS7, DES_DECRYPT,
                          KEY, 8, NULL, 0, 0) == DES_OK);
    olen = sizeof out;
    CHECK(des_stream_update(&s, in, 5, out, &olen) == DES_OK && olen == 0);
    olen = 8;
    CHECK(des_stream_final(&s, out, &olen) == DES_ERR_LENGTH);
}

static void test_arguments(void)
{
    uint8_t in[16] = { 0 }, out[32];
    size_t olen = sizeof out;
    des_stream s;

#define INIT(alg, mode, pad, key, klen, iv, ivlen) \
    des_stream_init(&s, (alg), (mode), (pad), DES_ENCRYPT, (key), (klen), (iv), (ivlen), 0)

    CHECK(INIT(DES_ALG_DES, DES_MODE_CBC, DES_PAD_PKCS7, KEY, 8, IV, 8) == DES_OK);
    CHECK(INIT((des_alg)7, DES_MODE_CBC, DES_PAD_NONE, KEY, 8, IV, 8) == DES_ERR_ARG);
    CHECK(INIT(DES_ALG_DES, (des_mode)99, DES_PAD_NONE, KEY, 8, IV, 8) == DES_ERR_ARG);
    CHECK(INIT(DES_ALG_DES, DES_MODE_CBC, (des_padding)5, KEY, 8, IV, 8) == DES_ERR_ARG);
    CHECK(des_stream_init(&s, DES_ALG_DES, DES_MODE_CBC, DES_PAD_NONE, (des_dir)3,
                          KEY, 8, IV, 8, 0) == DES_ERR_ARG);
    CHECK(INIT(DES_ALG_DES, DES_MODE_CFB64, DES_PAD_PKCS7, KEY, 8, IV, 8) == DES_ERR_ARG);
    CHECK(INIT(DES_ALG_DES, DES_MODE_CTR, DES_PAD_PKCS7, KEY, 8, IV, 8) == DES_ERR_ARG);
    CHECK(INIT(DES_ALG_DES, DES_MODE_ECB, DES_PAD_NONE, KEY, 8, IV, 8) == DES_ERR_IVLEN);
    CHECK(INIT(DES_ALG_DES, DES_MODE_CBC, DES_PAD_NONE, KEY, 8, IV, 7) == DES_ERR_IVLEN);
    CHECK(INIT(DES_ALG_DES, DES_MODE_OFB, DES_PAD_NONE, KEY, 8, NULL, 8) == DES_ERR_NULL);
    CHECK(INIT(DES_ALG_DES, DES_MODE_CBC, DES_PAD_NONE, KEY24, 16, IV, 8) == DES_ERR_KEYLEN);
    CHECK(INIT(DES_ALG_TDES, DES_MODE_CBC, DES_PAD_NONE, KEY24, 12, IV, 8) == DES_ERR_KEYLEN);
    CHECK(INIT(DES_ALG_TDES, DES_MODE_CBC, DES_PAD_NONE, NULL, 24, IV, 8) == DES_ERR_NULL);
    CHECK(des_stream_init(NULL, DES_ALG_DES, DES_MODE_ECB, DES_PAD_NONE, DES_ENCRYPT,
                          KEY, 8, NULL, 0, 0) == DES_ERR_NULL);
#undef INIT

    /* Strict mode is passed through to key setup. */
    uint8_t weak[8];
    memset(weak, 0x01, 8);
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_ECB, DES_PAD_NONE, DES_ENCRYPT, weak, 8, NULL, 0,
                    in, 8, out, &olen, DES_FLAG_STRICT) == DES_ERR_WEAK_KEY);

    /* NULL handling in the one-shot call. */
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_ECB, DES_PAD_NONE, DES_ENCRYPT, KEY, 8, NULL, 0,
                    in, 8, out, NULL, 0) == DES_ERR_NULL);
    olen = sizeof out;
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_ECB, DES_PAD_NONE, DES_ENCRYPT, KEY, 8, NULL, 0,
                    NULL, 8, out, &olen, 0) == DES_ERR_NULL);
}

static void test_buffer_sizing(void)
{
    uint8_t in[13] = { 0 }, out[16];
    size_t olen;

    /* Size query: out = NULL. */
    olen = 0;
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_CBC, DES_PAD_PKCS7, DES_ENCRYPT, KEY, 8, IV, 8,
                    in, 13, NULL, &olen, 0) == DES_ERR_BUFFER);
    CHECK(olen == 16);
    olen = 15;
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_CBC, DES_PAD_PKCS7, DES_ENCRYPT, KEY, 8, IV, 8,
                    in, 13, out, &olen, 0) == DES_ERR_BUFFER);
    CHECK(olen == 16);
    olen = 0;
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_OFB, DES_PAD_NONE, DES_ENCRYPT, KEY, 8, IV, 8,
                    in, 13, NULL, &olen, 0) == DES_ERR_BUFFER);
    CHECK(olen == 13);
    olen = 0;
    CHECK(des_crypt(DES_ALG_DES, DES_MODE_CBC, DES_PAD_PKCS7, DES_DECRYPT, KEY, 8, IV, 8,
                    out, 16, NULL, &olen, 0) == DES_ERR_BUFFER);
    CHECK(olen == 16);                         /* upper bound for a decrypt */

    /* Streaming: a too-small buffer changes nothing; retrying works. */
    des_stream a, b;
    uint8_t msg[20], o1[32], o2[32];
    for (int i = 0; i < 20; i++) msg[i] = (uint8_t)i;
    des_stream_init(&a, DES_ALG_TDES, DES_MODE_CBC, DES_PAD_PKCS7, DES_ENCRYPT, KEY24, 24, IV, 8, 0);
    des_stream_init(&b, DES_ALG_TDES, DES_MODE_CBC, DES_PAD_PKCS7, DES_ENCRYPT, KEY24, 24, IV, 8, 0);
    size_t n1 = 8;
    CHECK(des_stream_update(&a, msg, 20, o1, &n1) == DES_ERR_BUFFER);
    CHECK(n1 == 16);
    CHECK(des_stream_update(&a, msg, 20, o1, &n1) == DES_OK && n1 == 16);
    size_t n2 = sizeof o2;
    CHECK(des_stream_update(&b, msg, 20, o2, &n2) == DES_OK && n2 == 16);
    size_t f1 = 4;
    CHECK(des_stream_final(&a, o1 + 16, &f1) == DES_ERR_BUFFER && f1 == 8);
    CHECK(des_stream_final(&a, o1 + 16, &f1) == DES_OK && f1 == 8);
    size_t f2 = 8;
    CHECK(des_stream_final(&b, o2 + 16, &f2) == DES_OK);
    CHECK_BYTES(o1, o2, 24, "retry after DES_ERR_BUFFER");

    /* A finished stream cannot be used again. */
    size_t z = sizeof o1;
    CHECK(des_stream_update(&a, msg, 1, o1, &z) == DES_ERR_ARG);
    z = 8;
    CHECK(des_stream_final(&a, o1, &z) == DES_ERR_ARG);
    des_stream_wipe(&a);
    des_stream_wipe(&b);
}

static void test_stream_in_place_rule(void)
{
    uint8_t buf[32] = { 0 };
    size_t olen;
    des_stream s;

    /* ECB with bytes buffered: in == out is refused. */
    des_stream_init(&s, DES_ALG_DES, DES_MODE_ECB, DES_PAD_NONE, DES_ENCRYPT, KEY, 8, NULL, 0, 0);
    olen = sizeof buf;
    CHECK(des_stream_update(&s, buf, 3, buf, &olen) == DES_OK);   /* nothing buffered yet */
    olen = sizeof buf;
    CHECK(des_stream_update(&s, buf, 13, buf, &olen) == DES_ERR_ARG);

    /* Stream modes allow in == out at any point. */
    des_stream_init(&s, DES_ALG_DES, DES_MODE_OFB, DES_PAD_NONE, DES_ENCRYPT, KEY, 8, IV, 8, 0);
    olen = sizeof buf;
    CHECK(des_stream_update(&s, buf, 3, buf, &olen) == DES_OK);
    olen = sizeof buf;
    CHECK(des_stream_update(&s, buf + 3, 13, buf + 3, &olen) == DES_OK);
    des_stream_wipe(&s);
}

void suite_padding(void)
{
    test_check_function();
    test_crafted_padding();
    test_lengths();
    test_arguments();
    test_buffer_sizing();
    test_stream_in_place_rule();
}

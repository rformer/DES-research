/* test_modes.c - Modes of operation: reference vectors, CTR, round trips, streaming. */
#include <stdlib.h>

#include "des/des.h"
#include "test.h"
#include "vectors/mode_vectors.h"

/* ---- Helpers ------------------------------------------------------------ */

static size_t parse_hex(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = strlen(hex) / 2;
    if (n > cap)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        for (int j = 0; j < 2; j++) {
            char c = hex[2 * i + (size_t)j];
            v <<= 4;
            if (c >= '0' && c <= '9')      v |= (unsigned)(c - '0');
            else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
            else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
        }
        out[i] = (uint8_t)v;
    }
    return n;
}

static size_t key_len_for(des_alg alg, int variant)
{
    static const size_t tdes_lens[3] = { 24, 16, 8 };
    return alg == DES_ALG_DES ? 8 : tdes_lens[variant % 3];
}

static int is_block_mode(des_mode m) { return m == DES_MODE_ECB || m == DES_MODE_CBC; }

/* All allowed (mode, padding) pairs. */
static const struct { des_mode mode; des_padding pad; } COMBOS[] = {
    { DES_MODE_ECB,   DES_PAD_NONE  }, { DES_MODE_ECB, DES_PAD_PKCS7 },
    { DES_MODE_CBC,   DES_PAD_NONE  }, { DES_MODE_CBC, DES_PAD_PKCS7 },
    { DES_MODE_CFB64, DES_PAD_NONE  }, { DES_MODE_OFB, DES_PAD_NONE  },
    { DES_MODE_CTR,   DES_PAD_NONE  },
};
#define NCOMBOS (sizeof COMBOS / sizeof COMBOS[0])

/* ---- OpenSSL reference vectors ------------------------------------------- */

static void test_reference_vectors(void)
{
    static uint8_t key[24], iv[8], pt[128], ct[136], out[136];
    size_t n = sizeof MODE_VECTORS / sizeof MODE_VECTORS[0];

    for (size_t i = 0; i < n; i++) {
        const mode_vector *v = &MODE_VECTORS[i];
        size_t klen  = parse_hex(v->key, key, sizeof key);
        size_t ivlen = parse_hex(v->iv, iv, sizeof iv);
        size_t ptlen = parse_hex(v->pt, pt, sizeof pt);
        size_t ctlen = parse_hex(v->ct, ct, sizeof ct);

        size_t olen = sizeof out;
        des_status st = des_crypt(v->alg, v->mode, v->pad, DES_ENCRYPT, key, klen,
                                  ivlen ? iv : NULL, ivlen, pt, ptlen, out, &olen, 0);
        CHECK(st == DES_OK);
        CHECK(olen == ctlen);
        CHECK_BYTES(out, ct, ctlen, v->name);

        olen = sizeof out;
        st = des_crypt(v->alg, v->mode, v->pad, DES_DECRYPT, key, klen,
                       ivlen ? iv : NULL, ivlen, ct, ctlen, out, &olen, 0);
        CHECK(st == DES_OK);
        CHECK(olen == ptlen);
        CHECK_BYTES(out, pt, ptlen, v->name);
    }
}

/* ---- CTR against an ECB-based reference ---------------------------------- */

static void ctr_reference(const tdes_ctx *k, const uint8_t iv[8],
                          const uint8_t *in, size_t n, uint8_t *out)
{
    uint8_t ctr[8], ks[8];
    memcpy(ctr, iv, 8);
    for (size_t i = 0; i < n; i++) {
        if (i % 8 == 0) {
            tdes_encrypt_block(k, ctr, ks);
            for (int j = 7; j >= 0; j--)
                if (++ctr[j] != 0)
                    break;
        }
        out[i] = (uint8_t)(in[i] ^ ks[i % 8]);
    }
}

static void test_ctr(void)
{
    uint64_t seed = 0xC7ULL;
    uint8_t key[24], iv[8], pt[200], ref[200], out[200];

    for (int t = 0; t < 40; t++) {
        size_t klen = key_len_for(DES_ALG_TDES, t);
        size_t n = (size_t)(test_rand(&seed) % sizeof pt);
        test_rand_bytes(&seed, key, sizeof key);
        test_rand_bytes(&seed, iv, 8);
        test_rand_bytes(&seed, pt, n);
        if (t < 4)                                 /* counter wraps 2^64 -> 0 */
            memset(iv, 0xFF, 8), iv[7] = (uint8_t)(0xFE - t);

        tdes_ctx k;
        tdes_init(&k, key, klen, 0);
        ctr_reference(&k, iv, pt, n, ref);

        size_t olen = sizeof out;
        CHECK(des_crypt(DES_ALG_TDES, DES_MODE_CTR, DES_PAD_NONE, DES_ENCRYPT,
                        key, klen, iv, 8, pt, n, out, &olen, 0) == DES_OK);
        CHECK(olen == n);
        CHECK_BYTES(out, ref, n, "CTR vs ECB reference");

        /* Single DES CTR == TDEA 1-key CTR with the same key. */
        uint8_t out2[200];
        olen = sizeof out2;
        tdes_init(&k, key, 8, 0);
        ctr_reference(&k, iv, pt, n, ref);
        CHECK(des_crypt(DES_ALG_DES, DES_MODE_CTR, DES_PAD_NONE, DES_ENCRYPT,
                        key, 8, iv, 8, pt, n, out2, &olen, 0) == DES_OK);
        CHECK_BYTES(out2, ref, n, "DES CTR vs ECB reference");
    }
}

/* ---- Round trips over every alg x mode x padding -------------------------- */

static void test_round_trips(void)
{
    static const size_t LENS[] = { 0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 255, 256, 1000, 4095, 4096 };
    static uint8_t key[24], iv[8], pt[4096], ct[4104], back[4104];
    uint64_t seed = 0xA11C0DEULL;
    int variant = 0;

    for (int a = 0; a < 2; a++) {
        des_alg alg = a ? DES_ALG_TDES : DES_ALG_DES;
        for (size_t c = 0; c < NCOMBOS; c++) {
            for (size_t l = 0; l < sizeof LENS / sizeof LENS[0]; l++) {
                size_t n = LENS[l];
                if (is_block_mode(COMBOS[c].mode) && COMBOS[c].pad == DES_PAD_NONE)
                    n -= n % 8;
                size_t klen = key_len_for(alg, variant++);
                size_t ivlen = COMBOS[c].mode == DES_MODE_ECB ? 0 : 8;
                test_rand_bytes(&seed, key, sizeof key);
                test_rand_bytes(&seed, iv, 8);
                test_rand_bytes(&seed, pt, n);

                size_t clen = sizeof ct, blen = sizeof back;
                CHECK(des_crypt(alg, COMBOS[c].mode, COMBOS[c].pad, DES_ENCRYPT, key, klen,
                                iv, ivlen, pt, n, ct, &clen, 0) == DES_OK);
                if (COMBOS[c].pad == DES_PAD_PKCS7)
                    CHECK(clen == (n / 8 + 1) * 8);
                else
                    CHECK(clen == n);
                CHECK(des_crypt(alg, COMBOS[c].mode, COMBOS[c].pad, DES_DECRYPT, key, klen,
                                iv, ivlen, ct, clen, back, &blen, 0) == DES_OK);
                CHECK(blen == n);
                if (!CHECK_BYTES(back, pt, n, "round trip"))
                    return;
            }
        }
    }
}

/* ---- Streaming with random chunking == one-shot -------------------------- */

static int stream_chunked(uint64_t *seed, des_alg alg, des_mode mode, des_padding pad,
                          des_dir dir, const uint8_t *key, size_t klen,
                          const uint8_t *iv, size_t ivlen,
                          const uint8_t *in, size_t n, uint8_t *out, size_t *outlen)
{
    des_stream s;
    size_t ip = 0, op = 0;
    if (des_stream_init(&s, alg, mode, pad, dir, key, klen, iv, ivlen, 0) != DES_OK)
        return 0;
    while (ip < n) {
        size_t chunk = (size_t)(test_rand(seed) % 20);      /* includes 0 */
        if (chunk > n - ip)
            chunk = n - ip;
        size_t w = chunk + 8;
        if (des_stream_update(&s, in + ip, chunk, out + op, &w) != DES_OK)
            return 0;
        CHECK(w <= chunk + 8);
        ip += chunk;
        op += w;
    }
    size_t w = 8;
    if (des_stream_final(&s, out + op, &w) != DES_OK)
        return 0;
    *outlen = op + w;
    des_stream_wipe(&s);
    return 1;
}

static void test_streaming(void)
{
    static uint8_t key[24], iv[8], pt[600], a[616], b[616], back[616];
    uint64_t seed = 0x57E4ULL;

    for (int t = 0; t < 300; t++) {
        des_alg alg = (t & 1) ? DES_ALG_TDES : DES_ALG_DES;
        size_t c = (size_t)t % NCOMBOS;
        des_mode mode = COMBOS[c].mode;
        des_padding pad = COMBOS[c].pad;
        size_t n = (size_t)(test_rand(&seed) % sizeof pt);
        if (is_block_mode(mode) && pad == DES_PAD_NONE)
            n -= n % 8;
        size_t klen = key_len_for(alg, t / 2);
        size_t ivlen = mode == DES_MODE_ECB ? 0 : 8;
        test_rand_bytes(&seed, key, sizeof key);
        test_rand_bytes(&seed, iv, 8);
        test_rand_bytes(&seed, pt, n);

        size_t alen = sizeof a, blen = 0, backlen = 0;
        CHECK(des_crypt(alg, mode, pad, DES_ENCRYPT, key, klen, iv, ivlen, pt, n, a, &alen, 0) == DES_OK);
        CHECK(stream_chunked(&seed, alg, mode, pad, DES_ENCRYPT, key, klen, iv, ivlen, pt, n, b, &blen));
        CHECK(blen == alen);
        CHECK_BYTES(b, a, alen, "chunked encrypt == one-shot");

        CHECK(stream_chunked(&seed, alg, mode, pad, DES_DECRYPT, key, klen, iv, ivlen, a, alen, back, &backlen));
        CHECK(backlen == n);
        if (!CHECK_BYTES(back, pt, n, "chunked decrypt"))
            return;
    }
}

/* ---- In-place one-shot for every mode ------------------------------------ */

static void test_in_place(void)
{
    uint8_t key[24], iv[8], pt[64], ref[72], buf[72];
    uint64_t seed = 0x1D1DULL;

    for (size_t c = 0; c < NCOMBOS; c++) {
        des_mode mode = COMBOS[c].mode;
        des_padding pad = COMBOS[c].pad;
        size_t n = (pad == DES_PAD_NONE && is_block_mode(mode)) ? 40 : 37;
        size_t ivlen = mode == DES_MODE_ECB ? 0 : 8;
        test_rand_bytes(&seed, key, sizeof key);
        test_rand_bytes(&seed, iv, 8);
        test_rand_bytes(&seed, pt, n);

        size_t rlen = sizeof ref, blen = sizeof buf;
        des_crypt(DES_ALG_TDES, mode, pad, DES_ENCRYPT, key, 24, iv, ivlen, pt, n, ref, &rlen, 0);
        memcpy(buf, pt, n);
        CHECK(des_crypt(DES_ALG_TDES, mode, pad, DES_ENCRYPT, key, 24, iv, ivlen,
                        buf, n, buf, &blen, 0) == DES_OK);
        CHECK(blen == rlen);
        CHECK_BYTES(buf, ref, rlen, "in-place encrypt");

        size_t plen = sizeof buf;
        CHECK(des_crypt(DES_ALG_TDES, mode, pad, DES_DECRYPT, key, 24, iv, ivlen,
                        buf, blen, buf, &plen, 0) == DES_OK);
        CHECK(plen == n);
        CHECK_BYTES(buf, pt, n, "in-place decrypt");
    }
}

/* ECB leaks equal blocks; CBC does not. (Documents the property.) */
static void test_ecb_vs_cbc_patterns(void)
{
    uint8_t key[8] = { 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
    uint8_t iv[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t pt[16], ct[16];
    size_t len = sizeof ct;
    memset(pt, 0x42, sizeof pt);

    des_crypt(DES_ALG_DES, DES_MODE_ECB, DES_PAD_NONE, DES_ENCRYPT, key, 8, NULL, 0, pt, 16, ct, &len, 0);
    CHECK(memcmp(ct, ct + 8, 8) == 0);
    len = sizeof ct;
    des_crypt(DES_ALG_DES, DES_MODE_CBC, DES_PAD_NONE, DES_ENCRYPT, key, 8, iv, 8, pt, 16, ct, &len, 0);
    CHECK(memcmp(ct, ct + 8, 8) != 0);
}

void suite_modes(void)
{
    test_reference_vectors();
    test_ctr();
    test_round_trips();
    test_streaming();
    test_in_place();
    test_ecb_vs_cbc_patterns();
}

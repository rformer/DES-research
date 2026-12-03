/* test_kat.c - DES known-answer tests. */
#include "des/des.h"
#include "test.h"
#include "vectors/openssl_vectors.h"

/*
 * Worked example from J. Orlin Grabbe, "The DES Algorithm Illustrated".
 * The final ciphertext was also confirmed with OpenSSL's legacy provider.
 */
static const uint8_t GRABBE_KEY[8] = { 0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1 };
static const uint8_t GRABBE_PT[8]  = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };
static const uint8_t GRABBE_CT[8]  = { 0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05 };
/* Subkeys K1 and K16 from the same example (48 bits each). */
#define GRABBE_K1  0x1B02EFFC7072ULL
#define GRABBE_K16 0xCB3D8B0E17F5ULL

#if defined(DES_ENABLE_TRACE)
/* L16 / R16 from the same example. */
#define GRABBE_L16 0x43423234u
#define GRABBE_R16 0x0A4CD995u

typedef struct {
    int calls;
    uint32_t L[18], R[18];
    uint64_t K[18];
} trace_log;

static void record(void *user, int round, uint32_t L, uint32_t R, uint64_t K)
{
    trace_log *t = (trace_log *)user;
    if (round >= 0 && round < 18) {
        t->L[round] = L;
        t->R[round] = R;
        t->K[round] = K;
    }
    t->calls++;
}
#endif

static void test_grabbe(void)
{
    des_ctx ctx;
    uint8_t out[8];

    CHECK(des_init(&ctx, GRABBE_KEY, 0) == DES_OK);
    CHECK(ctx.subkeys[0] == GRABBE_K1);
    CHECK(ctx.subkeys[15] == GRABBE_K16);

    des_encrypt_block(&ctx, GRABBE_PT, out);
    CHECK_BYTES(out, GRABBE_CT, 8, "Grabbe encrypt");
    des_decrypt_block(&ctx, GRABBE_CT, out);
    CHECK_BYTES(out, GRABBE_PT, 8, "Grabbe decrypt");

#if defined(DES_ENABLE_TRACE)
    trace_log t;
    memset(&t, 0, sizeof t);
    des_set_trace(&ctx, record, &t);
    des_encrypt_block(&ctx, GRABBE_PT, out);
    CHECK(t.calls == 18);
    CHECK(t.L[16] == GRABBE_L16);
    CHECK(t.R[16] == GRABBE_R16);
    CHECK(t.K[1] == GRABBE_K1);
    CHECK(t.K[16] == GRABBE_K16);
    CHECK(t.L[17] == 0x85E81354u && t.R[17] == 0x0F0AB405u);
    for (int r = 1; r < 16; r++)            /* Feistel: L(i+1) = R(i) */
        CHECK(t.L[r + 1] == t.R[r]);
    des_set_trace(&ctx, NULL, NULL);
#endif
    des_ctx_wipe(&ctx);
}

static void test_openssl_vectors(void)
{
    size_t n = sizeof OPENSSL_DES_VECTORS / sizeof OPENSSL_DES_VECTORS[0];
    for (size_t i = 0; i < n; i++) {
        const des_vector *v = &OPENSSL_DES_VECTORS[i];
        des_ctx ctx;
        uint8_t out[8];
        CHECK(des_init(&ctx, v->key, 0) == DES_OK);
        des_encrypt_block(&ctx, v->pt, out);
        CHECK_BYTES(out, v->ct, 8, v->name);
        des_decrypt_block(&ctx, v->ct, out);
        CHECK_BYTES(out, v->pt, 8, v->name);
    }
}

/* Complementation property: E_~k(~p) = ~E_k(p). */
static void test_complement(void)
{
    uint64_t seed = 0xC0FFEEULL;
    for (int i = 0; i < 64; i++) {
        uint8_t k[8], p[8], kc[8], pc[8], c[8], cc[8];
        test_rand_bytes(&seed, k, 8);
        test_rand_bytes(&seed, p, 8);
        for (int j = 0; j < 8; j++) {
            kc[j] = (uint8_t)~k[j];
            pc[j] = (uint8_t)~p[j];
        }
        des_ctx a, b;
        des_init(&a, k, 0);
        des_init(&b, kc, 0);
        des_encrypt_block(&a, p, c);
        des_encrypt_block(&b, pc, cc);
        for (int j = 0; j < 8; j++)
            c[j] = (uint8_t)~c[j];
        CHECK_BYTES(cc, c, 8, "complementation property");
    }
}

/* Parity bits must not affect the result. */
static void test_parity_ignored(void)
{
    uint8_t k1[8], k2[8], out1[8], out2[8];
    memcpy(k1, GRABBE_KEY, 8);
    memcpy(k2, GRABBE_KEY, 8);
    for (int j = 0; j < 8; j++)
        k2[j] ^= 0x01;
    des_ctx a, b;
    des_init(&a, k1, 0);
    des_init(&b, k2, 0);
    des_encrypt_block(&a, GRABBE_PT, out1);
    des_encrypt_block(&b, GRABBE_PT, out2);
    CHECK_BYTES(out2, out1, 8, "parity bits ignored");
}

/* Random round trips, including in-place operation (in == out). */
static void test_round_trip(void)
{
    uint64_t seed = 0x5EED5EEDULL;
    for (int i = 0; i < 1000; i++) {
        uint8_t k[8], p[8], buf[8];
        test_rand_bytes(&seed, k, 8);
        test_rand_bytes(&seed, p, 8);
        des_ctx ctx;
        des_init(&ctx, k, 0);
        memcpy(buf, p, 8);
        des_encrypt_block(&ctx, buf, buf);
        des_decrypt_block(&ctx, buf, buf);
        if (!CHECK_BYTES(buf, p, 8, "round trip"))
            break;
    }
}

void suite_kat(void)
{
    test_grabbe();
    test_openssl_vectors();
    test_complement();
    test_parity_ignored();
    test_round_trip();
}

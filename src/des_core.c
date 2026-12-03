/*
 * des_core.c - DES key schedule and single-block encryption (FIPS 46-3).
 *
 * This is the readable reference implementation: each step of the standard
 * is a separate function driven by the tables in des_tables.h. Bit vectors
 * are held right-aligned in uint64_t, with FIPS bit 1 as the most
 * significant of the `width` bits.
 */
#include "des/des.h"
#include "des_internal.h"
#include "des_tables.h"

/* ---- Helpers ------------------------------------------------------------ */

/* Load 8 bytes as a big-endian 64-bit value (independent of host order). */
static uint64_t load_be64(const uint8_t b[8])
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | b[i];
    return v;
}

static void store_be64(uint8_t b[8], uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        b[i] = (uint8_t)(v & 0xFF);
        v >>= 8;
    }
}

/*
 * Generic FIPS permutation / selection.
 *   in      : input bits, right-aligned, in_width bits wide
 *   table   : out_width entries; entry n = take input bit n (1 = MSB)
 * Returns the out_width-bit result, right-aligned.
 */
static uint64_t permute(uint64_t in, int in_width, const uint8_t *table, int out_width)
{
    uint64_t out = 0;
    for (int i = 0; i < out_width; i++) {
        int src = in_width - table[i];          /* bit index from the LSB */
        out = (out << 1) | ((in >> src) & 1u);
    }
    return out;
}

/* Rotate a 28-bit value left by n. */
static uint32_t rotl28(uint32_t v, int n)
{
    return ((v << n) | (v >> (28 - n))) & 0x0FFFFFFFu;
}

/* ---- The cipher function f(R, K) ---------------------------------------- */

static uint32_t des_f(uint32_t R, uint64_t K)
{
    /* 1. Expand R from 32 to 48 bits and mix in the subkey. */
    uint64_t x = permute(R, 32, DES_E, 48) ^ K;

    /* 2. Eight S-boxes, each 6 bits in -> 4 bits out. */
    uint32_t s_out = 0;
    for (int i = 0; i < 8; i++) {
        unsigned b   = (unsigned)(x >> (42 - 6 * i)) & 0x3Fu;   /* b1..b6 */
        unsigned row = ((b >> 4) & 0x2u) | (b & 0x1u);          /* b1 b6  */
        unsigned col = (b >> 1) & 0xFu;                         /* b2..b5 */
        s_out = (s_out << 4) | DES_SBOX[i][row * 16 + col];
    }

    /* 3. Permutation P. */
    return (uint32_t)permute(s_out, 32, DES_P, 32);
}

/* ---- Key schedule -------------------------------------------------------- */

static void key_schedule(const uint8_t key[8], uint64_t subkeys[16])
{
    uint64_t k  = load_be64(key);
    uint64_t cd = permute(k, 64, DES_PC1, 56);
    uint32_t C  = (uint32_t)(cd >> 28) & 0x0FFFFFFFu;
    uint32_t D  = (uint32_t)cd & 0x0FFFFFFFu;

    for (int i = 0; i < 16; i++) {
        C = rotl28(C, DES_SHIFTS[i]);
        D = rotl28(D, DES_SHIFTS[i]);
        subkeys[i] = permute(((uint64_t)C << 28) | D, 56, DES_PC2, 48);
    }

    /* Wipe local copies of key material. */
    des_secure_zero(&k, sizeof k);
    des_secure_zero(&cd, sizeof cd);
    des_secure_zero(&C, sizeof C);
    des_secure_zero(&D, sizeof D);
}

/* ---- Block operation ---------------------------------------------------- */

#if defined(DES_ENABLE_TRACE)
#  define TRACE(ctx, r, L, R, K) \
       do { if ((ctx)->trace_fn) (ctx)->trace_fn((ctx)->trace_user, (r), (L), (R), (K)); } while (0)
#else
#  define TRACE(ctx, r, L, R, K) ((void)0)
#endif

void des_internal_crypt_block(const des_ctx *ctx, const uint8_t in[8],
                              uint8_t out[8], int decrypt)
{
    uint64_t block = permute(load_be64(in), 64, DES_IP, 64);
    uint32_t L = (uint32_t)(block >> 32);
    uint32_t R = (uint32_t)block;

    TRACE(ctx, 0, L, R, 0);

    /* 16 Feistel rounds. Decryption uses the subkeys in reverse order. */
    for (int i = 0; i < 16; i++) {
        uint64_t K = ctx->subkeys[decrypt ? 15 - i : i];
        uint32_t newR = L ^ des_f(R, K);
        L = R;
        R = newR;
        TRACE(ctx, i + 1, L, R, K);
    }

    /* Pre-output is R16 L16 (the halves are swapped after the last round). */
    block = permute(((uint64_t)R << 32) | L, 64, DES_IP_INV, 64);
    TRACE(ctx, 17, (uint32_t)(block >> 32), (uint32_t)block, 0);
    store_be64(out, block);

    des_secure_zero(&block, sizeof block);
    des_secure_zero(&L, sizeof L);
    des_secure_zero(&R, sizeof R);
}

/* ---- Public API ---------------------------------------------------------- */

des_status des_init(des_ctx *ctx, const uint8_t key[8], unsigned flags)
{
    if (!ctx || !key)
        return DES_ERR_NULL;
    if ((flags & DES_FLAG_STRICT) && des_key_is_weak(key))
        return DES_ERR_WEAK_KEY;

    key_schedule(key, ctx->subkeys);
    ctx->trace_fn = NULL;
    ctx->trace_user = NULL;
    return DES_OK;
}

void des_encrypt_block(const des_ctx *ctx, const uint8_t in[8], uint8_t out[8])
{
    des_internal_crypt_block(ctx, in, out, 0);
}

void des_decrypt_block(const des_ctx *ctx, const uint8_t in[8], uint8_t out[8])
{
    des_internal_crypt_block(ctx, in, out, 1);
}

void des_ctx_wipe(des_ctx *ctx)
{
    if (ctx)
        des_secure_zero(ctx, sizeof *ctx);
}

#if defined(DES_ENABLE_TRACE)
void des_set_trace(des_ctx *ctx, des_trace_fn fn, void *user)
{
    if (!ctx)
        return;
    ctx->trace_fn = fn;
    ctx->trace_user = user;
}
#endif

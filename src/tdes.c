/*
 * tdes.c - Triple DES (TDEA) in EDE form, NIST SP 800-67.
 *
 *   Encrypt: C = E_K3( D_K2( E_K1(P) ) )
 *   Decrypt: P = D_K1( E_K2( D_K3(C) ) )
 */
#include <string.h>

#include "des/des.h"
#include "des_internal.h"

/* Compare two DES keys ignoring their parity bits. */
static bool same_key(const uint8_t a[8], const uint8_t b[8])
{
    unsigned diff = 0;
    for (int i = 0; i < 8; i++)
        diff |= (unsigned)(a[i] ^ b[i]) & 0xFEu;
    return diff == 0;
}

des_status tdes_init(tdes_ctx *ctx, const uint8_t *key, size_t keylen, unsigned flags)
{
    const uint8_t *k1, *k2, *k3;

    if (!ctx || !key)
        return DES_ERR_NULL;

    switch (keylen) {
    case 24: k1 = key; k2 = key + 8; k3 = key + 16; break;   /* 3-key */
    case 16: k1 = key; k2 = key + 8; k3 = key;      break;   /* 2-key */
    case 8:  k1 = key; k2 = key;     k3 = key;      break;   /* 1-key */
    default: return DES_ERR_KEYLEN;
    }

    if (flags & DES_FLAG_STRICT) {
        if (keylen == 8 || same_key(k1, k2) || same_key(k2, k3))
            return DES_ERR_WEAK_KEY;
    }

    /* des_init applies the weak-key check to each part under STRICT. */
    des_status st;
    if ((st = des_init(&ctx->k1, k1, flags)) != DES_OK ||
        (st = des_init(&ctx->k2, k2, flags)) != DES_OK ||
        (st = des_init(&ctx->k3, k3, flags)) != DES_OK) {
        tdes_ctx_wipe(ctx);
        return st;
    }
    return DES_OK;
}

void tdes_encrypt_block(const tdes_ctx *ctx, const uint8_t in[8], uint8_t out[8])
{
    uint8_t t[8];
    des_internal_crypt_block(&ctx->k1, in, t, 0);
    des_internal_crypt_block(&ctx->k2, t, t, 1);
    des_internal_crypt_block(&ctx->k3, t, out, 0);
    des_secure_zero(t, sizeof t);
}

void tdes_decrypt_block(const tdes_ctx *ctx, const uint8_t in[8], uint8_t out[8])
{
    uint8_t t[8];
    des_internal_crypt_block(&ctx->k3, in, t, 1);
    des_internal_crypt_block(&ctx->k2, t, t, 0);
    des_internal_crypt_block(&ctx->k1, t, out, 1);
    des_secure_zero(t, sizeof t);
}

void tdes_ctx_wipe(tdes_ctx *ctx)
{
    if (ctx)
        des_secure_zero(ctx, sizeof *ctx);
}

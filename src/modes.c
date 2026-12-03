/*
 * modes.c - Modes of operation (NIST SP 800-38A) for DES and TDEA, as a
 * streaming API plus a one-shot wrapper.
 *
 *   ECB    C_i = E(P_i)
 *   CBC    C_i = E(P_i ^ C_{i-1}),  C_0 = IV
 *   CFB64  C_i = P_i ^ E(C_{i-1}),  C_0 = IV   (last block may be partial)
 *   OFB    O_i = E(O_{i-1}), O_0 = IV;  C_i = P_i ^ O_i
 *   CTR    C_i = P_i ^ E(T_i),  T_1 = IV, T_{i+1} = T_i + 1 (mod 2^64)
 *
 * CFB, OFB and CTR only ever use the forward cipher, for both directions.
 */
#include <string.h>

#include "des/des.h"
#include "des_internal.h"

enum { ST_UNUSED = 0, ST_READY = 1, ST_FINISHED = 2 };

/* ---- Helpers ------------------------------------------------------------ */

static void block_crypt(const des_stream *s, const uint8_t in[8], uint8_t out[8], int decrypt)
{
    if (s->alg == DES_ALG_DES)
        des_internal_crypt_block(&s->key.k1, in, out, decrypt);
    else if (decrypt)
        tdes_decrypt_block(&s->key, in, out);
    else
        tdes_encrypt_block(&s->key, in, out);
}

static int is_block_mode(des_mode m)
{
    return m == DES_MODE_ECB || m == DES_MODE_CBC;
}

/* Add 1 to an 8-byte big-endian counter, wrapping at 2^64. */
static void ctr_increment(uint8_t c[8])
{
    for (int i = 7; i >= 0; i--)
        if (++c[i] != 0)
            break;
}

/* Fill s->ks with the next keystream block for CFB, OFB or CTR. */
static void next_keystream(des_stream *s)
{
    switch (s->mode) {
    case DES_MODE_CFB64:
        block_crypt(s, s->reg, s->ks, 0);   /* reg = previous ciphertext */
        break;
    case DES_MODE_OFB:
        block_crypt(s, s->reg, s->reg, 0);  /* O_i = E(O_{i-1}) */
        memcpy(s->ks, s->reg, 8);
        break;
    case DES_MODE_CTR:
        block_crypt(s, s->reg, s->ks, 0);
        ctr_increment(s->reg);
        break;
    default:
        break;
    }
    s->ks_used = 0;
}

/* One ECB or CBC block. in and out may be the same buffer. */
static void process_block(des_stream *s, const uint8_t in[8], uint8_t out[8])
{
    uint8_t t[8];

    if (s->mode == DES_MODE_ECB) {
        block_crypt(s, in, out, s->dir == DES_DECRYPT);
        return;
    }

    /* CBC */
    if (s->dir == DES_ENCRYPT) {
        for (int i = 0; i < 8; i++)
            t[i] = (uint8_t)(in[i] ^ s->reg[i]);
        block_crypt(s, t, out, 0);
        memcpy(s->reg, out, 8);
    } else {
        uint8_t c[8];
        memcpy(c, in, 8);                    /* keep C_i: out may alias in */
        block_crypt(s, c, t, 1);
        for (int i = 0; i < 8; i++)
            out[i] = (uint8_t)(t[i] ^ s->reg[i]);
        memcpy(s->reg, c, 8);
        des_secure_zero(c, sizeof c);
    }
    des_secure_zero(t, sizeof t);
}

/* ---- Streaming API ------------------------------------------------------- */

des_status des_stream_init(des_stream *s, des_alg alg, des_mode mode,
                           des_padding pad, des_dir dir,
                           const uint8_t *key, size_t keylen,
                           const uint8_t *iv, size_t ivlen,
                           unsigned flags)
{
    des_status st;

    if (!s)
        return DES_ERR_NULL;
    memset(s, 0, sizeof *s);

    if (!key)
        return DES_ERR_NULL;
    if ((alg != DES_ALG_DES && alg != DES_ALG_TDES) ||
        ((int)mode < (int)DES_MODE_ECB || (int)mode > (int)DES_MODE_CTR) ||
        (pad != DES_PAD_NONE && pad != DES_PAD_PKCS7) ||
        (dir != DES_ENCRYPT && dir != DES_DECRYPT))
        return DES_ERR_ARG;
    if (pad == DES_PAD_PKCS7 && !is_block_mode(mode))
        return DES_ERR_ARG;

    if (mode == DES_MODE_ECB) {
        if (ivlen != 0)
            return DES_ERR_IVLEN;
    } else {
        if (!iv)
            return DES_ERR_NULL;
        if (ivlen != DES_BLOCK_SIZE)
            return DES_ERR_IVLEN;
        memcpy(s->reg, iv, 8);
    }

    if (alg == DES_ALG_DES) {
        if (keylen != DES_KEY_SIZE)
            return DES_ERR_KEYLEN;
        st = des_init(&s->key.k1, key, flags);
    } else {
        st = tdes_init(&s->key, key, keylen, flags);
    }
    if (st != DES_OK) {
        des_stream_wipe(s);
        return st;
    }

    s->alg = alg;
    s->mode = mode;
    s->pad = pad;
    s->dir = dir;
    s->ks_used = 8;
    s->state = ST_READY;
    return DES_OK;
}

des_status des_stream_update(des_stream *s, const uint8_t *in, size_t inlen,
                             uint8_t *out, size_t *outlen)
{
    if (!s || !outlen)
        return DES_ERR_NULL;
    if (s->state != ST_READY)
        return DES_ERR_ARG;
    if (!in && inlen > 0)
        return DES_ERR_NULL;

    /* ---- CFB64, OFB, CTR: byte at a time, output length = input length. */
    if (!is_block_mode(s->mode)) {
        if (inlen > 0 && (!out || *outlen < inlen)) {
            *outlen = inlen;
            return DES_ERR_BUFFER;
        }
        for (size_t i = 0; i < inlen; i++) {
            if (s->ks_used == 8)
                next_keystream(s);
            uint8_t x = in[i];
            uint8_t y = (uint8_t)(x ^ s->ks[s->ks_used]);
            if (s->mode == DES_MODE_CFB64)          /* feed back the ciphertext */
                s->reg[s->ks_used] = (s->dir == DES_ENCRYPT) ? y : x;
            out[i] = y;
            s->ks_used++;
        }
        *outlen = inlen;
        return DES_OK;
    }

    /* ---- ECB, CBC: whole blocks, with up to 8 bytes held back. */
    size_t total = s->buflen + inlen;
    size_t emit;
    if (s->dir == DES_DECRYPT && s->pad == DES_PAD_PKCS7)
        emit = total > 8 ? ((total - 1) / 8) * 8 : 0;   /* keep the last full block */
    else
        emit = (total / 8) * 8;

    if (emit > 0 && (!out || *outlen < emit)) {
        *outlen = emit;
        return DES_ERR_BUFFER;
    }
    if (in == out && s->buflen > 0 && inlen > 0)
        return DES_ERR_ARG;      /* output would overwrite input not yet read */

    size_t ip = 0, op = 0;
    while (op < emit) {
        uint8_t blk[8];
        size_t from_buf = s->buflen;                     /* only ever the first block */
        memcpy(blk, s->buf, from_buf);
        if (from_buf < 8)
            memcpy(blk + from_buf, in + ip, 8 - from_buf);
        ip += 8 - from_buf;
        s->buflen = 0;
        process_block(s, blk, out + op);
        op += 8;
        des_secure_zero(blk, sizeof blk);
    }

    /* Keep what is left (at most 8 bytes). */
    if (inlen > ip) {
        memcpy(s->buf + s->buflen, in + ip, inlen - ip);
        s->buflen += inlen - ip;
    }

    *outlen = emit;
    return DES_OK;
}

des_status des_stream_final(des_stream *s, uint8_t *out, size_t *outlen)
{
    if (!s || !outlen)
        return DES_ERR_NULL;
    if (s->state != ST_READY)
        return DES_ERR_ARG;

    size_t need = 0;
    if (is_block_mode(s->mode) && s->pad == DES_PAD_PKCS7)
        need = 8;
    if (need > 0 && (!out || *outlen < need)) {
        *outlen = need;
        return DES_ERR_BUFFER;
    }

    s->state = ST_FINISHED;
    *outlen = 0;

    if (!is_block_mode(s->mode))
        return DES_OK;

    if (s->pad == DES_PAD_NONE)
        return s->buflen == 0 ? DES_OK : DES_ERR_LENGTH;

    uint8_t blk[8];
    des_status st = DES_OK;

    if (s->dir == DES_ENCRYPT) {
        /* buflen is 0..7: fill the rest with the pad value. */
        uint8_t n = (uint8_t)des_pkcs7_pad_len(s->buflen);
        memcpy(blk, s->buf, s->buflen);
        memset(blk + s->buflen, n, n);
        process_block(s, blk, out);
        *outlen = 8;
    } else {
        /* Exactly one full block must be held back. */
        if (s->buflen != 8) {
            st = DES_ERR_LENGTH;
        } else {
            size_t datalen;
            process_block(s, s->buf, blk);
            st = des_pkcs7_check(blk, &datalen);
            if (st == DES_OK) {
                memcpy(out, blk, datalen);
                *outlen = datalen;
            }
        }
    }
    des_secure_zero(blk, sizeof blk);
    des_secure_zero(s->buf, sizeof s->buf);
    s->buflen = 0;
    return st;
}

void des_stream_wipe(des_stream *s)
{
    if (s)
        des_secure_zero(s, sizeof *s);
}

/* ---- One-shot API --------------------------------------------------------- */

des_status des_crypt(des_alg alg, des_mode mode, des_padding pad, des_dir dir,
                     const uint8_t *key, size_t keylen,
                     const uint8_t *iv, size_t ivlen,
                     const uint8_t *in, size_t inlen,
                     uint8_t *out, size_t *outlen, unsigned flags)
{
    des_stream s;
    des_status st;

    if (!outlen)
        return DES_ERR_NULL;
    if (!in && inlen > 0)
        return DES_ERR_NULL;

    st = des_stream_init(&s, alg, mode, pad, dir, key, keylen, iv, ivlen, flags);
    if (st != DES_OK)
        return st;

    /* Length rules, checked before touching the output. */
    size_t need = inlen;
    if (is_block_mode(mode)) {
        if (pad == DES_PAD_PKCS7 && dir == DES_ENCRYPT)
            need = inlen + des_pkcs7_pad_len(inlen);
        else if (inlen % 8 != 0 || (pad == DES_PAD_PKCS7 && inlen == 0))
            st = DES_ERR_LENGTH;
    }
    if (st == DES_OK && need > 0 && (!out || *outlen < need)) {
        *outlen = need;
        st = DES_ERR_BUFFER;
    }
    if (st != DES_OK) {
        des_stream_wipe(&s);
        return st;
    }

    size_t cap = *outlen, n1 = cap, n2 = 0;
    st = des_stream_update(&s, in, inlen, out, &n1);
    if (st == DES_OK) {
        n2 = cap - n1;
        st = des_stream_final(&s, out + n1, &n2);
    }
    des_stream_wipe(&s);

    if (st != DES_OK) {
        des_secure_zero(out, need);       /* never hand back partial plaintext */
        *outlen = 0;
        return st;
    }
    *outlen = n1 + n2;
    return DES_OK;
}

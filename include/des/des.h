/*
 * des.h - DES and Triple-DES (TDEA) block cipher library.
 *
 * SECURITY NOTICE
 *   DES is broken: its 56-bit effective key can be brute-forced quickly.
 *   Triple DES is deprecated: NIST SP 800-131A Rev. 2 disallows TDEA for
 *   encryption after 31 Dec 2023; decryption is allowed for legacy use only.
 *   Its 64-bit block is also open to birthday attacks on large amounts of
 *   data (Sweet32). Use this library for learning and for legacy data only.
 *
 *   The S-box lookups are indexed by secret data, so this implementation is
 *   NOT constant-time and makes no promise against timing or cache attacks.
 *
 * Byte order: blocks and keys are byte arrays with FIPS 46-3 bit 1 as the
 * most significant bit of byte 0, matching published test vectors.
 *
 * Threading: no globals, no allocation. A context may be used by one thread
 * at a time; separate contexts may be used concurrently.
 */
#ifndef DES_DES_H
#define DES_DES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Export macro ------------------------------------------------------- */
#if defined(DES_SHARED)
#  if defined(_WIN32)
#    if defined(DES_BUILDING)
#      define DES_API __declspec(dllexport)
#    else
#      define DES_API __declspec(dllimport)
#    endif
#  else
#    define DES_API __attribute__((visibility("default")))
#  endif
#else
#  if !defined(_WIN32) && defined(__GNUC__)
#    define DES_API __attribute__((visibility("default")))
#  else
#    define DES_API
#  endif
#endif

/* ---- Constants and types ------------------------------------------------ */
#define DES_BLOCK_SIZE 8
#define DES_KEY_SIZE   8

/* Reject weak/semi-weak keys and degenerate TDEA keying (SPEC §3.7, §4.2). */
#define DES_FLAG_STRICT 0x1u

typedef enum {
    DES_OK = 0,
    DES_ERR_NULL,       /* required pointer was NULL                    */
    DES_ERR_ARG,        /* invalid enum value / incompatible options    */
    DES_ERR_KEYLEN,     /* key length not 8 (DES) or 8/16/24 (TDEA)     */
    DES_ERR_IVLEN,      /* IV length != 8 for a mode that needs one     */
    DES_ERR_LENGTH,     /* input length invalid for mode/padding        */
    DES_ERR_PADDING,    /* PKCS#7 check failed on decrypt               */
    DES_ERR_WEAK_KEY,   /* rejected under DES_FLAG_STRICT               */
    DES_ERR_BUFFER      /* output buffer too small; *outlen = required  */
} des_status;

/*
 * Per-round trace callback (learning aid, SPEC §3.8).
 *   round 0      : L0/R0 right after the initial permutation, subkey48 = 0
 *   round 1..16  : Li/Ri after round i, subkey48 = Ki
 *   round 17     : the two halves of the final output block, subkey48 = 0
 * Only active when the library is built with DES_ENABLE_TRACE.
 */
typedef void (*des_trace_fn)(void *user, int round,
                             uint32_t L, uint32_t R, uint64_t subkey48);

/*
 * Expanded key. The layout is public only so it can live on the stack;
 * do not touch the fields. The trace fields are always present so that the
 * struct layout does not depend on build options.
 */
typedef struct {
    uint64_t     subkeys[16];   /* K1..K16, 48 bits each, right-aligned */
    des_trace_fn trace_fn;
    void        *trace_user;
} des_ctx;

typedef struct {
    des_ctx k1, k2, k3;
} tdes_ctx;

/* ---- Single DES --------------------------------------------------------- */
DES_API des_status des_init(des_ctx *ctx, const uint8_t key[8], unsigned flags);
DES_API void des_encrypt_block(const des_ctx *ctx, const uint8_t in[8], uint8_t out[8]);
DES_API void des_decrypt_block(const des_ctx *ctx, const uint8_t in[8], uint8_t out[8]);
DES_API void des_ctx_wipe(des_ctx *ctx);

#if defined(DES_ENABLE_TRACE)
/* Set fn = NULL to turn tracing off. */
DES_API void des_set_trace(des_ctx *ctx, des_trace_fn fn, void *user);
#endif

/* ---- Triple DES (EDE) --------------------------------------------------- */
/*
 * keylen 24: K1,K2,K3 independent (3-key)
 * keylen 16: K3 = K1 (2-key)
 * keylen  8: K1 = K2 = K3, same as single DES (backward compatibility only)
 * Under DES_FLAG_STRICT, the 8-byte option, K1 == K2, K2 == K3 and weak
 * subkeys are rejected with DES_ERR_WEAK_KEY.
 */
DES_API des_status tdes_init(tdes_ctx *ctx, const uint8_t *key, size_t keylen, unsigned flags);
DES_API void tdes_encrypt_block(const tdes_ctx *ctx, const uint8_t in[8], uint8_t out[8]);
DES_API void tdes_decrypt_block(const tdes_ctx *ctx, const uint8_t in[8], uint8_t out[8]);
DES_API void tdes_ctx_wipe(tdes_ctx *ctx);

/* ---- Modes of operation (NIST SP 800-38A) ------------------------------- */

typedef enum { DES_ALG_DES = 0, DES_ALG_TDES } des_alg;

typedef enum {
    DES_MODE_ECB = 0,   /* no IV; leaks equal-block patterns            */
    DES_MODE_CBC,       /* 8-byte IV                                    */
    DES_MODE_CFB64,     /* 8-byte IV; any length                        */
    DES_MODE_OFB,       /* 8-byte IV; any length                        */
    DES_MODE_CTR        /* 8-byte initial counter block; any length.
                           The whole block is incremented as a 64-bit
                           big-endian integer (wrapping). Never reuse a
                           counter range under the same key.            */
} des_mode;

/*
 * Padding applies to ECB and CBC only; CFB64/OFB/CTR need DES_PAD_NONE.
 * PKCS#7 always adds 1..8 bytes.
 *
 * PADDING-ORACLE WARNING: if an untrusted party can tell a padding failure
 * (DES_ERR_PADDING) apart from other failures, CBC plaintext can be
 * recovered. Report all decryption failures the same way.
 */
typedef enum { DES_PAD_NONE = 0, DES_PAD_PKCS7 } des_padding;

typedef enum { DES_ENCRYPT = 0, DES_DECRYPT } des_dir;

/*
 * Streaming state. Layout is public only so it can live on the stack;
 * do not touch the fields.
 */
typedef struct {
    tdes_ctx    key;        /* single DES uses key.k1 only                */
    des_alg     alg;
    des_mode    mode;
    des_padding pad;
    des_dir     dir;
    uint8_t     reg[8];     /* CBC chaining value / CFB+OFB register / CTR counter */
    uint8_t     ks[8];      /* keystream block (CFB, OFB, CTR)           */
    size_t      ks_used;    /* bytes of ks already used (8 = none left)  */
    uint8_t     buf[8];     /* buffered input for ECB/CBC                */
    size_t      buflen;
    int         state;      /* internal: 0 = unused, 1 = ready, 2 = finished */
} des_stream;

/*
 * Start a stream.
 *   key/keylen : 8 bytes for DES_ALG_DES; 8, 16 or 24 for DES_ALG_TDES
 *   iv/ivlen   : 8 bytes for CBC/CFB64/OFB/CTR; NULL/0 for ECB
 *   flags      : DES_FLAG_STRICT or 0
 * The IV is always supplied by the caller; this library never makes one.
 */
DES_API des_status des_stream_init(des_stream *s, des_alg alg, des_mode mode,
                                   des_padding pad, des_dir dir,
                                   const uint8_t *key, size_t keylen,
                                   const uint8_t *iv, size_t ivlen,
                                   unsigned flags);

/*
 * Process more input. On entry *outlen is the capacity of out; on return it
 * is the number of bytes written. If the capacity is too small, nothing is
 * processed, DES_ERR_BUFFER is returned and *outlen is set to the exact size
 * needed. Output per call is never more than inlen + 8.
 *
 * ECB/CBC hold back up to 8 bytes (a partial block, or the last full block
 * when decrypting with PKCS#7 so it can be unpadded in des_stream_final).
 *
 * In-place (in == out) is allowed, except for ECB/CBC while bytes are
 * buffered from an earlier call (DES_ERR_ARG). Partial overlap is undefined.
 */
DES_API des_status des_stream_update(des_stream *s, const uint8_t *in, size_t inlen,
                                     uint8_t *out, size_t *outlen);

/*
 * Finish the stream: write the padded last block (encrypt) or the unpadded
 * last block (decrypt). Writes at most 8 bytes; a decrypt with PKCS#7 needs
 * capacity 8 even though it writes fewer. Returns DES_ERR_LENGTH if ECB/CBC
 * input was not a whole number of blocks where required, DES_ERR_PADDING if
 * the PKCS#7 check fails. The stream cannot be used again after this, apart
 * from des_stream_wipe.
 */
DES_API des_status des_stream_final(des_stream *s, uint8_t *out, size_t *outlen);

DES_API void des_stream_wipe(des_stream *s);

/*
 * One-shot encrypt or decrypt.
 * On entry *outlen is the capacity of out. If out is NULL or too small,
 * DES_ERR_BUFFER is returned and *outlen is set to the size needed (for a
 * PKCS#7 decrypt this is an upper bound: inlen). On success *outlen is the
 * number of bytes written. On any failure the output buffer is zeroed.
 * In-place (in == out) is allowed for every mode.
 */
DES_API des_status des_crypt(des_alg alg, des_mode mode, des_padding pad, des_dir dir,
                             const uint8_t *key, size_t keylen,
                             const uint8_t *iv, size_t ivlen,
                             const uint8_t *in, size_t inlen,
                             uint8_t *out, size_t *outlen, unsigned flags);

/* ---- PKCS#7 helpers (block size 8) --------------------------------------- */

/* Number of pad bytes PKCS#7 adds to a message of length len (1..8). */
DES_API size_t des_pkcs7_pad_len(size_t len);

/*
 * Check the PKCS#7 padding of a final 8-byte block. On success, *datalen is
 * the number of data bytes in the block (0..7). Checks all 8 bytes without
 * returning early (best effort, not a constant-time guarantee).
 */
DES_API des_status des_pkcs7_check(const uint8_t block[8], size_t *datalen);

/* ---- Utilities ---------------------------------------------------------- */
DES_API const char *des_status_str(des_status s);
DES_API void des_key_set_parity(uint8_t key[8]);
DES_API bool des_key_check_parity(const uint8_t key[8]);
/* True for the 4 weak and 12 semi-weak keys; parity bits are ignored. */
DES_API bool des_key_is_weak(const uint8_t key[8]);
/* Zero memory in a way the compiler will not optimize away. */
DES_API void des_secure_zero(void *p, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* DES_DES_H */

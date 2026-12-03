/* util.c - Status strings, key parity, weak keys, secure zeroing. */
#include "des/des.h"

#if defined(_WIN32)
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#endif

const char *des_status_str(des_status s)
{
    switch (s) {
    case DES_OK:           return "ok";
    case DES_ERR_NULL:     return "required pointer was NULL";
    case DES_ERR_ARG:      return "invalid argument";
    case DES_ERR_KEYLEN:   return "invalid key length";
    case DES_ERR_IVLEN:    return "invalid IV length";
    case DES_ERR_LENGTH:   return "invalid input length";
    case DES_ERR_PADDING:  return "invalid padding";
    case DES_ERR_WEAK_KEY: return "weak or degenerate key rejected";
    case DES_ERR_BUFFER:   return "output buffer too small";
    }
    return "unknown status";
}

/* ---- Parity (each key byte has odd parity; bit 8 of each byte = LSB) ---- */

static unsigned popcount8(unsigned v)
{
    unsigned c = 0;
    for (; v; v >>= 1)
        c += v & 1u;
    return c;
}

void des_key_set_parity(uint8_t key[8])
{
    if (!key)
        return;
    for (int i = 0; i < 8; i++) {
        unsigned hi = key[i] & 0xFEu;
        key[i] = (uint8_t)(hi | ((popcount8(hi) & 1u) ? 0u : 1u));
    }
}

bool des_key_check_parity(const uint8_t key[8])
{
    if (!key)
        return false;
    for (int i = 0; i < 8; i++)
        if ((popcount8(key[i]) & 1u) == 0)
            return false;
    return true;
}

/* ---- Weak and semi-weak keys -------------------------------------------- */

/*
 * The 4 weak keys (E_k(E_k(x)) = x) and 6 semi-weak pairs
 * (E_k1(E_k2(x)) = x), written with odd parity. tests/test_keys.c checks
 * these properties directly, so a typo here fails the tests.
 */
static const uint8_t WEAK_KEYS[16][8] = {
    /* weak */
    { 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01 },
    { 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE, 0xFE },
    { 0xE0, 0xE0, 0xE0, 0xE0, 0xF1, 0xF1, 0xF1, 0xF1 },
    { 0x1F, 0x1F, 0x1F, 0x1F, 0x0E, 0x0E, 0x0E, 0x0E },
    /* semi-weak pairs */
    { 0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE },
    { 0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01, 0xFE, 0x01 },
    { 0x1F, 0xE0, 0x1F, 0xE0, 0x0E, 0xF1, 0x0E, 0xF1 },
    { 0xE0, 0x1F, 0xE0, 0x1F, 0xF1, 0x0E, 0xF1, 0x0E },
    { 0x01, 0xE0, 0x01, 0xE0, 0x01, 0xF1, 0x01, 0xF1 },
    { 0xE0, 0x01, 0xE0, 0x01, 0xF1, 0x01, 0xF1, 0x01 },
    { 0x1F, 0xFE, 0x1F, 0xFE, 0x0E, 0xFE, 0x0E, 0xFE },
    { 0xFE, 0x1F, 0xFE, 0x1F, 0xFE, 0x0E, 0xFE, 0x0E },
    { 0x01, 0x1F, 0x01, 0x1F, 0x01, 0x0E, 0x01, 0x0E },
    { 0x1F, 0x01, 0x1F, 0x01, 0x0E, 0x01, 0x0E, 0x01 },
    { 0xE0, 0xFE, 0xE0, 0xFE, 0xF1, 0xFE, 0xF1, 0xFE },
    { 0xFE, 0xE0, 0xFE, 0xE0, 0xFE, 0xF1, 0xFE, 0xF1 },
};

bool des_key_is_weak(const uint8_t key[8])
{
    if (!key)
        return false;
    for (int k = 0; k < 16; k++) {
        unsigned diff = 0;
        for (int i = 0; i < 8; i++)
            diff |= (unsigned)(key[i] ^ WEAK_KEYS[k][i]) & 0xFEu;
        if (diff == 0)
            return true;
    }
    return false;
}

/* ---- Secure zero --------------------------------------------------------- */

void des_secure_zero(void *p, size_t n)
{
    if (!p || n == 0)
        return;
#if defined(_WIN32)
    SecureZeroMemory(p, n);
#else
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--)
        *vp++ = 0;
#endif
}

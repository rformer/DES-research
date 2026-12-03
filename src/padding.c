/* padding.c - PKCS#7 padding for an 8-byte block (RFC 5652 §6.3). */
#include "des/des.h"

size_t des_pkcs7_pad_len(size_t len)
{
    return DES_BLOCK_SIZE - (len % DES_BLOCK_SIZE);   /* always 1..8 */
}

des_status des_pkcs7_check(const uint8_t block[8], size_t *datalen)
{
    if (!block || !datalen)
        return DES_ERR_NULL;

    unsigned n   = block[7];
    unsigned bad = (unsigned)(n == 0) | (unsigned)(n > 8);

    /*
     * Look at all 8 bytes. Byte i is k = 7 - i places from the end; it is
     * part of the padding when k < n. The comparison is done on every byte
     * so the work does not depend on where a mismatch is.
     */
    for (unsigned i = 0; i < 8; i++) {
        unsigned k      = 7u - i;
        unsigned in_pad = (k - n) >> 31;              /* 1 if k < n (n <= 255) */
        unsigned differ = (unsigned)((block[i] ^ n) != 0);
        bad |= in_pad & differ;
    }

    if (bad) {
        *datalen = 0;
        return DES_ERR_PADDING;
    }
    *datalen = 8u - n;
    return DES_OK;
}

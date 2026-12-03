/* des_internal.h - Shared declarations between library source files. */
#ifndef DES_INTERNAL_H
#define DES_INTERNAL_H

#include "des/des.h"

/* One DES block, encrypt (decrypt = 0) or decrypt (decrypt = 1). */
void des_internal_crypt_block(const des_ctx *ctx, const uint8_t in[8],
                              uint8_t out[8], int decrypt);

#endif /* DES_INTERNAL_H */

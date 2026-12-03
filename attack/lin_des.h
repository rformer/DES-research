/*
 * lin_des.h - Reduced-round DES and linear-approximation helpers used by the
 * cryptanalysis demos. Educational only; not part of the library.
 *
 * The reduced-round cipher omits the initial/final permutations IP and IP^-1
 * (they are fixed, key-independent bijections that only relabel bits), so
 * masks apply directly to the 64-bit L||R state. Key schedule and the round
 * function are the library's own, via des_init() and the published tables.
 */
#ifndef LIN_DES_H
#define LIN_DES_H

#include <stdint.h>
#include "des/des.h"

/* Encrypt one 64-bit block (L in the high 32 bits) through `rounds` Feistel
   rounds, no IP/IP^-1 and no final swap. 1 <= rounds <= 16. */
uint64_t lin_encrypt_noip(const des_ctx *ctx, uint64_t block, int rounds);

/* Largest linear bias of S-box `box` (0..7): returns count-32 for the best
   non-trivial (input mask, output mask), where count is the number of the 64
   inputs x with parity(in & x) == parity(out & S(x)). Sets *in_mask (6-bit,
   b1 = MSB) and *out_mask (4-bit, o1 = MSB) to the maximiser. */
int lin_sbox_best(int box, unsigned *in_mask, unsigned *out_mask);

/* A linear approximation of reduced-round DES built from the single best S5
   relation, valid for `rounds` in {1, 2}. Fills the masks over the 64-bit
   plaintext and ciphertext halves and over the active round subkey, plus the
   theoretical bias (count-32 of S5, as a signed value). */
typedef struct {
    uint32_t pt_l, pt_r;      /* plaintext masks (L0, R0)              */
    uint32_t ct_l, ct_r;      /* ciphertext masks (L_r, R_r)           */
    uint64_t key_mask;        /* mask over the active 48-bit subkey    */
    int      key_round;       /* which subkey index (0-based)          */
    int      s5_bias;         /* S5 count-32 (sign matters)            */
} lin_approx;

int lin_build_approx(int rounds, lin_approx *out);

/* Parity (0/1) of the set bits of v. */
int lin_parity(uint64_t v);

#endif /* LIN_DES_H */

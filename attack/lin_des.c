/* lin_des.c - see lin_des.h. */
#include "lin_des.h"
#include "des_tables.h"   /* from src/, added to the include path by CMake */

int lin_parity(uint64_t v)
{
    v ^= v >> 32;
    v ^= v >> 16;
    v ^= v >> 8;
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return (int)(v & 1u);
}

/* FIPS permutation: out bit i (1-based, MSB first) = in bit table[i-1]. */
static uint64_t permute(uint64_t in, int in_width, const uint8_t *table, int out_width)
{
    uint64_t out = 0;
    for (int i = 0; i < out_width; i++) {
        int src = in_width - table[i];
        out = (out << 1) | ((in >> src) & 1u);
    }
    return out;
}

/* The DES round function f(R, K), identical to the library's. */
static uint32_t des_f(uint32_t R, uint64_t K)
{
    uint64_t x = permute(R, 32, DES_E, 48) ^ K;
    uint32_t s_out = 0;
    for (int i = 0; i < 8; i++) {
        unsigned b   = (unsigned)(x >> (42 - 6 * i)) & 0x3Fu;
        unsigned row = ((b >> 4) & 0x2u) | (b & 0x1u);
        unsigned col = (b >> 1) & 0xFu;
        s_out = (s_out << 4) | DES_SBOX[i][row * 16 + col];
    }
    return (uint32_t)permute(s_out, 32, DES_P, 32);
}

uint64_t lin_encrypt_noip(const des_ctx *ctx, uint64_t block, int rounds)
{
    uint32_t L = (uint32_t)(block >> 32);
    uint32_t R = (uint32_t)block;
    for (int i = 0; i < rounds; i++) {
        uint32_t newR = L ^ des_f(R, ctx->subkeys[i]);
        L = R;
        R = newR;
    }
    return ((uint64_t)L << 32) | R;
}

/* S5 output nibble for a 6-bit input (b1 = MSB), matching des_f's indexing. */
static unsigned s5(unsigned v)
{
    unsigned row = ((v >> 4) & 0x2u) | (v & 0x1u);
    unsigned col = (v >> 1) & 0xFu;
    return DES_SBOX[4][row * 16 + col];
}

int lin_sbox_best(int box, unsigned *in_mask, unsigned *out_mask)
{
    int best = 0;
    *in_mask = *out_mask = 0;
    for (unsigned a = 1; a < 64; a++) {
        for (unsigned b = 1; b < 16; b++) {
            int count = 0;
            for (unsigned x = 0; x < 64; x++) {
                unsigned row = ((x >> 4) & 0x2u) | (x & 0x1u);
                unsigned col = (x >> 1) & 0xFu;
                unsigned y = DES_SBOX[box][row * 16 + col];
                if (lin_parity(a & x) == lin_parity(b & y))
                    count++;
            }
            int bias = count - 32;
            int ab = bias < 0 ? -bias : bias;
            int bestabs = best < 0 ? -best : best;
            if (ab > bestabs) {
                best = bias;
                *in_mask = a;
                *out_mask = b;
            }
        }
    }
    (void)s5;
    return best;
}

/*
 * Build a one-S-box (S5) approximation of the reduced-round cipher.
 *
 * S5 takes expansion-output bits 25..30 (1-based) of E(R), i.e. R bits
 * DES_E[24..29]; it produces pre-P bits 17..20, which P sends elsewhere.
 * The F-function relation is  <A,R> ^ <B,F(R,K)> = <km,K_sub>  with S5's bias,
 * where A lifts the input mask back through E and B lifts the output mask
 * through P.
 *
 * Feistel (no IP, no final swap):
 *   1 round : <A,R0> ^ <B,L0> ^ <B,R1> = <km,K1>
 *   2 rounds: <B,R0> ^ <A,L2> ^ <B,R2> = <km,K2>
 */
int lin_build_approx(int rounds, lin_approx *out)
{
    unsigned in_mask, out_mask;
    out->s5_bias = lin_sbox_best(4, &in_mask, &out_mask);

    uint32_t A = 0, B = 0;
    uint64_t km = 0;

    for (int t = 1; t <= 6; t++) {
        if ((in_mask >> (6 - t)) & 1u) {
            int rbit = DES_E[24 + (t - 1)];        /* E-output 25..30 */
            A |= (uint32_t)1u << (32 - rbit);
            km |= (uint64_t)1u << (48 - (24 + t)); /* subkey bits 25..30 */
        }
    }
    for (int s = 1; s <= 4; s++) {
        if ((out_mask >> (4 - s)) & 1u) {
            int prep = 16 + s;                     /* pre-P bits 17..20 */
            for (int o = 1; o <= 32; o++)
                if (DES_P[o - 1] == prep)
                    B |= (uint32_t)1u << (32 - o);
        }
    }

    out->pt_l = out->pt_r = out->ct_l = out->ct_r = 0;
    out->key_mask = km;
    if (rounds == 1) {
        out->pt_l = B;  out->pt_r = A;             /* <B,L0> ^ <A,R0> */
        out->ct_r = B;                             /* <B,R1>          */
        out->key_round = 0;
    } else if (rounds == 2) {
        out->pt_r = B;                             /* <B,R0>          */
        out->ct_l = A;  out->ct_r = B;             /* <A,L2> ^ <B,R2> */
        out->key_round = 1;
    } else {
        return -1;                                 /* only 1 or 2 here */
    }
    return 0;
}

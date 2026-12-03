/*
 * test_tables.c - Structural checks on the FIPS 46-3 tables.
 *
 * These catch typos in des_tables.h without needing any test vector:
 * permutations must be permutations, IP^-1 must invert IP, and so on.
 */
#include "test.h"
#include "../src/des_tables.h"

/* True if table[0..n) holds every value 1..n exactly once. */
static int is_permutation(const uint8_t *table, int n)
{
    int seen[65] = { 0 };
    for (int i = 0; i < n; i++) {
        if (table[i] < 1 || table[i] > n || seen[table[i]])
            return 0;
        seen[table[i]] = 1;
    }
    return 1;
}

void suite_tables(void)
{
    /* IP, IP^-1 and P are permutations; IP^-1 really inverts IP. */
    CHECK(is_permutation(DES_IP, 64));
    CHECK(is_permutation(DES_IP_INV, 64));
    CHECK(is_permutation(DES_P, 32));
    for (int i = 0; i < 64; i++)
        CHECK(DES_IP_INV[DES_IP[i] - 1] == i + 1);

    /* E uses every bit of R; bits at the edge of each 4-bit group appear twice. */
    int e_count[33] = { 0 };
    for (int i = 0; i < 48; i++) {
        CHECK(DES_E[i] >= 1 && DES_E[i] <= 32);
        e_count[DES_E[i]]++;
    }
    for (int b = 1; b <= 32; b++) {
        int edge = (b % 4 == 0) || (b % 4 == 1);
        CHECK(e_count[b] == (edge ? 2 : 1));
    }

    /* PC-1 picks 56 distinct key bits and never a parity bit (8, 16, ..., 64). */
    int pc1_seen[65] = { 0 };
    for (int i = 0; i < 56; i++) {
        CHECK(DES_PC1[i] >= 1 && DES_PC1[i] <= 64);
        CHECK(DES_PC1[i] % 8 != 0);
        CHECK(!pc1_seen[DES_PC1[i]]);
        pc1_seen[DES_PC1[i]] = 1;
    }

    /* PC-2 picks 48 distinct bits; first 24 from C (1..28), last 24 from D (29..56). */
    int pc2_seen[57] = { 0 };
    for (int i = 0; i < 48; i++) {
        CHECK(DES_PC2[i] >= 1 && DES_PC2[i] <= 56);
        CHECK(i < 24 ? DES_PC2[i] <= 28 : DES_PC2[i] > 28);
        CHECK(!pc2_seen[DES_PC2[i]]);
        pc2_seen[DES_PC2[i]] = 1;
    }

    /* The shifts add up to 28, so C16 = C0 and D16 = D0. */
    int total = 0;
    for (int i = 0; i < 16; i++)
        total += DES_SHIFTS[i];
    CHECK(total == 28);

    /* Every S-box row is a permutation of 0..15. */
    for (int s = 0; s < 8; s++) {
        for (int row = 0; row < 4; row++) {
            int seen[16] = { 0 };
            int ok = 1;
            for (int c = 0; c < 16; c++) {
                uint8_t v = DES_SBOX[s][row * 16 + c];
                if (v > 15 || seen[v]) ok = 0;
                else seen[v] = 1;
            }
            CHECK(ok);
        }
    }
}

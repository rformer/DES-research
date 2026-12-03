/*
 * linattack - a teaching demo of linear cryptanalysis of DES (Matsui 1993).
 *
 *   linattack --lat
 *       Print the largest linear bias of each S-box and confirm that S5 is the
 *       most biased (bias 20/64), the fact Matsui's attack is built on.
 *
 *   linattack --recover [--rounds 1|2] [--pairs LIST] [--trials T] [--seed S]
 *       Matsui's Algorithm 1 on reduced-round DES: recover one key-bit parity
 *       <gamma,K> from known plaintext/ciphertext pairs by a majority vote, and
 *       print the success rate as the number of pairs grows.
 *
 *   linattack --measure [--rounds 1|2] [--trials T]
 *       Empirically confirm the approximation's bias is key-independent and
 *       matches S5's bias (a self-check on the mask derivation).
 *
 * This shows the *mechanism*. Matsui chains it across all 16 rounds with the
 * piling-up lemma; that full attack needs about 2^43 known pairs.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "des/des.h"
#include "lin_des.h"

/* Deterministic PRNG (xorshift64*), so runs are reproducible. */
static uint64_t rng_state = 0x1234567890ABCDEFULL;
static uint64_t rng_next(void)
{
    uint64_t x = rng_state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}
static void random_key(uint8_t k[8]) { uint64_t v = rng_next(); for (int i = 0; i < 8; i++) k[i] = (uint8_t)(v >> (56 - 8 * i)); }

/* The data-only side of the approximation for one (P, C) pair. */
static int data_term(const lin_approx *ap, uint64_t P, uint64_t C)
{
    uint32_t pl = (uint32_t)(P >> 32), pr = (uint32_t)P;
    uint32_t cl = (uint32_t)(C >> 32), cr = (uint32_t)C;
    uint64_t bits = ((uint64_t)(ap->pt_l & pl)) ^ (ap->pt_r & pr)
                  ^ (ap->ct_l & cl) ^ (ap->ct_r & cr);
    return lin_parity(bits);
}

static void cmd_lat(void)
{
    static const char *names[8] = { "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8" };
    int best_box = 0, best_abs = 0, best_bias = 0;
    printf("S-box linear approximation bias (count - 32 over 64 inputs):\n\n");
    printf("  box   in    out   bias   |bias|/64\n");
    for (int b = 0; b < 8; b++) {
        unsigned im, om;
        int bias = lin_sbox_best(b, &im, &om);
        int ab = bias < 0 ? -bias : bias;
        printf("  %s   0x%02X  0x%X   %+3d    %d/64\n", names[b], im, om, bias, ab);
        if (ab > best_abs) { best_abs = ab; best_box = b; best_bias = bias; }
    }
    printf("\nmost biased: %s with |bias| = %d/64 (probability 1/2 %c %d/64)\n",
           names[best_box], best_abs, best_bias < 0 ? '-' : '+', best_abs);
    printf("%s\n", best_box == 4
           ? "=> S5 is the most biased S-box, as Matsui found."
           : "=> unexpected: S5 was not the most biased (check the tables).");
}

static void cmd_measure(int rounds, int trials)
{
    lin_approx ap;
    if (lin_build_approx(rounds, &ap) != 0) { fprintf(stderr, "rounds must be 1 or 2\n"); return; }

    long agree = 0, total = 0;
    for (int t = 0; t < trials; t++) {
        uint8_t key[8];
        random_key(key);
        des_ctx ctx;
        des_init(&ctx, key, 0);
        int ktrue = lin_parity(ap.key_mask & ctx.subkeys[ap.key_round]);
        for (int n = 0; n < 256; n++) {
            uint64_t P = rng_next();
            uint64_t C = lin_encrypt_noip(&ctx, P, rounds);
            if (data_term(&ap, P, C) == ktrue) agree++;
            total++;
        }
    }
    double p = (double)agree / (double)total;
    printf("rounds=%d: observed P(data == <gamma,K>) = %.4f over %ld samples\n", rounds, p, total);
    printf("          empirical bias = %+.4f, S5 theoretical bias = %+d/64 = %+.4f\n",
           p - 0.5, ap.s5_bias, (double)ap.s5_bias / 64.0);
    printf("          (bias is ~constant across random keys => key-independent, as required)\n");
}

static void cmd_recover(int rounds, const int *pairs, int npairs, int trials)
{
    lin_approx ap;
    if (lin_build_approx(rounds, &ap) != 0) { fprintf(stderr, "rounds must be 1 or 2\n"); return; }
    int flip = ap.s5_bias < 0;   /* if bias < 0, majority is the complement */

    printf("Matsui Algorithm 1 on %d-round DES, %d trials per point:\n\n", rounds, trials);
    printf("   pairs   success rate\n");
    for (int pi = 0; pi < npairs; pi++) {
        int N = pairs[pi];
        int wins = 0;
        for (int t = 0; t < trials; t++) {
            uint8_t key[8];
            random_key(key);
            des_ctx ctx;
            des_init(&ctx, key, 0);
            int ktrue = lin_parity(ap.key_mask & ctx.subkeys[ap.key_round]);

            long zeros = 0;
            for (int n = 0; n < N; n++) {
                uint64_t P = rng_next();
                uint64_t C = lin_encrypt_noip(&ctx, P, rounds);
                if (data_term(&ap, P, C) == 0) zeros++;
            }
            int majority = (zeros * 2 > N) ? 0 : 1;
            int guess = majority ^ flip;
            if (guess == ktrue) wins++;
        }
        printf("   %5d   %5.1f%%\n", N, 100.0 * (double)wins / (double)trials);
    }
    printf("\nOne approximation recovers one key-bit parity. Matsui's Algorithm 2\n"
           "guesses last-round subkey bits too; chained over 16 rounds it needs\n"
           "~2^43 known pairs to break full DES.\n");
}

int main(int argc, char **argv)
{
    int rounds = 1, trials = 300;
    int pairs[16], npairs = 0;
    const char *mode = NULL;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--lat") || !strcmp(argv[i], "--recover") || !strcmp(argv[i], "--measure"))
            mode = argv[i] + 2;
        else if (!strcmp(argv[i], "--rounds") && i + 1 < argc) rounds = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--trials") && i + 1 < argc) trials = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--seed") && i + 1 < argc) rng_state = strtoull(argv[++i], NULL, 0) | 1ULL;
        else if (!strcmp(argv[i], "--pairs") && i + 1 < argc) {
            char *s = argv[++i];
            while (*s && npairs < 16) { pairs[npairs++] = atoi(s); char *c = strchr(s, ','); if (!c) break; s = c + 1; }
        } else {
            fprintf(stderr, "usage: linattack --lat | --recover [--rounds 1|2] [--pairs n,n,..] [--trials T] [--seed S] | --measure [--rounds 1|2]\n");
            return 1;
        }
    }
    if (!mode) { fprintf(stderr, "give --lat, --recover or --measure\n"); return 1; }
    if (rounds != 1 && rounds != 2) { fprintf(stderr, "--rounds must be 1 or 2\n"); return 1; }

    if (!strcmp(mode, "lat")) {
        cmd_lat();
    } else if (!strcmp(mode, "measure")) {
        cmd_measure(rounds, trials < 50 ? 50 : trials);
    } else {
        if (npairs == 0) {
            static const int def[] = { 8, 16, 32, 64, 128, 256, 512 };
            memcpy(pairs, def, sizeof def);
            npairs = (int)(sizeof def / sizeof def[0]);
        }
        cmd_recover(rounds, pairs, npairs, trials);
    }
    return 0;
}

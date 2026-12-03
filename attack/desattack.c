/*
 * desattack - exhaustive DES key search from a known (plaintext, ciphertext)
 * pair. This is the only attack that works against full 16-round DES from a
 * single pair; it is practical because the keyspace is only 2^56.
 *
 * To finish in seconds, the search is limited to a window of the keyspace:
 * all but the low N non-parity key bits are taken as already known. This is
 * the real cryptanalytic step, just scaled down.
 *
 *   desattack --selftest --unknown-bits N [--threads T] [--complement]
 *       Pick a random key whose low N key-bits are "unknown", make a pair,
 *       search for it, and report the recovered key and the search rate.
 *
 *   desattack --plaintext HEX --ciphertext HEX --known HEX --unknown-bits N
 *             [--threads T] [--complement --ciphertext2 HEX]
 *       Search for the key given a real pair. --known is an 8-byte key giving
 *       the bits outside the search window.
 *
 * --complement halves the work via the DES identity  E_Kbar(Pbar) = E_K(P)bar:
 * with the ciphertext of ~plaintext (--ciphertext2, or made in --selftest),
 * each trial tests both K and ~K, so the top window bit is fixed.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "des/des.h"
#include "hex.h"

#if defined(_WIN32)
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#else
#  include <pthread.h>
#endif

#define MAX_THREADS 64

/* The 56 non-parity key-bit positions (1-based, MSB first): all but 8,16,..,64. */
static int g_npos[56];
static int g_nbits;           /* window size N */
static uint64_t g_template;   /* known key bits (64-bit, bit1 = MSB) */
static uint8_t g_pt[8], g_ct[8], g_ct2[8];
static int g_complement;

static volatile int g_found;          /* set when any thread wins */
static uint64_t g_found_key[MAX_THREADS];
static int g_hit[MAX_THREADS];
static uint64_t g_done[MAX_THREADS];  /* keys tried per thread */

static void init_npos(void)
{
    int n = 0;
    for (int p = 1; p <= 64; p++)
        if (p % 8 != 0)
            g_npos[n++] = p;
}

static void key_bytes(uint64_t k, uint8_t out[8])
{
    for (int b = 0; b < 8; b++)
        out[b] = (uint8_t)(k >> (56 - 8 * b));
}

/* Place a window index into the low N non-parity bits of the template. */
static uint64_t key_from_index(uint64_t idx)
{
    uint64_t k = g_template;
    for (int t = 0; t < g_nbits; t++) {
        int p = g_npos[t];
        uint64_t bit = (uint64_t)1 << (64 - p);
        k &= ~bit;
        if ((idx >> t) & 1u)
            k |= bit;
    }
    return k;
}

typedef struct { uint64_t start, end; int tid; } worker_arg;

static void worker(worker_arg *a)
{
    uint8_t out[8];
    des_ctx ctx;
    uint64_t tried = 0;
    for (uint64_t i = a->start; i < a->end; i++) {
        if ((i & 0xFFFu) == 0 && g_found)
            break;
        uint64_t k = key_from_index(i);
        uint8_t kb[8];
        key_bytes(k, kb);
        des_init(&ctx, kb, 0);
        des_encrypt_block(&ctx, g_pt, out);
        tried++;
        if (memcmp(out, g_ct, 8) == 0) {
            g_found_key[a->tid] = k;
            g_hit[a->tid] = 1;
            g_found = 1;
            break;
        }
        if (g_complement) {
            uint8_t comp[8];
            for (int b = 0; b < 8; b++) comp[b] = (uint8_t)~out[b];
            if (memcmp(comp, g_ct2, 8) == 0) {   /* then ~K maps ~P -> ct2 */
                g_found_key[a->tid] = ~k;
                g_hit[a->tid] = 1;
                g_found = 1;
                break;
            }
        }
    }
    g_done[a->tid] = tried;
}

#if defined(_WIN32)
static DWORD WINAPI win_worker(LPVOID p) { worker((worker_arg *)p); return 0; }
#else
static void *pth_worker(void *p) { worker((worker_arg *)p); return NULL; }
#endif

/* Returns 1 and sets *key if found. */
static int run_search(int threads, uint64_t *key, double *secs, uint64_t *tried)
{
    uint64_t space = (uint64_t)1 << g_nbits;
    if (g_complement)
        space >>= 1;                 /* top window bit fixed to 0 */
    if (threads < 1) threads = 1;
    if (threads > MAX_THREADS) threads = MAX_THREADS;

    worker_arg args[MAX_THREADS];
    uint64_t per = space / (uint64_t)threads;
    for (int t = 0; t < threads; t++) {
        args[t].start = (uint64_t)t * per;
        args[t].end   = (t == threads - 1) ? space : (uint64_t)(t + 1) * per;
        args[t].tid   = t;
        g_hit[t] = 0; g_done[t] = 0;
    }

    clock_t c0 = clock();
    struct timespec w0, w1;
    timespec_get(&w0, TIME_UTC);
#if defined(_WIN32)
    HANDLE th[MAX_THREADS];
    for (int t = 0; t < threads; t++) th[t] = CreateThread(NULL, 0, win_worker, &args[t], 0, NULL);
    WaitForMultipleObjects((DWORD)threads, th, TRUE, INFINITE);
    for (int t = 0; t < threads; t++) CloseHandle(th[t]);
#else
    pthread_t th[MAX_THREADS];
    for (int t = 0; t < threads; t++) pthread_create(&th[t], NULL, pth_worker, &args[t]);
    for (int t = 0; t < threads; t++) pthread_join(th[t], NULL);
#endif
    timespec_get(&w1, TIME_UTC);
    (void)c0;

    *secs = (double)(w1.tv_sec - w0.tv_sec) + (double)(w1.tv_nsec - w0.tv_nsec) / 1e9;
    *tried = 0;
    for (int t = 0; t < threads; t++) *tried += g_done[t];
    for (int t = 0; t < threads; t++)
        if (g_hit[t]) { *key = g_found_key[t]; return 1; }
    return 0;
}

static void report(int found, uint64_t key, double secs, uint64_t tried)
{
    if (found) {
        uint8_t kb[8];
        char hex[17];
        key_bytes(key, kb);
        hex_encode(kb, 8, hex);
        hex[16] = '\0';
        printf("FOUND key = %s\n", hex);
    } else {
        printf("key NOT found in the search window\n");
    }
    double rate = secs > 0 ? (double)tried / secs : 0;
    printf("tried %llu keys in %.3f s", (unsigned long long)tried, secs);
    if (rate > 0) {
        printf("  (%.2f million keys/s)\n", rate / 1e6);
        double full = 72057594037927936.0 / 2.0 / rate;   /* 2^56 / 2, avg */
        printf("at this single-machine rate, an average full 2^56 search would take\n"
               "~%.0f days; dedicated FPGA hardware (e.g. COPACOBANA) does it in days.\n",
               full / 86400.0);
    } else {
        printf("\n");
    }
}

int main(int argc, char **argv)
{
    const char *pt = NULL, *ct = NULL, *known = NULL, *ct2 = NULL;
    int selftest = 0, threads = 4, bits = 24;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--selftest")) selftest = 1;
        else if (!strcmp(argv[i], "--complement")) g_complement = 1;
        else if (!strcmp(argv[i], "--plaintext")   && i + 1 < argc) pt = argv[++i];
        else if (!strcmp(argv[i], "--ciphertext")  && i + 1 < argc) ct = argv[++i];
        else if (!strcmp(argv[i], "--ciphertext2") && i + 1 < argc) ct2 = argv[++i];
        else if (!strcmp(argv[i], "--known")       && i + 1 < argc) known = argv[++i];
        else if (!strcmp(argv[i], "--unknown-bits")&& i + 1 < argc) bits = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--threads")     && i + 1 < argc) threads = atoi(argv[++i]);
        else { fprintf(stderr, "desattack: bad argument '%s'\n", argv[i]); return 1; }
    }
    if (bits < 1 || bits > 48) { fprintf(stderr, "--unknown-bits must be 1..48\n"); return 1; }
    if (bits > 34) fprintf(stderr, "warning: %d bits may take a long time\n", bits);
    if (g_complement && bits < 2) { fprintf(stderr, "--complement needs at least 2 bits\n"); return 1; }
    init_npos();
    g_nbits = bits;

    if (selftest) {
        /* Random key; keep all but the low `bits` non-parity bits as known. */
        uint64_t seed = (uint64_t)time(NULL) * 2654435761u + 1;
        seed ^= seed >> 17; seed *= 0x2545F4914F6CDD1DULL;
        uint64_t realkey = 0;
        for (int p = 1; p <= 64; p++) {
            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            if (p % 8 != 0 && (seed & 1))
                realkey |= (uint64_t)1 << (64 - p);
        }
        g_template = realkey;
        for (int t = 0; t < g_nbits; t++)      /* blank the window in the template */
            g_template &= ~((uint64_t)1 << (64 - g_npos[t]));
        if (g_complement)                       /* top window bit fixed to 0 in search */
            realkey &= ~((uint64_t)1 << (64 - g_npos[g_nbits - 1]));

        uint8_t kb[8];
        key_bytes(realkey, kb);
        des_ctx ctx;
        des_init(&ctx, kb, 0);
        for (int b = 0; b < 8; b++) g_pt[b] = (uint8_t)(0x11 * (b + 1));
        des_encrypt_block(&ctx, g_pt, g_ct);
        if (g_complement) {
            uint8_t ptb[8], out[8];
            for (int b = 0; b < 8; b++) ptb[b] = (uint8_t)~g_pt[b];
            des_encrypt_block(&ctx, ptb, out);
            memcpy(g_ct2, out, 8);
        }
        char hk[17]; hex_encode(kb, 8, hk); hk[16] = '\0';
        printf("self-test: hidden key = %s, searching low %d key-bits%s\n\n",
               hk, g_nbits, g_complement ? " (with complementation)" : "");

        uint64_t key; double secs; uint64_t tried;
        int ok = run_search(threads, &key, &secs, &tried);
        report(ok, key, secs, tried);
        if (ok) {
            uint8_t fb[8]; key_bytes(key, fb);
            int same = memcmp(fb, kb, 8) == 0;
            /* Compare on effective (non-parity) bits. */
            if (!same) {
                same = 1;
                for (int p = 1; p <= 64 && same; p++)
                    if (p % 8 != 0 && ((key >> (64 - p)) & 1) != ((realkey >> (64 - p)) & 1))
                        same = 0;
            }
            printf("self-test %s\n", same ? "PASSED (recovered the hidden key)" : "FAILED");
            return same ? 0 : 1;
        }
        return 1;
    }

    if (!pt || !ct) { fprintf(stderr, "give --plaintext and --ciphertext (or --selftest)\n"); return 1; }
    size_t n;
    if (hex_decode(pt, g_pt, 8, &n) != 0 || n != 8) { fprintf(stderr, "--plaintext must be 16 hex digits\n"); return 1; }
    if (hex_decode(ct, g_ct, 8, &n) != 0 || n != 8) { fprintf(stderr, "--ciphertext must be 16 hex digits\n"); return 1; }
    uint8_t kt[8] = { 0 };
    if (known && (hex_decode(known, kt, 8, &n) != 0 || n != 8)) { fprintf(stderr, "--known must be 16 hex digits\n"); return 1; }
    g_template = 0;
    for (int b = 0; b < 8; b++) g_template |= (uint64_t)kt[b] << (56 - 8 * b);
    if (g_complement) {
        if (!ct2 || hex_decode(ct2, g_ct2, 8, &n) != 0 || n != 8) {
            fprintf(stderr, "--complement needs --ciphertext2 (ciphertext of the complemented plaintext)\n");
            return 1;
        }
    }

    uint64_t key; double secs; uint64_t tried;
    int ok = run_search(threads, &key, &secs, &tried);
    report(ok, key, secs, tried);
    return ok ? 0 : 1;
}

/*
 * rng.c - Operating-system CSPRNG.
 *   Windows        : BCryptGenRandom (system-preferred RNG)
 *   Linux          : getrandom()
 *   macOS / BSDs   : arc4random_buf()
 *   other POSIX    : /dev/urandom
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#  define _GNU_SOURCE   /* getrandom() under -std=c11 */
#endif

#include "rng.h"

#if defined(_WIN32)
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#  include <bcrypt.h>

int rng_bytes(void *buf, size_t n)
{
    unsigned char *p = (unsigned char *)buf;
    while (n > 0) {
        ULONG chunk = n > 0x10000000u ? 0x10000000u : (ULONG)n;
        if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, p, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
            return -1;
        p += chunk;
        n -= chunk;
    }
    return 0;
}

#elif defined(__linux__)
#  include <errno.h>
#  include <sys/random.h>

int rng_bytes(void *buf, size_t n)
{
    unsigned char *p = (unsigned char *)buf;
    while (n > 0) {
        ssize_t r = getrandom(p, n, 0);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 0;
}

#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#  include <stdlib.h>

int rng_bytes(void *buf, size_t n)
{
    arc4random_buf(buf, n);
    return 0;
}

#else
#  include <stdio.h>

int rng_bytes(void *buf, size_t n)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f)
        return -1;
    size_t got = fread(buf, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
}
#endif

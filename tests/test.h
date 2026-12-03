/* test.h - Tiny dependency-free test helpers. */
#ifndef DES_TEST_H
#define DES_TEST_H

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

extern int test_failures;
extern int test_checks;

void test_fail(const char *file, int line, const char *msg);
int  test_bytes_eq(const char *file, int line, const char *what,
                   const uint8_t *got, const uint8_t *want, size_t n);

#define CHECK(cond) \
    do { test_checks++; if (!(cond)) test_fail(__FILE__, __LINE__, #cond); } while (0)

#define CHECK_BYTES(got, want, n, what) \
    test_bytes_eq(__FILE__, __LINE__, (what), (got), (want), (n))

/* Deterministic PRNG (xorshift64*) for reproducible random tests. */
static inline uint64_t test_rand(uint64_t *s)
{
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1DULL;
}

static inline void test_rand_bytes(uint64_t *s, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++)
        out[i] = (uint8_t)(test_rand(s) >> 56);
}

/* Suites */
void suite_tables(void);
void suite_kat(void);
void suite_keys(void);
void suite_tdes(void);
void suite_modes(void);
void suite_padding(void);
void suite_cavp(void);

#endif /* DES_TEST_H */

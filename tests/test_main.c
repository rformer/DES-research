/* test_main.c - Runs one named suite (for CTest) or all suites. */
#include "test.h"

int test_failures = 0;
int test_checks = 0;

void test_fail(const char *file, int line, const char *msg)
{
    test_failures++;
    fprintf(stderr, "FAIL %s:%d: %s\n", file, line, msg);
}

int test_bytes_eq(const char *file, int line, const char *what,
                  const uint8_t *got, const uint8_t *want, size_t n)
{
    test_checks++;
    if (memcmp(got, want, n) == 0)
        return 1;
    test_failures++;
    fprintf(stderr, "FAIL %s:%d: %s\n  got : ", file, line, what);
    for (size_t i = 0; i < n; i++) fprintf(stderr, "%02X", got[i]);
    fprintf(stderr, "\n  want: ");
    for (size_t i = 0; i < n; i++) fprintf(stderr, "%02X", want[i]);
    fprintf(stderr, "\n");
    return 0;
}

static const struct {
    const char *name;
    void (*fn)(void);
} SUITES[] = {
    { "tables", suite_tables },
    { "kat",    suite_kat    },
    { "keys",   suite_keys   },
    { "tdes",   suite_tdes   },
    { "modes",  suite_modes  },
    { "padding", suite_padding },
    { "cavp",   suite_cavp   },
};

#define NSUITES (sizeof SUITES / sizeof SUITES[0])

int main(int argc, char **argv)
{
    int ran = 0;
    for (size_t i = 0; i < NSUITES; i++) {
        if (argc > 1 && strcmp(argv[1], SUITES[i].name) != 0)
            continue;
        int before = test_failures;
        SUITES[i].fn();
        printf("%-8s %s\n", SUITES[i].name, test_failures == before ? "ok" : "FAILED");
        ran++;
    }
    if (ran == 0) {
        fprintf(stderr, "unknown suite: %s\n", argc > 1 ? argv[1] : "");
        return 2;
    }
    printf("%d checks, %d failures\n", test_checks, test_failures);
    return test_failures ? 1 : 0;
}

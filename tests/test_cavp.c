/*
 * test_cavp.c - Run the NIST CAVP TDES known-answer (KAT) and multi-block
 * message (MMT) test files in tests/vectors/cavp/ (see the README there).
 *
 * The files are parsed at run time, exactly as NIST publishes them.
 * Every record is checked in both directions, whatever section it is in.
 * KAT records (KEYs = K1 = K2 = K3) also run through single DES.
 */
#include <stdio.h>
#include <stdlib.h>

#include "des/des.h"
#include "test.h"

#ifndef DES_CAVP_DIR
#  error "DES_CAVP_DIR must be defined (path to tests/vectors/cavp)"
#endif

#define MAXDATA 256

typedef struct {
    uint8_t key[24];
    size_t  keylen;          /* 0 until a key line is seen */
    int     single_key;      /* KEYs line: K1 = K2 = K3 */
    uint8_t iv[8];
    int     have_iv;
    uint8_t pt[MAXDATA], ct[MAXDATA];
    size_t  ptlen, ctlen;
    int     have_pt, have_ct;
} record;

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Parse hex into out; returns length, or (size_t)-1 on error. */
static size_t parse_hex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = 0;
    while (hexval((unsigned char)s[0]) >= 0 && hexval((unsigned char)s[1]) >= 0) {
        if (n >= cap)
            return (size_t)-1;
        out[n++] = (uint8_t)(hexval((unsigned char)s[0]) << 4 | hexval((unsigned char)s[1]));
        s += 2;
    }
    return n;
}

static void run_record(const char *file, int count, des_mode mode, const record *r, int *ran)
{
    char name[160];
    uint8_t out[MAXDATA];
    size_t olen;
    snprintf(name, sizeof name, "%s COUNT=%d", file, count);

    if (!r->keylen || !r->have_pt || !r->have_ct || r->ptlen != r->ctlen ||
        (mode != DES_MODE_ECB && !r->have_iv)) {
        fprintf(stderr, "FAIL %s: incomplete record\n", name);
        test_failures++;
        return;
    }
    const uint8_t *iv = mode == DES_MODE_ECB ? NULL : r->iv;
    size_t ivlen = mode == DES_MODE_ECB ? 0 : 8;

    /* TDEA, both directions. */
    olen = sizeof out;
    CHECK(des_crypt(DES_ALG_TDES, mode, DES_PAD_NONE, DES_ENCRYPT, r->key, r->keylen,
                    iv, ivlen, r->pt, r->ptlen, out, &olen, 0) == DES_OK);
    CHECK_BYTES(out, r->ct, r->ctlen, name);
    olen = sizeof out;
    CHECK(des_crypt(DES_ALG_TDES, mode, DES_PAD_NONE, DES_DECRYPT, r->key, r->keylen,
                    iv, ivlen, r->ct, r->ctlen, out, &olen, 0) == DES_OK);
    CHECK_BYTES(out, r->pt, r->ptlen, name);

    /* KAT files: the same record through single DES. */
    if (r->single_key) {
        olen = sizeof out;
        CHECK(des_crypt(DES_ALG_DES, mode, DES_PAD_NONE, DES_ENCRYPT, r->key, 8,
                        iv, ivlen, r->pt, r->ptlen, out, &olen, 0) == DES_OK);
        CHECK_BYTES(out, r->ct, r->ctlen, name);
        olen = sizeof out;
        CHECK(des_crypt(DES_ALG_DES, mode, DES_PAD_NONE, DES_DECRYPT, r->key, 8,
                        iv, ivlen, r->ct, r->ctlen, out, &olen, 0) == DES_OK);
        CHECK_BYTES(out, r->pt, r->ptlen, name);
    }
    (*ran)++;
}

/* Returns the number of records run from one file (0 if it is missing). */
static int run_file(const char *file, des_mode mode)
{
    char path[512], line[1024];
    snprintf(path, sizeof path, "%s/%s", DES_CAVP_DIR, file);
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "FAIL cannot open %s\n", path);
        test_failures++;
        return 0;
    }

    record r;
    int count = -1, ran = 0;
    memset(&r, 0, sizeof r);

    for (;;) {
        char *got = fgets(line, sizeof line, f);
        /* Strip CR/LF. */
        if (got) {
            size_t n = strlen(line);
            while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
                line[--n] = '\0';
        }
        /* A blank line or end of file closes the current record. */
        if (!got || line[0] == '\0') {
            if (count >= 0)
                run_record(file, count, mode, &r, &ran);
            count = -1;
            memset(&r, 0, sizeof r);
            if (!got)
                break;
            continue;
        }
        if (line[0] == '#' || line[0] == '[')
            continue;

        char *eq = strstr(line, " = ");
        if (!eq)
            continue;
        *eq = '\0';
        const char *k = line, *v = eq + 3;

        if (strcmp(k, "COUNT") == 0) {
            count = atoi(v);
        } else if (strcmp(k, "KEYs") == 0) {
            size_t n = parse_hex(v, r.key, 8);
            CHECK(n == 8);
            memcpy(r.key + 8, r.key, 8);
            memcpy(r.key + 16, r.key, 8);
            r.keylen = 24;
            r.single_key = 1;
        } else if (strcmp(k, "KEY1") == 0 || strcmp(k, "KEY2") == 0 || strcmp(k, "KEY3") == 0) {
            size_t idx = (size_t)(k[3] - '1');
            CHECK(parse_hex(v, r.key + 8 * idx, 8) == 8);
            r.keylen = 24;
        } else if (strcmp(k, "IV") == 0) {
            CHECK(parse_hex(v, r.iv, 8) == 8);
            r.have_iv = 1;
        } else if (strcmp(k, "PLAINTEXT") == 0) {
            r.ptlen = parse_hex(v, r.pt, MAXDATA);
            CHECK(r.ptlen != (size_t)-1);
            r.have_pt = 1;
        } else if (strcmp(k, "CIPHERTEXT") == 0) {
            r.ctlen = parse_hex(v, r.ct, MAXDATA);
            CHECK(r.ctlen != (size_t)-1);
            r.have_ct = 1;
        }
    }
    fclose(f);
    return ran;
}

void suite_cavp(void)
{
    static const struct { const char *tag; des_mode mode; } MODES[] = {
        { "ECB", DES_MODE_ECB }, { "CBC", DES_MODE_CBC },
        { "CFB64", DES_MODE_CFB64 }, { "OFB", DES_MODE_OFB },
    };
    static const char *const KAT[] = { "vartext", "invperm", "varkey", "permop", "subtab" };
    static const char *const MMT[] = { "MMT2", "MMT3" };
    char file[64];
    int total = 0;

    for (size_t m = 0; m < sizeof MODES / sizeof MODES[0]; m++) {
        for (size_t k = 0; k < sizeof KAT / sizeof KAT[0]; k++) {
            snprintf(file, sizeof file, "T%s%s.rsp", MODES[m].tag, KAT[k]);
            int n = run_file(file, MODES[m].mode);
            CHECK(n > 0);
            total += n;
        }
        for (size_t k = 0; k < sizeof MMT / sizeof MMT[0]; k++) {
            snprintf(file, sizeof file, "T%s%s.rsp", MODES[m].tag, MMT[k]);
            int n = run_file(file, MODES[m].mode);
            CHECK(n > 0);
            total += n;
        }
    }
    /* 28 files, 2000 records in all: make sure none were silently skipped. */
    CHECK(total == 2000);
}

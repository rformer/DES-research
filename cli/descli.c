/*
 * descli.c - Command-line DES / Triple-DES encryption tool (SPEC §8).
 *
 *   descli enc|dec [--alg des|3des] [--mode ecb|cbc|cfb|ofb|ctr]
 *                  (--key HEX | --key-file PATH) [--iv HEX] [--pad pkcs7|none]
 *                  [--in PATH|-] [--out PATH|-] [--hex] [--strict] [--quiet] [--trace]
 *
 * Exit codes: 0 ok, 1 usage, 2 I/O, 3 crypto (bad padding/length, key rejected).
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L   /* open, fdopen under -std=c11 */
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if defined(_WIN32)
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#  include <io.h>
#else
#  include <unistd.h>
#endif

#include "des/des.h"
#include "hex.h"
#include "rng.h"

#ifndef DESCLI_VERSION
#  define DESCLI_VERSION "unknown"
#endif

enum { EXIT_USAGE = 1, EXIT_IO = 2, EXIT_CRYPTO = 3 };

#define CHUNK        (64 * 1024)
#define KEYFILE_MAX  4096

/* ---- Messages ------------------------------------------------------------ */

static const char USAGE[] =
"Usage:\n"
"  descli enc|dec [options]\n"
"  descli --help | --version\n"
"\n"
"Options:\n"
"  --alg des|3des            Algorithm (default 3des)\n"
"  --mode ecb|cbc|cfb|ofb|ctr  Mode of operation (default cbc; cfb is CFB-64)\n"
"  --key HEX                 Key: 16 hex digits for des; 16, 32 or 48 for 3des.\n"
"                            Spaces and colons are allowed.\n"
"  --key-file PATH           Read the hex key from a file (keeps it out of\n"
"                            shell history). Use either --key or --key-file.\n"
"  --iv HEX                  16 hex digits. Not allowed with ecb.\n"
"                            enc without --iv: a random IV is made and written\n"
"                            in front of the output (IV || ciphertext).\n"
"                            dec without --iv: the IV is read from the first\n"
"                            8 bytes of the input.\n"
"  --pad pkcs7|none          Padding for ecb/cbc (default pkcs7). Other modes\n"
"                            take any length and use no padding.\n"
"  --in PATH|-               Input file (default - = stdin)\n"
"  --out PATH|-              Output file (default - = stdout). A file is\n"
"                            written to a temporary name and renamed at the\n"
"                            end, so a failed run never leaves partial output.\n"
"                            (On stdout, output already written stays written.)\n"
"  --hex                     Hex text instead of binary: for the input on dec,\n"
"                            for the output on enc.\n"
"  --strict                  Reject weak keys and degenerate 3des keys\n"
"  --quiet                   No warnings on stderr\n"
"  --trace                   Print each DES round (des, ecb, one 8-byte block;\n"
"                            only in builds with DES_ENABLE_TRACE)\n"
"\n"
"Exit codes: 0 ok, 1 usage error, 2 I/O error, 3 crypto error.\n"
"\n"
"SECURITY: DES is broken (56-bit key) and 3DES is deprecated (NIST SP\n"
"800-131A Rev. 2: no new encryption after 2023). Nothing here authenticates\n"
"the data. Use this tool for learning and for legacy data only.\n";

static void err(const char *msg)
{
    fprintf(stderr, "descli: %s\n", msg);
}

static int usage_error(const char *msg)
{
    fprintf(stderr, "descli: %s\nTry 'descli --help'.\n", msg);
    return EXIT_USAGE;
}

/* ---- Options ------------------------------------------------------------- */

typedef struct {
    int         dir_set;
    des_dir     dir;
    des_alg     alg;
    des_mode    mode;
    int         pad_set;
    des_padding pad;
    const char *key_hex, *key_file, *iv_hex, *in_path, *out_path;
    int         hex, strict, quiet, trace;
} options;

/* Matches "--name" or "--name=value". */
static int opt_is(const char *arg, const char *name, const char **inline_val)
{
    size_t n = strlen(name);
    if (strncmp(arg, name, n) != 0)
        return 0;
    if (arg[n] == '\0') { *inline_val = NULL; return 1; }
    if (arg[n] == '=')  { *inline_val = arg + n + 1; return 1; }
    return 0;
}

#define PARSE_HANDLED (-1)   /* --help or --version printed; exit 0 */

/* Returns 0 to run, PARSE_HANDLED, or EXIT_USAGE. */
static int parse_args(int argc, char **argv, options *o)
{
    static const char *const VALUE_OPTS[] = {
        "--alg", "--mode", "--key", "--key-file", "--iv", "--pad", "--in", "--out" };
    static const char *const FLAG_OPTS[] = {
        "--hex", "--strict", "--quiet", "--trace", "--help", "--version" };
    char msg[256];

    memset(o, 0, sizeof *o);
    o->alg = DES_ALG_TDES;
    o->mode = DES_MODE_CBC;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i], *val = NULL;
        int matched = 0;

        if (strcmp(a, "enc") == 0 || strcmp(a, "dec") == 0) {
            if (o->dir_set)
                return usage_error("give enc or dec only once");
            o->dir_set = 1;
            o->dir = a[0] == 'e' ? DES_ENCRYPT : DES_DECRYPT;
            continue;
        }

        for (size_t k = 0; k < sizeof FLAG_OPTS / sizeof FLAG_OPTS[0]; k++) {
            if (!opt_is(a, FLAG_OPTS[k], &val))
                continue;
            if (val) {
                snprintf(msg, sizeof msg, "option %s takes no value", FLAG_OPTS[k]);
                return usage_error(msg);
            }
            matched = 1;
            switch (k) {
            case 0: o->hex = 1; break;
            case 1: o->strict = 1; break;
            case 2: o->quiet = 1; break;
            case 3: o->trace = 1; break;
            case 4: fputs(USAGE, stdout); return PARSE_HANDLED;
            case 5: printf("descli %s\n", DESCLI_VERSION); return PARSE_HANDLED;
            }
        }
        if (matched)
            continue;

        for (size_t k = 0; k < sizeof VALUE_OPTS / sizeof VALUE_OPTS[0]; k++) {
            if (!opt_is(a, VALUE_OPTS[k], &val))
                continue;
            if (!val) {
                if (i + 1 >= argc) {
                    snprintf(msg, sizeof msg, "option %s needs a value", VALUE_OPTS[k]);
                    return usage_error(msg);
                }
                val = argv[++i];
            }
            matched = 1;
            switch (k) {
            case 0:
                if (strcmp(val, "des") == 0)       o->alg = DES_ALG_DES;
                else if (strcmp(val, "3des") == 0) o->alg = DES_ALG_TDES;
                else return usage_error("--alg must be des or 3des");
                break;
            case 1:
                if (strcmp(val, "ecb") == 0)      o->mode = DES_MODE_ECB;
                else if (strcmp(val, "cbc") == 0) o->mode = DES_MODE_CBC;
                else if (strcmp(val, "cfb") == 0) o->mode = DES_MODE_CFB64;
                else if (strcmp(val, "ofb") == 0) o->mode = DES_MODE_OFB;
                else if (strcmp(val, "ctr") == 0) o->mode = DES_MODE_CTR;
                else return usage_error("--mode must be ecb, cbc, cfb, ofb or ctr");
                break;
            case 2: o->key_hex = val; break;
            case 3: o->key_file = val; break;
            case 4: o->iv_hex = val; break;
            case 5:
                o->pad_set = 1;
                if (strcmp(val, "pkcs7") == 0)     o->pad = DES_PAD_PKCS7;
                else if (strcmp(val, "none") == 0) o->pad = DES_PAD_NONE;
                else return usage_error("--pad must be pkcs7 or none");
                break;
            case 6: o->in_path = val; break;
            case 7: o->out_path = val; break;
            }
            break;
        }
        if (!matched) {
            snprintf(msg, sizeof msg, "unknown argument '%.100s'", a);
            return usage_error(msg);
        }
    }

    if (!o->dir_set)
        return usage_error("give enc or dec");
    if (!o->key_hex == !o->key_file)
        return usage_error("give exactly one of --key or --key-file");

    int block_mode = o->mode == DES_MODE_ECB || o->mode == DES_MODE_CBC;
    if (!o->pad_set)
        o->pad = (block_mode && !o->trace) ? DES_PAD_PKCS7 : DES_PAD_NONE;
    if (!block_mode && o->pad == DES_PAD_PKCS7)
        return usage_error("--pad pkcs7 is only for ecb and cbc");
    if (o->mode == DES_MODE_ECB && o->iv_hex)
        return usage_error("ecb does not use an IV");

    if (o->trace) {
#if defined(DES_ENABLE_TRACE)
        if (o->alg != DES_ALG_DES || o->mode != DES_MODE_ECB || o->pad != DES_PAD_NONE)
            return usage_error("--trace needs --alg des --mode ecb (and no padding)");
#else
        return usage_error("--trace is not available in this build (DES_ENABLE_TRACE)");
#endif
    }
    return 0;
}

/* ---- Input / output ------------------------------------------------------- */

enum { RD_OK = 0, RD_IO, RD_HEX };

typedef struct {
    FILE *f;
    int   hex;
    int   err;
} reader;

/* Read up to cap decoded bytes. Short only at end of input or on error. */
static size_t read_input(reader *r, uint8_t *buf, size_t cap)
{
    if (!r->hex) {
        size_t n = fread(buf, 1, cap, r->f);
        if (n < cap && ferror(r->f))
            r->err = RD_IO;
        return n;
    }

    size_t n = 0;
    int hi = -1;
    while (n < cap) {
        int c = getc(r->f);
        if (c == EOF) {
            if (ferror(r->f))
                r->err = RD_IO;
            else if (hi >= 0)
                r->err = RD_HEX;         /* odd number of digits */
            break;
        }
        if (hex_is_separator(c))
            continue;
        int v = hex_nibble(c);
        if (v < 0) {
            r->err = RD_HEX;
            break;
        }
        if (hi < 0) {
            hi = v;
        } else {
            buf[n++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
    }
    return n;
}

typedef struct {
    FILE *f;
    int   hex;
    int   err;
} writer;

static void write_output(writer *w, const uint8_t *p, size_t n)
{
    if (w->err || n == 0)
        return;
    if (!w->hex) {
        if (fwrite(p, 1, n, w->f) != n)
            w->err = 1;
        return;
    }
    char text[2 * 4096];
    while (n > 0 && !w->err) {
        size_t k = n > 4096 ? 4096 : n;
        hex_encode(p, k, text);
        if (fwrite(text, 1, 2 * k, w->f) != 2 * k)
            w->err = 1;
        p += k;
        n -= k;
    }
}

static void set_binary(FILE *f)
{
#if defined(_WIN32)
    _setmode(_fileno(f), _O_BINARY);
#else
    (void)f;
#endif
}

/* Output file written to a temporary name, renamed into place on success. */
typedef struct {
    FILE       *f;
    char       *tmp;      /* NULL when writing to stdout */
    const char *final;
} outfile;

static int out_open(outfile *o, const char *path)
{
    memset(o, 0, sizeof *o);
    if (!path || strcmp(path, "-") == 0) {
        o->f = stdout;
        set_binary(stdout);
        return 0;
    }

    size_t len = strlen(path) + 32;
    o->tmp = (char *)malloc(len);
    if (!o->tmp)
        return -1;
    o->final = path;

    for (int tries = 0; tries < 16; tries++) {
        unsigned char r[4];
        if (rng_bytes(r, sizeof r) != 0)
            break;
        snprintf(o->tmp, len, "%s.tmp-%02x%02x%02x%02x", path, r[0], r[1], r[2], r[3]);
#if defined(_WIN32)
        int fd = _open(o->tmp, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
        if (fd >= 0) {
            o->f = _fdopen(fd, "wb");
            if (!o->f) { _close(fd); remove(o->tmp); break; }
            return 0;
        }
#else
        int fd = open(o->tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) {
            o->f = fdopen(fd, "wb");
            if (!o->f) { close(fd); remove(o->tmp); break; }
            return 0;
        }
#endif
        if (errno != EEXIST)
            break;
    }
    free(o->tmp);
    o->tmp = NULL;
    return -1;
}

static void out_abort(outfile *o)
{
    if (o->tmp) {
        if (o->f)
            fclose(o->f);
        remove(o->tmp);
        free(o->tmp);
    }
    memset(o, 0, sizeof *o);
}

static int out_commit(outfile *o)
{
    if (!o->tmp)
        return fflush(o->f) == 0 ? 0 : -1;

    int rc = fclose(o->f);
    o->f = NULL;
    if (rc == 0) {
#if defined(_WIN32)
        if (!MoveFileExA(o->tmp, o->final, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            rc = -1;
#else
        rc = rename(o->tmp, o->final);
#endif
    }
    if (rc != 0) {
        out_abort(o);
        return -1;
    }
    free(o->tmp);
    o->tmp = NULL;
    return 0;
}

/* ---- Key handling --------------------------------------------------------- */

/* Returns 0, EXIT_USAGE or EXIT_IO. */
static int load_key(const options *o, uint8_t key[24], size_t *keylen)
{
    char text[KEYFILE_MAX + 1];
    const char *hex = o->key_hex;
    int rc = 0;

    if (o->key_file) {
        FILE *f = fopen(o->key_file, "rb");
        if (!f) {
            fprintf(stderr, "descli: cannot open key file '%s': %s\n", o->key_file, strerror(errno));
            return EXIT_IO;
        }
        size_t n = fread(text, 1, KEYFILE_MAX + 1, f);
        int bad = ferror(f);
        fclose(f);
        if (bad) {
            des_secure_zero(text, sizeof text);
            err("cannot read key file");
            return EXIT_IO;
        }
        if (n > KEYFILE_MAX) {
            des_secure_zero(text, sizeof text);
            return usage_error("key file is too large");
        }
        text[n] = '\0';
        hex = text;
    }

    if (hex_decode(hex, key, 24, keylen) != 0)
        rc = usage_error("key is not valid hex (or is longer than 24 bytes)");
    else if (o->alg == DES_ALG_DES && *keylen != 8)
        rc = usage_error("des needs an 8-byte key (16 hex digits)");
    else if (o->alg == DES_ALG_TDES && *keylen != 8 && *keylen != 16 && *keylen != 24)
        rc = usage_error("3des needs an 8, 16 or 24-byte key (16, 32 or 48 hex digits)");

    des_secure_zero(text, sizeof text);
    return rc;
}

static void warn_key(const options *o, const uint8_t *key, size_t keylen)
{
    if (o->quiet)
        return;
    for (size_t i = 0; i < keylen; i += 8)
        if (des_key_is_weak(key + i)) {
            err("warning: the key contains a weak or semi-weak DES key");
            break;
        }
    if (o->alg == DES_ALG_TDES) {
        if (keylen == 8)
            err("warning: an 8-byte 3des key is the same as single des");
        else if (memcmp(key, key + 8, 8) == 0 ||
                 (keylen == 24 && memcmp(key + 8, key + 16, 8) == 0))
            err("warning: repeated 3des key parts reduce it to single des");
    }
}

/* ---- Trace mode ----------------------------------------------------------- */

#if defined(DES_ENABLE_TRACE)
static void print_round(void *user, int round, uint32_t L, uint32_t R, uint64_t K)
{
    FILE *f = (FILE *)user;
    if (round == 0)
        fprintf(f, "after IP   L=%08X R=%08X\n", (unsigned)L, (unsigned)R);
    else if (round == 17)
        fprintf(f, "output     %08X%08X\n", (unsigned)L, (unsigned)R);
    else
        fprintf(f, "round %2d   L=%08X R=%08X K=%012llX\n", round,
                (unsigned)L, (unsigned)R, (unsigned long long)K);
}

static int run_trace(const options *o, const uint8_t *key, reader *rd, writer *wr)
{
    uint8_t in[9], out[8];
    size_t n = read_input(rd, in, sizeof in);
    if (rd->err == RD_IO) { err("cannot read input"); return EXIT_IO; }
    if (rd->err == RD_HEX) return usage_error("input is not valid hex");
    if (n != 8) return usage_error("--trace needs exactly one 8-byte block of input");

    des_ctx ctx;
    des_status st = des_init(&ctx, key, o->strict ? DES_FLAG_STRICT : 0);
    if (st != DES_OK) { err("key rejected by --strict"); return EXIT_CRYPTO; }
    des_set_trace(&ctx, print_round, stderr);
    if (o->dir == DES_ENCRYPT) des_encrypt_block(&ctx, in, out);
    else                       des_decrypt_block(&ctx, in, out);
    des_ctx_wipe(&ctx);
    write_output(wr, out, 8);
    des_secure_zero(in, sizeof in);
    des_secure_zero(out, sizeof out);
    return 0;
}
#endif

/* ---- Main ----------------------------------------------------------------- */

static uint8_t inbuf[CHUNK];
static uint8_t outbuf[CHUNK + 8];

int main(int argc, char **argv)
{
    options o;
    uint8_t key[24], iv[8];
    size_t keylen = 0;
    int rc = parse_args(argc, argv, &o);
    if (rc == PARSE_HANDLED)
        return 0;
    if (rc != 0)
        return rc;

    if (!o.quiet)
        err("warning: DES is broken and 3DES is deprecated; use only for legacy data");

    if ((rc = load_key(&o, key, &keylen)) != 0)
        return rc;
    warn_key(&o, key, keylen);

    int need_iv = o.mode != DES_MODE_ECB;
    int have_iv = 0;
    if (o.iv_hex) {
        size_t ivlen;
        if (hex_decode(o.iv_hex, iv, sizeof iv, &ivlen) != 0 || ivlen != 8) {
            des_secure_zero(key, sizeof key);
            return usage_error("--iv must be 16 hex digits");
        }
        have_iv = 1;
    }

    /* Open input and output. */
    FILE *in = stdin;
    if (o.in_path && strcmp(o.in_path, "-") != 0) {
        in = fopen(o.in_path, "rb");
        if (!in) {
            fprintf(stderr, "descli: cannot open input '%s': %s\n", o.in_path, strerror(errno));
            des_secure_zero(key, sizeof key);
            return EXIT_IO;
        }
    } else {
        set_binary(stdin);
    }

    outfile of;
    if (out_open(&of, o.out_path) != 0) {
        fprintf(stderr, "descli: cannot create output next to '%s'\n", o.out_path);
        if (in != stdin) fclose(in);
        des_secure_zero(key, sizeof key);
        return EXIT_IO;
    }

    reader rd = { in, o.hex && o.dir == DES_DECRYPT, RD_OK };
    writer wr = { of.f, o.hex && o.dir == DES_ENCRYPT, 0 };
    des_stream s;
    memset(&s, 0, sizeof s);
    rc = 0;

#if defined(DES_ENABLE_TRACE)
    if (o.trace) {
        rc = run_trace(&o, key, &rd, &wr);
        goto done;
    }
#endif

    /* IV: given, made fresh (enc) or read from the input (dec). */
    if (need_iv && !have_iv) {
        if (o.dir == DES_ENCRYPT) {
            if (rng_bytes(iv, sizeof iv) != 0) {
                err("cannot get random bytes for the IV");
                rc = EXIT_IO;
                goto done;
            }
            write_output(&wr, iv, sizeof iv);
        } else {
            size_t n = read_input(&rd, iv, sizeof iv);
            if (rd.err == RD_IO) { err("cannot read input"); rc = EXIT_IO; goto done; }
            if (rd.err == RD_HEX) { rc = usage_error("input is not valid hex"); goto done; }
            if (n != 8) {
                err("decryption failed: input is too short to hold the IV");
                rc = EXIT_CRYPTO;
                goto done;
            }
        }
    }

    des_status st = des_stream_init(&s, o.alg, o.mode, o.pad, o.dir, key, keylen,
                                    need_iv ? iv : NULL, need_iv ? 8 : 0,
                                    o.strict ? DES_FLAG_STRICT : 0);
    if (st == DES_ERR_WEAK_KEY) {
        err("key rejected by --strict (weak or degenerate key)");
        rc = EXIT_CRYPTO;
        goto done;
    }
    if (st != DES_OK) {
        fprintf(stderr, "descli: %s\n", des_status_str(st));
        rc = EXIT_USAGE;
        goto done;
    }

    for (;;) {
        size_t n = read_input(&rd, inbuf, sizeof inbuf);
        if (rd.err == RD_IO) { err("cannot read input"); rc = EXIT_IO; goto done; }
        if (rd.err == RD_HEX) { rc = usage_error("input is not valid hex"); goto done; }
        size_t w = sizeof outbuf;
        st = des_stream_update(&s, inbuf, n, outbuf, &w);
        if (st != DES_OK) { fprintf(stderr, "descli: %s\n", des_status_str(st)); rc = EXIT_CRYPTO; goto done; }
        write_output(&wr, outbuf, w);
        if (wr.err) { err("cannot write output"); rc = EXIT_IO; goto done; }
        if (n < sizeof inbuf)
            break;
    }

    size_t w = sizeof outbuf;
    st = des_stream_final(&s, outbuf, &w);
    if (st != DES_OK) {
        if (o.dir == DES_DECRYPT)
            err("decryption failed (wrong key, or corrupt or truncated input)");
        else
            err("input is not a multiple of 8 bytes; use --pad pkcs7 or a stream mode");
        rc = EXIT_CRYPTO;
        goto done;
    }
    write_output(&wr, outbuf, w);

done:
    if (rc == 0 && wr.hex && fputc('\n', of.f) == EOF)
        wr.err = 1;
    if (rc == 0 && wr.err) {
        err("cannot write output");
        rc = EXIT_IO;
    }
    /* Close the input first: on Windows an open file cannot be replaced,
       and --in may name the same file as --out. */
    if (in != stdin)
        fclose(in);
    if (rc == 0) {
        if (out_commit(&of) != 0) {
            err("cannot write output file");
            rc = EXIT_IO;
        }
    } else {
        out_abort(&of);
    }

    des_stream_wipe(&s);
    des_secure_zero(key, sizeof key);
    des_secure_zero(iv, sizeof iv);
    des_secure_zero(inbuf, sizeof inbuf);
    des_secure_zero(outbuf, sizeof outbuf);
    return rc;
}

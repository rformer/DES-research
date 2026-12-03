/* hex.c - Hex encode/decode helpers for descli. */
#include "hex.h"

int hex_nibble(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int hex_is_separator(int c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ':';
}

int hex_decode(const char *s, uint8_t *out, size_t cap, size_t *outlen)
{
    size_t n = 0;
    int hi = -1;

    for (; *s; s++) {
        int c = (unsigned char)*s;
        if (hex_is_separator(c))
            continue;
        int v = hex_nibble(c);
        if (v < 0)
            return -1;
        if (hi < 0) {
            hi = v;
        } else {
            if (n >= cap)
                return -1;
            out[n++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
    }
    if (hi >= 0)
        return -1;          /* odd number of digits */
    *outlen = n;
    return 0;
}

void hex_encode(const uint8_t *in, size_t n, char *out)
{
    static const char DIGITS[] = "0123456789ABCDEF";
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = DIGITS[in[i] >> 4];
        out[2 * i + 1] = DIGITS[in[i] & 0x0F];
    }
}

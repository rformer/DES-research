/* hex.h - Hex encode/decode helpers for descli. */
#ifndef DESCLI_HEX_H
#define DESCLI_HEX_H

#include <stddef.h>
#include <stdint.h>

/* Value of one hex digit, or -1. */
int hex_nibble(int c);

/* True for characters allowed between hex digits: space, tab, CR, LF, ':'. */
int hex_is_separator(int c);

/*
 * Decode a hex string, skipping separators. Returns 0 on success and sets
 * *outlen; returns -1 on a bad character, an odd number of digits, or if
 * the result does not fit in cap bytes.
 */
int hex_decode(const char *s, uint8_t *out, size_t cap, size_t *outlen);

/* Encode n bytes as 2n uppercase hex characters (no terminator). */
void hex_encode(const uint8_t *in, size_t n, char *out);

#endif /* DESCLI_HEX_H */

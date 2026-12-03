/* rng.h - Operating-system CSPRNG for descli (IVs and temp-file names). */
#ifndef DESCLI_RNG_H
#define DESCLI_RNG_H

#include <stddef.h>

/* Fill buf with n cryptographically secure random bytes. Returns 0 on success. */
int rng_bytes(void *buf, size_t n);

#endif /* DESCLI_RNG_H */

/* FlashGuard - SHA-512 (FIPS 180-4), streaming interface. Used by Ed25519. */
#ifndef FG_SHA512_H
#define FG_SHA512_H

#include "fg_types.h"

#define FG_SHA512_LEN 64u

typedef struct {
    uint64_t h[8];
    uint64_t total_len; /* bytes absorbed (messages < 2^61 bytes) */
    uint8_t buf[128];
    uint32_t buf_len;
} fg_sha512_t;

void fg_sha512_init(fg_sha512_t *c);
void fg_sha512_update(fg_sha512_t *c, const void *data, size_t len);
void fg_sha512_final(fg_sha512_t *c, uint8_t out[FG_SHA512_LEN]);
void fg_sha512(const void *data, size_t len, uint8_t out[FG_SHA512_LEN]);

#endif /* FG_SHA512_H */

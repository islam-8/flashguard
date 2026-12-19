/* FlashGuard - SHA-256 (FIPS 180-4), streaming interface. */
#ifndef FG_SHA256_H
#define FG_SHA256_H

#include "fg_types.h"

#define FG_SHA256_LEN 32u

typedef struct {
    uint32_t h[8];
    uint64_t total_len; /* bytes absorbed so far */
    uint8_t buf[64];
    uint32_t buf_len;
} fg_sha256_t;

void fg_sha256_init(fg_sha256_t *c);
void fg_sha256_update(fg_sha256_t *c, const void *data, size_t len);
void fg_sha256_final(fg_sha256_t *c, uint8_t out[FG_SHA256_LEN]);
void fg_sha256(const void *data, size_t len, uint8_t out[FG_SHA256_LEN]);

#endif /* FG_SHA256_H */

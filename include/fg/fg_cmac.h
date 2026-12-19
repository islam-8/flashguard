/* FlashGuard - AES-128 (encrypt only) and AES-CMAC (RFC 4493). */
#ifndef FG_CMAC_H
#define FG_CMAC_H

#include "fg_types.h"

#define FG_AES128_KEY_LEN 16u
#define FG_CMAC_LEN 16u

typedef struct {
    uint8_t rk[176]; /* 11 round keys of 16 bytes */
} fg_aes128_t;

void fg_aes128_init(fg_aes128_t *a, const uint8_t key[FG_AES128_KEY_LEN]);
void fg_aes128_encrypt(const fg_aes128_t *a, const uint8_t in[16], uint8_t out[16]);

/* One-shot AES-128-CMAC over msg[0..len). */
void fg_cmac_aes128(const uint8_t key[FG_AES128_KEY_LEN], const void *msg, size_t len,
                    uint8_t mac[FG_CMAC_LEN]);

/* Constant-time comparison of two equally long buffers; returns true when equal. */
bool fg_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

#endif /* FG_CMAC_H */

/*
 * FlashGuard - Ed25519 (RFC 8032, PureEdDSA).
 *
 * Verification is part of the bootloader and enforces the strict RFC 8032 rule
 * 0 <= S < L, which rejects malleated signatures (S + L).  Signing and key
 * generation live in fg_ed25519_sign.c and are linked into host tools only; the
 * bootloader never contains a private-key operation.
 */
#ifndef FG_ED25519_H
#define FG_ED25519_H

#include "fg_types.h"

#define FG_ED25519_PK_LEN 32u
#define FG_ED25519_SEED_LEN 32u
#define FG_ED25519_SIG_LEN 64u

/* Returns FG_OK if sig is a valid signature of msg under pk, FG_ERR_AUTH otherwise. */
int fg_ed25519_verify(const uint8_t sig[FG_ED25519_SIG_LEN], const void *msg, size_t len,
                      const uint8_t pk[FG_ED25519_PK_LEN]);

/* ---- low-level helpers shared with the host-only signer ------------------ */

/* out = encode(scalar * B) for a 32-byte little-endian scalar. */
void fg_ed25519_base_mult(uint8_t out[32], const uint8_t scalar[32]);

/* out = in mod L, where in is a 64-byte little-endian integer. */
void fg_ed25519_reduce(uint8_t out[32], const uint8_t in[64]);

/* out = (r + k * a) mod L. */
void fg_ed25519_muladd(uint8_t out[32], const uint8_t k[32], const uint8_t a[32],
                       const uint8_t r[32]);

/* ---- host-only (fg_ed25519_sign.c) --------------------------------------- */

void fg_ed25519_pubkey(uint8_t pk[FG_ED25519_PK_LEN], const uint8_t seed[FG_ED25519_SEED_LEN]);
void fg_ed25519_sign(uint8_t sig[FG_ED25519_SIG_LEN], const void *msg, size_t len,
                     const uint8_t seed[FG_ED25519_SEED_LEN]);

#endif /* FG_ED25519_H */

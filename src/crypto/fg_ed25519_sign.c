/*
 * FlashGuard - Ed25519 key derivation and signing. HOST TOOLS AND TESTS ONLY.
 *
 * This file is deliberately absent from the bootloader library: a bootloader
 * has no business holding or using a private key.  The CMake target
 * fg_sign is linked into fg_imgtool, the simulator and the tests.
 */
#include <string.h>

#include "fg/fg_ed25519.h"
#include "fg/fg_sha512.h"

static void expand_seed(const uint8_t seed[32], uint8_t a[32], uint8_t prefix[32])
{
    uint8_t h[64];
    fg_sha512(seed, 32, h);
    memcpy(a, h, 32);
    a[0] &= 248u;
    a[31] &= 127u;
    a[31] |= 64u;
    memcpy(prefix, &h[32], 32);
    memset(h, 0, sizeof(h));
}

void fg_ed25519_pubkey(uint8_t pk[FG_ED25519_PK_LEN], const uint8_t seed[FG_ED25519_SEED_LEN])
{
    uint8_t a[32], prefix[32];
    expand_seed(seed, a, prefix);
    fg_ed25519_base_mult(pk, a);
    memset(a, 0, sizeof(a));
    memset(prefix, 0, sizeof(prefix));
}

void fg_ed25519_sign(uint8_t sig[FG_ED25519_SIG_LEN], const void *msg, size_t len,
                     const uint8_t seed[FG_ED25519_SEED_LEN])
{
    uint8_t a[32], prefix[32], pk[32], h[64], r[32], k[32];
    fg_sha512_t ctx;

    expand_seed(seed, a, prefix);
    fg_ed25519_base_mult(pk, a);

    fg_sha512_init(&ctx);
    fg_sha512_update(&ctx, prefix, 32);
    fg_sha512_update(&ctx, msg, len);
    fg_sha512_final(&ctx, h);
    fg_ed25519_reduce(r, h);
    fg_ed25519_base_mult(sig, r); /* R */

    fg_sha512_init(&ctx);
    fg_sha512_update(&ctx, sig, 32);
    fg_sha512_update(&ctx, pk, 32);
    fg_sha512_update(&ctx, msg, len);
    fg_sha512_final(&ctx, h);
    fg_ed25519_reduce(k, h);

    fg_ed25519_muladd(&sig[32], k, a, r); /* S = r + k*a mod L */

    memset(a, 0, sizeof(a));
    memset(prefix, 0, sizeof(prefix));
    memset(r, 0, sizeof(r));
}

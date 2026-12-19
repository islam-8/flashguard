/* FlashGuard - SHA-512 (FIPS 180-4). Validated against NIST vectors and OpenSSL. */
#include "fg/fg_sha512.h"

#include <string.h>

static const uint64_t K[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full,
    0xe9b5dba58189dbbcull, 0x3956c25bf348b538ull, 0x59f111f1b605d019ull,
    0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull, 0xd807aa98a3030242ull,
    0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull,
    0xc19bf174cf692694ull, 0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull,
    0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull, 0x2de92c6f592b0275ull,
    0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full,
    0xbf597fc7beef0ee4ull, 0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
    0x06ca6351e003826full, 0x142929670a0e6e70ull, 0x27b70a8546d22ffcull,
    0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull,
    0x92722c851482353bull, 0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull,
    0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull, 0xd192e819d6ef5218ull,
    0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull,
    0x34b0bcb5e19b48a8ull, 0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull,
    0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull, 0x748f82ee5defb2fcull,
    0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull,
    0xc67178f2e372532bull, 0xca273eceea26619cull, 0xd186b8c721c0c207ull,
    0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull, 0x06f067aa72176fbaull,
    0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull,
    0x431d67c49c100d4cull, 0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull,
    0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull};

static uint64_t rotr(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64u - n));
}

static uint64_t rd_be64(const uint8_t *p)
{
    return ((uint64_t)fg_rd_be32(p) << 32) | (uint64_t)fg_rd_be32(p + 4);
}

static void compress(uint64_t h[8], const uint8_t blk[128])
{
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, hh;
    unsigned i;

    for (i = 0; i < 16u; i++) {
        w[i] = rd_be64(&blk[(size_t)8u * i]);
    }
    for (i = 16; i < 80u; i++) {
        const uint64_t s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7);
        const uint64_t s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (i = 0; i < 80u; i++) {
        const uint64_t S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        const uint64_t ch = (e & f) ^ (~e & g);
        const uint64_t t1 = hh + S1 + ch + K[i] + w[i];
        const uint64_t S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint64_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void fg_sha512_init(fg_sha512_t *c)
{
    c->h[0] = 0x6a09e667f3bcc908ull; c->h[1] = 0xbb67ae8584caa73bull;
    c->h[2] = 0x3c6ef372fe94f82bull; c->h[3] = 0xa54ff53a5f1d36f1ull;
    c->h[4] = 0x510e527fade682d1ull; c->h[5] = 0x9b05688c2b3e6c1full;
    c->h[6] = 0x1f83d9abfb41bd6bull; c->h[7] = 0x5be0cd19137e2179ull;
    c->total_len = 0;
    c->buf_len = 0;
}

void fg_sha512_update(fg_sha512_t *c, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;

    c->total_len += (uint64_t)len;
    if (c->buf_len > 0u) {
        const size_t room = 128u - c->buf_len;
        const size_t take = (len < room) ? len : room;
        memcpy(&c->buf[c->buf_len], p, take);
        c->buf_len += (uint32_t)take;
        p += take;
        len -= take;
        if (c->buf_len < 128u) {
            return;
        }
        compress(c->h, c->buf);
        c->buf_len = 0;
    }
    while (len >= 128u) {
        compress(c->h, p);
        p += 128;
        len -= 128u;
    }
    if (len > 0u) {
        memcpy(c->buf, p, len);
        c->buf_len = (uint32_t)len;
    }
}

void fg_sha512_final(fg_sha512_t *c, uint8_t out[FG_SHA512_LEN])
{
    const uint64_t bit_len = c->total_len * 8u;
    uint8_t pad[144];
    const size_t pad_len = (c->buf_len < 112u) ? (112u - c->buf_len) : (240u - c->buf_len);
    unsigned i;

    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80u;
    fg_sha512_update(c, pad, pad_len);
    /* 128-bit big-endian length: upper 64 bits are zero for any practical message */
    memset(pad, 0, 8);
    for (i = 0; i < 8u; i++) {
        pad[8u + i] = (uint8_t)((bit_len >> (56u - 8u * i)) & 0xFFu);
    }
    fg_sha512_update(c, pad, 16);
    for (i = 0; i < 8u; i++) {
        fg_wr_be32(&out[(size_t)8u * i], (uint32_t)(c->h[i] >> 32));
        fg_wr_be32(&out[8u * i + 4u], (uint32_t)(c->h[i] & 0xFFFFFFFFu));
    }
    memset(c, 0, sizeof(*c));
}

void fg_sha512(const void *data, size_t len, uint8_t out[FG_SHA512_LEN])
{
    fg_sha512_t c;
    fg_sha512_init(&c);
    fg_sha512_update(&c, data, len);
    fg_sha512_final(&c, out);
}

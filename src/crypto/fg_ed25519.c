/*
 * FlashGuard - Ed25519 verification and group arithmetic.
 *
 * Field arithmetic in GF(2^255-19) uses 16 limbs of 16 bits (TweetNaCl layout,
 * public domain).  Differences to the reference: signed left shifts are written
 * as multiplications (no undefined behaviour), the strict S < L check of
 * RFC 8032 section 5.1.7 is enforced, and hashing is streamed.  The curve
 * constants were derived with an independent Python script, and the whole
 * module is cross-validated against OpenSSL (see tests/crosscheck).
 */
#include "fg/fg_ed25519.h"

#include <string.h>

#include "fg/fg_sha512.h"

typedef int64_t gf[16];

static const gf gf0 = {0};
static const gf gf1 = {1};
static const gf D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                     0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};
static const gf D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                      0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};
static const gf X = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                     0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};
static const gf Y = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                     0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};
static const gf I = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                     0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

/* Group order L = 2^252 + 27742317777372353535851937790883648493, little endian. */
static const int64_t L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
                              0xa2, 0xde, 0xf9, 0xde, 0x14, 0,    0,    0,    0,    0,    0,
                              0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};

static void set25519(gf r, const gf a)
{
    int i;
    for (i = 0; i < 16; i++) {
        r[i] = a[i];
    }
}

static void car25519(gf o)
{
    int i;
    int64_t c;
    for (i = 0; i < 16; i++) {
        o[i] += (int64_t)1 << 16;
        c = o[i] >> 16;
        o[(size_t)((i + 1) * (i < 15))] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536;
    }
}

static void sel25519(gf p, gf q, int b)
{
    int64_t t;
    const int64_t c = ~((int64_t)b - 1);
    int i;
    for (i = 0; i < 16; i++) {
        t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t *o, const gf n)
{
    int i, j, b;
    gf m, t;

    for (i = 0; i < 16; i++) {
        t[i] = n[i];
    }
    car25519(t);
    car25519(t);
    car25519(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (i = 0; i < 16; i++) {
        o[(size_t)(2 * i)] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static bool ct_eq32(const uint8_t *a, const uint8_t *b)
{
    uint8_t acc = 0;
    int i;
    for (i = 0; i < 32; i++) {
        acc |= (uint8_t)(a[i] ^ b[i]);
    }
    return acc == 0u;
}

static int neq25519(const gf a, const gf b)
{
    uint8_t c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    return ct_eq32(c, d) ? 0 : -1;
}

static uint8_t par25519(const gf a)
{
    uint8_t d[32];
    pack25519(d, a);
    return (uint8_t)(d[0] & 1u);
}

static void unpack25519(gf o, const uint8_t *n)
{
    int i;
    for (i = 0; i < 16; i++) {
        o[i] = (int64_t)n[(size_t)(2 * i)] + ((int64_t)n[(size_t)(2 * i + 1)] << 8);
    }
    o[15] &= 0x7fff;
}

static void fadd(gf o, const gf a, const gf b)
{
    int i;
    for (i = 0; i < 16; i++) {
        o[i] = a[i] + b[i];
    }
}

static void fsub(gf o, const gf a, const gf b)
{
    int i;
    for (i = 0; i < 16; i++) {
        o[i] = a[i] - b[i];
    }
}

static void fmul(gf o, const gf a, const gf b)
{
    int64_t t[31];
    int i, j;
    for (i = 0; i < 31; i++) {
        t[i] = 0;
    }
    for (i = 0; i < 16; i++) {
        for (j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (i = 0; i < 15; i++) {
        t[i] += 38 * t[i + 16];
    }
    for (i = 0; i < 16; i++) {
        o[i] = t[i];
    }
    car25519(o);
    car25519(o);
}

static void fsq(gf o, const gf a)
{
    fmul(o, a, a);
}

static void inv25519(gf o, const gf in)
{
    gf c;
    int a;
    for (a = 0; a < 16; a++) {
        c[a] = in[a];
    }
    for (a = 253; a >= 0; a--) {
        fsq(c, c);
        if (a != 2 && a != 4) {
            fmul(c, c, in);
        }
    }
    for (a = 0; a < 16; a++) {
        o[a] = c[a];
    }
}

static void pow2523(gf o, const gf in)
{
    gf c;
    int a;
    for (a = 0; a < 16; a++) {
        c[a] = in[a];
    }
    for (a = 250; a >= 0; a--) {
        fsq(c, c);
        if (a != 1) {
            fmul(c, c, in);
        }
    }
    for (a = 0; a < 16; a++) {
        o[a] = c[a];
    }
}

/* Extended twisted-Edwards coordinates (X:Y:Z:T), unified addition formula. */
static void pt_add(gf p[4], gf q[4])
{
    gf a, b, c, d, t, e, f, g, h;

    fsub(a, p[1], p[0]);
    fsub(t, q[1], q[0]);
    fmul(a, a, t);
    fadd(b, p[0], p[1]);
    fadd(t, q[0], q[1]);
    fmul(b, b, t);
    fmul(c, p[3], q[3]);
    fmul(c, c, D2);
    fmul(d, p[2], q[2]);
    fadd(d, d, d);
    fsub(e, b, a);
    fsub(f, d, c);
    fadd(g, d, c);
    fadd(h, b, a);

    fmul(p[0], e, f);
    fmul(p[1], h, g);
    fmul(p[2], g, f);
    fmul(p[3], e, h);
}

static void cswap(gf p[4], gf q[4], uint8_t b)
{
    int i;
    for (i = 0; i < 4; i++) {
        sel25519(p[i], q[i], (int)b);
    }
}

static void pt_pack(uint8_t *r, gf p[4])
{
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    fmul(tx, p[0], zi);
    fmul(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= (uint8_t)(par25519(tx) << 7);
}

static void scalarmult(gf p[4], gf q[4], const uint8_t *s)
{
    int i;
    set25519(p[0], gf0);
    set25519(p[1], gf1);
    set25519(p[2], gf1);
    set25519(p[3], gf0);
    for (i = 255; i >= 0; --i) {
        const uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1);
        cswap(p, q, b);
        pt_add(q, p);
        pt_add(p, p);
        cswap(p, q, b);
    }
}

static void scalarbase(gf p[4], const uint8_t *s)
{
    gf q[4];
    set25519(q[0], X);
    set25519(q[1], Y);
    set25519(q[2], gf1);
    fmul(q[3], X, Y);
    scalarmult(p, q, s);
}

static void modL(uint8_t *r, int64_t x[64])
{
    int64_t carry;
    int i, j;

    for (i = 63; i >= 32; --i) {
        carry = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; j++) {
        x[j] -= carry * L[j];
    }
    for (i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

void fg_ed25519_reduce(uint8_t out[32], const uint8_t in[64])
{
    int64_t x[64];
    int i;
    for (i = 0; i < 64; i++) {
        x[i] = (int64_t)in[i];
    }
    modL(out, x);
}

void fg_ed25519_muladd(uint8_t out[32], const uint8_t k[32], const uint8_t a[32],
                       const uint8_t r[32])
{
    int64_t x[64];
    int i, j;
    for (i = 0; i < 64; i++) {
        x[i] = 0;
    }
    for (i = 0; i < 32; i++) {
        x[i] = (int64_t)r[i];
    }
    for (i = 0; i < 32; i++) {
        for (j = 0; j < 32; j++) {
            x[i + j] += (int64_t)k[i] * (int64_t)a[j];
        }
    }
    modL(out, x);
}

void fg_ed25519_base_mult(uint8_t out[32], const uint8_t scalar[32])
{
    gf p[4];
    scalarbase(p, scalar);
    pt_pack(out, p);
}

/* Decode a public key and return the NEGATED point (-A) in r; -1 if not on the curve. */
static int unpackneg(gf r[4], const uint8_t p[32])
{
    gf t, chk, num, den, den2, den4, den6;

    set25519(r[2], gf1);
    unpack25519(r[1], p);
    fsq(num, r[1]);
    fmul(den, num, D);
    fsub(num, num, r[2]);
    fadd(den, r[2], den);

    fsq(den2, den);
    fsq(den4, den2);
    fmul(den6, den4, den2);
    fmul(t, den6, num);
    fmul(t, t, den);

    pow2523(t, t);
    fmul(t, t, num);
    fmul(t, t, den);
    fmul(t, t, den);
    fmul(r[0], t, den);

    fsq(chk, r[0]);
    fmul(chk, chk, den);
    if (neq25519(chk, num) != 0) {
        fmul(r[0], r[0], I);
    }
    fsq(chk, r[0]);
    fmul(chk, chk, den);
    if (neq25519(chk, num) != 0) {
        return -1;
    }
    if (par25519(r[0]) == (uint8_t)(p[31] >> 7)) {
        fsub(r[0], gf0, r[0]);
    }
    fmul(r[3], r[0], r[1]);
    return 0;
}

/* true iff the little-endian 256-bit integer s is strictly smaller than L. */
static bool scalar_lt_l(const uint8_t s[32])
{
    int i;
    for (i = 31; i >= 0; i--) {
        if ((int64_t)s[i] < L[i]) {
            return true;
        }
        if ((int64_t)s[i] > L[i]) {
            return false;
        }
    }
    return false; /* s == L */
}

int fg_ed25519_verify(const uint8_t sig[FG_ED25519_SIG_LEN], const void *msg, size_t len,
                      const uint8_t pk[FG_ED25519_PK_LEN])
{
    uint8_t t[32], h[64], k[32];
    gf p[4], q[4];
    fg_sha512_t ctx;

    if (!scalar_lt_l(&sig[32])) {
        return FG_ERR_AUTH;
    }
    if (unpackneg(q, pk) != 0) {
        return FG_ERR_AUTH;
    }
    fg_sha512_init(&ctx);
    fg_sha512_update(&ctx, sig, 32);
    fg_sha512_update(&ctx, pk, 32);
    fg_sha512_update(&ctx, msg, len);
    fg_sha512_final(&ctx, h);
    fg_ed25519_reduce(k, h);

    scalarmult(p, q, k);       /* p = k * (-A)  */
    scalarbase(q, &sig[32]);   /* q = S * B     */
    pt_add(p, q);              /* p = S*B - k*A */
    pt_pack(t, p);
    return ct_eq32(sig, t) ? FG_OK : FG_ERR_AUTH;
}

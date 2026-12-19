/*
 * fg_crypto_cli - line-oriented front end to the FlashGuard crypto primitives.
 *
 * Reads one command per line from stdin and prints one result line to stdout.
 * Arguments are hex strings; "-" denotes the empty string.  Used by
 * tests/crosscheck/test_crypto_crosscheck.py to compare every primitive against
 * OpenSSL (via the Python "cryptography" package).
 *
 *   sha256 <msg>                    -> hex digest
 *   sha512 <msg>                    -> hex digest
 *   crc32 <msg>                     -> 8 hex digits
 *   cmac <key16> <msg>              -> hex mac
 *   ed25519-pub <seed32>            -> hex public key
 *   ed25519-sign <seed32> <msg>     -> hex signature
 *   ed25519-verify <sig64> <pk32> <msg> -> OK | FAIL
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fg/fg_cmac.h"
#include "fg/fg_crc32.h"
#include "fg/fg_ed25519.h"
#include "fg/fg_sha256.h"
#include "fg/fg_sha512.h"

#define LINE_MAX_LEN (1u << 18)
#define BUF_MAX (LINE_MAX_LEN / 2u)

static int hexval(int c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Returns decoded length or -1 on malformed input. */
static long from_hex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = 0;
    if (strcmp(s, "-") == 0) {
        return 0;
    }
    while (s[0] != '\0') {
        const int hi = hexval(s[0]);
        const int lo = (s[1] != '\0') ? hexval(s[1]) : -1;
        if (hi < 0 || lo < 0 || n >= cap) {
            return -1;
        }
        out[n++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    return (long)n;
}

static void print_hex(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        printf("%02x", p[i]);
    }
    printf("\n");
}

int main(void)
{
    static char line[LINE_MAX_LEN];
    static uint8_t a[BUF_MAX], b[BUF_MAX], c[BUF_MAX];

    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
        char *tok[4] = {NULL, NULL, NULL, NULL};
        size_t nt = 0;
        char *p = strtok(line, " \r\n");
        while (p != NULL && nt < 4u) {
            tok[nt++] = p;
            p = strtok(NULL, " \r\n");
        }
        if (nt == 0u) {
            continue;
        }
        if (strcmp(tok[0], "sha256") == 0 && nt == 2u) {
            uint8_t d[32];
            const long n = from_hex(tok[1], a, BUF_MAX);
            if (n < 0) { printf("ERR\n"); continue; }
            fg_sha256(a, (size_t)n, d);
            print_hex(d, sizeof(d));
        } else if (strcmp(tok[0], "sha512") == 0 && nt == 2u) {
            uint8_t d[64];
            const long n = from_hex(tok[1], a, BUF_MAX);
            if (n < 0) { printf("ERR\n"); continue; }
            fg_sha512(a, (size_t)n, d);
            print_hex(d, sizeof(d));
        } else if (strcmp(tok[0], "crc32") == 0 && nt == 2u) {
            const long n = from_hex(tok[1], a, BUF_MAX);
            if (n < 0) { printf("ERR\n"); continue; }
            printf("%08x\n", (unsigned)fg_crc32(a, (size_t)n));
        } else if (strcmp(tok[0], "cmac") == 0 && nt == 3u) {
            uint8_t mac[16];
            const long kn = from_hex(tok[1], a, BUF_MAX);
            const long mn = from_hex(tok[2], b, BUF_MAX);
            if (kn != 16 || mn < 0) { printf("ERR\n"); continue; }
            fg_cmac_aes128(a, b, (size_t)mn, mac);
            print_hex(mac, sizeof(mac));
        } else if (strcmp(tok[0], "ed25519-pub") == 0 && nt == 2u) {
            uint8_t pk[32];
            const long n = from_hex(tok[1], a, BUF_MAX);
            if (n != 32) { printf("ERR\n"); continue; }
            fg_ed25519_pubkey(pk, a);
            print_hex(pk, sizeof(pk));
        } else if (strcmp(tok[0], "ed25519-sign") == 0 && nt == 3u) {
            uint8_t sig[64];
            const long sn = from_hex(tok[1], a, BUF_MAX);
            const long mn = from_hex(tok[2], b, BUF_MAX);
            if (sn != 32 || mn < 0) { printf("ERR\n"); continue; }
            fg_ed25519_sign(sig, b, (size_t)mn, a);
            print_hex(sig, sizeof(sig));
        } else if (strcmp(tok[0], "ed25519-verify") == 0 && nt == 4u) {
            const long sn = from_hex(tok[1], a, BUF_MAX);
            const long kn = from_hex(tok[2], b, BUF_MAX);
            const long mn = from_hex(tok[3], c, BUF_MAX);
            if (sn != 64 || kn != 32 || mn < 0) { printf("ERR\n"); continue; }
            printf("%s\n", fg_ed25519_verify(a, c, (size_t)mn, b) == FG_OK ? "OK" : "FAIL");
        } else {
            printf("ERR\n");
        }
        fflush(stdout);
    }
    return 0;
}

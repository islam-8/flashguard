#include "fg_imgbuild.h"

#include <stdio.h>
#include <string.h>

#include "fg/fg_ed25519.h"
#include "fg/fg_sha256.h"

void fg_testkey_seed(uint8_t id, uint8_t seed[32])
{
    char label[64];
    const int n = snprintf(label, sizeof(label), "flashguard-test-signing-key-%u", (unsigned)id);
    fg_sha256(label, (size_t)n, seed);
}

void fg_testkey_pub(uint8_t id, uint8_t pub[32])
{
    uint8_t seed[32];
    fg_testkey_seed(id, seed);
    fg_ed25519_pubkey(pub, seed);
}

void fg_testkey_hsm(uint8_t key[16])
{
    static const char label[] = "flashguard-test-hsm-key";
    uint8_t d[32];
    fg_sha256(label, sizeof(label) - 1u, d);
    memcpy(key, d, 16);
}

const fg_trust_t *fg_test_trust(void)
{
    static uint8_t keys[FG_TEST_KEY_COUNT][32];
    static fg_trust_t trust;
    static bool ready;

    if (!ready) {
        uint8_t i;
        for (i = 0; i < FG_TEST_KEY_COUNT; i++) {
            fg_testkey_pub(i, keys[i]);
        }
        trust.keys = (const uint8_t(*)[32])keys;
        trust.n_keys = FG_TEST_KEY_COUNT;
        trust.hw_id = FG_TEST_HW_ID;
        ready = true;
    }
    return &trust;
}

void fg_imgbuild_header(uint8_t hdr[FG_IMG_HDR_SIZE], const uint8_t *payload, uint32_t payload_len,
                        const fg_imgbuild_params_t *p, const uint8_t seed[32])
{
    uint8_t msg[FG_IMG_SIG_CONTEXT_LEN + FG_IMG_TBS_SIZE];

    memset(hdr, 0, FG_IMG_HDR_SIZE);
    fg_wr_le32(&hdr[0], FG_IMG_MAGIC);
    fg_wr_le16(&hdr[4], FG_IMG_FMT_VERSION);
    fg_wr_le16(&hdr[6], p->key_id);
    fg_wr_le32(&hdr[8], payload_len);
    fg_wr_le32(&hdr[12], p->version);
    fg_wr_le32(&hdr[16], p->svn);
    fg_wr_le32(&hdr[20], p->hw_id);
    fg_wr_le32(&hdr[24], p->flags);
    fg_sha256(payload, payload_len, &hdr[32]);
    fg_img_signed_message(hdr, msg);
    fg_ed25519_sign(&hdr[64], msg, sizeof(msg), seed);
}

size_t fg_imgbuild(const uint8_t *payload, uint32_t payload_len, const fg_imgbuild_params_t *p,
                   const uint8_t seed[32], uint8_t *out)
{
    fg_imgbuild_header(out, payload, payload_len, p, seed);
    memcpy(&out[FG_IMG_HDR_SIZE], payload, payload_len);
    return (size_t)FG_IMG_HDR_SIZE + payload_len;
}

void fg_make_app_payload(uint8_t *out, uint32_t len, uint8_t behaviour, uint16_t confirm_ms,
                         uint32_t salt)
{
    uint32_t i;
    uint32_t x = salt ^ 0x9E3779B9u;

    /* descriptor understood by the application model (sim_app.h) */
    memset(out, 0, len);
    if (len < 8u) {
        return;
    }
    out[0] = 'F';
    out[1] = 'G';
    out[2] = 'A';
    out[3] = 'P';
    out[4] = behaviour;
    out[5] = 0;
    fg_wr_le16(&out[6], confirm_ms);
    for (i = 8; i < len; i++) { /* xorshift filler standing in for machine code */
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out[i] = (uint8_t)(x >> 11);
    }
}

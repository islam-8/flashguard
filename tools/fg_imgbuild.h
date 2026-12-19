/*
 * FlashGuard - host-side image builder and TEST-ONLY key material.
 *
 * Linked into the image tool, the simulator and the tests; never into the
 * bootloader.  The "test keys" are derived from public labels and exist so that
 * every run of the test-suite is reproducible.  They MUST NOT be used for
 * anything but this repository's tests.
 */
#ifndef FG_IMGBUILD_H
#define FG_IMGBUILD_H

#include "fg/fg_image.h"

typedef struct {
    uint16_t key_id;
    uint32_t version;
    uint32_t svn;
    uint32_t hw_id;
    uint32_t flags;
} fg_imgbuild_params_t;

#define FG_TEST_HW_ID 0xF6A0D001u
#define FG_TEST_KEY_COUNT 3u

/* Build header + payload into out (needs FG_IMG_HDR_SIZE + payload_len bytes), return the size. */
size_t fg_imgbuild(const uint8_t *payload, uint32_t payload_len, const fg_imgbuild_params_t *p,
                   const uint8_t seed[32], uint8_t *out);

/* Same, but sign with an arbitrary header digest override (used to forge broken images in tests). */
void fg_imgbuild_header(uint8_t hdr[FG_IMG_HDR_SIZE], const uint8_t *payload, uint32_t payload_len,
                        const fg_imgbuild_params_t *p, const uint8_t seed[32]);

/* Deterministic TEST-ONLY keys: SHA-256("flashguard-test-signing-key-<id>") is the Ed25519 seed. */
void fg_testkey_seed(uint8_t id, uint8_t seed[32]);
void fg_testkey_pub(uint8_t id, uint8_t pub[32]);
/* TEST-ONLY SecurityAccess key: first 16 bytes of SHA-256("flashguard-test-hsm-key"). */
void fg_testkey_hsm(uint8_t key[16]);

/* Trust-anchor table containing the public halves of the test keys. */
const fg_trust_t *fg_test_trust(void);

/* Deterministic pseudo-application payload: descriptor + filler. behaviour: see sim_app.h */
void fg_make_app_payload(uint8_t *out, uint32_t len, uint8_t behaviour, uint16_t confirm_ms,
                         uint32_t salt);

#endif /* FG_IMGBUILD_H */

/*
 * FlashGuard - signed firmware image format (FGIMG v1) and verification.
 *
 *   offset size field
 *     0     4   magic            'F' 'G' 'I' 'M'
 *     4     2   format version   1
 *     6     2   key_id           index of the trust anchor that signed the image
 *     8     4   image_size       payload bytes behind the 128-byte header
 *    12     4   version          application version (major<<24 | minor<<16 | patch)
 *    16     4   svn              security version number (anti-rollback)
 *    20     4   hw_id            target hardware compatibility identifier
 *    24     4   flags            reserved, must be 0
 *    28     4   reserved         must be 0
 *    32    32   payload SHA-256
 *    64    64   Ed25519 signature over "FGIMG-v1" || header[0..64)
 *   128     N   payload
 *
 * Verification order (cheap rejections first, expensive hashing last):
 *   header sanity -> hardware id -> trust anchor present and not revoked ->
 *   signature -> anti-rollback against the OTP counter -> payload digest.
 */
#ifndef FG_IMAGE_H
#define FG_IMAGE_H

#include "fg_hal.h"
#include "fg_layout.h"

#define FG_IMG_MAGIC 0x4D494746u
#define FG_IMG_FMT_VERSION 1u
#define FG_IMG_HDR_SIZE 128u
#define FG_IMG_TBS_SIZE 64u
#define FG_IMG_SIG_CONTEXT "FGIMG-v1"
#define FG_IMG_SIG_CONTEXT_LEN 8u
#define FG_SVN_MAX 255u /* capacity of the OTP anti-rollback counter: an image beyond it is malformed */

typedef struct {
    uint32_t magic;
    uint16_t fmt_version;
    uint16_t key_id;
    uint32_t image_size;
    uint32_t version;
    uint32_t svn;
    uint32_t hw_id;
    uint32_t flags;
    uint8_t digest[32];
    uint8_t signature[64];
} fg_img_hdr_t;

typedef enum {
    FG_VR_OK = 0,
    FG_VR_BAD_MAGIC = 1,
    FG_VR_BAD_FORMAT = 2,
    FG_VR_BAD_SIZE = 3,
    FG_VR_HW_MISMATCH = 4,
    FG_VR_UNKNOWN_KEY = 5,
    FG_VR_KEY_REVOKED = 6,
    FG_VR_BAD_SIGNATURE = 7,
    FG_VR_ROLLBACK = 8,
    FG_VR_BAD_HASH = 9,
    FG_VR_FLASH_ERROR = 10
} fg_verify_result_t;

typedef struct {
    const uint8_t (*keys)[32]; /* Ed25519 trust anchors, indexed by key_id */
    uint8_t n_keys;
    uint32_t hw_id;
} fg_trust_t;

/* Decode the first FG_IMG_HDR_SIZE bytes. Returns FG_VR_OK or BAD_MAGIC / BAD_FORMAT. */
fg_verify_result_t fg_img_parse_header(const uint8_t raw[FG_IMG_HDR_SIZE], fg_img_hdr_t *h);

/* Build the exact byte string that is signed: context || header[0..64). */
void fg_img_signed_message(const uint8_t raw[FG_IMG_HDR_SIZE], uint8_t msg[FG_IMG_SIG_CONTEXT_LEN + FG_IMG_TBS_SIZE]);

/* Verify the image stored in a slot.  `out` (optional) receives the header whenever it parsed. */
fg_verify_result_t fg_img_verify(const fg_hal_t *hal, const fg_layout_t *lay, const fg_trust_t *trust,
                                 uint32_t slot, fg_img_hdr_t *out);

const char *fg_verify_result_name(fg_verify_result_t r);

#endif /* FG_IMAGE_H */

/* FlashGuard - signed image parsing and the secure-boot verification chain. */
#include "fg/fg_image.h"

#include <string.h>

#include "fg/fg_cmac.h"
#include "fg/fg_ed25519.h"
#include "fg/fg_sha256.h"

fg_verify_result_t fg_img_parse_header(const uint8_t raw[FG_IMG_HDR_SIZE], fg_img_hdr_t *h)
{
    memset(h, 0, sizeof(*h));
    h->magic = fg_rd_le32(&raw[0]);
    if (h->magic != FG_IMG_MAGIC) {
        return FG_VR_BAD_MAGIC;
    }
    h->fmt_version = fg_rd_le16(&raw[4]);
    h->key_id = fg_rd_le16(&raw[6]);
    h->image_size = fg_rd_le32(&raw[8]);
    h->version = fg_rd_le32(&raw[12]);
    h->svn = fg_rd_le32(&raw[16]);
    h->hw_id = fg_rd_le32(&raw[20]);
    h->flags = fg_rd_le32(&raw[24]);
    memcpy(h->digest, &raw[32], 32);
    memcpy(h->signature, &raw[64], 64);
    if (h->fmt_version != FG_IMG_FMT_VERSION || h->flags != 0u || fg_rd_le32(&raw[28]) != 0u) {
        return FG_VR_BAD_FORMAT;
    }
    if (h->svn > FG_SVN_MAX) {
        /* the fuses could never record this version: confirming it would wedge the boot flow */
        return FG_VR_BAD_FORMAT;
    }
    return FG_VR_OK;
}

void fg_img_signed_message(const uint8_t raw[FG_IMG_HDR_SIZE],
                           uint8_t msg[FG_IMG_SIG_CONTEXT_LEN + FG_IMG_TBS_SIZE])
{
    memcpy(msg, FG_IMG_SIG_CONTEXT, FG_IMG_SIG_CONTEXT_LEN); /* NOLINT(bugprone-not-null-terminated-result): a domain-separation tag, not a string */
    memcpy(&msg[FG_IMG_SIG_CONTEXT_LEN], raw, FG_IMG_TBS_SIZE);
}

const char *fg_verify_result_name(fg_verify_result_t r)
{
    switch (r) {
    case FG_VR_OK: return "OK";
    case FG_VR_BAD_MAGIC: return "BAD_MAGIC";
    case FG_VR_BAD_FORMAT: return "BAD_FORMAT";
    case FG_VR_BAD_SIZE: return "BAD_SIZE";
    case FG_VR_HW_MISMATCH: return "HW_MISMATCH";
    case FG_VR_UNKNOWN_KEY: return "UNKNOWN_KEY";
    case FG_VR_KEY_REVOKED: return "KEY_REVOKED";
    case FG_VR_BAD_SIGNATURE: return "BAD_SIGNATURE";
    case FG_VR_ROLLBACK: return "ROLLBACK";
    case FG_VR_BAD_HASH: return "BAD_HASH";
    case FG_VR_FLASH_ERROR: return "FLASH_ERROR";
    default: return "?";
    }
}

fg_verify_result_t fg_img_verify(const fg_hal_t *hal, const fg_layout_t *lay, const fg_trust_t *trust,
                                 uint32_t slot, fg_img_hdr_t *out)
{
    uint8_t raw[FG_IMG_HDR_SIZE];
    uint8_t msg[FG_IMG_SIG_CONTEXT_LEN + FG_IMG_TBS_SIZE];
    uint8_t chunk[256];
    fg_img_hdr_t h;
    fg_sha256_t sha;
    uint8_t digest[FG_SHA256_LEN];
    fg_verify_result_t r;
    uint32_t base, off, n;

    if (slot > FG_SLOT_B) {
        return FG_VR_BAD_SIZE;
    }
    base = lay->slot_base[slot];
    if (hal->flash_read(hal->ctx, base, raw, FG_IMG_HDR_SIZE) != FG_OK) {
        return FG_VR_FLASH_ERROR;
    }
    r = fg_img_parse_header(raw, &h);
    if (out != NULL) {
        *out = h;
    }
    if (r != FG_VR_OK) {
        return r;
    }
    if (h.image_size == 0u || h.image_size > lay->slot_size - FG_IMG_HDR_SIZE) {
        return FG_VR_BAD_SIZE;
    }
    if (h.hw_id != trust->hw_id) {
        return FG_VR_HW_MISMATCH;
    }
    if (h.key_id >= trust->n_keys) {
        return FG_VR_UNKNOWN_KEY;
    }
    if (((hal->otp_revoked_get(hal->ctx) >> h.key_id) & 1u) != 0u) {
        return FG_VR_KEY_REVOKED;
    }
    fg_img_signed_message(raw, msg);
    if (fg_ed25519_verify(h.signature, msg, sizeof(msg), trust->keys[h.key_id]) != FG_OK) {
        return FG_VR_BAD_SIGNATURE;
    }
    if (h.svn < hal->otp_svn_get(hal->ctx)) {
        return FG_VR_ROLLBACK;
    }
    fg_sha256_init(&sha);
    for (off = 0; off < h.image_size; off += n) {
        n = h.image_size - off;
        if (n > sizeof(chunk)) {
            n = (uint32_t)sizeof(chunk);
        }
        if (hal->flash_read(hal->ctx, base + FG_IMG_HDR_SIZE + off, chunk, n) != FG_OK) {
            return FG_VR_FLASH_ERROR;
        }
        fg_sha256_update(&sha, chunk, n);
    }
    fg_sha256_final(&sha, digest);
    if (!fg_ct_equal(digest, h.digest, sizeof(digest))) {
        return FG_VR_BAD_HASH;
    }
    return FG_VR_OK;
}

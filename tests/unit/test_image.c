/* Unit tests: FGIMG v1 parsing and the secure-boot verification chain. */
#include "rig.h"
#include "fg/fg_sha256.h"

static uint8_t g_img[0x4000 + FG_IMG_HDR_SIZE];

static uint32_t build_ex(uint32_t payload_len, uint16_t key_id, uint8_t signer, uint32_t svn,
                         uint32_t hw_id)
{
    static uint8_t payload[0x4000];
    fg_imgbuild_params_t prm;
    uint8_t seed[32];

    fg_make_app_payload(payload, payload_len, 0, 100, 1234);
    prm.key_id = key_id;
    prm.version = 0x01020003u;
    prm.svn = svn;
    prm.hw_id = hw_id;
    prm.flags = 0;
    fg_testkey_seed(signer, seed);
    return (uint32_t)fg_imgbuild(payload, payload_len, &prm, seed, g_img);
}

static uint32_t build_ok(uint32_t payload_len)
{
    return build_ex(payload_len, 0, 0, 3, FG_TEST_HW_ID);
}

static fg_verify_result_t install_and_verify(rig_t *r, uint32_t len, fg_img_hdr_t *h)
{
    FG_ASSERT_EQ(sim_install_image(&r->p, FG_SLOT_A, g_img, len), FG_OK);
    return fg_img_verify(&r->p.hal, &RIG_LAYOUT, r->env.trust, FG_SLOT_A, h);
}

static void test_valid_image_verifies_and_exposes_its_header(void)
{
    rig_t r;
    fg_img_hdr_t h;
    const uint32_t len = build_ok(1000);

    rig_init(&r);
    FG_ASSERT_EQ(install_and_verify(&r, len, &h), FG_VR_OK);
    FG_ASSERT_EQ(h.magic, FG_IMG_MAGIC);
    FG_ASSERT_EQ(h.fmt_version, 1);
    FG_ASSERT_EQ(h.key_id, 0);
    FG_ASSERT_EQ(h.image_size, 1000);
    FG_ASSERT_EQ(h.version, 0x01020003u);
    FG_ASSERT_EQ(h.svn, 3);
    FG_ASSERT_EQ(h.hw_id, FG_TEST_HW_ID);
    rig_free(&r);
}

static void test_every_trust_anchor_can_sign(void)
{
    rig_t r;
    uint8_t k;

    rig_init(&r);
    for (k = 0; k < FG_TEST_KEY_COUNT; k++) {
        const uint32_t len = build_ex(300, k, k, 1, FG_TEST_HW_ID);
        FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);
    }
    rig_free(&r);
}

static void test_erased_slot_is_not_an_image(void)
{
    rig_t r;
    rig_init(&r);
    FG_ASSERT_EQ(fg_img_verify(&r.p.hal, &RIG_LAYOUT, r.env.trust, FG_SLOT_B, NULL), FG_VR_BAD_MAGIC);
    rig_free(&r);
}

static void test_header_format_violations(void)
{
    rig_t r;
    uint32_t len;
    unsigned i;

    rig_init(&r);
    for (i = 0; i < 4u; i++) { /* every magic byte matters */
        len = build_ok(200);
        g_img[i] ^= 0x01;
        FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_MAGIC);
    }
    len = build_ok(200);
    g_img[4] = 2; /* unknown format version */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_FORMAT);
    len = build_ok(200);
    g_img[5] = 1;
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_FORMAT);
    len = build_ok(200);
    g_img[24] = 1; /* flags must be zero */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_FORMAT);
    len = build_ok(200);
    g_img[31] = 0x80; /* reserved must be zero */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_FORMAT);
    rig_free(&r);
}

static void test_size_limits(void)
{
    rig_t r;
    uint32_t len;
    const uint32_t max_payload = RIG_LAYOUT.slot_size - FG_IMG_HDR_SIZE;

    rig_init(&r);
    len = build_ok(max_payload); /* exactly fills the slot */
    FG_ASSERT_EQ(len, RIG_LAYOUT.slot_size);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);

    len = build_ok(200);
    fg_wr_le32(&g_img[8], 0);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_SIZE);
    len = build_ok(200);
    fg_wr_le32(&g_img[8], max_payload + 1u);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_SIZE);
    len = build_ok(200);
    fg_wr_le32(&g_img[8], 0xFFFFFFFFu);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_SIZE);
    len = build_ok(200);
    fg_wr_le32(&g_img[8], 0xFFFFFF80u); /* would wrap around if the header were added to it */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_SIZE);
    rig_free(&r);
}

static void test_wrong_hardware_is_refused_even_when_correctly_signed(void)
{
    rig_t r;
    uint32_t len = build_ex(300, 0, 0, 1, FG_TEST_HW_ID + 1u);

    rig_init(&r);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_HW_MISMATCH);
    len = build_ex(300, 0, 0, 1, 0);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_HW_MISMATCH);
    rig_free(&r);
}

static void test_unknown_key_ids_are_refused(void)
{
    rig_t r;
    uint32_t len;

    rig_init(&r);
    len = build_ex(300, 3, 3, 1, FG_TEST_HW_ID); /* signed by a key that is not a trust anchor */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_UNKNOWN_KEY);
    len = build_ex(300, 0xFFFF, 0, 1, FG_TEST_HW_ID);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_UNKNOWN_KEY);
    rig_free(&r);
}

static void test_revoked_keys_are_refused_and_rotation_keeps_working(void)
{
    rig_t r;
    uint32_t len;

    rig_init(&r);
    len = build_ex(300, 1, 1, 1, FG_TEST_HW_ID);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);
    FG_ASSERT_EQ(sim_otp_revoke_key(&r.p.otp, 1), FG_OK);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_KEY_REVOKED);

    len = build_ex(300, 0, 0, 1, FG_TEST_HW_ID); /* other anchors are unaffected */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);
    FG_ASSERT_EQ(sim_otp_revoke_key(&r.p.otp, 0), FG_OK);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_KEY_REVOKED);
    len = build_ex(300, 2, 2, 1, FG_TEST_HW_ID);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);
    rig_free(&r);
}

static void test_signature_covers_every_header_field(void)
{
    rig_t r;
    unsigned i;
    fg_verify_result_t res;

    rig_init(&r);
    /* Flip one bit in every byte 6..63 of an otherwise valid image.  The cheaper checks that run
     * before the signature may legitimately catch the damage first; every other flip - key
     * selection aside - must be caught by the signature. */
    for (i = 6; i < 64u; i++) {
        const uint32_t len = build_ok(300);
        fg_verify_result_t expect;
        uint32_t size;
        uint16_t kid;

        g_img[i] ^= (uint8_t)(1u << (i % 8u));
        size = fg_rd_le32(&g_img[8]);
        kid = fg_rd_le16(&g_img[6]);
        if ((i >= 24u && i < 32u) || fg_rd_le32(&g_img[16]) > FG_SVN_MAX) {
            expect = FG_VR_BAD_FORMAT;
        } else if (size == 0u || size > RIG_LAYOUT.slot_size - FG_IMG_HDR_SIZE) {
            expect = FG_VR_BAD_SIZE;
        } else if (i >= 20u && i < 24u) {
            expect = FG_VR_HW_MISMATCH;
        } else if (kid >= FG_TEST_KEY_COUNT) {
            expect = FG_VR_UNKNOWN_KEY;
        } else {
            expect = FG_VR_BAD_SIGNATURE;
        }
        res = install_and_verify(&r, len, NULL);
        FG_ASSERT_EQ(res, expect);
    }
    for (i = 64; i < 128u; i++) { /* the signature itself */
        const uint32_t len = build_ok(300);
        g_img[i] ^= (uint8_t)(1u << (i % 8u));
        FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_SIGNATURE);
    }
    rig_free(&r);
}

static void test_signature_by_the_wrong_key_is_refused(void)
{
    rig_t r;
    const uint32_t len = build_ex(300, 1, 2, 1, FG_TEST_HW_ID); /* claims key 1, signed with key 2 */

    rig_init(&r);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_SIGNATURE);
    rig_free(&r);
}

static void test_anti_rollback_compares_against_the_otp_counter(void)
{
    rig_t r;
    uint32_t len;

    rig_init(&r);
    FG_ASSERT_EQ(sim_otp_svn_burn_to(&r.p.otp, 5), FG_OK);
    len = build_ex(300, 0, 0, 4, FG_TEST_HW_ID);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_ROLLBACK);
    len = build_ex(300, 0, 0, 0, FG_TEST_HW_ID);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_ROLLBACK);
    len = build_ex(300, 0, 0, 5, FG_TEST_HW_ID); /* equal is allowed */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);
    len = build_ex(300, 0, 0, 6, FG_TEST_HW_ID);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);
    len = build_ex(300, 0, 0, FG_SVN_MAX, FG_TEST_HW_ID); /* the largest value the fuses can hold */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);
    rig_free(&r);
}

static void test_an_svn_the_fuses_cannot_record_is_malformed(void)
{
    rig_t r;
    uint32_t len;

    rig_init(&r);
    len = build_ex(300, 0, 0, FG_SVN_MAX + 1u, FG_TEST_HW_ID);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_FORMAT);
    len = build_ex(300, 0, 0, 0xFFFFFFFFu, FG_TEST_HW_ID);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_FORMAT);
    rig_free(&r);
}

static void test_payload_tampering_is_detected_anywhere(void)
{
    rig_t r;
    const uint32_t len = build_ok(1000);
    const uint32_t offs[] = {0, 1, 7, 8, 255, 256, 500, 998, 999};
    unsigned i;
    uint32_t j;

    rig_init(&r);
    for (i = 0; i < FG_ARRAY_LEN(offs); i++) {
        FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);
        sim_flash_poke(&r.p.flash, RIG_LAYOUT.slot_base[0] + FG_IMG_HDR_SIZE + offs[i],
                       (uint8_t)(sim_flash_peek(&r.p.flash, RIG_LAYOUT.slot_base[0] + FG_IMG_HDR_SIZE + offs[i]) ^ 0x10u));
        FG_ASSERT_EQ(fg_img_verify(&r.p.hal, &RIG_LAYOUT, r.env.trust, FG_SLOT_A, NULL), FG_VR_BAD_HASH);
    }
    /* a truncated download: the tail of the payload was never programmed */
    for (j = 8; j < 1000u; j += 331u) {
        const uint32_t cut = FG_IMG_HDR_SIZE + (j & ~7u);
        FG_ASSERT_EQ(install_and_verify(&r, cut, NULL), FG_VR_BAD_HASH);
    }
    rig_free(&r);
}

static void test_bytes_behind_the_payload_are_not_covered(void)
{
    rig_t r;
    const uint32_t len = build_ok(1000);
    const uint32_t end = RIG_LAYOUT.slot_base[0] + len;

    rig_init(&r);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);
    sim_flash_poke(&r.p.flash, end + 5, 0x00);
    sim_flash_poke(&r.p.flash, RIG_LAYOUT.slot_base[0] + RIG_LAYOUT.slot_size - 1u, 0x5A);
    FG_ASSERT_EQ(fg_img_verify(&r.p.hal, &RIG_LAYOUT, r.env.trust, FG_SLOT_A, NULL), FG_VR_OK);
    rig_free(&r);
}

static void test_checks_run_cheapest_first(void)
{
    rig_t r;
    uint32_t len;

    rig_init(&r);
    FG_ASSERT_EQ(sim_otp_svn_burn_to(&r.p.otp, 5), FG_OK);

    len = build_ex(300, 0, 0, 1, FG_TEST_HW_ID + 7u); /* wrong hardware AND rolled back */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_HW_MISMATCH);

    len = build_ex(300, 3, 3, 1, FG_TEST_HW_ID); /* unknown key AND rolled back */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_UNKNOWN_KEY);

    len = build_ex(300, 1, 2, 1, FG_TEST_HW_ID); /* bad signature AND rolled back */
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_BAD_SIGNATURE);

    len = build_ex(300, 0, 0, 1, FG_TEST_HW_ID); /* rolled back AND payload damaged */
    g_img[FG_IMG_HDR_SIZE + 10] ^= 0xFF;
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_ROLLBACK);
    rig_free(&r);
}

static void test_bad_slot_index_and_flash_errors(void)
{
    rig_t r;
    fg_layout_t lay = RIG_LAYOUT;

    rig_init(&r);
    FG_ASSERT_EQ(fg_img_verify(&r.p.hal, &RIG_LAYOUT, r.env.trust, 2, NULL), FG_VR_BAD_SIZE);
    FG_ASSERT_EQ(fg_img_verify(&r.p.hal, &RIG_LAYOUT, r.env.trust, 0xFF, NULL), FG_VR_BAD_SIZE);
    lay.slot_base[0] = 0x20000000u; /* not inside the flash at all */
    FG_ASSERT_EQ(fg_img_verify(&r.p.hal, &lay, r.env.trust, FG_SLOT_A, NULL), FG_VR_FLASH_ERROR);
    rig_free(&r);
}

static void test_result_names(void)
{
    int i, j;
    for (i = 0; i <= FG_VR_FLASH_ERROR; i++) {
        const char *a = fg_verify_result_name((fg_verify_result_t)i);
        FG_ASSERT(a[0] != '?' && a[0] != '\0');
        for (j = i + 1; j <= FG_VR_FLASH_ERROR; j++) {
            FG_ASSERT(strcmp(a, fg_verify_result_name((fg_verify_result_t)j)) != 0);
        }
    }
    FG_ASSERT_EQ(fg_verify_result_name((fg_verify_result_t)99)[0], '?');
    FG_ASSERT_EQ(strcmp(fg_verify_result_name(FG_VR_OK), "OK"), 0);
}

static void test_signed_message_is_context_plus_first_64_header_bytes(void)
{
    uint8_t hdr[FG_IMG_HDR_SIZE];
    uint8_t msg[FG_IMG_SIG_CONTEXT_LEN + FG_IMG_TBS_SIZE];
    unsigned i;

    for (i = 0; i < sizeof(hdr); i++) {
        hdr[i] = (uint8_t)(i * 3u + 1u);
    }
    fg_img_signed_message(hdr, msg);
    FG_ASSERT_EQ(memcmp(msg, "FGIMG-v1", 8), 0);
    FG_ASSERT_MEM_EQ(&msg[8], hdr, 64);
}

static void test_verification_has_no_side_effects(void)
{
    rig_t r;
    const uint32_t len = build_ok(2000);
    uint64_t programs, erases;
    int i;

    rig_init(&r);
    FG_ASSERT_EQ(install_and_verify(&r, len, NULL), FG_VR_OK);
    programs = r.p.flash.n_program;
    erases = r.p.flash.n_erase;
    sim_power_rearm(&r.p.power, false);
    for (i = 0; i < 3; i++) {
        FG_ASSERT_EQ(fg_img_verify(&r.p.hal, &RIG_LAYOUT, r.env.trust, FG_SLOT_A, NULL), FG_VR_OK);
    }
    FG_ASSERT_EQ(r.p.flash.n_program, programs);
    FG_ASSERT_EQ(r.p.flash.n_erase, erases);
    FG_ASSERT_EQ(r.p.power.op_index, 0);
    FG_ASSERT_EQ(r.p.flash.violations, 0);
    rig_free(&r);
}

static const fg_test_case_t cases[] = {
    FG_TEST(test_valid_image_verifies_and_exposes_its_header, "REQ-SEC-001"),
    FG_TEST(test_every_trust_anchor_can_sign, "REQ-SEC-001"),
    FG_TEST(test_erased_slot_is_not_an_image, "REQ-SEC-001"),
    FG_TEST(test_header_format_violations, "REQ-SEC-001"),
    FG_TEST(test_size_limits, "REQ-SEC-001"),
    FG_TEST(test_wrong_hardware_is_refused_even_when_correctly_signed, "REQ-SEC-002"),
    FG_TEST(test_unknown_key_ids_are_refused, "REQ-SEC-002"),
    FG_TEST(test_revoked_keys_are_refused_and_rotation_keeps_working, "REQ-SEC-003"),
    FG_TEST(test_signature_covers_every_header_field, "REQ-SEC-001"),
    FG_TEST(test_signature_by_the_wrong_key_is_refused, "REQ-SEC-001"),
    FG_TEST(test_anti_rollback_compares_against_the_otp_counter, "REQ-SEC-004"),
    FG_TEST(test_an_svn_the_fuses_cannot_record_is_malformed, "REQ-SEC-004"),
    FG_TEST(test_payload_tampering_is_detected_anywhere, "REQ-SEC-001"),
    FG_TEST(test_bytes_behind_the_payload_are_not_covered, "REQ-SEC-001"),
    FG_TEST(test_checks_run_cheapest_first, "REQ-SEC-001"),
    FG_TEST(test_bad_slot_index_and_flash_errors, "REQ-SEC-001"),
    FG_TEST(test_result_names, "REQ-SEC-001"),
    FG_TEST(test_signed_message_is_context_plus_first_64_header_bytes, "REQ-SEC-001"),
    FG_TEST(test_verification_has_no_side_effects, "REQ-SEC-001"),
};

FG_TEST_MAIN("image", cases)

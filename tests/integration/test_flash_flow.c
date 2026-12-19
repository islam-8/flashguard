/*
 * Integration tests: complete reprogramming over UDS / ISO-TP / virtual CAN against the real
 * bootloader, with an application model, in lock-step virtual time.
 */
#include "it.h"

static uint32_t blocks_for(uint32_t len, uint32_t block)
{
    return (len + block - 1u) / block;
}

static void settle_and_check_clean(it_t *t)
{
    it_settle(t, 500);
    FG_ASSERT_EQ(it_violations(t), 0);
}

static void test_factory_ecu_boots_its_application(void)
{
    it_t t;

    it_init(&t, 11);
    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(t.w.ecu.running_slot, FG_SLOT_A);
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF189), IT_V1);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A0), 0);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1AB), 1); /* the application confirmed itself */
    FG_ASSERT_EQ(sim_otp_svn_get(&t.w.ecu.plat.otp), 1);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_full_update_installs_activates_and_confirms_the_new_image(void)
{
    it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    uint8_t st[2];

    it_init(&t, 12);
    sim_flash_default_opts(&o);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);

    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT_EQ(rep.failed_step, FLASH_STEP_NONE);
    FG_ASSERT_EQ(rep.n_blocks, blocks_for(t.img_len, 1024));
    FG_ASSERT_EQ(rep.n_pending, 2); /* one NRC 0x78 for the erase, one for verify+commit */
    FG_ASSERT_EQ(rep.running_slot, FG_SLOT_B);
    FG_ASSERT_EQ(rep.running_version, IT_V2);
    FG_ASSERT(rep.t_end_us > rep.t_start_us);

    it_settle(&t, 500); /* the new application confirms itself */
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A1, st, sizeof(st)), 2);
    FG_ASSERT_EQ(st[0], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(st[1], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A4), 0);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1AB), 1);
    FG_ASSERT_EQ(sim_otp_svn_get(&t.w.ecu.plat.otp), 2);
    FG_ASSERT_EQ(t.w.tp_errors, 0);
    FG_ASSERT_EQ(t.w.ecu.plat.flash.violations, 0);
    settle_and_check_clean(&t);
    it_free(&t);
}

static void test_odd_sizes_and_small_blocks_work(void)
{
    it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;

    it_init(&t, 13);
    sim_flash_default_opts(&o);
    o.block_len = 504; /* a multiple of the flash word, but not of the page */
    t.img_len = it_image(t.img, 5001, 2, IT_V2, 2, SIM_APP_GOOD, 100);
    FG_ASSERT(t.img_len % 8u != 0u); /* the last flash word is only partly filled */

    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT_EQ(rep.n_blocks, blocks_for(t.img_len, 504));
    FG_ASSERT_EQ(rep.running_slot, FG_SLOT_B);
    settle_and_check_clean(&t);
    it_free(&t);
}

static void test_updates_alternate_between_the_two_slots(void)
{
    it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;

    it_init(&t, 14);
    sim_flash_default_opts(&o);

    t.img_len = it_image(t.img, 4000, 0, IT_V2, 1, SIM_APP_GOOD, 100);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT_EQ(rep.running_slot, FG_SLOT_B);
    it_settle(&t, 400);

    t.img_len = it_image(t.img, 7000, 1, IT_V3, 2, SIM_APP_GOOD, 100);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT_EQ(rep.running_slot, FG_SLOT_A); /* the older image's slot is reused */
    FG_ASSERT_EQ(rep.running_version, IT_V3);
    it_settle(&t, 400);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1AB), 1);
    FG_ASSERT_EQ(sim_otp_svn_get(&t.w.ecu.plat.otp), 2);
    settle_and_check_clean(&t);
    it_free(&t);
}

static void expect_rejected_and_old_software_keeps_running(it_t *t, fg_verify_result_t why)
{
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    uint8_t buf[8];
    uint8_t resp[16];
    uint32_t rl;
    static const uint8_t reset[2] = {FG_SID_ER, 0x01};

    sim_flash_default_opts(&o);
    FG_ASSERT_EQ(sim_flash_image(&t->w, t->img, t->img_len, &o, &rep), -1);
    FG_ASSERT_EQ(rep.failed_step, FLASH_STEP_VERIFY_COMMIT);
    FG_ASSERT_EQ(rep.nrc, FG_NRC_GENERAL_PROGRAMMING_FAILURE);
    FG_ASSERT_EQ(sim_uds_rdbi(&t->w, 0xF1A3, buf, sizeof(buf)), 1);
    FG_ASSERT_EQ(buf[0], (uint8_t)why);
    FG_ASSERT_EQ(sim_uds_rdbi(&t->w, 0xF1A1, buf, sizeof(buf)), 2);
    FG_ASSERT_EQ(buf[0], FG_SS_CONFIRMED); /* the running image is untouched ... */
    FG_ASSERT_EQ(buf[1], FG_SS_WRITING);   /* ... and the failed one is never bootable */

    FG_ASSERT_EQ(sim_uds(&t->w, reset, sizeof(reset), resp, &rl), SIM_REQ_OK);
    it_settle(t, 600);
    FG_ASSERT_EQ(t->w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(it_rdbi1(t, 0xF1A0), FG_SLOT_A);
    FG_ASSERT_EQ(it_rdbi4(t, 0xF189), IT_V1);
    FG_ASSERT_EQ(it_violations(t), 0);
}

static void test_an_image_with_a_damaged_payload_is_refused(void)
{
    it_t t;

    it_init(&t, 15);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    t.img[4000] ^= 0x04; /* a bit flips somewhere in the payload */
    expect_rejected_and_old_software_keeps_running(&t, FG_VR_BAD_HASH);
    it_free(&t);
}

static void test_an_image_with_a_forged_signature_is_refused(void)
{
    it_t t;

    it_init(&t, 16);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    t.img[100] ^= 0x80;
    expect_rejected_and_old_software_keeps_running(&t, FG_VR_BAD_SIGNATURE);
    it_free(&t);
}

static void test_an_older_security_version_is_refused(void)
{
    it_t t;

    it_init(&t, 17);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 0, SIM_APP_GOOD, 100); /* svn 0 < fuses (1) */
    expect_rejected_and_old_software_keeps_running(&t, FG_VR_ROLLBACK);
    it_free(&t);
}

static void test_an_image_for_other_hardware_is_refused(void)
{
    it_t t;

    it_init(&t, 18);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    t.img[20] ^= 0x01; /* hardware id */
    expect_rejected_and_old_software_keeps_running(&t, FG_VR_HW_MISMATCH);
    it_free(&t);
}

static void test_an_image_signed_by_an_unknown_key_is_refused(void)
{
    it_t t;

    it_init(&t, 19);
    t.img_len = it_image(t.img, 6000, 3, IT_V2, 2, SIM_APP_GOOD, 100); /* key 3 is no trust anchor */
    expect_rejected_and_old_software_keeps_running(&t, FG_VR_UNKNOWN_KEY);
    it_free(&t);
}

static void test_an_image_with_unsigned_bytes_behind_it_is_refused(void)
{
    it_t t;

    it_init(&t, 21);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    memset(&t.img[t.img_len], 0xA5, 64); /* a valid image followed by data the signature does not cover */
    t.img_len += 64u;
    expect_rejected_and_old_software_keeps_running(&t, FG_VR_BAD_SIZE);
    it_free(&t);
}

static void test_a_truncated_image_is_refused(void)
{
    it_t t;

    it_init(&t, 22);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    t.img_len -= 16u; /* the transfer ends before the payload does */
    expect_rejected_and_old_software_keeps_running(&t, FG_VR_BAD_HASH);
    it_free(&t);
}

static void test_a_crash_looping_image_is_rolled_back_automatically(void)
{
    it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    uint8_t st[2];

    it_init(&t, 20);
    sim_flash_default_opts(&o);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_CRASH, 100);
    (void)sim_flash_image(&t.w, t.img, t.img_len, &o, &rep); /* the new image is installed */
    it_settle(&t, 3000);                                    /* three crash/reset cycles */

    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A0), FG_SLOT_A);
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF189), IT_V1);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A1, st, sizeof(st)), 2);
    FG_ASSERT_EQ(st[0], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(st[1], FG_SS_INVALID);
    FG_ASSERT_EQ(sim_otp_svn_get(&t.w.ecu.plat.otp), 1); /* the bad image never moved the fuses */
    FG_ASSERT(t.w.ecu.n_boots >= 4);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_a_hanging_image_is_recovered_by_the_watchdog_and_rolled_back(void)
{
    it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;

    it_init(&t, 21);
    sim_flash_default_opts(&o);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_HANG, 100);
    (void)sim_flash_image(&t.w, t.img, t.img_len, &o, &rep);
    it_settle(&t, 6000);

    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A0), FG_SLOT_A);
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF189), IT_V1);
    FG_ASSERT_EQ(sim_otp_svn_get(&t.w.ecu.plat.otp), 1);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_an_image_that_never_confirms_runs_out_of_trial_boots(void)
{
    it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    static const uint8_t reset[2] = {FG_SID_ER, 0x01};
    uint8_t resp[16];
    uint32_t rl;
    unsigned i;
    const int expect_trials[3] = {1, 0, -1};

    it_init(&t, 22);
    sim_flash_default_opts(&o);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_NEVER_CONFIRMS, 100);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT_EQ(rep.running_slot, FG_SLOT_B);
    it_settle(&t, 500);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1AB), 0);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A4), 2); /* the first run after installation used one of three trials */

    for (i = 0; i < 3u; i++) {
        FG_ASSERT_EQ(sim_uds(&t.w, reset, sizeof(reset), resp, &rl), SIM_REQ_OK);
        it_settle(&t, 400);
        if (expect_trials[i] >= 0) {
            FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A0), FG_SLOT_B);
            FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A4), expect_trials[i]);
        } else {
            FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A0), FG_SLOT_A); /* trials exhausted: back to the old image */
            FG_ASSERT_EQ(it_rdbi4(&t, 0xF189), IT_V1);
        }
    }
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_an_ecu_without_any_valid_software_is_reflashed_from_the_bootloader(void)
{
    it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    uint32_t a;

    it_init(&t, 23);
    sim_world_after_cut(&t.w); /* power off */
    for (a = IT_LAYOUT.slot_base[0]; a < IT_LAYOUT.slot_base[0] + IT_LAYOUT.slot_size; a += 4096u) {
        FG_ASSERT_EQ(t.w.ecu.plat.hal.flash_erase(t.w.ecu.plat.hal.ctx, a), FG_OK); /* wipe slot A */
    }
    sim_world_power_on(&t.w);
    it_settle(&t, 300);
    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_BL);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF186), FG_SES_DEFAULT);

    sim_flash_default_opts(&o);
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(rep.running_version, IT_V2);
    settle_and_check_clean(&t);
    it_free(&t);
}

static void test_the_bootloader_starts_the_application_when_no_tester_shows_up(void)
{
    it_t t;
    uint8_t resp[16];
    uint32_t rl;
    static const uint8_t ext[2] = {FG_SID_DSC, 0x03};
    static const uint8_t prog[2] = {FG_SID_DSC, 0x02};

    it_init(&t, 24);
    FG_ASSERT_EQ(sim_uds(&t.w, ext, sizeof(ext), resp, &rl), SIM_REQ_OK);
    FG_ASSERT_EQ(sim_uds(&t.w, prog, sizeof(prog), resp, &rl), SIM_REQ_OK);
    it_settle(&t, 200);
    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_BL); /* waiting for the flashing tool ... */
    it_settle(&t, 11000);                   /* ... which never comes: 10 s idle timeout */
    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A0), FG_SLOT_A);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static const fg_test_case_t cases[] = {
    FG_TEST(test_factory_ecu_boots_its_application, "REQ-BOOT-001"),
    FG_TEST(test_full_update_installs_activates_and_confirms_the_new_image, "REQ-UPD-006 REQ-UPD-007"),
    FG_TEST(test_odd_sizes_and_small_blocks_work, "REQ-UPD-006"),
    FG_TEST(test_updates_alternate_between_the_two_slots, "REQ-UPD-008"),
    FG_TEST(test_an_image_with_a_damaged_payload_is_refused, "REQ-SEC-001"),
    FG_TEST(test_an_image_with_a_forged_signature_is_refused, "REQ-SEC-001"),
    FG_TEST(test_an_older_security_version_is_refused, "REQ-SEC-004"),
    FG_TEST(test_an_image_for_other_hardware_is_refused, "REQ-SEC-002"),
    FG_TEST(test_an_image_signed_by_an_unknown_key_is_refused, "REQ-SEC-002"),
    FG_TEST(test_an_image_with_unsigned_bytes_behind_it_is_refused, "REQ-UPD-011 REQ-SEC-001"),
    FG_TEST(test_a_truncated_image_is_refused, "REQ-UPD-011 REQ-SEC-001"),
    FG_TEST(test_a_crash_looping_image_is_rolled_back_automatically, "REQ-BOOT-004"),
    FG_TEST(test_a_hanging_image_is_recovered_by_the_watchdog_and_rolled_back, "REQ-BOOT-004"),
    FG_TEST(test_an_image_that_never_confirms_runs_out_of_trial_boots, "REQ-BOOT-004"),
    FG_TEST(test_an_ecu_without_any_valid_software_is_reflashed_from_the_bootloader, "REQ-PWR-002"),
    FG_TEST(test_the_bootloader_starts_the_application_when_no_tester_shows_up, "REQ-BOOT-007"),
};

FG_TEST_MAIN("flash_flow", cases)

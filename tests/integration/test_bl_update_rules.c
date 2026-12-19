/*
 * Bootloader conformance, part 2: the rules of the download procedure, what an abandoned update
 * leaves behind, functional addressing, ECU reset and the diagnostic identifiers.
 */
#include "bl_helpers.h"

static rsp_t td(it_t *t, uint8_t bsc, const uint8_t *data, uint32_t n)
{
    static uint8_t buf[1100];

    buf[0] = FG_SID_TD;
    buf[1] = bsc;
    memcpy(&buf[2], data, n);
    return rq(t, buf, n + 2u);
}

static rsp_t write_fingerprint(it_t *t, uint8_t fill)
{
    uint8_t req[19] = {FG_SID_WDBI, 0xF1, 0x5A};

    memset(&req[3], fill, 16);
    return rq(t, req, sizeof(req));
}

static void reset_ecu(it_t *t, uint32_t settle_ms)
{
    EXPECT_POS(RQ(t, FG_SID_ER, 0x01), FG_SID_ER, 2);
    it_settle(t, settle_ms);
}

static void test_the_download_procedure_enforces_its_order_and_parameters(void)
{
    static it_t t;
    static uint8_t junk[1100];
    uint8_t st[2];
    rsp_t r;

    memset(junk, 0x5A, sizeof(junk));
    it_init_blank(&t, 41);
    bl_unlocked(&t);

    /* nothing works out of order: the tester must identify itself and erase first */
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00), FG_SID_RC, FG_NRC_REQUEST_SEQUENCE_ERROR);
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x10, 0, 0, 0, 0, 0, 0x02, 0x00), FG_SID_RD,
               FG_NRC_REQUEST_SEQUENCE_ERROR);
    EXPECT_NRC(td(&t, 1, junk, 8), FG_SID_TD, FG_NRC_REQUEST_SEQUENCE_ERROR);
    EXPECT_NRC(RQ(&t, FG_SID_RTE), FG_SID_RTE, FG_NRC_REQUEST_SEQUENCE_ERROR);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x01), FG_SID_RC, FG_NRC_REQUEST_SEQUENCE_ERROR);

    /* the fingerprint is the only writable identifier, and it has exactly 16 bytes */
    EXPECT_NRC(RQ(&t, FG_SID_WDBI, 0xF1, 0x90, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16),
               FG_SID_WDBI, FG_NRC_REQUEST_OUT_OF_RANGE);
    EXPECT_NRC(RQ(&t, FG_SID_WDBI, 0xF1, 0x5A, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
               FG_SID_WDBI, FG_NRC_INCORRECT_LENGTH);
    EXPECT_POS(write_fingerprint(&t, 0x77), FG_SID_WDBI, 3);

    /* erase: only routine 0xFF00, started with sub-function 1, no option record */
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x02, 0xFF, 0x00), FG_SID_RC, FG_NRC_SUBFN_NOT_SUPPORTED);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x03, 0xFF, 0x00), FG_SID_RC, FG_NRC_SUBFN_NOT_SUPPORTED);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x02), FG_SID_RC, FG_NRC_REQUEST_OUT_OF_RANGE);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0x02, 0x03), FG_SID_RC, FG_NRC_REQUEST_OUT_OF_RANGE);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00, 0x00), FG_SID_RC, FG_NRC_INCORRECT_LENGTH);
    r = RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00);
    EXPECT_POS(r, FG_SID_RC, 5);
    FG_ASSERT_EQ(r.b[1], 0x01);
    FG_ASSERT_EQ(r.b[2], 0xFF);
    FG_ASSERT_EQ(r.b[3], 0x00);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A9), FG_PROG_ERASED);
    FG_ASSERT_EQ(t.w.n_pending, 0); /* (the erase answered with 0x78 inside the request above) */

    /* request download: window address, a plausible length, no compression / encryption */
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x01, 0x44, 0x10, 0, 0, 0, 0, 0, 0x02, 0x00), FG_SID_RD,
               FG_NRC_REQUEST_OUT_OF_RANGE);
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x24, 0x10, 0, 0, 0, 0, 0, 0x02, 0x00), FG_SID_RD,
               FG_NRC_REQUEST_OUT_OF_RANGE);
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x10, 0, 0, 0, 0, 0, 0x02), FG_SID_RD, FG_NRC_INCORRECT_LENGTH);
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x08, 0x01, 0x00, 0x00, 0, 0, 0x02, 0x00), FG_SID_RD,
               FG_NRC_REQUEST_OUT_OF_RANGE); /* the slot's absolute address is not the window */
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x08, 0x00, 0x80, 0x00, 0, 0, 0x02, 0x00), FG_SID_RD,
               FG_NRC_REQUEST_OUT_OF_RANGE); /* nor is the boot control block */
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x00, 0, 0, 0, 0, 0, 0x02, 0x00), FG_SID_RD,
               FG_NRC_REQUEST_OUT_OF_RANGE);
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x10, 0, 0, 0x08, 0, 0, 0x02, 0x00), FG_SID_RD,
               FG_NRC_REQUEST_OUT_OF_RANGE); /* not at the start of the window */
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x10, 0, 0, 0, 0, 0, 0x00, 0x80), FG_SID_RD,
               FG_NRC_REQUEST_OUT_OF_RANGE); /* 128 bytes: a header and nothing else */
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x10, 0, 0, 0, 0, 0, 0x00, 0x00), FG_SID_RD,
               FG_NRC_REQUEST_OUT_OF_RANGE);
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x10, 0, 0, 0, 0, 0, 0x40, 0x01), FG_SID_RD,
               FG_NRC_REQUEST_OUT_OF_RANGE); /* one byte more than the slot holds */
    r = RQ(&t, FG_SID_RD, 0x00, 0x44, 0x10, 0, 0, 0, 0, 0, 0x00, 0xC8); /* 200 bytes */
    EXPECT_POS(r, FG_SID_RD, 4);
    FG_ASSERT_EQ(r.b[1], 0x20); /* maxNumberOfBlockLength is two bytes ... */
    FG_ASSERT_EQ(r.b[2], 0x04); /* ... and 0x0402 = SID + BSC + 1024 data bytes */
    FG_ASSERT_EQ(r.b[3], 0x02);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A9), FG_PROG_DOWNLOADING);
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x10, 0, 0, 0, 0, 0, 0x00, 0xC8), FG_SID_RD,
               FG_NRC_REQUEST_SEQUENCE_ERROR);
    EXPECT_NRC(write_fingerprint(&t, 0x78), FG_SID_WDBI, FG_NRC_REQUEST_SEQUENCE_ERROR);

    /* transfer data: the block counter starts at 1, only the last block may end inside a word */
    EXPECT_NRC(td(&t, 0, junk, 8), FG_SID_TD, FG_NRC_WRONG_BLOCK_SEQUENCE);
    EXPECT_NRC(td(&t, 2, junk, 8), FG_SID_TD, FG_NRC_WRONG_BLOCK_SEQUENCE);
    EXPECT_NRC(td(&t, 1, junk, 13), FG_SID_TD, FG_NRC_REQUEST_OUT_OF_RANGE);
    EXPECT_NRC(td(&t, 1, junk, 208), FG_SID_TD, FG_NRC_REQUEST_OUT_OF_RANGE); /* more than announced */
    EXPECT_NRC(td(&t, 1, junk, 1025), FG_SID_TD, FG_NRC_INCORRECT_LENGTH);    /* beyond the block limit */
    EXPECT_NRC(RQ(&t, FG_SID_TD, 0x01), FG_SID_TD, FG_NRC_INCORRECT_LENGTH);  /* no data at all */
    EXPECT_NRC(RQ(&t, FG_SID_RTE), FG_SID_RTE, FG_NRC_REQUEST_SEQUENCE_ERROR); /* incomplete */
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x01), FG_SID_RC, FG_NRC_REQUEST_SEQUENCE_ERROR);

    /* a complete download of something that is not an image fails the check, and loudly */
    r = td(&t, 1, junk, 200);
    EXPECT_POS(r, FG_SID_TD, 2);
    FG_ASSERT_EQ(r.b[1], 0x01);
    EXPECT_POS(RQ(&t, FG_SID_RTE), FG_SID_RTE, 1);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x01), FG_SID_RC, FG_NRC_GENERAL_PROGRAMMING_FAILURE);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A3), FG_VR_BAD_MAGIC);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A9), FG_PROG_IDLE);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A1, st, sizeof(st)), 2);
    FG_ASSERT_EQ(st[0], FG_SS_WRITING); /* the target was taken out of service ... */
    FG_ASSERT_EQ(st[1], FG_SS_EMPTY);   /* ... and the other slot was not touched */

    /* one fingerprint per attempt: the next erase needs a fresh one */
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00), FG_SID_RC, FG_NRC_REQUEST_SEQUENCE_ERROR);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_a_repeated_block_is_acknowledged_but_programmed_only_once(void)
{
    static it_t t;
    static uint8_t bad[1024];
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    uint8_t resp[8];
    uint32_t rl;
    static const uint8_t reset[2] = {FG_SID_ER, 0x01};

    it_init(&t, 42);
    sim_flash_default_opts(&o);
    o.stop_before = FLASH_STEP_TRANSFER;
    t.img_len = it_image(t.img, 3000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    FG_ASSERT_EQ(t.img_len, 3128);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT(rep.stopped);

    EXPECT_POS(td(&t, 1, &t.img[0], 1024), FG_SID_TD, 2);
    EXPECT_POS(td(&t, 1, &t.img[0], 1024), FG_SID_TD, 2); /* the acknowledgement was lost: repeat */
    EXPECT_POS(td(&t, 1, &t.img[0], 1024), FG_SID_TD, 2);
    memcpy(bad, &t.img[0], sizeof(bad));
    bad[500] ^= 0x10;
    EXPECT_NRC(td(&t, 1, bad, 1024), FG_SID_TD, FG_NRC_WRONG_BLOCK_SEQUENCE); /* same counter, other data */
    EXPECT_NRC(td(&t, 1, &t.img[0], 512), FG_SID_TD, FG_NRC_WRONG_BLOCK_SEQUENCE);
    EXPECT_POS(td(&t, 2, &t.img[1024], 1024), FG_SID_TD, 2);
    EXPECT_NRC(td(&t, 1, &t.img[0], 1024), FG_SID_TD, FG_NRC_WRONG_BLOCK_SEQUENCE); /* too old to repeat */
    EXPECT_POS(td(&t, 3, &t.img[2048], 1024), FG_SID_TD, 2);
    EXPECT_POS(td(&t, 4, &t.img[3072], 56), FG_SID_TD, 2); /* the last block may end inside a flash word */
    EXPECT_POS(RQ(&t, FG_SID_RTE), FG_SID_RTE, 1);
    EXPECT_POS(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x01), FG_SID_RC, 5);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A3), FG_VR_OK);
    FG_ASSERT_EQ(t.w.ecu.plat.flash.violations, 0); /* no flash word was programmed twice */

    FG_ASSERT_EQ(sim_uds(&t.w, reset, sizeof(reset), resp, &rl), SIM_REQ_OK);
    it_settle(&t, 600);
    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF189), IT_V2);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_the_block_sequence_counter_wraps_around(void)
{
    static it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;

    it_init(&t, 43);
    sim_flash_default_opts(&o);
    o.block_len = 16; /* 6128 bytes in 383 blocks: the counter passes 255 once */
    t.img_len = it_image(t.img, 6000, 2, IT_V2, 2, SIM_APP_GOOD, 100);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT_EQ(rep.n_blocks, (t.img_len + 15u) / 16u);
    FG_ASSERT(rep.n_blocks > 256u);
    FG_ASSERT_EQ(rep.running_version, IT_V2);
    FG_ASSERT_EQ(t.w.tp_errors, 0);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_leaving_the_programming_session_abandons_the_update(void)
{
    static it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    uint8_t st[2];

    it_init(&t, 44);
    sim_flash_default_opts(&o);
    o.stop_before = FLASH_STEP_TRANSFER_EXIT; /* everything downloaded, nothing verified yet */
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A9), FG_PROG_DOWNLOADING);

    EXPECT_POS(RQ(&t, FG_SID_DSC, FG_SES_DEFAULT), FG_SID_DSC, 6);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A9), FG_PROG_IDLE);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A1, st, sizeof(st)), 2);
    FG_ASSERT_EQ(st[0], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(st[1], FG_SS_WRITING);

    /* a new session starts from scratch: nothing of the old download is left to commit */
    bl_unlocked(&t);
    EXPECT_NRC(RQ(&t, FG_SID_RTE), FG_SID_RTE, FG_NRC_REQUEST_SEQUENCE_ERROR);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x01), FG_SID_RC, FG_NRC_REQUEST_SEQUENCE_ERROR);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00), FG_SID_RC, FG_NRC_REQUEST_SEQUENCE_ERROR);

    reset_ecu(&t, 600);
    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF189), IT_V1);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A0), FG_SLOT_A);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_a_repeated_session_request_restarts_the_procedure(void)
{
    static it_t t;

    it_init_blank(&t, 50);
    bl_unlocked(&t);
    EXPECT_POS(write_fingerprint(&t, 0x11), FG_SID_WDBI, 3);
    EXPECT_POS(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00), FG_SID_RC, 5);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A9), FG_PROG_ERASED);

    bl_programming_session(&t); /* the tester starts over: same session, clean slate */
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A9), FG_PROG_IDLE);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00), FG_SID_RC, FG_NRC_SECURITY_ACCESS_DENIED);
    FG_ASSERT_EQ(sim_uds_unlock(&t.w, false), 0);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00), FG_SID_RC, FG_NRC_REQUEST_SEQUENCE_ERROR); /* no fingerprint */
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_a_tester_that_disappears_mid_update_leaves_the_old_software_running(void)
{
    static it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    uint8_t st[2];

    it_init(&t, 45);
    sim_flash_default_opts(&o);
    o.stop_before = FLASH_STEP_TRANSFER_EXIT;
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);

    it_settle(&t, 11000); /* S3 expires after 5 s, the idle boot starts the application after 10 s */
    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A0), FG_SLOT_A);
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF189), IT_V1);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A1, st, sizeof(st)), 2);
    FG_ASSERT_EQ(st[0], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(st[1], FG_SS_WRITING);
    FG_ASSERT_EQ(sim_otp_svn_get(&t.w.ecu.plat.otp), 1);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_the_update_never_overwrites_the_only_confirmed_image(void)
{
    static it_t t;
    static uint8_t before[0x4000];
    static uint8_t after[0x4000];
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    uint8_t st[2];
    const fg_hal_t *hal = &t.w.ecu.plat.hal;

    it_init(&t, 46);
    sim_flash_default_opts(&o);
    t.img_len = it_image(t.img, 4000, 1, IT_V2, 1, SIM_APP_NEVER_CONFIRMS, 100);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0); /* v2 now runs on trial in B */
    it_settle(&t, 500);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A1, st, sizeof(st)), 2);
    FG_ASSERT_EQ(st[0], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(st[1], FG_SS_PENDING);
    FG_ASSERT_EQ(hal->flash_read(hal->ctx, IT_LAYOUT.slot_base[0], before, sizeof(before)), FG_OK);

    /* the next update arrives while the trial image runs: it must replace the trial, not v1 */
    t.img_len = it_image(t.img, 5000, 1, IT_V3, 2, SIM_APP_GOOD, 100);
    o.stop_before = FLASH_STEP_REQUEST_DOWNLOAD;
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT(rep.stopped);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A1, st, sizeof(st)), 2);
    FG_ASSERT_EQ(st[0], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(st[1], FG_SS_WRITING);
    FG_ASSERT_EQ(hal->flash_read(hal->ctx, IT_LAYOUT.slot_base[0], after, sizeof(after)), FG_OK);
    FG_ASSERT_MEM_EQ(before, after, sizeof(before));

    /* the update that was cut short is simply started again and completes in the same slot */
    o.stop_before = FLASH_STEP_NONE;
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT_EQ(rep.running_slot, FG_SLOT_B);
    FG_ASSERT_EQ(rep.running_version, IT_V3);
    it_settle(&t, 500);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A1, st, sizeof(st)), 2);
    FG_ASSERT_EQ(st[0], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(st[1], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_functional_requests_are_never_answered_with_errors(void)
{
    static it_t t;
    static const uint8_t tp_suppressed[2] = {FG_SID_TP, 0x80};
    static const uint8_t unknown_did[3] = {FG_SID_RDBI, 0xF1, 0xFF};
    static const uint8_t seed[2] = {FG_SID_SA, 0x11};
    static const uint8_t session_did[3] = {FG_SID_RDBI, 0xF1, 0x86};

    it_init_blank(&t, 47);
    FG_ASSERT_EQ(sim_tester_request_silent(&t.w, true, tp_suppressed, sizeof(tp_suppressed), 200), 0);
    FG_ASSERT_EQ(sim_tester_request_silent(&t.w, true, unknown_did, sizeof(unknown_did), 200), 0);
    FG_ASSERT_EQ(sim_tester_request_silent(&t.w, true, seed, sizeof(seed), 200), 0);
    FG_ASSERT_EQ(sim_tester_request_silent(&t.w, true, session_did, sizeof(session_did), 200), 1);
    /* physically addressed: errors are reported, suppressed positive responses are not */
    FG_ASSERT_EQ(sim_tester_request_silent(&t.w, false, tp_suppressed, sizeof(tp_suppressed), 200), 0);
    FG_ASSERT_EQ(sim_tester_request_silent(&t.w, false, unknown_did, sizeof(unknown_did), 200), 1);
    FG_ASSERT_EQ(t.w.tp_errors, 0);
    it_free(&t);
}

static void test_ecu_reset_is_answered_before_the_bootloader_resets(void)
{
    static it_t t;
    static const uint8_t silent_reset[2] = {FG_SID_ER, 0x81};
    uint32_t boots;
    rsp_t r;

    it_init_blank(&t, 48);
    boots = t.w.ecu.n_boots;
    r = RQ(&t, FG_SID_ER, 0x01);
    EXPECT_POS(r, FG_SID_ER, 2);
    FG_ASSERT_EQ(r.b[1], 0x01); /* the answer made it onto the bus before the reset happened */
    it_settle(&t, 300);
    FG_ASSERT_EQ(t.w.ecu.n_boots, boots + 1u);

    EXPECT_NRC(RQ(&t, FG_SID_ER, 0x02), FG_SID_ER, FG_NRC_SUBFN_NOT_SUPPORTED);
    EXPECT_NRC(RQ(&t, FG_SID_ER), FG_SID_ER, FG_NRC_INCORRECT_LENGTH);
    FG_ASSERT_EQ(t.w.ecu.n_boots, boots + 1u);

    FG_ASSERT_EQ(sim_tester_request_silent(&t.w, false, silent_reset, sizeof(silent_reset), 300), 0);
    FG_ASSERT_EQ(t.w.ecu.n_boots, boots + 2u); /* no answer, but the reset still happened */
    r = RQ(&t, FG_SID_ER, 0x03);
    EXPECT_POS(r, FG_SID_ER, 2);
    it_settle(&t, 300);
    FG_ASSERT_EQ(t.w.ecu.n_boots, boots + 3u);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_the_identifiers_report_the_boot_state_during_and_after_an_update(void)
{
    static it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    uint8_t b[16];
    uint32_t seq_before;
    unsigned i;

    it_init(&t, 49);
    sim_flash_default_opts(&o);
    o.stop_before = FLASH_STEP_RESET; /* committed, but the bootloader has not reset yet */
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), 0);
    FG_ASSERT(rep.stopped);

    FG_ASSERT_EQ(it_rdbi1(&t, 0xF186), FG_SES_PROGRAMMING);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A9), FG_PROG_COMMITTED);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A0), FG_SLOT_B);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A4), 3); /* the whole trial budget is still available */
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A3), FG_VR_OK);
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF189), IT_V2);
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF1A2), 1); /* the fuses move only when the image is confirmed */
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF1AA), 0);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A1, b, sizeof(b)), 2);
    FG_ASSERT_EQ(b[0], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(b[1], FG_SS_PENDING);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A6, b, sizeof(b)), 8);
    FG_ASSERT_EQ(fg_rd_be32(&b[0]), IT_V1);
    FG_ASSERT_EQ(fg_rd_be32(&b[4]), IT_V2);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A7, b, sizeof(b)), 8);
    FG_ASSERT_EQ(fg_rd_be32(&b[0]), 1);
    FG_ASSERT_EQ(fg_rd_be32(&b[4]), 2);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF15A, b, sizeof(b)), 16);
    for (i = 0; i < 16u; i++) {
        FG_ASSERT_EQ(b[i], 0xF0u + i); /* the fingerprint of this update, now part of the record */
    }
    seq_before = it_rdbi4(&t, 0xF1A5);
    FG_ASSERT(seq_before > 2u);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 0);

    /* identifiers that do not exist */
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1FF, b, sizeof(b)), -(int)FG_NRC_REQUEST_OUT_OF_RANGE);
    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0x0000, b, sizeof(b)), -(int)FG_NRC_REQUEST_OUT_OF_RANGE);
    EXPECT_NRC(RQ(&t, FG_SID_RDBI, 0xF1), FG_SID_RDBI, FG_NRC_INCORRECT_LENGTH);
    EXPECT_NRC(RQ(&t, FG_SID_RDBI, 0xF1, 0x80, 0xF1, 0x86), FG_SID_RDBI, FG_NRC_INCORRECT_LENGTH);

    reset_ecu(&t, 700);
    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF189), IT_V2);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A4), 0); /* confirmed: no trial boots left to count */
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

/*
 * The whole decision table of the target policy: every active slot (A, B, none) against every pair of slot
 * states. Whatever the boot control block says, the only CONFIRMED image is never the one that gets erased,
 * and when the choice is free the slot that is not active (the older image) is replaced.
 */
static void test_target_selection_never_chooses_the_only_confirmed_image(void)
{
    static const uint8_t states[] = {FG_SS_EMPTY, FG_SS_WRITING, FG_SS_PENDING, FG_SS_CONFIRMED, FG_SS_INVALID};
    static const uint8_t actives[] = {FG_SLOT_A, FG_SLOT_B, FG_SLOT_NONE};
    unsigned cases_checked = 0;
    unsigned ia, sa, sb;

    for (ia = 0; ia < sizeof(actives); ia++) {
        for (sa = 0; sa < sizeof(states); sa++) {
            for (sb = 0; sb < sizeof(states); sb++) {
                const bool a_confirmed = (states[sa] == FG_SS_CONFIRMED);
                const bool b_confirmed = (states[sb] == FG_SS_CONFIRMED);
                fg_bcb_t b;
                uint8_t target;

                memset(&b, 0, sizeof(b));
                b.active_slot = actives[ia];
                b.state[FG_SLOT_A] = states[sa];
                b.state[FG_SLOT_B] = states[sb];
                target = fg_prog_select_target(&b);
                FG_ASSERT(target == FG_SLOT_A || target == FG_SLOT_B);
                if (a_confirmed != b_confirmed) {
                    FG_ASSERT_EQ(target, a_confirmed ? FG_SLOT_B : FG_SLOT_A);
                } else if (actives[ia] != FG_SLOT_NONE) {
                    FG_ASSERT_EQ(target, actives[ia] == FG_SLOT_A ? FG_SLOT_B : FG_SLOT_A);
                }
                cases_checked++;
            }
        }
    }
    FG_ASSERT_EQ(cases_checked, 75);
}

/*
 * A routine that outlives P2 may be started with the suppressPosRspMsgIndicationBit. The ECU still keeps the
 * tester informed with "response pending" (a negative response is never suppressed), and when the work is
 * done it stays silent instead of sending the positive response.
 */
static void test_a_long_routine_started_with_the_suppress_bit_ends_without_a_response(void)
{
    static it_t t;
    static const uint8_t erase[4] = {FG_SID_RC, 0x81, 0xFF, 0x00};
    uint32_t seen;

    it_init_blank(&t, 61);
    bl_unlocked(&t);
    EXPECT_POS(write_fingerprint(&t, 0x77), FG_SID_WDBI, 3);
    seen = sim_tester_request_silent(&t.w, false, erase, sizeof(erase), 3000);
    FG_ASSERT(seen >= 1u);
    FG_ASSERT_EQ(t.w.msg_len, 3); /* the last thing the tester heard was "response pending" ... */
    FG_ASSERT_EQ(t.w.msg[0], FG_SID_NEG);
    FG_ASSERT_EQ(t.w.msg[1], FG_SID_RC);
    FG_ASSERT_EQ(t.w.msg[2], FG_NRC_RESPONSE_PENDING);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A9), FG_PROG_ERASED); /* ... and the erase did finish */
    it_free(&t);
}

static const fg_test_case_t cases[] = {
    FG_TEST(test_target_selection_never_chooses_the_only_confirmed_image, "REQ-UPD-008"),
    FG_TEST(test_a_long_routine_started_with_the_suppress_bit_ends_without_a_response, "REQ-UDS-005"),
    FG_TEST(test_the_download_procedure_enforces_its_order_and_parameters, "REQ-UPD-010 REQ-UPD-009 REQ-UPD-012"),
    FG_TEST(test_a_repeated_block_is_acknowledged_but_programmed_only_once, "REQ-UPD-010"),
    FG_TEST(test_the_block_sequence_counter_wraps_around, "REQ-UPD-010"),
    FG_TEST(test_leaving_the_programming_session_abandons_the_update, "REQ-UPD-012"),
    FG_TEST(test_a_repeated_session_request_restarts_the_procedure, "REQ-UPD-012"),
    FG_TEST(test_a_tester_that_disappears_mid_update_leaves_the_old_software_running, "REQ-UPD-012 REQ-BOOT-007"),
    FG_TEST(test_the_update_never_overwrites_the_only_confirmed_image, "REQ-UPD-008"),
    FG_TEST(test_functional_requests_are_never_answered_with_errors, "REQ-UDS-010"),
    FG_TEST(test_ecu_reset_is_answered_before_the_bootloader_resets, "REQ-UDS-009"),
    FG_TEST(test_the_identifiers_report_the_boot_state_during_and_after_an_update, "REQ-UDS-008"),
};

FG_TEST_MAIN("bl_update_rules", cases)

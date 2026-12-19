/*
 * Bootloader conformance, part 1: sessions, SecurityAccess and the gating of every service that
 * can change flash.  The bootloader runs exactly as on a target; the tester talks to it over the
 * virtual CAN bus with real ISO-TP framing.
 */
#include "bl_helpers.h"

static void test_programming_services_exist_only_in_the_programming_session(void)
{
    it_t t;
    uint8_t wdbi[19] = {FG_SID_WDBI, 0xF1, 0x5A};
    uint8_t td[10] = {FG_SID_TD, 0x01};

    it_init_blank(&t, 31);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF186), FG_SES_DEFAULT);

    EXPECT_NRC(RQ(&t, FG_SID_SA, 0x11), FG_SID_SA, FG_NRC_SERVICE_NOT_IN_SESSION);
    EXPECT_NRC(rq(&t, wdbi, sizeof(wdbi)), FG_SID_WDBI, FG_NRC_SERVICE_NOT_IN_SESSION);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00), FG_SID_RC, FG_NRC_SERVICE_NOT_IN_SESSION);
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x10, 0, 0, 0, 0, 0, 0x20, 0), FG_SID_RD,
               FG_NRC_SERVICE_NOT_IN_SESSION);
    EXPECT_NRC(rq(&t, td, sizeof(td)), FG_SID_TD, FG_NRC_SERVICE_NOT_IN_SESSION);
    EXPECT_NRC(RQ(&t, FG_SID_RTE), FG_SID_RTE, FG_NRC_SERVICE_NOT_IN_SESSION);

    /* the bootloader offers no extended session, and no services beyond its table */
    EXPECT_NRC(RQ(&t, FG_SID_DSC, FG_SES_EXTENDED), FG_SID_DSC, FG_NRC_SUBFN_NOT_SUPPORTED);
    EXPECT_NRC(RQ(&t, FG_SID_CC, 0x03, 0x01), FG_SID_CC, FG_NRC_SERVICE_NOT_SUPPORTED);
    EXPECT_NRC(RQ(&t, 0x23, 0, 0, 0, 0, 0), 0x23, FG_NRC_SERVICE_NOT_SUPPORTED);

    /* the identification data is readable by anybody */
    {
        const rsp_t r = RQ(&t, FG_SID_RDBI, 0xF1, 0x80);
        EXPECT_POS(r, FG_SID_RDBI, 11);
        FG_ASSERT_MEM_EQ(&r.b[3], "FGBL-1.0", 8);
    }
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_every_gated_service_needs_a_granted_security_access(void)
{
    it_t t;
    uint8_t wdbi[19] = {FG_SID_WDBI, 0xF1, 0x5A};
    uint8_t td[10] = {FG_SID_TD, 0x01};
    uint8_t fp[16];
    rsp_t r;

    memset(&wdbi[3], 0xA5, 16);
    memset(fp, 0xA5, sizeof(fp));
    it_init_blank(&t, 32);
    bl_programming_session(&t);

    EXPECT_NRC(rq(&t, wdbi, sizeof(wdbi)), FG_SID_WDBI, FG_NRC_SECURITY_ACCESS_DENIED);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00), FG_SID_RC, FG_NRC_SECURITY_ACCESS_DENIED);
    EXPECT_NRC(RQ(&t, FG_SID_RD, 0x00, 0x44, 0x10, 0, 0, 0, 0, 0, 0x20, 0), FG_SID_RD,
               FG_NRC_SECURITY_ACCESS_DENIED);
    EXPECT_NRC(rq(&t, td, sizeof(td)), FG_SID_TD, FG_NRC_SECURITY_ACCESS_DENIED);
    EXPECT_NRC(RQ(&t, FG_SID_RTE), FG_SID_RTE, FG_NRC_SECURITY_ACCESS_DENIED);

    FG_ASSERT_EQ(sim_uds_unlock(&t.w, false), 0);
    r = rq(&t, wdbi, sizeof(wdbi));
    EXPECT_POS(r, FG_SID_WDBI, 3);
    FG_ASSERT_EQ(r.b[1], 0xF1);
    FG_ASSERT_EQ(r.b[2], 0x5A);
    r = RQ(&t, FG_SID_RDBI, 0xF1, 0x5A);
    EXPECT_POS(r, FG_SID_RDBI, 19);
    FG_ASSERT_MEM_EQ(&r.b[3], fp, 16);

    /* leaving the programming session takes the unlock away again */
    EXPECT_POS(RQ(&t, FG_SID_DSC, FG_SES_DEFAULT), FG_SID_DSC, 6);
    bl_programming_session(&t);
    EXPECT_NRC(rq(&t, wdbi, sizeof(wdbi)), FG_SID_WDBI, FG_NRC_SECURITY_ACCESS_DENIED);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_security_access_follows_the_seed_key_protocol(void)
{
    it_t t;
    rsp_t s1, s2, s3, s4, r;
    uint8_t key_req[18] = {FG_SID_SA, 0x12};
    uint8_t short_key[17] = {FG_SID_SA, 0x12};
    uint8_t hsm[16];
    uint8_t msg[17];
    const uint8_t zero[16] = {0};

    it_init_blank(&t, 33);
    bl_programming_session(&t);

    /* a key without a seed is a sequence error */
    EXPECT_NRC(rq(&t, key_req, sizeof(key_req)), FG_SID_SA, FG_NRC_REQUEST_SEQUENCE_ERROR);

    /* seeds are 16 random bytes, new for every request */
    s1 = RQ(&t, FG_SID_SA, 0x11);
    EXPECT_POS(s1, FG_SID_SA, 18);
    FG_ASSERT_EQ(s1.b[1], 0x11);
    s2 = RQ(&t, FG_SID_SA, 0x11);
    EXPECT_POS(s2, FG_SID_SA, 18);
    FG_ASSERT(memcmp(&s1.b[2], &s2.b[2], 16) != 0);
    FG_ASSERT(memcmp(&s2.b[2], zero, 16) != 0);

    /* malformed requests are refused before they can consume the seed or an attempt */
    EXPECT_NRC(rq(&t, short_key, sizeof(short_key)), FG_SID_SA, FG_NRC_INCORRECT_LENGTH);
    EXPECT_NRC(RQ(&t, FG_SID_SA, 0x01), FG_SID_SA, FG_NRC_SUBFN_NOT_SUPPORTED);
    EXPECT_NRC(RQ(&t, FG_SID_SA, 0x13), FG_SID_SA, FG_NRC_SUBFN_NOT_SUPPORTED);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 0);

    /* the key without the domain-separation byte is wrong, and it burns the seed */
    fg_testkey_hsm(hsm);
    fg_cmac_aes128(hsm, &s2.b[2], 16, &key_req[2]);
    EXPECT_NRC(rq(&t, key_req, sizeof(key_req)), FG_SID_SA, FG_NRC_INVALID_KEY);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 1);
    key_for_seed(&s2.b[2], &key_req[2]); /* correct key, but for a seed that has been used up */
    EXPECT_NRC(rq(&t, key_req, sizeof(key_req)), FG_SID_SA, FG_NRC_REQUEST_SEQUENCE_ERROR);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 1);

    /* a key from some other HSM key is wrong too */
    s3 = RQ(&t, FG_SID_SA, 0x11);
    EXPECT_POS(s3, FG_SID_SA, 18);
    hsm[0] ^= 0x01u;
    msg[0] = 0x01;
    memcpy(&msg[1], &s3.b[2], 16);
    fg_cmac_aes128(hsm, msg, sizeof(msg), &key_req[2]);
    EXPECT_NRC(rq(&t, key_req, sizeof(key_req)), FG_SID_SA, FG_NRC_INVALID_KEY);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 2);

    /* the right key unlocks and clears the attempt counter */
    s4 = RQ(&t, FG_SID_SA, 0x11);
    EXPECT_POS(s4, FG_SID_SA, 18);
    key_for_seed(&s4.b[2], &key_req[2]);
    r = rq(&t, key_req, sizeof(key_req));
    EXPECT_POS(r, FG_SID_SA, 2);
    FG_ASSERT_EQ(r.b[1], 0x12);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 0);

    /* an unlocked server answers a seed request with a zero seed (ISO 14229-1, SecurityAccess service) */
    r = RQ(&t, FG_SID_SA, 0x11);
    EXPECT_POS(r, FG_SID_SA, 18);
    FG_ASSERT_MEM_EQ(&r.b[2], zero, 16);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_a_seed_and_an_unlock_die_with_their_session(void)
{
    it_t t;
    rsp_t s;
    uint8_t key_req[18] = {FG_SID_SA, 0x12};

    it_init_blank(&t, 34);
    bl_programming_session(&t);
    s = RQ(&t, FG_SID_SA, 0x11);
    EXPECT_POS(s, FG_SID_SA, 18);
    EXPECT_POS(RQ(&t, FG_SID_DSC, FG_SES_DEFAULT), FG_SID_DSC, 6);
    bl_programming_session(&t);
    key_for_seed(&s.b[2], &key_req[2]);
    EXPECT_NRC(rq(&t, key_req, sizeof(key_req)), FG_SID_SA, FG_NRC_REQUEST_SEQUENCE_ERROR);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 0); /* a stale seed is not an attempt */

    FG_ASSERT_EQ(sim_uds_unlock(&t.w, false), 0);
    EXPECT_POS(RQ(&t, FG_SID_DSC, FG_SES_DEFAULT), FG_SID_DSC, 6);
    bl_programming_session(&t);
    EXPECT_NRC(RQ(&t, FG_SID_RC, 0x01, 0xFF, 0x00), FG_SID_RC, FG_NRC_SECURITY_ACCESS_DENIED);
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_the_unlock_expires_with_the_diagnostic_session(void)
{
    it_t t;

    it_init_blank(&t, 35);
    bl_unlocked(&t);
    it_settle(&t, 5500); /* S3 = 5 s without TesterPresent */
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF186), FG_SES_DEFAULT);
    EXPECT_NRC(RQ(&t, FG_SID_RTE), FG_SID_RTE, FG_NRC_SERVICE_NOT_IN_SESSION);
    bl_programming_session(&t);
    EXPECT_NRC(RQ(&t, FG_SID_RTE), FG_SID_RTE, FG_NRC_SECURITY_ACCESS_DENIED); /* the unlock is gone */

    /* TesterPresent keeps session and unlock alive for as long as the tester wants */
    FG_ASSERT_EQ(sim_uds_unlock(&t.w, false), 0);
    wait_with_tester_present(&t, 12000);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF186), FG_SES_PROGRAMMING);
    EXPECT_NRC(RQ(&t, FG_SID_RTE), FG_SID_RTE, FG_NRC_REQUEST_SEQUENCE_ERROR); /* reaches the handler */
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static void test_wrong_keys_lock_the_server_out_and_the_lockout_survives_a_power_cycle(void)
{
    it_t t;

    it_init_blank(&t, 36);
    bl_programming_session(&t);

    FG_ASSERT_EQ(sim_uds_unlock(&t.w, true), FG_NRC_INVALID_KEY);
    FG_ASSERT_EQ(sim_uds_unlock(&t.w, true), FG_NRC_INVALID_KEY);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 2);
    FG_ASSERT_EQ(sim_uds_unlock(&t.w, true), FG_NRC_EXCEEDED_ATTEMPTS);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 3);
    /* locked out: not even the legitimate tester gets a seed */
    EXPECT_NRC(RQ(&t, FG_SID_SA, 0x11), FG_SID_SA, FG_NRC_DELAY_NOT_EXPIRED);
    FG_ASSERT_EQ(sim_uds_unlock(&t.w, false), FG_NRC_DELAY_NOT_EXPIRED);

    /* pulling the plug does not help: the counter lives in flash and the delay starts over */
    it_power_cycle(&t, 300);
    bl_programming_session(&t);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 3);
    EXPECT_NRC(RQ(&t, FG_SID_SA, 0x11), FG_SID_SA, FG_NRC_DELAY_NOT_EXPIRED);
    wait_with_tester_present(&t, 6000);
    EXPECT_NRC(RQ(&t, FG_SID_SA, 0x11), FG_SID_SA, FG_NRC_DELAY_NOT_EXPIRED); /* 6 s < 10 s */
    wait_with_tester_present(&t, 5000);

    /* after the delay exactly one more attempt is granted, and a wrong key uses it up */
    FG_ASSERT_EQ(sim_uds_unlock(&t.w, true), FG_NRC_EXCEEDED_ATTEMPTS);
    EXPECT_NRC(RQ(&t, FG_SID_SA, 0x11), FG_SID_SA, FG_NRC_DELAY_NOT_EXPIRED);
    wait_with_tester_present(&t, 11000);
    FG_ASSERT_EQ(sim_uds_unlock(&t.w, false), 0);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 0);

    it_power_cycle(&t, 300);
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 0); /* the cleared counter is persistent as well */
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

/* The attempt is written to flash before the key is compared, so cutting the power at any
 * instant of a wrong-key request never gives an attacker a free guess. */
typedef struct {
    it_t *t;
} attempt_arg_t;

static void wrong_key_attempt(void *a)
{
    it_t *t = ((attempt_arg_t *)a)->t;

    (void)sim_uds_unlock(&t->w, true);
}

static void test_a_power_cut_never_gives_an_attacker_a_free_guess(void)
{
    static it_t t; /* large: keep it off the stack */
    attempt_arg_t arg;
    sim_op_rec_t ops[16];
    size_t n_ops, i;
    uint64_t points = 0;

    arg.t = &t;
    it_init_blank(&t, 37);
    bl_programming_session(&t);
    sim_power_rearm(&t.w.ecu.plat.power, true);
    wrong_key_attempt(&arg);
    n_ops = t.w.ecu.plat.power.log_len;
    FG_ASSERT(n_ops >= 1 && n_ops <= FG_ARRAY_LEN(ops));
    memcpy(ops, t.w.ecu.plat.power.log, n_ops * sizeof(ops[0]));
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 1);
    it_free(&t);

    for (i = 0; i < n_ops; i++) {
        const uint32_t nv = sim_flash_variants(ops[i].kind, ops[i].len);
        uint32_t v;

        for (v = 0; v < nv; v++) {
            int guesses = 0;
            int counter;
            int rc;

            it_init_blank(&t, 37);
            bl_programming_session(&t);
            sim_power_rearm(&t.w.ecu.plat.power, false);
            sim_power_set_cut(&t.w.ecu.plat.power, (int64_t)i, v);
            FG_ASSERT_EQ(sim_platform_guarded(&t.w.ecu.plat, wrong_key_attempt, &arg), 1);
            sim_world_after_cut(&t.w);
            sim_world_power_on(&t.w);
            it_settle(&t, 300);
            bl_programming_session(&t);
            counter = it_rdbi1(&t, 0xF1A8);
            FG_ASSERT(counter == 0 || counter == 1);
            if (ops[i].kind == SIM_OP_PROGRAM && v == (nv - 1u) / 2u) {
                FG_ASSERT_EQ(counter, 1); /* the complete record: the attempt counts */
            }
            /* whatever happened, three evaluated guesses in total reach the lock-out */
            do {
                rc = sim_uds_unlock(&t.w, true);
                guesses++;
            } while (rc == FG_NRC_INVALID_KEY && guesses < 10);
            FG_ASSERT_EQ(rc, FG_NRC_EXCEEDED_ATTEMPTS);
            FG_ASSERT_EQ(guesses + counter, 3);
            FG_ASSERT_EQ(it_violations(&t), 0);
            it_free(&t);
            points++;
        }
    }
    FG_ASSERT(points >= 9);
    (void)printf("# SecurityAccess attempt counter: %" PRIu64 " power-cut points, no free guess\n", points);
}

static void test_a_wrong_key_stops_the_flashing_procedure_before_anything_is_touched(void)
{
    static it_t t;
    sim_flash_opts_t o;
    sim_flash_report_t rep;
    uint64_t erases;
    uint8_t st[2];
    static const uint8_t reset[2] = {FG_SID_ER, 0x01};

    it_init(&t, 38);
    sim_flash_default_opts(&o);
    o.wrong_key = true;
    t.img_len = it_image(t.img, 6000, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    FG_ASSERT_EQ(sim_flash_image(&t.w, t.img, t.img_len, &o, &rep), -1);
    FG_ASSERT_EQ(rep.failed_step, FLASH_STEP_KEY);
    FG_ASSERT_EQ(rep.nrc, FG_NRC_INVALID_KEY);
    erases = t.w.ecu.plat.flash.n_erase;
    FG_ASSERT_EQ(it_rdbi1(&t, 0xF1A8), 1);

    FG_ASSERT_EQ(sim_uds_rdbi(&t.w, 0xF1A1, st, sizeof(st)), 2);
    FG_ASSERT_EQ(st[0], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(st[1], FG_SS_EMPTY);
    {
        uint8_t resp[8];
        uint32_t rl;

        FG_ASSERT_EQ(sim_uds(&t.w, reset, sizeof(reset), resp, &rl), SIM_REQ_OK);
    }
    it_settle(&t, 600);
    FG_ASSERT_EQ(t.w.ecu.mode, SIM_ECU_APP);
    FG_ASSERT_EQ(it_rdbi4(&t, 0xF189), IT_V1);
    FG_ASSERT_EQ(t.w.ecu.plat.flash.n_erase, erases); /* no sector was erased because of the attack */
    FG_ASSERT_EQ(it_violations(&t), 0);
    it_free(&t);
}

static const fg_test_case_t cases[] = {
    FG_TEST(test_programming_services_exist_only_in_the_programming_session, "REQ-UDS-002 REQ-UDS-008"),
    FG_TEST(test_every_gated_service_needs_a_granted_security_access, "REQ-SEC-007"),
    FG_TEST(test_security_access_follows_the_seed_key_protocol, "REQ-SEC-007"),
    FG_TEST(test_a_seed_and_an_unlock_die_with_their_session, "REQ-SEC-007 REQ-UDS-003"),
    FG_TEST(test_the_unlock_expires_with_the_diagnostic_session, "REQ-UDS-003 REQ-UDS-004"),
    FG_TEST(test_wrong_keys_lock_the_server_out_and_the_lockout_survives_a_power_cycle, "REQ-SEC-008"),
    FG_TEST(test_a_power_cut_never_gives_an_attacker_a_free_guess, "REQ-SEC-008 REQ-PWR-001"),
    FG_TEST(test_a_wrong_key_stops_the_flashing_procedure_before_anything_is_touched, "REQ-SEC-008"),
};

FG_TEST_MAIN("bl_security", cases)

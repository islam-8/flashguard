/* Unit tests: boot manager - slot selection, trial boots, rollback, anti-rollback fuses. */
#include "rig.h"

static uint8_t g_a[0x4000 + FG_IMG_HDR_SIZE];
static uint8_t g_b[0x4000 + FG_IMG_HDR_SIZE];

#define A_VERSION 0x01000000u
#define B_VERSION 0x01010000u

/* A: confirmed, svn 1.  B: not installed yet. */
static void with_confirmed_a(rig_t *r)
{
    const uint32_t la = rig_image(g_a, 600, 0, A_VERSION, 1, 0);
    rig_init(r);
    FG_ASSERT_EQ(sim_factory_provision(&r->p, FG_SLOT_A, g_a, la, A_VERSION, 1), FG_OK);
    rig_reload(r);
}

/* A confirmed (svn 1) and B installed as a pending update (svn 2) with 3 trial boots. */
static void with_pending_b(rig_t *r, uint8_t behaviour)
{
    const uint32_t lb = rig_image(g_b, 900, 1, B_VERSION, 2, behaviour);
    with_confirmed_a(r);
    FG_ASSERT_EQ(sim_provision_pending(&r->p, FG_SLOT_B, g_b, lb, B_VERSION, 2, 3), FG_OK);
    rig_reload(r);
}

static void test_blank_ecu_stays_in_the_bootloader(void)
{
    rig_t r;
    fg_boot_decision_t d;

    rig_init(&r);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    FG_ASSERT(!d.run);
    FG_ASSERT_EQ(d.reason, FG_STAY_NO_VALID_IMAGE);
    FG_ASSERT_EQ(r.meta.n_commits, 0); /* nothing to record */
    FG_ASSERT_EQ(r.p.otp.n_burns, 0);
    rig_free(&r);
}

static void test_programming_request_wins_over_a_valid_application(void)
{
    rig_t r;
    fg_boot_decision_t d;

    with_confirmed_a(&r);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, true, &d), FG_OK);
    FG_ASSERT(!d.run);
    FG_ASSERT_EQ(d.reason, FG_STAY_REQUESTED);
    FG_ASSERT(!d.evaluated[0] && !d.evaluated[1]);
    FG_ASSERT_EQ(r.meta.n_commits, 0);
    rig_free(&r);
}

static void test_confirmed_image_boots_without_touching_the_log(void)
{
    rig_t r;
    fg_boot_decision_t d;

    with_confirmed_a(&r);
    {
        const uint32_t before = r.meta.cur.sequence;
        FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
        FG_ASSERT(d.run);
        FG_ASSERT_EQ(d.slot, FG_SLOT_A);
        FG_ASSERT(d.evaluated[0]);
        FG_ASSERT_EQ(d.verify[0], FG_VR_OK);
        FG_ASSERT_EQ(r.meta.cur.sequence, before); /* no state change, no flash wear */
        FG_ASSERT_EQ(r.meta.n_commits, 0);
    }
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 1); /* the fuses were brought up to the confirmed SVN */
    r.p.hal.start_image(r.p.hal.ctx, d.slot);
    FG_ASSERT_EQ(r.p.oracle_violations, 0);
    rig_free(&r);
}

static void test_first_boot_with_no_active_slot_selects_and_records_one(void)
{
    rig_t r;
    fg_boot_decision_t d;
    fg_bcb_t b;
    const uint32_t la = rig_image(g_a, 600, 0, A_VERSION, 1, 0);

    rig_init(&r);
    FG_ASSERT_EQ(sim_install_image(&r.p, FG_SLOT_B, g_a, la), FG_OK);
    rig_reload(&r);
    b = r.meta.cur;
    b.state[1] = FG_SS_CONFIRMED; /* confirmed, but the active slot was never recorded */
    b.slot_svn[1] = 1;
    FG_ASSERT_EQ(fg_meta_commit(&r.meta, &b), FG_OK);

    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    FG_ASSERT(d.run);
    FG_ASSERT_EQ(d.slot, FG_SLOT_B);
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur.active_slot, FG_SLOT_B);
    rig_free(&r);
}

static void test_a_trial_boot_is_persisted_before_the_handover(void)
{
    rig_t r;
    fg_boot_decision_t d;

    with_pending_b(&r, 0);
    FG_ASSERT_EQ(r.meta.cur.trial_left, 3);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    FG_ASSERT(d.run);
    FG_ASSERT_EQ(d.slot, FG_SLOT_B);
    rig_reload(&r); /* what a reset right now would find */
    FG_ASSERT_EQ(r.meta.cur.trial_left, 2);
    FG_ASSERT_EQ(r.meta.cur.state[1], FG_SS_PENDING);
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 1); /* an unconfirmed image never moves the fuses */
    r.p.hal.start_image(r.p.hal.ctx, d.slot);
    FG_ASSERT_EQ(r.p.oracle_violations, 0);
    rig_free(&r);
}

static void test_trial_exhaustion_rolls_back_to_the_previous_image(void)
{
    rig_t r;
    fg_boot_decision_t d;
    unsigned i;

    with_pending_b(&r, 0);
    for (i = 0; i < 3u; i++) { /* three crashes: every boot runs B and decrements the counter */
        FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
        FG_ASSERT(d.run && d.slot == FG_SLOT_B);
        rig_reload(&r);
        FG_ASSERT_EQ(r.meta.cur.trial_left, 2 - i);
    }
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK); /* the 4th boot gives up on B */
    FG_ASSERT(d.run);
    FG_ASSERT_EQ(d.slot, FG_SLOT_A);
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur.state[1], FG_SS_INVALID);
    FG_ASSERT_EQ(r.meta.cur.state[0], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(r.meta.cur.active_slot, FG_SLOT_A);
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 1); /* anti-rollback was never advanced by the bad image */

    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK); /* and it stays rolled back */
    FG_ASSERT(d.run && d.slot == FG_SLOT_A);
    FG_ASSERT_EQ(r.meta.n_commits, 0);
    r.p.hal.start_image(r.p.hal.ctx, d.slot);
    FG_ASSERT_EQ(r.p.oracle_violations, 0);
    rig_free(&r);
}

static void test_pending_image_with_no_trials_left_is_not_run_even_if_valid(void)
{
    rig_t r;
    fg_boot_decision_t d;
    fg_bcb_t b;

    with_pending_b(&r, 0);
    b = r.meta.cur;
    b.trial_left = 0;
    FG_ASSERT_EQ(fg_meta_commit(&r.meta, &b), FG_OK);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    FG_ASSERT(d.run && d.slot == FG_SLOT_A);
    FG_ASSERT(!d.evaluated[1]); /* B was not even verified: its trials were over */
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur.state[1], FG_SS_INVALID);
    rig_free(&r);
}

static void test_pending_image_that_fails_verification_rolls_back_at_once(void)
{
    rig_t r;
    fg_boot_decision_t d;

    with_pending_b(&r, 0);
    rig_corrupt(&r, RIG_LAYOUT.slot_base[1] + FG_IMG_HDR_SIZE + 5);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    FG_ASSERT(d.run && d.slot == FG_SLOT_A);
    FG_ASSERT_EQ(d.verify[1], FG_VR_BAD_HASH);
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur.state[1], FG_SS_INVALID);
    FG_ASSERT_EQ(r.meta.cur.trial_left, 0);
    FG_ASSERT_EQ(r.meta.cur.active_slot, FG_SLOT_A);
    rig_free(&r);
}

static void test_confirm_makes_the_image_permanent_and_burns_the_fuses(void)
{
    rig_t r;
    fg_boot_decision_t d;
    uint32_t seq;

    with_pending_b(&r, 0);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 1);
    FG_ASSERT_EQ(fg_boot_confirm(&r.env), FG_OK);
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 2);
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur.state[1], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(r.meta.cur.trial_left, 0);
    FG_ASSERT_EQ(r.meta.cur.active_slot, FG_SLOT_B);

    seq = r.meta.cur.sequence; /* idempotent: no new record, no new fuse */
    FG_ASSERT_EQ(fg_boot_confirm(&r.env), FG_OK);
    FG_ASSERT_EQ(r.meta.cur.sequence, seq);
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 2);
    rig_free(&r);
}

static void test_confirm_is_refused_when_there_is_nothing_to_confirm(void)
{
    rig_t r;
    fg_bcb_t b;

    rig_init(&r);
    FG_ASSERT_EQ(fg_boot_confirm(&r.env), FG_ERR_STATE); /* no active slot */
    b = r.meta.cur;
    b.active_slot = FG_SLOT_A;
    b.state[0] = FG_SS_INVALID;
    FG_ASSERT_EQ(fg_meta_commit(&r.meta, &b), FG_OK);
    FG_ASSERT_EQ(fg_boot_confirm(&r.env), FG_ERR_STATE);
    b.state[0] = FG_SS_WRITING;
    FG_ASSERT_EQ(fg_meta_commit(&r.meta, &b), FG_OK);
    FG_ASSERT_EQ(fg_boot_confirm(&r.env), FG_ERR_STATE);
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 0);
    rig_free(&r);
}

static void test_anti_rollback_outranks_availability_when_the_new_image_breaks(void)
{
    rig_t r;
    fg_boot_decision_t d;

    with_pending_b(&r, 0);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    FG_ASSERT_EQ(fg_boot_confirm(&r.env), FG_OK); /* both slots CONFIRMED: A has svn 1, B svn 2, fuses 2 */
    rig_corrupt(&r, RIG_LAYOUT.slot_base[1] + 130);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    /* B is damaged and A is intact but older than the fuses: nothing may run, A is never resurrected */
    FG_ASSERT(!d.run);
    FG_ASSERT_EQ(d.reason, FG_STAY_NO_VALID_IMAGE);
    FG_ASSERT_EQ(d.verify[1], FG_VR_BAD_HASH);
    FG_ASSERT_EQ(d.verify[0], FG_VR_ROLLBACK);
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur.state[0], FG_SS_INVALID);
    FG_ASSERT_EQ(r.meta.cur.state[1], FG_SS_INVALID);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK); /* terminal until a new update */
    FG_ASSERT(!d.run);
    FG_ASSERT_EQ(r.meta.n_commits, 0);
    rig_free(&r);
}

static void test_a_confirmed_fallback_slot_takes_over_when_the_active_one_breaks(void)
{
    rig_t r;
    fg_boot_decision_t d;
    const uint32_t la = rig_image(g_a, 600, 0, A_VERSION, 1, 0);
    const uint32_t lb = rig_image(g_b, 700, 0, B_VERSION, 1, 0); /* same svn: A stays eligible */

    rig_init(&r);
    FG_ASSERT_EQ(sim_factory_provision(&r.p, FG_SLOT_A, g_a, la, A_VERSION, 1), FG_OK);
    FG_ASSERT_EQ(sim_factory_provision(&r.p, FG_SLOT_B, g_b, lb, B_VERSION, 1), FG_OK); /* B active */
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur.active_slot, FG_SLOT_B);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    FG_ASSERT(d.run && d.slot == FG_SLOT_B);

    rig_corrupt(&r, RIG_LAYOUT.slot_base[1] + 200);
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    FG_ASSERT(d.run && d.slot == FG_SLOT_A);
    FG_ASSERT_EQ(d.verify[1], FG_VR_BAD_HASH);
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur.active_slot, FG_SLOT_A);
    FG_ASSERT_EQ(r.meta.cur.state[1], FG_SS_INVALID);
    rig_free(&r);
}

static void test_reconcile_repeats_a_burn_that_was_lost(void)
{
    rig_t r;
    fg_bcb_t b;

    rig_init(&r);
    b = r.meta.cur;
    b.active_slot = FG_SLOT_A;
    b.state[0] = FG_SS_CONFIRMED;
    b.slot_svn[0] = 5; /* committed, but power failed before the fuses were burned */
    FG_ASSERT_EQ(fg_meta_commit(&r.meta, &b), FG_OK);
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 0);
    FG_ASSERT_EQ(fg_boot_reconcile_otp(&r.env), FG_OK);
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 5);
    FG_ASSERT_EQ(r.p.otp.n_burns, 5);
    FG_ASSERT_EQ(fg_boot_reconcile_otp(&r.env), FG_OK); /* idempotent */
    FG_ASSERT_EQ(r.p.otp.n_burns, 5);

    b = r.meta.cur; /* PENDING and INVALID slots never raise the counter */
    b.state[1] = FG_SS_PENDING;
    b.slot_svn[1] = 9;
    FG_ASSERT_EQ(fg_meta_commit(&r.meta, &b), FG_OK);
    FG_ASSERT_EQ(fg_boot_reconcile_otp(&r.env), FG_OK);
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 5);
    rig_free(&r);
}

static int failing_write(void *c, uint32_t a, const void *s, uint32_t n)
{
    (void)c;
    (void)a;
    (void)s;
    (void)n;
    return FG_ERR_FLASH;
}

static void test_no_image_runs_when_the_trial_counter_cannot_be_persisted(void)
{
    rig_t r;
    fg_boot_decision_t d;
    fg_hal_t bad;

    with_pending_b(&r, 0);
    bad = r.p.hal;
    bad.flash_write = failing_write;
    r.meta.hal = &bad;
    r.env.hal = &bad;
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_ERR_FLASH);
    FG_ASSERT(!d.run); /* never run an image whose trial accounting is not on flash */
    rig_free(&r);
}

static int failing_burn(void *c, uint32_t svn)
{
    (void)c;
    (void)svn;
    return FG_ERR_FLASH;
}

static void test_nothing_runs_when_the_fuses_cannot_be_reconciled(void)
{
    rig_t r;
    fg_boot_decision_t d;
    fg_hal_t bad;

    with_confirmed_a(&r); /* the log says svn 1 is confirmed, the fuses still say 0 */
    bad = r.p.hal;
    bad.otp_svn_burn_to = failing_burn;
    r.env.hal = &bad;
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_ERR_FLASH);
    FG_ASSERT(!d.run);
    FG_ASSERT_EQ(fg_boot_confirm(&r.env), FG_ERR_FLASH); /* A is already CONFIRMED: the retry path fails alike */
    r.env.hal = &r.p.hal;                                /* the fuse hardware recovers */
    FG_ASSERT_EQ(fg_boot_decide(&r.env, false, &d), FG_OK);
    FG_ASSERT(d.run && d.slot == FG_SLOT_A);
    FG_ASSERT_EQ(sim_otp_svn_get(&r.p.otp), 1);
    rig_free(&r);
}

static const fg_test_case_t cases[] = {
    FG_TEST(test_blank_ecu_stays_in_the_bootloader, "REQ-BOOT-001"),
    FG_TEST(test_programming_request_wins_over_a_valid_application, "REQ-BOOT-002"),
    FG_TEST(test_confirmed_image_boots_without_touching_the_log, "REQ-BOOT-001"),
    FG_TEST(test_first_boot_with_no_active_slot_selects_and_records_one, "REQ-BOOT-001"),
    FG_TEST(test_a_trial_boot_is_persisted_before_the_handover, "REQ-BOOT-003"),
    FG_TEST(test_trial_exhaustion_rolls_back_to_the_previous_image, "REQ-BOOT-004"),
    FG_TEST(test_pending_image_with_no_trials_left_is_not_run_even_if_valid, "REQ-BOOT-004"),
    FG_TEST(test_pending_image_that_fails_verification_rolls_back_at_once, "REQ-BOOT-004"),
    FG_TEST(test_confirm_makes_the_image_permanent_and_burns_the_fuses, "REQ-BOOT-005"),
    FG_TEST(test_confirm_is_refused_when_there_is_nothing_to_confirm, "REQ-BOOT-005"),
    FG_TEST(test_anti_rollback_outranks_availability_when_the_new_image_breaks, "REQ-SEC-004"),
    FG_TEST(test_a_confirmed_fallback_slot_takes_over_when_the_active_one_breaks, "REQ-BOOT-006"),
    FG_TEST(test_reconcile_repeats_a_burn_that_was_lost, "REQ-SEC-004"),
    FG_TEST(test_no_image_runs_when_the_trial_counter_cannot_be_persisted, "REQ-BOOT-003"),
    FG_TEST(test_nothing_runs_when_the_fuses_cannot_be_reconciled, "REQ-SEC-004"),
};

FG_TEST_MAIN("boot_manager", cases)

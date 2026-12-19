/*
 * Unit tests: boot manager under power loss.
 *
 * Each scenario is replayed with the supply cut at EVERY persistent operation (boot-control-block
 * program, sector erase of a log rollover, fuse burn) and EVERY tear variant of that operation.
 * After each cut the ECU is power-cycled and must recover to a state in which
 *   - the safety oracle never saw an unverified image start,
 *   - a bootable image is always selected (the ECU is never bricked),
 *   - the fuses never run ahead of the log and are caught up at the next boot.
 */
#include "rig.h"

static uint8_t g_a[0x4000 + FG_IMG_HDR_SIZE];
static uint8_t g_b[0x4000 + FG_IMG_HDR_SIZE];

#define A_VERSION 0x01000000u
#define B_VERSION 0x01010000u

static void pad_log(rig_t *r, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; i++) {
        const fg_bcb_t same = r->meta.cur;
        FG_ASSERT_EQ(fg_meta_commit(&r->meta, &same), FG_OK);
    }
}

/* A: CONFIRMED svn 1 (fuses already at 1).  B: PENDING svn 2, active, `trial` boots left. */
static void setup(rig_t *r, unsigned pad, uint8_t trial, bool corrupt_b)
{
    const uint32_t la = rig_image(g_a, 600, 0, A_VERSION, 1, 0);
    const uint32_t lb = rig_image(g_b, 900, 1, B_VERSION, 2, 0);

    rig_init(r);
    pad_log(r, pad);
    FG_ASSERT_EQ(sim_factory_provision(&r->p, FG_SLOT_A, g_a, la, A_VERSION, 1), FG_OK);
    FG_ASSERT_EQ(sim_provision_pending(&r->p, FG_SLOT_B, g_b, lb, B_VERSION, 2, trial), FG_OK);
    FG_ASSERT_EQ(sim_otp_svn_burn_to(&r->p.otp, 1), FG_OK);
    if (corrupt_b) {
        rig_corrupt(r, RIG_LAYOUT.slot_base[1] + 140);
    }
    rig_reload(r);
}

static uint32_t max_confirmed_svn(const fg_bcb_t *b)
{
    uint32_t m = 0;
    unsigned s;
    for (s = 0; s < 2u; s++) {
        if (b->state[s] == FG_SS_CONFIRMED && b->slot_svn[s] > m) {
            m = b->slot_svn[s];
        }
    }
    return m;
}

static void act_boot_and_confirm(rig_t *r, void *arg)
{
    fg_boot_decision_t d;
    (void)arg;
    if (fg_boot_decide(&r->env, false, &d) == FG_OK && d.run) {
        (void)fg_boot_confirm(&r->env);
    }
}

static void act_boot_only(rig_t *r, void *arg)
{
    fg_boot_decision_t d;
    (void)arg;
    (void)fg_boot_decide(&r->env, false, &d);
}

typedef struct {
    uint8_t expect_slot;   /* the image that must run after recovery */
    int expect_b_state;    /* required state of slot B after recovery, or -1 */
    bool confirm_after;    /* the application confirms after the recovery boot */
    uint32_t final_svn;    /* fuse value required at the very end */
} scn_t;

static void check_recovery(rig_t *post, bool fired, int64_t op, uint32_t variant, void *arg)
{
    const scn_t *s = (const scn_t *)arg;
    fg_boot_decision_t d;

    (void)fired;
    (void)op;
    (void)variant;
    /* the fuses never run ahead of the confirmed state recorded in the log */
    FG_ASSERT(sim_otp_svn_get(&post->p.otp) <= max_confirmed_svn(&post->meta.cur));

    FG_ASSERT_EQ(fg_boot_decide(&post->env, false, &d), FG_OK);
    FG_ASSERT(d.run); /* never bricked */
    FG_ASSERT_EQ(d.slot, s->expect_slot);
    FG_ASSERT_EQ(sim_otp_svn_get(&post->p.otp), max_confirmed_svn(&post->meta.cur)); /* caught up */
    post->p.hal.start_image(post->p.hal.ctx, d.slot);
    FG_ASSERT_EQ(post->p.oracle_violations, 0);
    if (s->expect_b_state >= 0) {
        FG_ASSERT_EQ(post->meta.cur.state[1], s->expect_b_state);
    }
    if (s->confirm_after) {
        FG_ASSERT_EQ(fg_boot_confirm(&post->env), FG_OK);
        FG_ASSERT_EQ(post->meta.cur.state[d.slot], FG_SS_CONFIRMED);
    }
    FG_ASSERT_EQ(sim_otp_svn_get(&post->p.otp), s->final_svn);
    FG_ASSERT_EQ(post->p.flash.violations, 0);
    FG_ASSERT_EQ(post->p.otp.violations, 0);
}

static void test_update_boot_and_confirm_survive_a_power_cut_anywhere(void)
{
    static const unsigned pads[] = {0, 59, 60, 61, 62, 63};
    const scn_t s = {FG_SLOT_B, -1, true, 2}; /* the update always completes: B runs and confirms */
    uint64_t total = 0;
    unsigned i;

    for (i = 0; i < FG_ARRAY_LEN(pads); i++) {
        rig_t base;
        setup(&base, pads[i], 3, false);
        total += rig_cut_campaign(&base, act_boot_and_confirm, check_recovery, (void *)&s);
        rig_free(&base);
    }
    FG_ASSERT(total > 150);
}

static void test_rollback_of_an_exhausted_image_survives_a_power_cut_anywhere(void)
{
    static const unsigned pads[] = {0, 61, 62, 63};
    const scn_t s = {FG_SLOT_A, FG_SS_INVALID, false, 1};
    unsigned i;

    for (i = 0; i < FG_ARRAY_LEN(pads); i++) {
        rig_t base;
        setup(&base, pads[i], 0, false);
        (void)rig_cut_campaign(&base, act_boot_only, check_recovery, (void *)&s);
        rig_free(&base);
    }
}

static void test_rollback_of_a_corrupt_image_survives_a_power_cut_anywhere(void)
{
    static const unsigned pads[] = {0, 62, 63};
    const scn_t s = {FG_SLOT_A, FG_SS_INVALID, false, 1};
    unsigned i;

    for (i = 0; i < FG_ARRAY_LEN(pads); i++) {
        rig_t base;
        setup(&base, pads[i], 3, true);
        (void)rig_cut_campaign(&base, act_boot_only, check_recovery, (void *)&s);
        rig_free(&base);
    }
}

static void test_first_boot_selection_survives_a_power_cut_anywhere(void)
{
    rig_t base;
    fg_bcb_t b;
    const scn_t s = {FG_SLOT_B, -1, false, 1};
    const uint32_t la = rig_image(g_a, 600, 0, A_VERSION, 1, 0);

    rig_init(&base);
    FG_ASSERT_EQ(sim_install_image(&base.p, FG_SLOT_B, g_a, la), FG_OK);
    rig_reload(&base);
    b = base.meta.cur;
    b.state[1] = FG_SS_CONFIRMED; /* confirmed, but no active slot was ever recorded */
    b.slot_svn[1] = 1;
    FG_ASSERT_EQ(fg_meta_commit(&base.meta, &b), FG_OK);
    (void)rig_cut_campaign(&base, act_boot_only, check_recovery, (void *)&s);
    rig_free(&base);
}

/* A second power loss during the recovery boot itself (double fault), sampled across the first cut. */
typedef struct {
    scn_t scn;
    unsigned stride;
    unsigned seen;
    uint64_t inner_points;
} dbl_case_t;

static void act_recovery_boot(rig_t *r, void *arg)
{
    (void)arg;
    act_boot_and_confirm(r, NULL);
}

static void check_double(rig_t *post, bool fired, int64_t op, uint32_t variant, void *arg)
{
    dbl_case_t *d2 = (dbl_case_t *)arg;

    (void)op;
    (void)variant;
    if (!fired) {
        return;
    }
    if ((d2->seen++ % d2->stride) != 0u) {
        return;
    }
    /* `post` is the survivor of the first cut.  Cut its recovery boot at every point as well. */
    d2->inner_points += rig_cut_campaign(post, act_recovery_boot, check_recovery, &d2->scn);
}

static void test_a_second_power_cut_during_recovery_is_survived_too(void)
{
    rig_t base;
    dbl_case_t d2;

    d2.scn.expect_slot = FG_SLOT_B;
    d2.scn.expect_b_state = -1;
    d2.scn.confirm_after = true;
    d2.scn.final_svn = 2;
    d2.stride = 3;
    d2.seen = 0;
    d2.inner_points = 0;
    setup(&base, 62, 3, false);
    (void)rig_cut_campaign(&base, act_boot_and_confirm, check_double, &d2);
    FG_ASSERT(d2.inner_points > 100);
    rig_free(&base);
}

static const fg_test_case_t cases[] = {
    FG_TEST(test_update_boot_and_confirm_survive_a_power_cut_anywhere, "REQ-PWR-001 REQ-SEC-004"),
    FG_TEST(test_rollback_of_an_exhausted_image_survives_a_power_cut_anywhere, "REQ-PWR-001"),
    FG_TEST(test_rollback_of_a_corrupt_image_survives_a_power_cut_anywhere, "REQ-PWR-001"),
    FG_TEST(test_first_boot_selection_survives_a_power_cut_anywhere, "REQ-PWR-001"),
    FG_TEST(test_a_second_power_cut_during_recovery_is_survived_too, "REQ-PWR-004"),
};

FG_TEST_MAIN("boot_cuts", cases)

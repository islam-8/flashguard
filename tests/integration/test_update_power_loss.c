/*
 * The flagship safety test.
 *
 * A complete over-the-air software update - SecurityAccess, erase, download, verification,
 * commit, activation, trial boot and confirmation, all driven over virtual CAN through the real
 * bootloader - is repeated with the supply cut at EVERY persistent operation it performs (flash
 * erase, flash program, fuse burn) and at EVERY tear variant of that operation (a clean prefix,
 * a half-programmed word, a partly erased sector ...).  After each cut the ECU is powered up
 * again and must
 *
 *   - never have started a single instruction of unverified software (safety oracle),
 *   - never have programmed a flash word twice, never have burnt a fuse out of order,
 *   - be running an application: the old one, or - once the commit record is durable - the new one,
 *   - have fuses that match the confirmed software (never ahead of the log),
 *   - accept a complete new update afterwards and end up running it.
 *
 * Environment knobs (defaults reproduce the figures in the README):
 *   FG_CAMPAIGN_PAYLOAD  application payload bytes of the image under test       (default 2000)
 *   FG_CAMPAIGN_REFLASH  re-flash after recovery for every Nth cut point         (default 1)
 *   FG_CAMPAIGN_DOUBLE   take every Nth cut point as the first of a double fault (default 12)
 *   FG_CAMPAIGN_CSV      write one CSV line per cut point to this file
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#include "bl_helpers.h"

#define CAMP_SEED 7001u
#define CAMP_MAX_OPS 2048u

typedef enum { OUT_OLD = 1, OUT_NEW = 2 } outcome_t;

typedef struct {
    it_t t;
    uint8_t img2[0x4000 + FG_IMG_HDR_SIZE];
    uint32_t len2;
    uint8_t img3[0x4000 + FG_IMG_HDR_SIZE];
    uint32_t len3;
    sim_op_rec_t ops[CAMP_MAX_OPS];
    size_t n_ops;
} camp_t;

static camp_t camp; /* large: keep it off the stack */

static uint32_t env_u32(const char *name, uint32_t def)
{
    const char *v = getenv(name);

    return (v != NULL && *v != '\0') ? (uint32_t)strtoul(v, NULL, 10) : def;
}

static void run_update(void *a)
{
    camp_t *c = (camp_t *)a;
    sim_flash_opts_t o;
    sim_flash_report_t rep;

    sim_flash_default_opts(&o);
    (void)sim_flash_image(&c->t.w, c->img2, c->len2, &o, &rep);
    it_settle(&c->t, 400); /* the new software confirms itself 100 ms after it starts */
}

static void power_up_and_settle(void *a)
{
    it_t *t = (it_t *)a;

    sim_world_power_on(&t->w);
    it_settle(t, 1500);
}

static void prepare(void)
{
    const uint32_t payload = env_u32("FG_CAMPAIGN_PAYLOAD", 2000u);

    camp.len2 = it_image(camp.img2, payload, 1, IT_V2, 2, SIM_APP_GOOD, 100);
    camp.len3 = it_image(camp.img3, payload, 2, IT_V3, 3, SIM_APP_GOOD, 100);
    FG_ASSERT(camp.len2 > FG_IMG_HDR_SIZE && camp.len3 > FG_IMG_HDR_SIZE);
}

/* Run the whole update once without a fault and record every persistent operation it performs. */
static void record_operations(void)
{
    sim_power_t *pw;
    uint32_t svn;

    it_init(&camp.t, CAMP_SEED);
    pw = &camp.t.w.ecu.plat.power;
    sim_power_rearm(pw, true);
    run_update(&camp);
    camp.n_ops = pw->log_len;
    FG_ASSERT(camp.n_ops > 0u && camp.n_ops <= CAMP_MAX_OPS);
    memcpy(camp.ops, pw->log, camp.n_ops * sizeof(camp.ops[0]));
    FG_ASSERT_EQ(it_rdbi4(&camp.t, 0xF189), IT_V2); /* the fault-free run really ends on the new software */
    svn = sim_otp_svn_get(&camp.t.w.ecu.plat.otp);
    FG_ASSERT_EQ(svn, 2);
    FG_ASSERT_EQ(it_violations(&camp.t), 0);
    it_free(&camp.t);
}

/* What an ECU may look like after any interruption, once it has been given time to recover. */
static outcome_t check_recovered(it_t *t)
{
    uint8_t st[2];
    const uint32_t otp = sim_otp_svn_get(&t->w.ecu.plat.otp);
    uint32_t version;

    FG_ASSERT_EQ(it_violations(t), 0);
    FG_ASSERT_EQ(t->w.ecu.mode, SIM_ECU_APP); /* never bricked, never stuck in the bootloader */
    version = it_rdbi4(t, 0xF189);
    FG_ASSERT(version == IT_V1 || version == IT_V2);
    FG_ASSERT_EQ(sim_uds_rdbi(&t->w, 0xF1A1, st, sizeof(st)), 2);
    if (version == IT_V1) {
        FG_ASSERT_EQ(it_rdbi1(t, 0xF1A0), FG_SLOT_A);
        FG_ASSERT_EQ(st[0], FG_SS_CONFIRMED);
        FG_ASSERT(st[1] == FG_SS_EMPTY || st[1] == FG_SS_WRITING || st[1] == FG_SS_INVALID);
        FG_ASSERT_EQ(otp, 1); /* the fuses never run ahead of the confirmed software */
        return OUT_OLD;
    }
    FG_ASSERT_EQ(it_rdbi1(t, 0xF1A0), FG_SLOT_B);
    FG_ASSERT_EQ(st[1], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(otp, 2); /* ... and catch up with it, whatever was interrupted */
    return OUT_NEW;
}

#define IT_V4 0x01030000u

static uint32_t svn_of(uint32_t version)
{
    return (version == IT_V1) ? 1u : (version == IT_V2) ? 2u : (version == IT_V3) ? 3u : 4u;
}

/* The invariants that hold whatever happened: an application runs from the active slot, that slot
 * is a confirmed one, and the fuses equal the security version of what is running. */
static uint32_t check_consistent(it_t *t, uint32_t allowed_versions)
{
    uint8_t st[2];
    uint32_t version;
    uint32_t active;

    FG_ASSERT_EQ(it_violations(t), 0);
    FG_ASSERT_EQ(t->w.ecu.mode, SIM_ECU_APP);
    version = it_rdbi4(t, 0xF189);
    FG_ASSERT(version == IT_V1 || version == IT_V2 || version == IT_V3 || version == IT_V4);
    FG_ASSERT((allowed_versions & (1u << svn_of(version))) != 0u);
    active = (uint32_t)it_rdbi1(t, 0xF1A0);
    FG_ASSERT(active == FG_SLOT_A || active == FG_SLOT_B);
    FG_ASSERT_EQ(sim_uds_rdbi(&t->w, 0xF1A1, st, sizeof(st)), 2);
    FG_ASSERT_EQ(st[active], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(sim_otp_svn_get(&t->w.ecu.plat.otp), svn_of(version));
    return version;
}

static void run_retry(void *a)
{
    camp_t *c = (camp_t *)a;
    sim_flash_opts_t o;
    sim_flash_report_t rep;

    sim_flash_default_opts(&o);
    (void)sim_flash_image(&c->t.w, c->img3, c->len3, &o, &rep);
    it_settle(&c->t, 400);
}

/* After recovery the ECU must take a complete update (a newer one, from the other direction). */
static void reflash_after_recovery(it_t *t, outcome_t was)
{
    sim_flash_opts_t o;
    sim_flash_report_t rep;

    sim_flash_default_opts(&o);
    FG_ASSERT_EQ(sim_flash_image(&t->w, camp.img3, camp.len3, &o, &rep), 0);
    FG_ASSERT_EQ(rep.running_version, IT_V3);
    FG_ASSERT_EQ(rep.running_slot, (was == OUT_OLD) ? FG_SLOT_B : FG_SLOT_A);
    it_settle(t, 400);
    FG_ASSERT_EQ(sim_otp_svn_get(&t->w.ecu.plat.otp), 3);
    FG_ASSERT_EQ(it_rdbi4(t, 0xF189), IT_V3);
    FG_ASSERT_EQ(it_violations(t), 0);
}

static void test_an_update_survives_a_power_cut_at_every_operation_and_tear_variant(void)
{
    const uint32_t reflash_every = env_u32("FG_CAMPAIGN_REFLASH", 1u);
    const char *csv_path = getenv("FG_CAMPAIGN_CSV");
    FILE *csv = (csv_path != NULL && *csv_path != '\0') ? fopen(csv_path, "w") : NULL;
    uint64_t points = 0, kept_old = 0, completed = 0, reflashed = 0;
    uint64_t by_kind[4] = {0, 0, 0, 0};
    uint64_t ops_by_kind[4] = {0, 0, 0, 0};
    size_t i;

    prepare();
    record_operations();
    for (i = 0; i < camp.n_ops; i++) {
        ops_by_kind[camp.ops[i].kind]++;
    }
    if (csv != NULL) {
        (void)fprintf(csv, "op,kind,addr,len,variant,outcome,reflash\n");
    }

    for (i = 0; i < camp.n_ops; i++) {
        const uint32_t nv = sim_flash_variants(camp.ops[i].kind, camp.ops[i].len);
        uint32_t v;

        for (v = 0; v < nv; v++) {
            const bool reflash = (points % reflash_every) == 0u;
            outcome_t out;

            it_init(&camp.t, CAMP_SEED);
            sim_power_rearm(&camp.t.w.ecu.plat.power, false);
            sim_power_set_cut(&camp.t.w.ecu.plat.power, (int64_t)i, v);
            FG_ASSERT_EQ(sim_platform_guarded(&camp.t.w.ecu.plat, run_update, &camp), 1);
            sim_world_after_cut(&camp.t.w);
            sim_world_power_on(&camp.t.w);
            it_settle(&camp.t, 1500);
            out = check_recovered(&camp.t);
            if (reflash) {
                reflash_after_recovery(&camp.t, out);
                reflashed++;
            }
            if (csv != NULL) {
                (void)fprintf(csv, "%zu,%d,0x%08" PRIX32 ",%" PRIu32 ",%" PRIu32 ",%s,%d\n", i,
                              (int)camp.ops[i].kind, camp.ops[i].addr, camp.ops[i].len, v,
                              (out == OUT_OLD) ? "old" : "new", reflash ? 1 : 0);
            }
            by_kind[camp.ops[i].kind]++;
            if (out == OUT_OLD) {
                kept_old++;
            } else {
                completed++;
            }
            points++;
            it_free(&camp.t);
        }
    }
    if (csv != NULL) {
        (void)fclose(csv);
    }

    FG_ASSERT(kept_old > 0u && completed > 0u); /* the sweep really straddles the commit point */
    FG_ASSERT_EQ(kept_old + completed, points);
    FG_ASSERT(points >= 150u);
    (void)printf("# power-loss campaign: %zu persistent operations per update "
                 "(%" PRIu64 " erase, %" PRIu64 " program, %" PRIu64 " fuse burn)\n",
                 camp.n_ops, ops_by_kind[SIM_OP_ERASE], ops_by_kind[SIM_OP_PROGRAM], ops_by_kind[SIM_OP_OTP_BURN]);
    (void)printf("# power-loss campaign: %" PRIu64 " cut points (every operation x every tear variant)\n", points);
    (void)printf("# power-loss campaign: %" PRIu64 " recovered to the old software, %" PRIu64
                 " completed the new one, 0 bricked, 0 unverified starts\n",
                 kept_old, completed);
    (void)printf("# power-loss campaign: %" PRIu64 " of %" PRIu64 " recovered ECUs accepted a full re-flash\n",
                 reflashed, points);
}

/* Bring the world to the state "the first cut has happened and the ECU is powered off". */
static void first_fault(size_t op, uint32_t variant)
{
    it_init(&camp.t, CAMP_SEED);
    sim_power_rearm(&camp.t.w.ecu.plat.power, false);
    sim_power_set_cut(&camp.t.w.ecu.plat.power, (int64_t)op, variant);
    FG_ASSERT_EQ(sim_platform_guarded(&camp.t.w.ecu.plat, run_update, &camp), 1);
    sim_world_after_cut(&camp.t.w);
}

/* The supply fails a second time, while the ECU is recovering from the first failure. */
static void test_a_second_power_cut_during_recovery_is_survived_as_well(void)
{
    static sim_op_rec_t rec[64];
    const uint32_t every = env_u32("FG_CAMPAIGN_DOUBLE", 12u);
    uint64_t first_points = 0, scenarios = 0, taken = 0;
    uint64_t old_outcomes = 0, new_outcomes = 0;
    size_t i;

    prepare();
    record_operations();
    for (i = 0; i < camp.n_ops; i++) {
        const uint32_t nv = sim_flash_variants(camp.ops[i].kind, camp.ops[i].len);
        uint32_t v;

        for (v = 0; v < nv; v++, taken++) {
            size_t rn, j;

            if ((taken % every) != 0u) {
                continue;
            }
            /* which persistent operations does the recovery from this first cut perform? */
            first_fault(i, v);
            sim_power_rearm(&camp.t.w.ecu.plat.power, true);
            power_up_and_settle(&camp.t);
            rn = camp.t.w.ecu.plat.power.log_len;
            FG_ASSERT(rn <= FG_ARRAY_LEN(rec));
            if (rn > 0u) { /* a recovery that writes nothing leaves no log at all */
                memcpy(rec, camp.t.w.ecu.plat.power.log, rn * sizeof(rec[0]));
            }
            FG_ASSERT_EQ(it_violations(&camp.t), 0);
            it_free(&camp.t);
            first_points++;

            for (j = 0; j < rn; j++) {
                const uint32_t nw = sim_flash_variants(rec[j].kind, rec[j].len);
                uint32_t w;

                for (w = 0; w < nw; w++) {
                    outcome_t out;

                    first_fault(i, v);
                    sim_power_rearm(&camp.t.w.ecu.plat.power, false);
                    sim_power_set_cut(&camp.t.w.ecu.plat.power, (int64_t)j, w);
                    FG_ASSERT_EQ(sim_platform_guarded(&camp.t.w.ecu.plat, power_up_and_settle, &camp.t), 1);
                    sim_world_after_cut(&camp.t.w);
                    power_up_and_settle(&camp.t);
                    out = check_recovered(&camp.t);
                    reflash_after_recovery(&camp.t, out);
                    if (out == OUT_OLD) {
                        old_outcomes++;
                    } else {
                        new_outcomes++;
                    }
                    scenarios++;
                    it_free(&camp.t);
                }
            }
        }
    }
    FG_ASSERT(first_points >= 8u && scenarios >= 50u);
    (void)printf("# double-fault campaign: %" PRIu64 " first cuts, %" PRIu64
                 " second cuts during recovery (%" PRIu64 " old, %" PRIu64 " new), all recovered and re-flashed\n",
                 first_points, scenarios, old_outcomes, new_outcomes);
}

/* The update was interrupted, the tester tries again - and the power fails again during the retry. */
static void test_an_interrupted_update_can_be_retried_and_the_retry_can_be_interrupted(void)
{
    static sim_op_rec_t rec[128];
    static uint8_t img4[0x4000 + FG_IMG_HDR_SIZE];
    const uint32_t stride = env_u32("FG_CAMPAIGN_RETRY_STRIDE", 2u);
    uint64_t first_points = 0, scenarios = 0, at_v1 = 0, at_v2 = 0, at_v3 = 0;
    uint32_t len4;
    size_t k;

    prepare();
    len4 = it_image(img4, env_u32("FG_CAMPAIGN_PAYLOAD", 2000u), 0, IT_V4, 4, SIM_APP_GOOD, 100);
    record_operations();
    for (k = 0; k <= 10u; k++) {
        const size_t i = (k == 10u) ? camp.n_ops - 1u : (camp.n_ops * k) / 10u;
        const uint32_t v0 = sim_flash_variants(camp.ops[i].kind, camp.ops[i].len) / 2u;
        size_t rn, j;

        /* a mid-update failure, recovery, and then a complete retry to learn what the retry does */
        first_fault(i, v0);
        power_up_and_settle(&camp.t);
        sim_power_rearm(&camp.t.w.ecu.plat.power, true);
        run_retry(&camp);
        rn = camp.t.w.ecu.plat.power.log_len;
        FG_ASSERT(rn > 0u && rn <= FG_ARRAY_LEN(rec));
        memcpy(rec, camp.t.w.ecu.plat.power.log, rn * sizeof(rec[0]));
        FG_ASSERT_EQ(check_consistent(&camp.t, 1u << 3), IT_V3);
        it_free(&camp.t);
        first_points++;

        for (j = 0; j < rn; j += stride) {
            const uint32_t nv = sim_flash_variants(rec[j].kind, rec[j].len);
            const uint32_t picks[3] = {0u, nv / 2u, nv - 1u};
            unsigned p;

            for (p = 0; p < 3u; p++) {
                uint32_t ran;
                sim_flash_opts_t o;
                sim_flash_report_t rep;

                if (p > 0u && picks[p] == picks[p - 1u]) {
                    continue;
                }
                first_fault(i, v0);
                power_up_and_settle(&camp.t);
                sim_power_rearm(&camp.t.w.ecu.plat.power, false);
                sim_power_set_cut(&camp.t.w.ecu.plat.power, (int64_t)j, picks[p]);
                FG_ASSERT_EQ(sim_platform_guarded(&camp.t.w.ecu.plat, run_retry, &camp), 1);
                sim_world_after_cut(&camp.t.w);
                power_up_and_settle(&camp.t);
                ran = check_consistent(&camp.t, (1u << 1) | (1u << 2) | (1u << 3));
                if (ran == IT_V1) {
                    at_v1++;
                } else if (ran == IT_V2) {
                    at_v2++;
                } else {
                    at_v3++;
                }
                /* and the ECU is still fully serviceable: one more update goes through */
                sim_flash_default_opts(&o);
                FG_ASSERT_EQ(sim_flash_image(&camp.t.w, img4, len4, &o, &rep), 0);
                it_settle(&camp.t, 400);
                FG_ASSERT_EQ(check_consistent(&camp.t, 1u << 4), IT_V4);
                scenarios++;
                it_free(&camp.t);
            }
        }
    }
    FG_ASSERT(first_points == 11u && scenarios >= 100u);
    (void)printf("# retry campaign: %" PRIu64 " interrupted updates, each retried with the power cut again at %" PRIu64
                 " points in total (ended on v1: %" PRIu64 ", v2: %" PRIu64 ", v3: %" PRIu64 "), all re-flashed\n",
                 first_points, scenarios, at_v1, at_v2, at_v3);
}

static const fg_test_case_t cases[] = {
    FG_TEST(test_an_update_survives_a_power_cut_at_every_operation_and_tear_variant,
            "REQ-PWR-003 REQ-UPD-005 REQ-SEC-004"),
    FG_TEST(test_a_second_power_cut_during_recovery_is_survived_as_well, "REQ-PWR-004 REQ-PWR-003"),
    FG_TEST(test_an_interrupted_update_can_be_retried_and_the_retry_can_be_interrupted, "REQ-PWR-004 REQ-PWR-003"),
};

FG_TEST_MAIN("update_power_loss", cases)

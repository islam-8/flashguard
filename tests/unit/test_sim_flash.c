/* Unit tests: NOR flash model, OTP fuse bank and power-loss tearing. */
#include <setjmp.h>

#include "../fg_test.h"
#include "fg/fg_types.h"
#include "sim_flash.h"
#include "sim_otp.h"

#define BASE 0x08000000u
#define SECTOR 4096u
#define PAGE 256u

typedef struct {
    sim_flash_t f;
    sim_power_t pw;
    uint64_t clock;
} rig_t;

static void rig_init(rig_t *r)
{
    FG_ASSERT_EQ(sim_flash_init(&r->f, BASE, 8u * SECTOR, SECTOR, PAGE), FG_OK);
    sim_power_init(&r->pw, 0x1234u);
    r->f.power = &r->pw;
    r->clock = 0;
    r->f.clock = &r->clock;
}

static void rig_free(rig_t *r)
{
    sim_flash_free(&r->f);
    sim_power_free(&r->pw);
}

/* Run fn under an armed power domain; returns 1 if the power was cut. */
typedef void (*op_fn)(rig_t *);
static int run_cut(rig_t *r, op_fn fn)
{
    r->pw.jb_armed = true;
    if (setjmp(r->pw.jb) == 0) {
        fn(r);
        r->pw.jb_armed = false;
        return 0;
    }
    r->pw.jb_armed = false;
    return 1;
}

static uint8_t pattern(uint32_t i)
{
    return (uint8_t)(0x5Au ^ (i * 29u) ^ 0x0Fu);
}

static void prog64(rig_t *r)
{
    uint8_t buf[64];
    uint32_t i;
    for (i = 0; i < 64u; i++) {
        buf[i] = pattern(i);
    }
    (void)sim_flash_write(&r->f, BASE + SECTOR, buf, sizeof(buf));
}

static void erase_s1(rig_t *r)
{
    (void)sim_flash_erase(&r->f, BASE + SECTOR);
}

static void test_basic_erase_program_read(void)
{
    rig_t r;
    uint8_t in[32], out[32];
    uint32_t i;

    rig_init(&r);
    for (i = 0; i < sizeof(in); i++) {
        in[i] = (uint8_t)(i + 1u);
    }
    FG_ASSERT_EQ(sim_flash_read(&r.f, BASE, out, 8), FG_OK);
    for (i = 0; i < 8u; i++) {
        FG_ASSERT_EQ(out[i], 0xFF); /* erased state */
    }
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE + 64u, in, sizeof(in)), FG_OK);
    FG_ASSERT_EQ(sim_flash_read(&r.f, BASE + 64u, out, sizeof(out)), FG_OK);
    FG_ASSERT_MEM_EQ(in, out, sizeof(in));
    FG_ASSERT_EQ(sim_flash_erase(&r.f, BASE), FG_OK);
    FG_ASSERT_EQ(sim_flash_read(&r.f, BASE + 64u, out, sizeof(out)), FG_OK);
    for (i = 0; i < sizeof(out); i++) {
        FG_ASSERT_EQ(out[i], 0xFF);
    }
    FG_ASSERT_EQ(r.f.violations, 0);
    FG_ASSERT_EQ(r.f.erase_cnt[0], 1);
    rig_free(&r);
}

static void test_timing_model_advances_clock(void)
{
    rig_t r;
    uint8_t buf[256];
    uint64_t t0;

    rig_init(&r);
    memset(buf, 0x11, sizeof(buf));
    t0 = r.clock;
    FG_ASSERT_EQ(sim_flash_erase(&r.f, BASE), FG_OK);
    FG_ASSERT_EQ(r.clock - t0, 45000);
    t0 = r.clock;
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE, buf, sizeof(buf)), FG_OK);
    FG_ASSERT_EQ(r.clock - t0, 50 + (256u * 2000u) / 1000u);
    rig_free(&r);
}

static void test_programming_rules_are_enforced(void)
{
    rig_t r;
    uint8_t buf[512];

    rig_init(&r);
    memset(buf, 0, sizeof(buf));
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE + 4u, buf, 8), FG_ERR_ALIGN);            /* unaligned address */
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE, buf, 12), FG_ERR_ALIGN);                /* unaligned length  */
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE + PAGE - 8u, buf, 16), FG_ERR_ALIGN);    /* crosses a page    */
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE, buf, PAGE + 8u), FG_ERR_ALIGN);         /* larger than page  */
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE + 8u * SECTOR, buf, 8), FG_ERR_RANGE);   /* past the end      */
    FG_ASSERT_EQ(sim_flash_read(&r.f, BASE + 8u * SECTOR - 4u, buf, 8), FG_ERR_RANGE);
    FG_ASSERT_EQ(sim_flash_erase(&r.f, BASE + 16u), FG_ERR_ALIGN);                   /* not sector aligned */
    FG_ASSERT_EQ(r.f.violations, 7);
    /* a word that is already programmed must not be programmed again (ECC flash) */
    buf[0] = 0x00;
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE, buf, 8), FG_OK);
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE, buf, 8), FG_ERR_FLASH);
    FG_ASSERT_EQ(r.f.violations, 8);
    rig_free(&r);
}

static void test_protected_region_cannot_be_modified(void)
{
    rig_t r;
    uint8_t buf[8] = {0};

    rig_init(&r);
    sim_flash_protect(&r.f, BASE, BASE + SECTOR);
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE + 8u, buf, 8), FG_ERR_RANGE);
    FG_ASSERT_EQ(sim_flash_erase(&r.f, BASE), FG_ERR_RANGE);
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE + SECTOR, buf, 8), FG_OK);
    FG_ASSERT_EQ(r.f.violations, 2);
    rig_free(&r);
}

static void test_program_variant_counts(void)
{
    FG_ASSERT_EQ(sim_flash_variants(SIM_OP_PROGRAM, 8), 3);    /* 1 word : 0,1 clean + 1 torn */
    FG_ASSERT_EQ(sim_flash_variants(SIM_OP_PROGRAM, 64), 17);  /* 8 words: 9 clean + 8 torn   */
    FG_ASSERT_EQ(sim_flash_variants(SIM_OP_PROGRAM, 72), 8);   /* large ops use 8 representative cuts */
    FG_ASSERT_EQ(sim_flash_variants(SIM_OP_PROGRAM, 256), 8);
    FG_ASSERT_EQ(sim_flash_variants(SIM_OP_ERASE, 4096), 7);
    FG_ASSERT_EQ(sim_flash_variants(SIM_OP_OTP_BURN, 1), 2);
}

static void test_torn_program_every_variant_has_exact_semantics(void)
{
    uint32_t v;
    const uint32_t nvar = sim_flash_variants(SIM_OP_PROGRAM, 64);

    for (v = 0; v < nvar; v++) {
        rig_t r;
        uint8_t got[64];
        uint32_t clean, w, b;
        int torn;

        rig_init(&r);
        sim_power_rearm(&r.pw, false);
        sim_power_set_cut(&r.pw, 0, v);
        FG_ASSERT_EQ(run_cut(&r, prog64), 1);
        FG_ASSERT(r.pw.cut_fired);
        FG_ASSERT_EQ(sim_flash_read(&r.f, BASE + SECTOR, got, 64), FG_OK);
        if (v <= 8u) { clean = v; torn = -1; } else { clean = v - 9u; torn = (int)clean; }
        for (w = 0; w < 8u; w++) {
            for (b = 0; b < 8u; b++) {
                const uint32_t i = w * 8u + b;
                const uint8_t want = pattern(i);
                if (w < clean) {
                    FG_ASSERT_EQ(got[i], want);                       /* fully programmed words */
                } else if ((int)w == torn) {
                    FG_ASSERT_EQ(got[i] & want, want);                /* only 1->0 transitions of the data */
                    FG_ASSERT_EQ((uint8_t)(got[i] | want), got[i]);   /* never a 0 where the data has a 1 */
                } else {
                    FG_ASSERT_EQ(got[i], 0xFF);                       /* untouched */
                }
            }
        }
        rig_free(&r);
    }
}

static void test_torn_erase_variants(void)
{
    uint32_t v;
    uint8_t before[SECTOR], got[SECTOR];
    uint32_t i;

    for (v = 0; v < 7u; v++) {
        rig_t r;
        uint32_t erased_prefix = 0;
        bool garbage_tail = false;

        rig_init(&r);
        for (i = 0; i < SECTOR; i++) {
            before[i] = (uint8_t)(0x40u + i);
        }
        memcpy(&r.f.mem[SECTOR], before, SECTOR);
        sim_power_rearm(&r.pw, false);
        sim_power_set_cut(&r.pw, 0, v);
        FG_ASSERT_EQ(run_cut(&r, erase_s1), 1);
        FG_ASSERT_EQ(sim_flash_read(&r.f, BASE + SECTOR, got, SECTOR), FG_OK);
        switch (v) {
        case 0: erased_prefix = 0; break;
        case 1: erased_prefix = SECTOR / 4u; break;
        case 2: erased_prefix = SECTOR / 2u; break;
        case 3: erased_prefix = 3u * SECTOR / 4u; break;
        case 4: erased_prefix = SECTOR; break;
        case 5: erased_prefix = 0; garbage_tail = true; break;
        default: erased_prefix = SECTOR / 2u; garbage_tail = true; break;
        }
        for (i = 0; i < erased_prefix; i++) {
            FG_ASSERT_EQ(got[i], 0xFF);
        }
        if (garbage_tail) {
            uint32_t differ_from_old = 0, differ_from_ff = 0;
            for (i = erased_prefix; i < SECTOR; i++) {
                differ_from_old += (got[i] != before[i]);
                differ_from_ff += (got[i] != 0xFF);
            }
            FG_ASSERT(differ_from_old > (SECTOR - erased_prefix) * 9u / 10u);
            FG_ASSERT(differ_from_ff > (SECTOR - erased_prefix) * 9u / 10u);
        } else {
            FG_ASSERT_MEM_EQ(&got[erased_prefix], &before[erased_prefix], SECTOR - erased_prefix);
        }
        FG_ASSERT_EQ(r.f.erase_cnt[1], 1); /* an interrupted erase still wears the sector */
        rig_free(&r);
    }
}

static void test_tearing_is_deterministic(void)
{
    uint8_t a[SECTOR], b[SECTOR];
    rig_t r1, r2;

    rig_init(&r1);
    rig_init(&r2);
    sim_power_rearm(&r1.pw, false);
    sim_power_rearm(&r2.pw, false);
    sim_power_set_cut(&r1.pw, 0, 5);
    sim_power_set_cut(&r2.pw, 0, 5);
    FG_ASSERT_EQ(run_cut(&r1, erase_s1), 1);
    FG_ASSERT_EQ(run_cut(&r2, erase_s1), 1);
    FG_ASSERT_EQ(sim_flash_read(&r1.f, BASE + SECTOR, a, SECTOR), FG_OK);
    FG_ASSERT_EQ(sim_flash_read(&r2.f, BASE + SECTOR, b, SECTOR), FG_OK);
    FG_ASSERT_MEM_EQ(a, b, SECTOR);
    rig_free(&r1);
    rig_free(&r2);
}

static void test_operation_log_and_clone(void)
{
    rig_t r;
    sim_flash_t copy;
    uint8_t buf[16] = {0};

    rig_init(&r);
    sim_power_rearm(&r.pw, true);
    FG_ASSERT_EQ(sim_flash_erase(&r.f, BASE + SECTOR), FG_OK);
    FG_ASSERT_EQ(sim_flash_write(&r.f, BASE + SECTOR, buf, 16), FG_OK);
    FG_ASSERT_EQ(r.pw.log_len, 2);
    FG_ASSERT_EQ(r.pw.log[0].kind, SIM_OP_ERASE);
    FG_ASSERT_EQ(r.pw.log[1].kind, SIM_OP_PROGRAM);
    FG_ASSERT_EQ(r.pw.log[1].len, 16);
    FG_ASSERT_EQ(sim_flash_clone(&copy, &r.f), FG_OK);
    FG_ASSERT_MEM_EQ(copy.mem, r.f.mem, r.f.size);
    FG_ASSERT_EQ(copy.erase_cnt[1], 1);
    sim_flash_free(&copy);
    rig_free(&r);
}

/* ------------------------------------------------------------------ OTP */

typedef struct {
    sim_otp_t o;
    sim_power_t pw;
} otp_rig_t;

static void otp_burn_to_3(otp_rig_t *r)
{
    (void)sim_otp_svn_burn_to(&r->o, 3);
}

static void test_otp_counter_is_monotonic(void)
{
    sim_otp_t o;

    sim_otp_init(&o);
    FG_ASSERT_EQ(sim_otp_svn_get(&o), 0);
    FG_ASSERT_EQ(sim_otp_svn_burn_to(&o, 5), FG_OK);
    FG_ASSERT_EQ(sim_otp_svn_get(&o), 5);
    FG_ASSERT_EQ(sim_otp_svn_burn_to(&o, 2), FG_OK); /* lowering is a no-op, never a decrease */
    FG_ASSERT_EQ(sim_otp_svn_get(&o), 5);
    FG_ASSERT_EQ(sim_otp_svn_burn_to(&o, 255), FG_OK);
    FG_ASSERT_EQ(sim_otp_svn_get(&o), 255);
    FG_ASSERT_EQ(sim_otp_svn_burn_to(&o, 256), FG_ERR_RANGE);
    FG_ASSERT_EQ(sim_otp_svn_get(&o), 255);
}

static void test_otp_burn_is_atomic_per_fuse_under_power_loss(void)
{
    uint32_t variant;

    for (variant = 0; variant < 2u; variant++) {
        otp_rig_t r;
        sim_otp_init(&r.o);
        sim_power_init(&r.pw, 1);
        r.o.power = &r.pw;
        (void)sim_otp_svn_burn_to(&r.o, 1);
        sim_power_rearm(&r.pw, false);
        sim_power_set_cut(&r.pw, 1, variant); /* second fuse of the burn 1 -> 3 */
        r.pw.jb_armed = true;
        if (setjmp(r.pw.jb) == 0) {
            otp_burn_to_3(&r);
            FG_FAIL_("%s", "power cut did not fire");
        }
        r.pw.jb_armed = false;
        FG_ASSERT_EQ(sim_otp_svn_get(&r.o), 2 + variant);
        sim_power_free(&r.pw);
    }
}

static void test_otp_key_revocation(void)
{
    sim_otp_t o;

    sim_otp_init(&o);
    FG_ASSERT_EQ(sim_otp_revoked_get(&o), 0);
    FG_ASSERT_EQ(sim_otp_revoke_key(&o, 3), FG_OK);
    FG_ASSERT_EQ(sim_otp_revoked_get(&o), 0x08);
    FG_ASSERT_EQ(sim_otp_revoke_key(&o, 3), FG_OK); /* idempotent */
    FG_ASSERT_EQ(sim_otp_revoked_get(&o), 0x08);
    FG_ASSERT_EQ(sim_otp_revoke_key(&o, 8), FG_ERR_RANGE);
}

static const fg_test_case_t tests[] = {
    FG_TEST(test_basic_erase_program_read, "REQ-SIM-001"),
    FG_TEST(test_timing_model_advances_clock, "REQ-SIM-001"),
    FG_TEST(test_programming_rules_are_enforced, "REQ-SIM-002"),
    FG_TEST(test_protected_region_cannot_be_modified, "REQ-SIM-002 REQ-UPD-009"),
    FG_TEST(test_program_variant_counts, "REQ-SIM-003"),
    FG_TEST(test_torn_program_every_variant_has_exact_semantics, "REQ-SIM-003"),
    FG_TEST(test_torn_erase_variants, "REQ-SIM-003"),
    FG_TEST(test_tearing_is_deterministic, "REQ-SIM-004"),
    FG_TEST(test_operation_log_and_clone, "REQ-SIM-004"),
    FG_TEST(test_otp_counter_is_monotonic, "REQ-SEC-006"),
    FG_TEST(test_otp_burn_is_atomic_per_fuse_under_power_loss, "REQ-SEC-006 REQ-SIM-003"),
    FG_TEST(test_otp_key_revocation, "REQ-SEC-005"),
};

FG_TEST_MAIN("sim_flash_otp", tests)

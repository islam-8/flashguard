/* Shared rig for bootloader-level unit tests: simulated platform with a compact flash geometry. */
#ifndef FG_TEST_RIG_H
#define FG_TEST_RIG_H

#include "../fg_test.h"
#include "fg/fg_boot.h"
#include "fg_imgbuild.h"
#include "sim_platform.h"
#include "sim_provision.h"

#define RIG_FLASH_BASE 0x08000000u
#define RIG_FLASH_SIZE 0x18000u

static const fg_layout_t RIG_LAYOUT = {
    .sector_size = 4096,
    .prog_align = 8,
    .page_size = 256,
    .slot_base = {0x08010000u, 0x08014000u},
    .slot_size = 0x4000u,
    .bcb_base = {0x08008000u, 0x08009000u},
    .window_base = FG_UPDATE_WINDOW_BASE,
};

typedef struct {
    sim_platform_t p;
    fg_meta_t meta;
    fg_boot_env_t env;
} rig_t;

static inline void rig_bind(rig_t *r)
{
    r->env.hal = &r->p.hal;
    r->env.lay = &RIG_LAYOUT;
    r->env.trust = fg_test_trust();
    r->env.meta = &r->meta;
    r->env.trial_boots = 3;
}

static inline void rig_init(rig_t *r)
{
    memset(r, 0, sizeof(*r));
    FG_ASSERT_EQ(sim_platform_init(&r->p, &RIG_LAYOUT, RIG_FLASH_BASE, RIG_FLASH_SIZE, fg_test_trust(), 7),
                 FG_OK);
    rig_bind(r);
    FG_ASSERT_EQ(fg_meta_load(&r->meta, &r->p.hal, &RIG_LAYOUT), FG_OK);
}

static inline void rig_free(rig_t *r)
{
    sim_platform_free(&r->p);
}

static inline void rig_reload(rig_t *r)
{
    FG_ASSERT_EQ(fg_meta_load(&r->meta, &r->p.hal, &RIG_LAYOUT), FG_OK);
}

/* Build a signed test image; returns its total size.  buf must hold 128 + payload_len bytes. */
static inline uint32_t rig_image(uint8_t *buf, uint32_t payload_len, uint8_t key_id, uint32_t version,
                                 uint32_t svn, uint8_t behaviour)
{
    static uint8_t payload[0x4000];
    fg_imgbuild_params_t prm;
    uint8_t seed[32];

    FG_ASSERT(payload_len <= sizeof(payload));
    fg_make_app_payload(payload, payload_len, behaviour, 100, version * 131u + svn);
    prm.key_id = key_id;
    prm.version = version;
    prm.svn = svn;
    prm.hw_id = FG_TEST_HW_ID;
    prm.flags = 0;
    fg_testkey_seed(key_id, seed);
    return (uint32_t)fg_imgbuild(payload, payload_len, &prm, seed, buf);
}

/* Flip one bit of the flash byte at addr (bit rot / tampering). */
static inline void rig_corrupt(rig_t *r, uint32_t addr)
{
    sim_flash_poke(&r->p.flash, addr, (uint8_t)(sim_flash_peek(&r->p.flash, addr) ^ 0x01u));
}

/* ---- power-cut campaign helper ------------------------------------------------------------
 * Runs `action` once on a clone of `base` to record its persistent operations, then repeats it
 * on a fresh clone for EVERY (operation, tear variant) pair with the power cut at exactly that
 * point.  After each cut the survivor is power-cycled, its boot control block is reloaded and
 * `check` is called.  Returns the number of cut points exercised (excluding the final no-cut run).
 */
typedef void (*rig_action_fn)(rig_t *r, void *arg);
typedef void (*rig_check_fn)(rig_t *post, bool cut_fired, int64_t op, uint32_t variant, void *arg);

typedef struct {
    rig_t *r;
    rig_action_fn fn;
    void *arg;
} rig_guard_t;

static inline void rig_guard_tramp(void *a)
{
    rig_guard_t *g = (rig_guard_t *)a;
    g->fn(g->r, g->arg);
}

static inline void rig_clone(rig_t *dst, const rig_t *src)
{
    memset(dst, 0, sizeof(*dst));
    FG_ASSERT_EQ(sim_platform_clone_persistent(&dst->p, &src->p), FG_OK);
    rig_bind(dst);
    FG_ASSERT_EQ(fg_meta_load(&dst->meta, &dst->p.hal, &RIG_LAYOUT), FG_OK);
}

static inline uint64_t rig_cut_campaign(const rig_t *base, rig_action_fn action, rig_check_fn check,
                                        void *arg)
{
    sim_op_rec_t *ops;
    size_t n_ops, i;
    uint64_t points = 0;
    rig_t c;
    rig_guard_t g;

    rig_clone(&c, base);
    sim_power_rearm(&c.p.power, true);
    action(&c, arg);
    n_ops = c.p.power.log_len;
    ops = (sim_op_rec_t *)malloc((n_ops + 1u) * sizeof(*ops)); /* per call: campaigns may nest */
    FG_ASSERT(ops != NULL);
    if (n_ops > 0u) { /* an action without persistent operations leaves no log at all */
        memcpy(ops, c.p.power.log, n_ops * sizeof(ops[0]));
    }
    rig_free(&c);

    for (i = 0; i < n_ops; i++) {
        const uint32_t nv = sim_flash_variants(ops[i].kind, ops[i].len);
        uint32_t v;
        for (v = 0; v < nv; v++) {
            rig_clone(&c, base);
            sim_power_rearm(&c.p.power, false);
            sim_power_set_cut(&c.p.power, (int64_t)i, v);
            g.r = &c;
            g.fn = action;
            g.arg = arg;
            {
                const int cut = sim_platform_guarded(&c.p, rig_guard_tramp, &g);
                FG_ASSERT_EQ(cut, 1); /* the armed operation must really be reached */
            }
            sim_power_rearm(&c.p.power, false);
            sim_platform_power_cycle(&c.p);
            FG_ASSERT_EQ(fg_meta_load(&c.meta, &c.p.hal, &RIG_LAYOUT), FG_OK);
            check(&c, true, (int64_t)i, v, arg);
            rig_free(&c);
            points++;
        }
    }
    /* the uninterrupted run, as the reference outcome */
    rig_clone(&c, base);
    sim_power_rearm(&c.p.power, false);
    action(&c, arg);
    check(&c, false, -1, 0, arg);
    rig_free(&c);
    free(ops);
    return points;
}

#endif /* FG_TEST_RIG_H */

/* Shared fixture for the integration tests: a virtual world with a provisioned ECU. */
#ifndef FG_IT_H
#define FG_IT_H

#include "../fg_test.h"
#include "fg_imgbuild.h"
#include "sim_flasher.h"
#include "sim_layout.h"
#include "sim_provision.h"
#include "sim_world.h"

#define IT_FLASH_BASE SIM_FLASH_BASE
#define IT_FLASH_SIZE SIM_FLASH_SIZE
#define IT_V1 0x01000000u
#define IT_V2 0x01010000u
#define IT_V3 0x01020000u

#define IT_LAYOUT SIM_LAYOUT

typedef struct {
    sim_world_t w;
    uint8_t img[0x4000 + FG_IMG_HDR_SIZE]; /* scratch image buffer */
    uint32_t img_len;
} it_t;

/* Build a signed application image into buf; returns its total size. */
static inline uint32_t it_image(uint8_t *buf, uint32_t payload_len, uint8_t key_id, uint32_t version,
                                uint32_t svn, uint8_t behaviour, uint16_t confirm_ms)
{
    static uint8_t payload[0x4000];
    fg_imgbuild_params_t prm;
    uint8_t seed[32];

    FG_ASSERT(payload_len <= sizeof(payload));
    fg_make_app_payload(payload, payload_len, behaviour, confirm_ms, version * 131u + svn);
    prm.key_id = key_id;
    prm.version = version;
    prm.svn = svn;
    prm.hw_id = FG_TEST_HW_ID;
    prm.flags = 0;
    fg_testkey_seed(key_id, seed);
    return (uint32_t)fg_imgbuild(payload, payload_len, &prm, seed, buf);
}

static inline void it_settle(it_t *t, uint32_t ms)
{
    sim_world_run_for(&t->w, (uint64_t)ms * 1000u);
}

/* ECU with slot A provisioned (confirmed, v1.0.0, svn 1, good application), powered on and settled. */
static inline void it_init(it_t *t, uint64_t seed)
{
    static uint8_t v1[0x4000 + FG_IMG_HDR_SIZE]; /* signing is slow: sign the factory image once */
    static uint32_t v1_len;
    fg_bl_cfg_t cfg;

    if (v1_len == 0u) {
        v1_len = it_image(v1, 6000, 0, IT_V1, 1, SIM_APP_GOOD, 100);
    }
    memset(t, 0, sizeof(*t));
    memcpy(t->img, v1, v1_len);
    sim_ecu_default_cfg(&cfg);
    FG_ASSERT_EQ(sim_world_init(&t->w, &IT_LAYOUT, IT_FLASH_BASE, IT_FLASH_SIZE, fg_test_trust(), seed, &cfg),
                 FG_OK);
    FG_ASSERT_EQ(sim_factory_provision(&t->w.ecu.plat, FG_SLOT_A, v1, v1_len, IT_V1, 1), FG_OK);
    sim_world_power_on(&t->w);
    it_settle(t, 300);
}

static inline void it_free(it_t *t)
{
    sim_world_free(&t->w);
}

/* Total number of safety-oracle, flash-rule and fuse-rule violations seen so far (must stay 0). */
static inline uint32_t it_violations(const it_t *t)
{
    return t->w.ecu.plat.oracle_violations + t->w.ecu.plat.flash.violations + t->w.ecu.plat.otp.violations;
}

static inline int it_rdbi1(it_t *t, uint16_t did)
{
    uint8_t b[16];
    const int n = sim_uds_rdbi(&t->w, did, b, sizeof(b));
    return (n == 1) ? (int)b[0] : -1;
}

static inline uint32_t it_rdbi4(it_t *t, uint16_t did)
{
    uint8_t b[16];
    FG_ASSERT_EQ(sim_uds_rdbi(&t->w, did, b, sizeof(b)), 4);
    return fg_rd_be32(b);
}

#endif /* FG_IT_H */

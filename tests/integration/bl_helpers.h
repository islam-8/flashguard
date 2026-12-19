/* Helpers for the bootloader conformance tests: raw UDS exchanges and response expectations. */
#ifndef FG_BL_HELPERS_H
#define FG_BL_HELPERS_H

#include "fg/fg_cmac.h"
#include "it.h"

typedef struct {
    sim_req_status_t st;
    uint32_t n;
    uint8_t b[SIM_TESTER_MSG_MAX];
} rsp_t;

static inline rsp_t rq(it_t *t, const uint8_t *req, uint32_t len)
{
    rsp_t r;

    memset(&r, 0, sizeof(r));
    r.st = sim_tester_request(&t->w, req, len, r.b, &r.n);
    return r;
}

/* RQ(t, 0x10, 0x02): send the listed bytes as one physical request. */
#define RQ(t, ...) rq((t), (const uint8_t[]){__VA_ARGS__}, (uint32_t)sizeof((const uint8_t[]){__VA_ARGS__}))

/* The response must be the negative response  7F <sid> <nrc>. */
#define EXPECT_NRC(r, sid_, nrc_)              \
    do {                                       \
        const rsp_t rr_ = (r);                 \
        FG_ASSERT_EQ(rr_.st, SIM_REQ_OK);      \
        FG_ASSERT_EQ(rr_.n, 3);                \
        FG_ASSERT_EQ(rr_.b[0], 0x7F);          \
        FG_ASSERT_EQ(rr_.b[1], (sid_));        \
        FG_ASSERT_EQ(rr_.b[2], (nrc_));        \
    } while (0)

/* The response must be positive: first byte sid+0x40, exactly n bytes long. */
#define EXPECT_POS(r, sid_, n_)                         \
    do {                                                \
        const rsp_t rr_ = (r);                          \
        FG_ASSERT_EQ(rr_.st, SIM_REQ_OK);               \
        FG_ASSERT_EQ(rr_.b[0], (uint8_t)((sid_) + 0x40)); \
        FG_ASSERT_EQ(rr_.n, (n_));                      \
    } while (0)

/* An ECU with no software at all: the bootloader stays in its default session. */
static inline void it_init_blank(it_t *t, uint64_t seed)
{
    fg_bl_cfg_t cfg;

    memset(t, 0, sizeof(*t));
    sim_ecu_default_cfg(&cfg);
    FG_ASSERT_EQ(sim_world_init(&t->w, &IT_LAYOUT, IT_FLASH_BASE, IT_FLASH_SIZE, fg_test_trust(), seed, &cfg),
                 FG_OK);
    sim_world_power_on(&t->w);
    it_settle(t, 300);
    FG_ASSERT_EQ(t->w.ecu.mode, SIM_ECU_BL);
}

/* Cut the power and restore it: volatile state is lost, flash and fuses are kept. */
static inline void it_power_cycle(it_t *t, uint32_t settle_ms)
{
    sim_world_after_cut(&t->w);
    sim_world_power_on(&t->w);
    it_settle(t, settle_ms);
}

/* Bootloader: programming session (10 02). */
static inline void bl_programming_session(it_t *t)
{
    EXPECT_POS(RQ(t, FG_SID_DSC, FG_SES_PROGRAMMING), FG_SID_DSC, 6);
}

/* Bootloader: programming session plus a granted SecurityAccess. */
static inline void bl_unlocked(it_t *t)
{
    bl_programming_session(t);
    FG_ASSERT_EQ(sim_uds_unlock(&t->w, false), 0);
}

/* The key an authorised back end derives for a seed:  AES-128-CMAC(K_sa, 0x01 || seed). */
static inline void key_for_seed(const uint8_t seed[16], uint8_t key[16])
{
    uint8_t hsm[16];
    uint8_t msg[17];

    fg_testkey_hsm(hsm);
    msg[0] = 0x01;
    memcpy(&msg[1], seed, 16);
    fg_cmac_aes128(hsm, msg, sizeof(msg), key);
}

/* Keep the diagnostic session (S3) and the bootloader's idle timer alive while time passes. */
static inline void wait_with_tester_present(it_t *t, uint32_t ms)
{
    uint32_t left = ms;

    while (left > 0u) {
        const uint32_t step = (left > 3000u) ? 3000u : left;

        EXPECT_POS(RQ(t, FG_SID_TP, 0x00), FG_SID_TP, 2);
        it_settle(t, step);
        left -= step;
    }
}

#endif /* FG_BL_HELPERS_H */

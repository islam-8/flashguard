/* FlashGuard simulation - application model (see sim_app.h). */
#include "sim_app.h"

#include <string.h>

#define ALL_SESSIONS FG_SESM_ALL

static sim_app_t *APP(const fg_uds_t *u)
{
    return (sim_app_t *)u->cfg.user;
}

static uint64_t app_now(const sim_app_t *a)
{
    return a->plat->hal.now_us(a->plat->hal.ctx);
}

/* ---- services -------------------------------------------------------------------------- */
static int h_er(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    (void)rq;
    (void)rs;
    APP(u)->reset_pending = true;
    return 0;
}

static int h_rdbi(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    const sim_app_t *a = APP(u);
    const fg_bcb_t *b = &a->meta.cur;
    uint8_t *out = &rs->data[2];
    int n = 1;

    switch (fg_rd_be16(&rq->data[1])) {
    case 0xF186u:
        out[0] = u->session;
        break;
    case 0xF189u:
        fg_wr_be32(out, a->sw_version);
        n = 4;
        break;
    case 0xF1A0u:
        out[0] = a->slot;
        break;
    case 0xF1A1u:
        out[0] = b->state[FG_SLOT_A];
        out[1] = b->state[FG_SLOT_B];
        n = 2;
        break;
    case 0xF1A4u:
        out[0] = b->trial_left;
        break;
    case 0xF1ABu:
        out[0] = a->confirmed ? 1u : 0u;
        break;
    default:
        return FG_NRC_REQUEST_OUT_OF_RANGE;
    }
    rs->data[0] = rq->data[1];
    rs->data[1] = rq->data[2];
    rs->len = (uint16_t)(2 + n);
    return 0;
}

static int h_cc(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    (void)rs;
    if (rq->data[2] != 0x01u) {
        return FG_NRC_REQUEST_OUT_OF_RANGE; /* only "normal communication messages" */
    }
    APP(u)->comm_disabled = (rq->sub == 0x03u);
    return 0;
}

static int h_cdtcs(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    (void)rs;
    APP(u)->dtc_off = (rq->sub == 0x02u);
    return 0;
}

static const fg_uds_sub_t ER_SUBS[] = {
    {0x01, ALL_SESSIONS, 0, 2, 2},
    {0x03, ALL_SESSIONS, 0, 2, 2},
};
static const fg_uds_sub_t CC_SUBS[] = {
    {0x00, FG_SESM_EXT, 0, 3, 3},
    {0x01, FG_SESM_EXT, 0, 3, 3},
    {0x02, FG_SESM_EXT, 0, 3, 3},
    {0x03, FG_SESM_EXT, 0, 3, 3},
};
static const fg_uds_sub_t CDTCS_SUBS[] = {
    {0x01, FG_SESM_EXT, 0, 2, 2},
    {0x02, FG_SESM_EXT, 0, 2, 2},
};
static const fg_uds_service_t APP_SERVICES[] = {
    {FG_SID_ER, ALL_SESSIONS, FG_UDS_F_SUBFN, 0, 0, ER_SUBS, (uint8_t)FG_ARRAY_LEN(ER_SUBS), h_er},
    {FG_SID_RDBI, ALL_SESSIONS, 0, 3, 3, NULL, 0, h_rdbi},
    {FG_SID_CC, FG_SESM_EXT, FG_UDS_F_SUBFN, 0, 0, CC_SUBS, (uint8_t)FG_ARRAY_LEN(CC_SUBS), h_cc},
    {FG_SID_CDTCS, FG_SESM_EXT, FG_UDS_F_SUBFN, 0, 0, CDTCS_SUBS, (uint8_t)FG_ARRAY_LEN(CDTCS_SUBS),
     h_cdtcs},
};

/* The programming session may only be entered from the extended session. */
static uint8_t app_session_request(void *user, uint8_t from, uint8_t to)
{
    (void)user;
    if (to == FG_SES_PROGRAMMING && from != FG_SES_EXTENDED) {
        return FG_NRC_CONDITIONS_NOT_CORRECT;
    }
    return 0;
}

static void app_session_changed(void *user, uint8_t from, uint8_t to)
{
    sim_app_t *a = (sim_app_t *)user;

    (void)from;
    if (to == FG_SES_PROGRAMMING) {
        /* leave a request for the bootloader and reset once the answer has left the ECU */
        a->plat->hal.noinit_set(a->plat->hal.ctx, FG_PROG_REQUEST_MAGIC);
        a->prog_pending = true;
    }
}

static int tp_can_tx(void *ctx, const fg_can_frame_t *f)
{
    const sim_app_t *a = (const sim_app_t *)ctx;
    return a->plat->hal.can_tx(a->plat->hal.ctx, f);
}

static void tp_on_rx(void *ctx, const uint8_t *data, uint32_t len, bool functional)
{
    sim_app_t *a = (sim_app_t *)ctx;
    fg_uds_on_request(&a->uds, data, len, functional, app_now(a));
}

static void tp_on_error(void *ctx, fg_isotp_err_t err, bool tx_side)
{
    (void)ctx;
    (void)err;
    (void)tx_side;
}

static int uds_send(void *user, const uint8_t *data, uint16_t len, uint64_t now_us)
{
    sim_app_t *a = (sim_app_t *)user;

    if (fg_isotp_tx_busy(&a->tp)) {
        return FG_ERR_BUSY;
    }
    return fg_isotp_send(&a->tp, data, len, now_us);
}

int sim_app_start(sim_app_t *a, sim_platform_t *p, const fg_layout_t *lay, const fg_trust_t *trust,
                  uint8_t slot, uint32_t rx_id, uint32_t func_id, uint32_t tx_id)
{
    uint8_t raw[FG_IMG_HDR_SIZE];
    uint8_t d[8];
    fg_img_hdr_t h;
    fg_isotp_cfg_t tc;
    fg_isotp_ops_t to;
    fg_uds_cfg_t uc;
    int rc;

    memset(a, 0, sizeof(*a));
    a->plat = p;
    a->slot = slot;
    a->env.hal = &p->hal;
    a->env.lay = lay;
    a->env.trust = trust;
    a->env.meta = &a->meta;
    a->env.trial_boots = 3;
    a->behaviour = SIM_APP_GOOD;
    a->confirm_ms = 100;

    rc = fg_meta_load(&a->meta, &p->hal, lay);
    if (rc != FG_OK) {
        return rc;
    }
    if (p->hal.flash_read(p->hal.ctx, lay->slot_base[slot], raw, sizeof(raw)) == FG_OK &&
        fg_img_parse_header(raw, &h) == FG_VR_OK) {
        a->sw_version = h.version;
    }
    if (p->hal.flash_read(p->hal.ctx, lay->slot_base[slot] + FG_IMG_HDR_SIZE, d, sizeof(d)) == FG_OK &&
        memcmp(d, "FGAP", 4) == 0) {
        a->behaviour = d[4];
        a->confirm_ms = fg_rd_le16(&d[6]);
    }
    a->boot_us = p->hal.now_us(p->hal.ctx);

    memset(&tc, 0, sizeof(tc));
    tc.rx_id = rx_id;
    tc.rx_func_id = func_id;
    tc.tx_id = tx_id;
    tc.pad_frames = true;
    tc.pad_byte = 0xAA;
    tc.n_bs_ms = 1000;
    tc.n_cr_ms = 1000;
    tc.n_as_ms = 1000;
    tc.wft_max = 10;
    to.can_tx = tp_can_tx;
    to.on_rx = tp_on_rx;
    to.on_error = tp_on_error;
    to.ctx = a;
    fg_isotp_init(&a->tp, &tc, &to, a->tp_rx, sizeof(a->tp_rx), a->tp_tx, sizeof(a->tp_tx));

    memset(&uc, 0, sizeof(uc));
    uc.services = APP_SERVICES;
    uc.n_services = (uint8_t)FG_ARRAY_LEN(APP_SERVICES);
    uc.supported_sessions = FG_SESM_ALL;
    uc.p2_ms = 50;
    uc.p2_star_ms = 5000;
    uc.s3_ms = 5000;
    uc.user = a;
    uc.send = uds_send;
    uc.session_request = app_session_request;
    uc.session_changed = app_session_changed;
    fg_uds_init(&a->uds, &uc, FG_SES_DEFAULT, a->boot_us);
    a->running = true;
    return FG_OK;
}

static bool reset_ready(const sim_app_t *a)
{
    return (a->prog_pending || a->reset_pending) && !fg_uds_tx_pending(&a->uds) &&
           !fg_isotp_tx_busy(&a->tp) && a->plat->hal.can_tx_pending(a->plat->hal.ctx) == 0;
}

void sim_app_poll(sim_app_t *a)
{
    const fg_hal_t *hal = &a->plat->hal;
    fg_can_frame_t f;
    uint64_t now = app_now(a);

    if (!a->running) {
        return;
    }
    if (a->behaviour == SIM_APP_HANG) {
        /* deadlocked: nothing is read from the CAN controller, only the watchdog still works */
        if (now - a->boot_us >= (uint64_t)SIM_APP_WATCHDOG_MS * 1000u) {
            a->running = false;
            hal->system_reset(hal->ctx);
        }
        return;
    }
    if (a->behaviour == SIM_APP_CRASH && now - a->boot_us >= (uint64_t)SIM_APP_CRASH_AFTER_MS * 1000u) {
        a->running = false;
        hal->system_reset(hal->ctx);
        return;
    }
    while (hal->can_rx(hal->ctx, &f) == FG_OK) {
        fg_isotp_on_frame(&a->tp, &f, app_now(a));
    }
    now = app_now(a);
    fg_isotp_poll(&a->tp, now);
    fg_uds_poll(&a->uds, now);
    fg_isotp_poll(&a->tp, app_now(a));

    if (a->behaviour == SIM_APP_GOOD && !a->confirmed &&
        now - a->boot_us >= (uint64_t)a->confirm_ms * 1000u) {
        a->confirmed = (fg_boot_confirm(&a->env) == FG_OK);
    }
    if (reset_ready(a)) {
        a->running = false;
        hal->system_reset(hal->ctx);
    }
}

uint64_t sim_app_next_deadline(const sim_app_t *a, uint64_t now_us)
{
    uint64_t t = UINT64_MAX;
    uint64_t x;

    if (!a->running) {
        return t;
    }
    if (a->behaviour == SIM_APP_HANG) {
        return a->boot_us + (uint64_t)SIM_APP_WATCHDOG_MS * 1000u;
    }
    if (a->behaviour == SIM_APP_CRASH) {
        t = a->boot_us + (uint64_t)SIM_APP_CRASH_AFTER_MS * 1000u;
    }
    x = fg_isotp_next_deadline(&a->tp, now_us);
    if (x < t) {
        t = x;
    }
    x = fg_uds_next_deadline(&a->uds, now_us);
    if (x <= now_us && fg_isotp_tx_busy(&a->tp)) {
        x = UINT64_MAX;
    }
    if (x < t) {
        t = x;
    }
    if (a->behaviour == SIM_APP_GOOD && !a->confirmed) {
        x = a->boot_us + (uint64_t)a->confirm_ms * 1000u;
        if (x < t) {
            t = x;
        }
    }
    if (reset_ready(a)) {
        t = now_us;
    }
    return t;
}

/* FlashGuard - bootloader: power-up decision, diagnostic server and update services. */
#include "fg/fg_bl.h"

#include <string.h>

#define BL_ID_STRING "FGBL-1.0"
#define BL_P2_MS 50u
#define BL_P2_STAR_MS 5000u
#define BL_S3_MS 5000u

static fg_bl_t *BL(const fg_uds_t *u)
{
    return (fg_bl_t *)u->cfg.user;
}

static uint64_t bl_now(const fg_bl_t *bl)
{
    return bl->hal->now_us(bl->hal->ctx);
}

/* ---- data identifiers ------------------------------------------------------------------ */

/* Fills out[] (at most 16 bytes) and returns its length, or -1 for an unknown identifier. */
static int read_did(const fg_bl_t *bl, uint16_t did, uint8_t *out)
{
    static const uint8_t zeros[16] = {0};
    const fg_bcb_t *b = &bl->meta.cur;
    const uint8_t a = b->active_slot;
    const bool a_ok = (a <= FG_SLOT_B);

    switch (did) {
    case 0xF180u:
        memcpy(out, BL_ID_STRING, 8); /* NOLINT(bugprone-not-null-terminated-result): 8 raw ASCII bytes, no terminator */
        return 8;
    case 0xF186u:
        out[0] = bl->uds.session;
        return 1;
    case 0xF189u:
        fg_wr_be32(out, a_ok ? b->slot_version[a] : 0u);
        return 4;
    case 0xF15Au:
        memcpy(out, bl->prog.fingerprint_set ? bl->prog.fingerprint : (a_ok ? b->fingerprint : zeros), 16);
        return 16;
    case 0xF1A0u:
        out[0] = a;
        return 1;
    case 0xF1A1u:
        out[0] = b->state[FG_SLOT_A];
        out[1] = b->state[FG_SLOT_B];
        return 2;
    case 0xF1A2u:
        fg_wr_be32(out, bl->hal->otp_svn_get(bl->hal->ctx));
        return 4;
    case 0xF1A3u:
        out[0] = (uint8_t)bl->prog.last_verify;
        return 1;
    case 0xF1A4u:
        out[0] = b->trial_left;
        return 1;
    case 0xF1A5u:
        fg_wr_be32(out, b->sequence);
        return 4;
    case 0xF1A6u:
        fg_wr_be32(&out[0], b->slot_version[FG_SLOT_A]);
        fg_wr_be32(&out[4], b->slot_version[FG_SLOT_B]);
        return 8;
    case 0xF1A7u:
        fg_wr_be32(&out[0], b->slot_svn[FG_SLOT_A]);
        fg_wr_be32(&out[4], b->slot_svn[FG_SLOT_B]);
        return 8;
    case 0xF1A8u:
        out[0] = bl->sa.fails;
        return 1;
    case 0xF1A9u:
        out[0] = (uint8_t)bl->prog.state;
        return 1;
    case 0xF1AAu:
        fg_wr_be32(out, bl->hal->otp_revoked_get(bl->hal->ctx));
        return 4;
    default:
        return -1;
    }
}

/* ---- service handlers ------------------------------------------------------------------ */

static int h_er(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    (void)rs;
    u->reset_requested = true; /* executed by fg_bl_poll once the response has left the ECU */
    u->reset_type = rq->sub;
    return 0;
}

static int h_rdbi(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    const int n = read_did(BL(u), fg_rd_be16(&rq->data[1]), &rs->data[2]);

    if (n < 0) {
        return FG_NRC_REQUEST_OUT_OF_RANGE;
    }
    rs->data[0] = rq->data[1];
    rs->data[1] = rq->data[2];
    rs->len = (uint16_t)(2 + n);
    return 0;
}

static int h_sa(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    fg_bl_t *bl = BL(u);
    int rc;

    if (rq->sub == 0x11u) {
        rc = fg_sa_request_seed(&bl->sa, u->unlocked, rs->data, rq->now_us);
        if (rc == 0) {
            rs->len = FG_SA_SEED_LEN;
        }
        return rc;
    }
    rc = fg_sa_send_key(&bl->sa, &rq->data[2], rq->now_us);
    if (rc == 0) {
        u->unlocked = true;
        rs->len = 0;
    }
    return rc;
}

static int h_wdbi(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    int rc;

    if (fg_rd_be16(&rq->data[1]) != 0xF15Au) {
        return FG_NRC_REQUEST_OUT_OF_RANGE; /* the fingerprint is the only writable identifier */
    }
    rc = fg_prog_set_fingerprint(&BL(u)->prog, &rq->data[3]);
    if (rc == 0) {
        rs->data[0] = rq->data[1];
        rs->data[1] = rq->data[2];
        rs->len = 2;
    }
    return rc;
}

static int h_rc(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    fg_bl_t *bl = BL(u);
    const uint16_t rid = fg_rd_be16(&rq->data[2]);
    int rc;

    (void)rs;
    if (rid == 0xFF00u) {
        rc = fg_prog_begin_erase(&bl->prog);
        if (rc == 0) {
            bl->op = FG_BL_OP_ERASE;
            return FG_UDS_PENDING;
        }
        return rc;
    }
    if (rid == 0xFF01u) {
        rc = fg_prog_begin_verify(&bl->prog);
        if (rc == 0) {
            bl->op = FG_BL_OP_VERIFY;
            return FG_UDS_PENDING;
        }
        return rc;
    }
    return FG_NRC_REQUEST_OUT_OF_RANGE;
}

static int h_rd(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    int rc;

    if (rq->data[1] != 0x00u || rq->data[2] != 0x44u) {
        return FG_NRC_REQUEST_OUT_OF_RANGE; /* no compression / encryption, 4-byte address and length */
    }
    rc = fg_prog_request_download(&BL(u)->prog, fg_rd_be32(&rq->data[3]), fg_rd_be32(&rq->data[7]));
    if (rc == 0) {
        const uint16_t max_block = (uint16_t)(FG_PROG_MAX_BLOCK + 2u); /* SID + BSC + data */
        rs->data[0] = 0x20; /* lengthFormatIdentifier: maxNumberOfBlockLength is 2 bytes */
        rs->data[1] = (uint8_t)(max_block >> 8);
        rs->data[2] = (uint8_t)(max_block & 0xFFu);
        rs->len = 3;
    }
    return rc;
}

static int h_td(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    const int rc = fg_prog_transfer(&BL(u)->prog, rq->data[1], &rq->data[2], (uint16_t)(rq->len - 2u));

    if (rc == 0) {
        rs->data[0] = rq->data[1];
        rs->len = 1;
    }
    return rc;
}

static int h_rte(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    (void)rq;
    rs->len = 0;
    return fg_prog_transfer_exit(&BL(u)->prog);
}

static const fg_uds_sub_t ER_SUBS[] = {
    {0x01, (uint8_t)(FG_SESM_DEFAULT | FG_SESM_PROG), 0, 2, 2}, /* hard reset */
    {0x03, (uint8_t)(FG_SESM_DEFAULT | FG_SESM_PROG), 0, 2, 2}, /* soft reset */
};
static const fg_uds_sub_t SA_SUBS[] = {
    {0x11, FG_SESM_PROG, 0, 2, 2},                                             /* requestSeed */
    {0x12, FG_SESM_PROG, 0, 2 + FG_SA_KEY_LEN, 2 + FG_SA_KEY_LEN},            /* sendKey     */
};
static const fg_uds_sub_t RC_SUBS[] = {
    {0x01, FG_SESM_PROG, FG_UDS_F_NEEDS_UNLOCK, 4, 4}, /* startRoutine, no option record */
};

static const fg_uds_service_t BL_SERVICES[] = {
    {FG_SID_ER, (uint8_t)(FG_SESM_DEFAULT | FG_SESM_PROG), FG_UDS_F_SUBFN, 0, 0, ER_SUBS,
     (uint8_t)FG_ARRAY_LEN(ER_SUBS), h_er},
    {FG_SID_RDBI, (uint8_t)(FG_SESM_DEFAULT | FG_SESM_PROG), 0, 3, 3, NULL, 0, h_rdbi},
    {FG_SID_SA, FG_SESM_PROG, FG_UDS_F_SUBFN, 0, 0, SA_SUBS, (uint8_t)FG_ARRAY_LEN(SA_SUBS), h_sa},
    {FG_SID_WDBI, FG_SESM_PROG, FG_UDS_F_NEEDS_UNLOCK, 19, 19, NULL, 0, h_wdbi},
    {FG_SID_RC, FG_SESM_PROG, (uint8_t)(FG_UDS_F_SUBFN), 0, 0, RC_SUBS, (uint8_t)FG_ARRAY_LEN(RC_SUBS),
     h_rc},
    {FG_SID_RD, FG_SESM_PROG, FG_UDS_F_NEEDS_UNLOCK, 11, 11, NULL, 0, h_rd},
    {FG_SID_TD, FG_SESM_PROG, FG_UDS_F_NEEDS_UNLOCK, 3, (uint16_t)(2u + FG_PROG_MAX_BLOCK), NULL, 0, h_td},
    {FG_SID_RTE, FG_SESM_PROG, FG_UDS_F_NEEDS_UNLOCK, 1, 1, NULL, 0, h_rte},
};

/* ---- glue between the layers ---------------------------------------------------------- */

static int tp_can_tx(void *ctx, const fg_can_frame_t *f)
{
    const fg_bl_t *bl = (const fg_bl_t *)ctx;
    return bl->hal->can_tx(bl->hal->ctx, f);
}

static void tp_on_rx(void *ctx, const uint8_t *data, uint32_t len, bool functional)
{
    fg_bl_t *bl = (fg_bl_t *)ctx;
    const uint64_t now = bl_now(bl);

    bl->last_activity_us = now;
    fg_uds_on_request(&bl->uds, data, len, functional, now);
}

static void tp_on_error(void *ctx, fg_isotp_err_t err, bool tx_side)
{
    fg_bl_t *bl = (fg_bl_t *)ctx;
    (void)err;
    (void)tx_side;
    bl->n_tp_errors++;
}

static int uds_send(void *user, const uint8_t *data, uint16_t len, uint64_t now_us)
{
    fg_bl_t *bl = (fg_bl_t *)user;

    if (fg_isotp_tx_busy(&bl->tp)) {
        return FG_ERR_BUSY; /* the UDS core keeps the response and retries */
    }
    return fg_isotp_send(&bl->tp, data, len, now_us);
}

static void uds_session_changed(void *user, uint8_t from, uint8_t to)
{
    fg_bl_t *bl = (fg_bl_t *)user;

    (void)to;
    fg_sa_reset_challenge(&bl->sa); /* a seed never outlives its session */
    if (from == FG_SES_PROGRAMMING) {
        fg_prog_abort(&bl->prog);   /* leaving the programming session abandons the update */
    }
}

/* A repeated request for the session that is already active means the tester starts over:
 * whatever it left half-done is abandoned and security access has to be granted again. */
static uint8_t uds_session_request(void *user, uint8_t current, uint8_t requested)
{
    fg_bl_t *bl = (fg_bl_t *)user;

    if (requested == current) {
        fg_sa_reset_challenge(&bl->sa);
        bl->uds.unlocked = false;
        if (current == FG_SES_PROGRAMMING) {
            fg_prog_abort(&bl->prog);
        }
    }
    return 0u;
}

static void diag_init(fg_bl_t *bl, uint8_t session, uint64_t now)
{
    fg_isotp_cfg_t tc;
    fg_isotp_ops_t to;
    fg_uds_cfg_t uc;

    memset(&tc, 0, sizeof(tc));
    tc.rx_id = bl->cfg.rx_id;
    tc.rx_func_id = bl->cfg.func_id;
    tc.tx_id = bl->cfg.tx_id;
    tc.block_size = bl->cfg.tp_block_size;
    tc.st_min = bl->cfg.tp_st_min;
    tc.pad_frames = true;
    tc.pad_byte = 0xAA;
    tc.n_bs_ms = 1000;
    tc.n_cr_ms = 1000;
    tc.n_as_ms = 1000;
    tc.wft_max = 10;
    to.can_tx = tp_can_tx;
    to.on_rx = tp_on_rx;
    to.on_error = tp_on_error;
    to.ctx = bl;
    fg_isotp_init(&bl->tp, &tc, &to, bl->tp_rx, sizeof(bl->tp_rx), bl->tp_tx, sizeof(bl->tp_tx));

    memset(&uc, 0, sizeof(uc));
    uc.services = BL_SERVICES;
    uc.n_services = (uint8_t)FG_ARRAY_LEN(BL_SERVICES);
    uc.supported_sessions = (uint8_t)(FG_SESM_DEFAULT | FG_SESM_PROG);
    uc.p2_ms = BL_P2_MS;
    uc.p2_star_ms = BL_P2_STAR_MS;
    uc.s3_ms = BL_S3_MS;
    uc.user = bl;
    uc.send = uds_send;
    uc.session_request = uds_session_request;
    uc.session_changed = uds_session_changed;
    fg_uds_init(&bl->uds, &uc, session, now);

    fg_sa_init(&bl->sa, bl->hal, &bl->meta, bl->cfg.hsm_key_id, now);
    fg_prog_init(&bl->prog, &bl->env);
    bl->op = FG_BL_OP_NONE;
    bl->last_activity_us = now;
    bl->diag = true;
}

int fg_bl_start(fg_bl_t *bl, const fg_bl_cfg_t *cfg, const fg_hal_t *hal, const fg_layout_t *lay,
                const fg_trust_t *trust)
{
    bool requested;
    int rc;

    memset(bl, 0, sizeof(*bl));
    bl->cfg = *cfg;
    bl->hal = hal;
    bl->lay = lay;
    bl->trust = trust;
    bl->env.hal = hal;
    bl->env.lay = lay;
    bl->env.trust = trust;
    bl->env.meta = &bl->meta;
    bl->env.trial_boots = cfg->trial_boots;

    rc = fg_meta_load(&bl->meta, hal, lay);
    if (rc != FG_OK) {
        return rc;
    }
    requested = (hal->noinit_get(hal->ctx) == FG_PROG_REQUEST_MAGIC);
    hal->noinit_set(hal->ctx, 0); /* the request is consumed by exactly one boot */

    bl->boot_error = fg_boot_decide(&bl->env, requested, &bl->decision);
    if (bl->boot_error == FG_OK && bl->decision.run) {
        hal->start_image(hal->ctx, bl->decision.slot);
        return FG_BL_START_IMAGE;
    }
    diag_init(bl, requested ? FG_SES_PROGRAMMING : FG_SES_DEFAULT, hal->now_us(hal->ctx));
    return FG_BL_START_STAY;
}

/* ---- main loop ------------------------------------------------------------------------- */

static bool reset_ready(const fg_bl_t *bl)
{
    return bl->uds.reset_requested && !fg_uds_tx_pending(&bl->uds) && !fg_isotp_tx_busy(&bl->tp) &&
           bl->hal->can_tx_pending(bl->hal->ctx) == 0;
}

static void finish_operation(fg_bl_t *bl, uint8_t nrc)
{
    const uint64_t now = bl_now(bl);
    const uint8_t payload[3] = {0xFF, (bl->op == FG_BL_OP_ERASE) ? 0x00u : 0x01u, 0x00};

    bl->op = FG_BL_OP_NONE;
    bl->last_activity_us = now;
    if (nrc == 0u) {
        fg_uds_finish_ok(&bl->uds, payload, sizeof(payload), now);
    } else {
        fg_uds_finish_nrc(&bl->uds, nrc, now);
    }
}

/* Nobody is talking to us: run whatever is bootable, exactly as after a reset. */
static void idle_boot(fg_bl_t *bl)
{
    fg_boot_decision_t d;

    bl->last_activity_us = bl_now(bl);
    if (fg_boot_decide(&bl->env, false, &d) == FG_OK && d.run) {
        fg_prog_abort(&bl->prog);
        bl->diag = false;
        bl->hal->start_image(bl->hal->ctx, d.slot);
    }
}

void fg_bl_poll(fg_bl_t *bl)
{
    const fg_hal_t *hal = bl->hal;
    fg_can_frame_t f;
    uint8_t nrc;

    if (!bl->diag) {
        return;
    }
    while (hal->can_rx(hal->ctx, &f) == FG_OK) {
        fg_isotp_on_frame(&bl->tp, &f, bl_now(bl));
    }
    fg_isotp_poll(&bl->tp, bl_now(bl));
    fg_uds_poll(&bl->uds, bl_now(bl));

    if (bl->op != FG_BL_OP_NONE && fg_prog_step(&bl->prog, &nrc)) {
        finish_operation(bl, nrc);
    }
    fg_uds_poll(&bl->uds, bl_now(bl));
    fg_isotp_poll(&bl->tp, bl_now(bl));

    if (reset_ready(bl)) {
        bl->diag = false;
        hal->system_reset(hal->ctx);
        return;
    }
    if (bl->cfg.idle_timeout_ms != 0u && !fg_uds_busy(&bl->uds) && !bl->uds.reset_requested &&
        bl_now(bl) - bl->last_activity_us >= (uint64_t)bl->cfg.idle_timeout_ms * 1000u) {
        idle_boot(bl);
    }
}

uint64_t fg_bl_next_deadline(const fg_bl_t *bl, uint64_t now_us)
{
    uint64_t t = UINT64_MAX;
    uint64_t x;

    if (!bl->diag) {
        return t;
    }
    x = fg_isotp_next_deadline(&bl->tp, now_us);
    if (x < t) {
        t = x;
    }
    x = fg_uds_next_deadline(&bl->uds, now_us);
    if (x <= now_us && fg_isotp_tx_busy(&bl->tp)) {
        x = UINT64_MAX; /* only waiting for the transport, which reports its own deadline */
    }
    if (x < t) {
        t = x;
    }
    if (bl->op != FG_BL_OP_NONE || reset_ready(bl)) {
        t = now_us;
    }
    if (bl->cfg.idle_timeout_ms != 0u && !fg_uds_busy(&bl->uds) && !bl->uds.reset_requested) {
        x = bl->last_activity_us + (uint64_t)bl->cfg.idle_timeout_ms * 1000u;
        if (x < t) {
            t = x;
        }
    }
    return t;
}

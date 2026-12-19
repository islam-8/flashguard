/* FlashGuard simulation - lock-step virtual-time world (see sim_world.h). */
#include "sim_world.h"

#include <string.h>

/* ---- tester transport ------------------------------------------------------------------ */
static int t_can_tx(void *ctx, const fg_can_frame_t *f)
{
    sim_world_t *w = (sim_world_t *)ctx;
    return sim_bus_tx(&w->bus, w->tnode, f, w->now_us);
}

static void t_on_rx(void *ctx, const uint8_t *data, uint32_t len, bool functional)
{
    sim_world_t *w = (sim_world_t *)ctx;

    (void)functional;
    if (w->msg_ready) {
        w->extra_msgs++;
    }
    if (len > sizeof(w->msg)) {
        len = (uint32_t)sizeof(w->msg);
    }
    memcpy(w->msg, data, len);
    w->msg_len = len;
    w->msg_ready = true;
    w->msgs_total++;
}

static void t_on_err(void *ctx, fg_isotp_err_t err, bool tx_side)
{
    sim_world_t *w = (sim_world_t *)ctx;
    (void)err;
    (void)tx_side;
    w->tp_errors++;
}

static void tester_step(sim_world_t *w, uint64_t t)
{
    fg_can_frame_t f;

    while (sim_bus_rx(&w->bus, w->tnode, &f) == FG_OK) {
        fg_isotp_on_frame(&w->tp, &f, t);
    }
    fg_isotp_poll(&w->tp, t);
    w->seen_rx = w->bus.nodes[w->tnode].rx_frames;
    w->last_step_us = t;
}

static uint64_t tester_next_wake(const sim_world_t *w, uint64_t now)
{
    uint64_t d;

    if (w->bus.nodes[w->tnode].rx_frames != w->seen_rx) {
        return now;
    }
    d = fg_isotp_next_deadline(&w->tp, now);
    if (d == UINT64_MAX) {
        return d;
    }
    if (d <= w->last_step_us) {
        d = w->last_step_us + 1u;
    }
    return (d > now) ? d : now;
}

int sim_world_init(sim_world_t *w, const fg_layout_t *lay, uint32_t flash_base, uint32_t flash_size,
                   const fg_trust_t *trust, uint64_t seed, const fg_bl_cfg_t *cfg)
{
    fg_isotp_cfg_t tc;
    fg_isotp_ops_t to;
    int rc;

    memset(w, 0, sizeof(*w));
    sim_bus_init(&w->bus, 500000u);
    rc = sim_ecu_init(&w->ecu, lay, flash_base, flash_size, trust, seed, &w->bus, cfg);
    if (rc != FG_OK) {
        return rc;
    }
    w->tnode = sim_bus_add_node(&w->bus);
    if (w->tnode < 0) {
        sim_ecu_free(&w->ecu);
        return FG_ERR_RANGE;
    }
    w->phys_id = cfg->rx_id;
    w->func_id = cfg->func_id;

    memset(&tc, 0, sizeof(tc));
    tc.rx_id = cfg->tx_id;
    tc.tx_id = cfg->rx_id;
    tc.pad_frames = true;
    tc.pad_byte = 0xCC;
    tc.n_bs_ms = 1000;
    tc.n_cr_ms = 1000;
    tc.n_as_ms = 1000;
    tc.wft_max = 10;
    to.can_tx = t_can_tx;
    to.on_rx = t_on_rx;
    to.on_error = t_on_err;
    to.ctx = w;
    fg_isotp_init(&w->tp, &tc, &to, w->tp_rx, sizeof(w->tp_rx), w->tp_tx, sizeof(w->tp_tx));
    return FG_OK;
}

void sim_world_free(sim_world_t *w)
{
    sim_ecu_free(&w->ecu);
}

/* ---- event loop ------------------------------------------------------------------------ */
static bool tx_done(const sim_world_t *w)
{
    return !fg_isotp_tx_busy(&w->tp) && w->bus.nodes[w->tnode].tx_len == 0u;
}

static bool run(sim_world_t *w, uint64_t t_end, bool stop_on_msg, bool stop_on_tx_done)
{
    for (;;) {
        uint64_t t = sim_bus_next_event(&w->bus);
        uint64_t x = sim_ecu_next_wake(&w->ecu, w->now_us);

        if (x < t) {
            t = x;
        }
        x = tester_next_wake(w, w->now_us);
        if (x < t) {
            t = x;
        }
        if (t > t_end) {
            if (t_end > w->now_us) {
                w->now_us = t_end;
            }
            return false;
        }
        if (t > w->now_us) {
            w->now_us = t;
        }
        sim_bus_advance(&w->bus, w->now_us);
        sim_ecu_step(&w->ecu, w->now_us);
        tester_step(w, w->now_us);
        if (stop_on_msg && w->msg_ready) {
            return true;
        }
        if (stop_on_tx_done && tx_done(w)) {
            return true;
        }
    }
}

void sim_world_run_until(sim_world_t *w, uint64_t t_end_us)
{
    (void)run(w, t_end_us, false, false);
}

void sim_world_run_for(sim_world_t *w, uint64_t dt_us)
{
    (void)run(w, w->now_us + dt_us, false, false);
}

void sim_world_after_cut(sim_world_t *w)
{
    sim_ecu_power_off(&w->ecu);
    sim_power_rearm(&w->ecu.plat.power, false); /* disarm: the cut has been delivered */
    fg_isotp_reset(&w->tp);
    w->msg_ready = false;
}

void sim_world_power_on(sim_world_t *w)
{
    fg_isotp_reset(&w->tp);
    sim_bus_node_reset(&w->bus, w->tnode);
    w->msg_ready = false;
    sim_ecu_power_on(&w->ecu, w->now_us);
}

/* ---- tester requests ------------------------------------------------------------------- */
static sim_req_status_t transmit(sim_world_t *w, uint32_t tx_id, const uint8_t *req, uint32_t len)
{
    w->tp.cfg.tx_id = tx_id;
    if (fg_isotp_send(&w->tp, req, len, w->now_us) != FG_OK) {
        return SIM_REQ_TP_ERROR;
    }
    (void)run(w, w->now_us + 2000000u, false, true);
    if (!tx_done(w)) {
        return SIM_REQ_TP_ERROR;
    }
    w->t_req_us = w->now_us;
    return SIM_REQ_OK;
}

sim_req_status_t sim_tester_request(sim_world_t *w, const uint8_t *req, uint32_t len, uint8_t *resp,
                                    uint32_t *resp_len)
{
    uint64_t deadline;
    sim_req_status_t st;

    w->msg_ready = false;
    w->n_pending = 0;
    st = transmit(w, w->phys_id, req, len);
    if (st != SIM_REQ_OK) {
        return st;
    }
    deadline = w->now_us + (uint64_t)SIM_TESTER_P2_MS * 1000u;
    for (;;) {
        if (!run(w, deadline, true, false)) {
            return SIM_REQ_TIMEOUT;
        }
        if (w->msg_len == 3u && w->msg[0] == FG_SID_NEG && w->msg[1] == req[0] &&
            w->msg[2] == FG_NRC_RESPONSE_PENDING) {
            w->n_pending++;
            w->msg_ready = false;
            deadline = w->now_us + (uint64_t)SIM_TESTER_P2STAR_MS * 1000u;
            continue;
        }
        break;
    }
    w->t_resp_us = w->now_us;
    memcpy(resp, w->msg, w->msg_len);
    *resp_len = w->msg_len;
    w->msg_ready = false;
    return SIM_REQ_OK;
}

uint32_t sim_tester_request_silent(sim_world_t *w, bool functional, const uint8_t *req, uint32_t len,
                                   uint32_t wait_ms)
{
    const uint64_t before = w->msgs_total;

    w->msg_ready = false;
    if (transmit(w, functional ? w->func_id : w->phys_id, req, len) != SIM_REQ_OK) {
        return 0;
    }
    sim_world_run_for(w, (uint64_t)wait_ms * 1000u);
    w->msg_ready = false;
    return (uint32_t)(w->msgs_total - before);
}

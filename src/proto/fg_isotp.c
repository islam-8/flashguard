/* FlashGuard - ISO 15765-2 transport protocol (classic CAN, normal addressing). */
#include "fg/fg_isotp.h"

#include <string.h>

#define PCI_SF 0u
#define PCI_FF 1u
#define PCI_CF 2u
#define PCI_FC 3u
#define SF_MAX 7u
#define FF_FIRST_BYTES 6u
#define CF_BYTES 7u
#define TP_MAX_LEN 4095u

uint32_t fg_isotp_stmin_to_us(uint8_t raw)
{
    if (raw <= 0x7Fu) {
        return (uint32_t)raw * 1000u;
    }
    if (raw >= 0xF1u && raw <= 0xF9u) {
        return (uint32_t)(raw - 0xF0u) * 100u;
    }
    return 127000u; /* reserved values: use the maximum, as required by the standard */
}

static void raise_err(fg_isotp_t *it, fg_isotp_err_t e, bool tx_side)
{
    it->errors[e]++;
    if (it->ops.on_error != NULL) {
        it->ops.on_error(it->ops.ctx, e, tx_side);
    }
}

static int tx_frame(fg_isotp_t *it, const uint8_t *bytes, uint8_t n)
{
    fg_can_frame_t f;

    f.id = it->cfg.tx_id;
    memset(f.data, it->cfg.pad_frames ? (int)it->cfg.pad_byte : 0, sizeof(f.data));
    memcpy(f.data, bytes, n);
    f.dlc = it->cfg.pad_frames ? 8u : n;
    return it->ops.can_tx(it->ops.ctx, &f);
}

static int send_fc(fg_isotp_t *it, uint8_t fs)
{
    uint8_t b[3];

    b[0] = (uint8_t)((PCI_FC << 4) | (fs & 0x0Fu));
    b[1] = it->cfg.block_size;
    b[2] = it->cfg.st_min;
    return tx_frame(it, b, 3);
}

static void queue_fc(fg_isotp_t *it, uint8_t fs)
{
    if (send_fc(it, fs) != FG_OK) {
        it->fc_pending = true;
        it->fc_pending_fs = fs;
    }
}

void fg_isotp_init(fg_isotp_t *it, const fg_isotp_cfg_t *cfg, const fg_isotp_ops_t *ops,
                   uint8_t *rx_buf, uint32_t rx_cap, uint8_t *tx_buf, uint32_t tx_cap)
{
    memset(it, 0, sizeof(*it));
    it->cfg = *cfg;
    it->ops = *ops;
    it->rx_buf = rx_buf;
    it->rx_cap = rx_cap;
    it->tx_buf = tx_buf;
    it->tx_cap = (tx_cap > TP_MAX_LEN) ? TP_MAX_LEN : tx_cap;
    /* a zero timeout would disable the corresponding supervision: clamp to 1 ms */
    if (it->cfg.n_bs_ms == 0u) { it->cfg.n_bs_ms = 1u; }
    if (it->cfg.n_cr_ms == 0u) { it->cfg.n_cr_ms = 1u; }
    if (it->cfg.n_as_ms == 0u) { it->cfg.n_as_ms = 1u; }
}

void fg_isotp_reset(fg_isotp_t *it)
{
    it->rx_state = FG_TP_RX_IDLE;
    it->tx_state = FG_TP_TX_IDLE;
    it->fc_pending = false;
    it->tx_deadline = 0;
}

bool fg_isotp_tx_busy(const fg_isotp_t *it)
{
    return it->tx_state != FG_TP_TX_IDLE;
}

bool fg_isotp_rx_busy(const fg_isotp_t *it)
{
    return it->rx_state != FG_TP_RX_IDLE;
}

/* ---- receive path ------------------------------------------------------------ */

static void rx_abort(fg_isotp_t *it)
{
    it->rx_state = FG_TP_RX_IDLE;
    it->rx_pos = 0;
    it->rx_len = 0;
}

static void handle_sf(fg_isotp_t *it, const fg_can_frame_t *f, bool functional)
{
    const uint8_t n = (uint8_t)(f->data[0] & 0x0Fu);

    if (n == 0u || n > SF_MAX || f->dlc < (uint8_t)(n + 1u)) {
        raise_err(it, FG_TP_E_MALFORMED, false);
        return;
    }
    if (!functional && it->rx_state == FG_TP_RX_WAIT_CF) {
        raise_err(it, FG_TP_E_UNEXP_PDU, false);
        rx_abort(it);
    }
    it->rx_messages++;
    it->ops.on_rx(it->ops.ctx, &f->data[1], n, functional);
}

static void handle_ff(fg_isotp_t *it, const fg_can_frame_t *f, uint64_t now_us)
{
    const uint32_t len = ((uint32_t)(f->data[0] & 0x0Fu) << 8) | (uint32_t)f->data[1];

    if (f->dlc != 8u) {
        raise_err(it, FG_TP_E_MALFORMED, false);
        return;
    }
    if (it->rx_state == FG_TP_RX_WAIT_CF) {
        raise_err(it, FG_TP_E_UNEXP_PDU, false);
        rx_abort(it);
    }
    /* FF_DL == 0 announces the 32-bit escape format, which exceeds every buffer we own. */
    if (len == 0u || len > it->rx_cap) {
        raise_err(it, FG_TP_E_RX_OVERFLOW, false);
        queue_fc(it, FG_ISOTP_FS_OVFLW);
        return;
    }
    if (len <= SF_MAX) {
        raise_err(it, FG_TP_E_MALFORMED, false);
        return;
    }
    memcpy(it->rx_buf, &f->data[2], FF_FIRST_BYTES);
    it->rx_pos = FF_FIRST_BYTES;
    it->rx_len = len;
    it->rx_sn = 1u;
    it->rx_bs_cnt = 0;
    it->rx_state = FG_TP_RX_WAIT_CF;
    it->rx_deadline = now_us + (uint64_t)it->cfg.n_cr_ms * 1000u;
    queue_fc(it, FG_ISOTP_FS_CTS);
}

static void handle_cf(fg_isotp_t *it, const fg_can_frame_t *f, uint64_t now_us)
{
    uint32_t remaining, take;

    if (it->rx_state != FG_TP_RX_WAIT_CF) {
        return; /* stray consecutive frame: ignore */
    }
    if ((f->data[0] & 0x0Fu) != it->rx_sn) {
        raise_err(it, FG_TP_E_WRONG_SN, false);
        rx_abort(it);
        return;
    }
    remaining = it->rx_len - it->rx_pos;
    take = (remaining < CF_BYTES) ? remaining : CF_BYTES;
    if (f->dlc < (uint8_t)(1u + take)) {
        raise_err(it, FG_TP_E_MALFORMED, false);
        rx_abort(it);
        return;
    }
    memcpy(&it->rx_buf[it->rx_pos], &f->data[1], take);
    it->rx_pos += take;
    it->rx_sn = (uint8_t)((it->rx_sn + 1u) & 0x0Fu);
    if (it->rx_pos >= it->rx_len) {
        const uint32_t len = it->rx_len;
        it->rx_state = FG_TP_RX_IDLE;
        it->rx_messages++;
        it->ops.on_rx(it->ops.ctx, it->rx_buf, len, false);
        return;
    }
    it->rx_deadline = now_us + (uint64_t)it->cfg.n_cr_ms * 1000u;
    if (it->cfg.block_size != 0u) {
        it->rx_bs_cnt++;
        if (it->rx_bs_cnt >= it->cfg.block_size) {
            it->rx_bs_cnt = 0;
            queue_fc(it, FG_ISOTP_FS_CTS);
        }
    }
}

/* ---- transmit path ----------------------------------------------------------- */

static void tx_abort(fg_isotp_t *it, fg_isotp_err_t e)
{
    it->tx_state = FG_TP_TX_IDLE;
    it->tx_deadline = 0;
    raise_err(it, e, true);
}

static void handle_fc(fg_isotp_t *it, const fg_can_frame_t *f, uint64_t now_us)
{
    if (it->tx_state != FG_TP_TX_WAIT_FC) {
        return;
    }
    switch (f->data[0] & 0x0Fu) {
    case FG_ISOTP_FS_CTS:
        if (f->dlc < 3u) {
            raise_err(it, FG_TP_E_MALFORMED, true);
            return;
        }
        it->tx_bs = f->data[1];
        it->tx_bs_left = f->data[1];
        it->tx_stmin_us = fg_isotp_stmin_to_us(f->data[2]);
        it->tx_wft = 0;
        it->tx_next_cf = now_us;
        it->tx_deadline = 0;
        it->tx_state = FG_TP_TX_SEND_CF;
        break;
    case FG_ISOTP_FS_WAIT:
        it->tx_wft++;
        if (it->tx_wft > it->cfg.wft_max) {
            tx_abort(it, FG_TP_E_FC_WFT);
        } else {
            it->tx_deadline = now_us + (uint64_t)it->cfg.n_bs_ms * 1000u;
        }
        break;
    case FG_ISOTP_FS_OVFLW:
        tx_abort(it, FG_TP_E_FC_OVFLW);
        break;
    default:
        tx_abort(it, FG_TP_E_FC_INVALID);
        break;
    }
}

/* Remember when the CAN controller first refused a frame; abort after N_As. */
static bool tx_blocked(fg_isotp_t *it, uint64_t now_us)
{
    if (it->tx_deadline == 0u) {
        it->tx_deadline = now_us + (uint64_t)it->cfg.n_as_ms * 1000u;
        return false;
    }
    if (now_us >= it->tx_deadline) {
        tx_abort(it, FG_TP_E_TIMEOUT_AS);
        return true;
    }
    return false;
}

static void tx_step(fg_isotp_t *it, uint64_t now_us)
{
    uint8_t b[8];
    uint32_t chunk;

    switch (it->tx_state) {
    case FG_TP_TX_SEND_SF:
        b[0] = (uint8_t)((PCI_SF << 4) | it->tx_len);
        memcpy(&b[1], it->tx_buf, it->tx_len);
        if (tx_frame(it, b, (uint8_t)(1u + it->tx_len)) == FG_OK) {
            it->tx_state = FG_TP_TX_IDLE;
            it->tx_deadline = 0;
            it->tx_messages++;
        } else {
            (void)tx_blocked(it, now_us);
        }
        break;
    case FG_TP_TX_SEND_FF:
        b[0] = (uint8_t)((PCI_FF << 4) | ((it->tx_len >> 8) & 0x0Fu));
        b[1] = (uint8_t)(it->tx_len & 0xFFu);
        memcpy(&b[2], it->tx_buf, FF_FIRST_BYTES);
        if (tx_frame(it, b, 8) == FG_OK) {
            it->tx_pos = FF_FIRST_BYTES;
            it->tx_sn = 1u;
            it->tx_wft = 0;
            it->tx_state = FG_TP_TX_WAIT_FC;
            it->tx_deadline = now_us + (uint64_t)it->cfg.n_bs_ms * 1000u;
        } else {
            (void)tx_blocked(it, now_us);
        }
        break;
    case FG_TP_TX_WAIT_FC:
        if (now_us >= it->tx_deadline) {
            tx_abort(it, FG_TP_E_TIMEOUT_BS);
        }
        break;
    case FG_TP_TX_SEND_CF:
        while (it->tx_state == FG_TP_TX_SEND_CF && now_us >= it->tx_next_cf) {
            chunk = it->tx_len - it->tx_pos;
            if (chunk > CF_BYTES) {
                chunk = CF_BYTES;
            }
            b[0] = (uint8_t)((PCI_CF << 4) | (it->tx_sn & 0x0Fu));
            memcpy(&b[1], &it->tx_buf[it->tx_pos], chunk);
            if (tx_frame(it, b, (uint8_t)(1u + chunk)) != FG_OK) {
                (void)tx_blocked(it, now_us);
                break;
            }
            it->tx_deadline = 0;
            it->tx_pos += chunk;
            it->tx_sn = (uint8_t)((it->tx_sn + 1u) & 0x0Fu);
            it->tx_next_cf = now_us + it->tx_stmin_us;
            if (it->tx_pos >= it->tx_len) {
                it->tx_state = FG_TP_TX_IDLE;
                it->tx_messages++;
            } else if (it->tx_bs != 0u && --it->tx_bs_left == 0u) {
                it->tx_state = FG_TP_TX_WAIT_FC;
                it->tx_deadline = now_us + (uint64_t)it->cfg.n_bs_ms * 1000u;
            } else if (it->tx_stmin_us != 0u) {
                break;
            }
        }
        break;
    case FG_TP_TX_IDLE:
    default:
        break;
    }
}

/* ---- public entry points ------------------------------------------------------ */

void fg_isotp_on_frame(fg_isotp_t *it, const fg_can_frame_t *f, uint64_t now_us)
{
    bool functional;

    if (f->dlc == 0u || f->dlc > 8u) {
        return;
    }
    if (it->cfg.rx_func_id != 0u && f->id == it->cfg.rx_func_id) {
        functional = true;
    } else if (f->id == it->cfg.rx_id) {
        functional = false;
    } else {
        return;
    }
    switch ((uint32_t)(f->data[0] >> 4)) {
    case PCI_SF:
        handle_sf(it, f, functional);
        break;
    case PCI_FF:
        if (!functional) {
            handle_ff(it, f, now_us);
        }
        break;
    case PCI_CF:
        if (!functional) {
            handle_cf(it, f, now_us);
        }
        break;
    case PCI_FC:
        if (!functional) {
            handle_fc(it, f, now_us);
        }
        break;
    default:
        break;
    }
}

void fg_isotp_poll(fg_isotp_t *it, uint64_t now_us)
{
    if (it->fc_pending && send_fc(it, it->fc_pending_fs) == FG_OK) {
        it->fc_pending = false;
    }
    if (it->rx_state == FG_TP_RX_WAIT_CF && now_us >= it->rx_deadline) {
        raise_err(it, FG_TP_E_TIMEOUT_CR, false);
        rx_abort(it);
    }
    tx_step(it, now_us);
}

int fg_isotp_send(fg_isotp_t *it, const uint8_t *data, uint32_t len, uint64_t now_us)
{
    if (len == 0u || len > it->tx_cap) {
        return FG_ERR_ARG;
    }
    if (it->tx_state != FG_TP_TX_IDLE) {
        return FG_ERR_BUSY;
    }
    memcpy(it->tx_buf, data, len);
    it->tx_len = len;
    it->tx_pos = 0;
    it->tx_deadline = 0;
    it->tx_state = (len <= SF_MAX) ? FG_TP_TX_SEND_SF : FG_TP_TX_SEND_FF;
    tx_step(it, now_us);
    return FG_OK;
}

uint64_t fg_isotp_next_deadline(const fg_isotp_t *it, uint64_t now_us)
{
    uint64_t t = UINT64_MAX;

    if (it->fc_pending) {
        t = now_us;
    }
    if (it->rx_state == FG_TP_RX_WAIT_CF && it->rx_deadline < t) {
        t = it->rx_deadline;
    }
    switch (it->tx_state) {
    case FG_TP_TX_SEND_SF:
    case FG_TP_TX_SEND_FF:
        t = now_us;
        break;
    case FG_TP_TX_WAIT_FC:
        if (it->tx_deadline < t) {
            t = it->tx_deadline;
        }
        break;
    case FG_TP_TX_SEND_CF: {
        const uint64_t c = (it->tx_next_cf > now_us) ? it->tx_next_cf : now_us;
        if (c < t) {
            t = c;
        }
        break;
    }
    case FG_TP_TX_IDLE:
    default:
        break;
    }
    return t;
}

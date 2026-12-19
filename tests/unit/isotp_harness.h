/* Shared harness for the ISO-TP unit tests: captures transmitted frames and delivered messages. */
#ifndef ISOTP_HARNESS_H
#define ISOTP_HARNESS_H

#include "../fg_test.h"
#include "fg/fg_isotp.h"

#define H_CAP 4096u
#define H_MAX_FRAMES 1024u

typedef struct {
    fg_isotp_t it;
    uint8_t rx_buf[H_CAP];
    uint8_t tx_buf[H_CAP];
    fg_can_frame_t sent[H_MAX_FRAMES];
    unsigned n_sent;
    bool block_tx;
    uint8_t msg[H_CAP];
    uint32_t msg_len;
    unsigned n_msgs;
    bool msg_func;
    unsigned n_err;
    fg_isotp_err_t last_err;
    bool last_err_tx;
} h_t;

static inline int h_can_tx(void *ctx, const fg_can_frame_t *f)
{
    h_t *h = (h_t *)ctx;
    if (h->block_tx) {
        return FG_ERR_BUSY;
    }
    FG_ASSERT(h->n_sent < H_MAX_FRAMES);
    h->sent[h->n_sent++] = *f;
    return FG_OK;
}

static inline void h_on_rx(void *ctx, const uint8_t *data, uint32_t len, bool functional)
{
    h_t *h = (h_t *)ctx;
    FG_ASSERT(len <= H_CAP);
    memcpy(h->msg, data, len);
    h->msg_len = len;
    h->msg_func = functional;
    h->n_msgs++;
}

static inline void h_on_err(void *ctx, fg_isotp_err_t e, bool tx_side)
{
    h_t *h = (h_t *)ctx;
    h->n_err++;
    h->last_err = e;
    h->last_err_tx = tx_side;
}

static inline fg_isotp_cfg_t h_cfg(void)
{
    fg_isotp_cfg_t c;
    memset(&c, 0, sizeof(c));
    c.rx_id = 0x7E0;
    c.rx_func_id = 0x7DF;
    c.tx_id = 0x7E8;
    c.block_size = 0;
    c.st_min = 0;
    c.pad_frames = true;
    c.pad_byte = 0xAA;
    c.n_bs_ms = 1000;
    c.n_cr_ms = 1000;
    c.n_as_ms = 1000;
    c.wft_max = 3;
    return c;
}

static inline void h_init(h_t *h, const fg_isotp_cfg_t *cfg, uint32_t rx_cap)
{
    fg_isotp_ops_t ops;
    memset(h, 0, sizeof(*h));
    ops.can_tx = h_can_tx;
    ops.on_rx = h_on_rx;
    ops.on_error = h_on_err;
    ops.ctx = h;
    fg_isotp_init(&h->it, cfg, &ops, h->rx_buf, rx_cap, h->tx_buf, H_CAP);
}

static inline fg_can_frame_t h_frame(uint32_t id, const uint8_t *b, uint8_t n)
{
    fg_can_frame_t f;
    memset(&f, 0xAA, sizeof(f));
    f.id = id;
    f.dlc = n;
    memcpy(f.data, b, n);
    return f;
}

#define H_FEED(h, now, id, ...)                                              \
    do {                                                                     \
        const uint8_t b_[] = {__VA_ARGS__};                                  \
        const fg_can_frame_t f_ = h_frame((id), b_, (uint8_t)sizeof(b_));    \
        fg_isotp_on_frame(&(h)->it, &f_, (now));                             \
    } while (0)

#endif /* ISOTP_HARNESS_H */

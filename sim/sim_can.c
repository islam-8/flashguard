#include "sim_can.h"

#include <string.h>

#include "fg/fg_crc32.h"

/* ---- exact frame length ---------------------------------------------------- */

typedef struct {
    uint32_t bits;
    int last;
    unsigned run;
} stuffer_t;

static void stuff_emit(stuffer_t *s, unsigned bit)
{
    s->bits++;
    if ((int)bit == s->last) {
        s->run++;
    } else {
        s->last = (int)bit;
        s->run = 1;
    }
    if (s->run == 5u) { /* insert a complementary stuff bit, which starts a new run */
        s->bits++;
        s->last = (int)(bit ^ 1u);
        s->run = 1;
    }
}

uint32_t sim_can_frame_bits(const fg_can_frame_t *f)
{
    stuffer_t st = {0, -1, 0};
    uint16_t crc = 0;
    unsigned i;
    int k;
    const unsigned dlc = (f->dlc > 8u) ? 8u : f->dlc;
    unsigned fixed[19];
    unsigned n = 0;

    fixed[n++] = 0; /* SOF */
    for (k = 10; k >= 0; k--) {
        fixed[n++] = (f->id >> (unsigned)k) & 1u;
    }
    fixed[n++] = 0; /* RTR */
    fixed[n++] = 0; /* IDE */
    fixed[n++] = 0; /* r0  */
    for (k = 3; k >= 0; k--) {
        fixed[n++] = (dlc >> (unsigned)k) & 1u;
    }
    for (i = 0; i < n; i++) {
        crc = fg_crc15_can_bit(crc, fixed[i]);
        stuff_emit(&st, fixed[i]);
    }
    for (i = 0; i < dlc; i++) {
        for (k = 7; k >= 0; k--) {
            const unsigned bit = (unsigned)((f->data[i] >> (unsigned)k) & 1u);
            crc = fg_crc15_can_bit(crc, bit);
            stuff_emit(&st, bit);
        }
    }
    for (k = 14; k >= 0; k--) {
        stuff_emit(&st, (unsigned)((crc >> (unsigned)k) & 1u));
    }
    /* CRC delimiter, ACK slot, ACK delimiter, EOF(7), intermission(3): never stuffed */
    return st.bits + 1u + 1u + 1u + 7u + 3u;
}

/* ---- bus ------------------------------------------------------------------- */

void sim_bus_init(sim_bus_t *b, uint32_t bitrate)
{
    memset(b, 0, sizeof(*b));
    b->bitrate = bitrate;
    b->cur_node = -1;
}

int sim_bus_add_node(sim_bus_t *b)
{
    sim_can_node_t *n;
    if (b->n_nodes >= SIM_BUS_MAX_NODES) {
        return -1;
    }
    n = &b->nodes[b->n_nodes];
    n->tx_depth = 3u;
    n->rx_depth = 16u;
    return (int)b->n_nodes++;
}

int sim_bus_tx(sim_bus_t *b, int node, const fg_can_frame_t *f, uint64_t ready_us)
{
    sim_can_node_t *n = &b->nodes[node];
    unsigned idx;

    if (n->tx_len >= n->tx_depth) {
        return FG_ERR_BUSY;
    }
    idx = (n->tx_head + n->tx_len) % SIM_NODE_TXQ;
    n->txq[idx] = *f;
    n->tx_ready[idx] = ready_us;
    n->tx_len++;
    return FG_OK;
}

int sim_bus_rx(sim_bus_t *b, int node, fg_can_frame_t *f)
{
    sim_can_node_t *n = &b->nodes[node];

    if (n->rx_len == 0u) {
        return FG_ERR_BUSY;
    }
    *f = n->rxq[n->rx_head];
    n->rx_head = (n->rx_head + 1u) % SIM_NODE_RXQ;
    n->rx_len--;
    return FG_OK;
}

static uint64_t bits_to_us(const sim_bus_t *b, uint32_t bits)
{
    return ((uint64_t)bits * 1000000u) / b->bitrate;
}

/* Earliest time at which an arbitration round could begin, or UINT64_MAX. */
static uint64_t next_start(const sim_bus_t *b)
{
    uint64_t best = UINT64_MAX;
    unsigned i;

    for (i = 0; i < b->n_nodes; i++) {
        const sim_can_node_t *n = &b->nodes[i];
        if (n->tx_len > 0u) {
            uint64_t t = n->tx_ready[n->tx_head];
            if (t < b->busy_until) {
                t = b->busy_until;
            }
            if (t < best) {
                best = t;
            }
        }
    }
    return best;
}

uint64_t sim_bus_next_event(const sim_bus_t *b)
{
    return b->in_flight ? b->cur_end : next_start(b);
}

static void log_frame(const sim_bus_t *b, uint64_t t, const fg_can_frame_t *f, bool err)
{
    unsigned i;
    if (b->log == NULL) {
        return;
    }
    (void)fprintf(b->log, "(%llu.%06llu) vcan0 %03X#", (unsigned long long)(t / 1000000u),
                  (unsigned long long)(t % 1000000u), (unsigned)f->id);
    for (i = 0; i < f->dlc && i < 8u; i++) {
        (void)fprintf(b->log, "%02X", f->data[i]);
    }
    (void)fprintf(b->log, "%s\n", err ? " # bus error, retransmit" : "");
}

static void complete_frame(sim_bus_t *b)
{
    sim_can_node_t *tx = &b->nodes[b->cur_node];
    unsigned i;

    b->busy_time_us += b->cur_end - b->cur_start;
    b->busy_until = b->cur_end;
    b->in_flight = false;

    if (b->cur_corrupt) {
        b->frames_err++;
        log_frame(b, b->cur_end, &b->cur, true);
        return; /* the frame stays at the head of the sender's queue and is retried */
    }
    b->frames_ok++;
    tx->tx_head = (tx->tx_head + 1u) % SIM_NODE_TXQ;
    tx->tx_len--;
    tx->tx_frames++;
    log_frame(b, b->cur_end, &b->cur, false);
    for (i = 0; i < b->n_nodes; i++) {
        sim_can_node_t *rx = &b->nodes[i];
        if ((int)i == b->cur_node) {
            continue;
        }
        if (rx->drop_next_rx > 0u) {
            rx->drop_next_rx--;
            continue;
        }
        if (rx->rx_len >= rx->rx_depth) {
            rx->rx_overruns++;
            continue;
        }
        rx->rxq[(rx->rx_head + rx->rx_len) % SIM_NODE_RXQ] = b->cur;
        rx->rx_len++;
        rx->rx_frames++;
    }
}

static void start_frame(sim_bus_t *b, uint64_t t0)
{
    int winner = -1;
    unsigned i;
    uint32_t bits;

    for (i = 0; i < b->n_nodes; i++) {
        const sim_can_node_t *n = &b->nodes[i];
        if (n->tx_len > 0u && n->tx_ready[n->tx_head] <= t0) {
            if (winner < 0 || n->txq[n->tx_head].id < b->nodes[winner].txq[b->nodes[winner].tx_head].id) {
                winner = (int)i;
            }
        }
    }
    b->cur_node = winner;
    b->cur = b->nodes[winner].txq[b->nodes[winner].tx_head];
    b->cur_start = t0;
    bits = sim_can_frame_bits(&b->cur);
    b->cur_corrupt = false;
    if (b->corrupt_next > 0u) {
        b->corrupt_next--;
        b->cur_corrupt = true;
        /* corrupted at roughly half the frame, then 6-bit error flag + 8-bit delimiter + 3-bit IFS */
        bits = bits / 2u + 17u;
    }
    b->cur_end = t0 + bits_to_us(b, bits);
    b->in_flight = true;
}

void sim_bus_advance(sim_bus_t *b, uint64_t now_us)
{
    for (;;) {
        if (b->in_flight) {
            if (b->cur_end > now_us) {
                return;
            }
            complete_frame(b);
        } else {
            const uint64_t t0 = next_start(b);
            if (t0 == UINT64_MAX || t0 > now_us) {
                return;
            }
            start_frame(b, t0);
        }
    }
}

void sim_bus_node_reset(sim_bus_t *b, int node)
{
    sim_can_node_t *n = &b->nodes[node];
    const unsigned keep = (b->in_flight && b->cur_node == node) ? 1u : 0u;

    n->rx_head = 0;
    n->rx_len = 0;
    if (n->tx_len > keep) {
        n->tx_len = keep; /* the frame on the wire sits at the head of the queue and completes */
    }
}

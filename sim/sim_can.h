/*
 * FlashGuard simulation - virtual CAN bus (ISO 11898-1, classic CAN 2.0A).
 *
 * Discrete-event model:
 *   - nodes enqueue frames with a ready time; when the bus is idle the node
 *     whose head frame has the lowest identifier wins arbitration;
 *   - frame duration is computed from the real bit stream: SOF, ID, control,
 *     data, CRC-15, delimiters, ACK, EOF and 3-bit intermission, including
 *     bit-stuffing after five equal bits;
 *   - injected bus errors cost a partial frame plus an error frame and the
 *     sender retransmits automatically;
 *   - every node has a bounded RX FIFO; overflow drops the newest frame and is
 *     counted, exactly like a controller overrun.
 */
#ifndef SIM_CAN_H
#define SIM_CAN_H

#include <stdio.h>

#include "fg/fg_hal.h"

#define SIM_BUS_MAX_NODES 6u
#define SIM_NODE_TXQ 4u
#define SIM_NODE_RXQ 32u

typedef struct {
    fg_can_frame_t txq[SIM_NODE_TXQ];
    uint64_t tx_ready[SIM_NODE_TXQ];
    unsigned tx_head;
    unsigned tx_len;
    unsigned tx_depth; /* usable hardware mailboxes, <= SIM_NODE_TXQ */

    fg_can_frame_t rxq[SIM_NODE_RXQ];
    unsigned rx_head;
    unsigned rx_len;
    unsigned rx_depth; /* usable FIFO entries, <= SIM_NODE_RXQ */

    uint32_t rx_overruns;
    uint32_t drop_next_rx; /* fault injection: silently lose the next n frames */
    uint64_t tx_frames;
    uint64_t rx_frames;
} sim_can_node_t;

typedef struct sim_bus {
    uint32_t bitrate;
    sim_can_node_t nodes[SIM_BUS_MAX_NODES];
    unsigned n_nodes;

    bool in_flight;
    int cur_node;
    fg_can_frame_t cur;
    bool cur_corrupt;
    uint64_t cur_start;
    uint64_t cur_end;
    uint64_t busy_until;

    uint32_t corrupt_next; /* fault injection: corrupt the next n transmissions */
    uint64_t frames_ok;
    uint64_t frames_err;
    uint64_t busy_time_us;
    FILE *log;             /* candump -L style log, may be NULL */
} sim_bus_t;

void sim_bus_init(sim_bus_t *b, uint32_t bitrate);
int sim_bus_add_node(sim_bus_t *b);

/* Queue a frame that becomes ready at time ready_us. FG_ERR_BUSY if no mailbox is free. */
int sim_bus_tx(sim_bus_t *b, int node, const fg_can_frame_t *f, uint64_t ready_us);
/* Controller reset of one node: the RX FIFO is flushed and queued (not yet on-wire) frames are
 * dropped; a frame that is already being transmitted completes. */
void sim_bus_node_reset(sim_bus_t *b, int node);
/* Pop the oldest received frame. FG_ERR_BUSY if the FIFO is empty. */
int sim_bus_rx(sim_bus_t *b, int node, fg_can_frame_t *f);

/* Time of the next bus event, or UINT64_MAX when the bus is idle with nothing queued. */
uint64_t sim_bus_next_event(const sim_bus_t *b);
/* Process every event up to and including now_us. */
void sim_bus_advance(sim_bus_t *b, uint64_t now_us);

/* Exact on-wire length in bit times, including stuff bits and the 3-bit intermission. */
uint32_t sim_can_frame_bits(const fg_can_frame_t *f);

#endif /* SIM_CAN_H */

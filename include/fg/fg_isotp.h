/*
 * FlashGuard - ISO 15765-2 (ISO-TP) transport layer, classic CAN, normal addressing.
 *
 * One object serves one diagnostic channel:
 *   receive  : physical request id (SF / FF / CF) and optional functional id (SF only);
 *   transmit : response id, segmented with FF / CF under receiver flow control.
 * The receive and transmit state machines are independent (full duplex), as in
 * the standard.  All timing is driven by the now_us argument, so the module has
 * no hidden dependency on a clock and is exactly reproducible in simulation.
 */
#ifndef FG_ISOTP_H
#define FG_ISOTP_H

#include "fg_hal.h"

#define FG_ISOTP_FS_CTS 0u
#define FG_ISOTP_FS_WAIT 1u
#define FG_ISOTP_FS_OVFLW 2u

typedef enum {
    FG_TP_E_NONE = 0,
    FG_TP_E_TIMEOUT_BS,   /* sender: no flow control within N_Bs              */
    FG_TP_E_TIMEOUT_CR,   /* receiver: no consecutive frame within N_Cr       */
    FG_TP_E_TIMEOUT_AS,   /* sender: CAN controller refused the frame > N_As  */
    FG_TP_E_WRONG_SN,     /* receiver: consecutive frame with wrong sequence  */
    FG_TP_E_UNEXP_PDU,    /* receiver: SF/FF arrived during a reception       */
    FG_TP_E_RX_OVERFLOW,  /* receiver: announced length exceeds the buffer    */
    FG_TP_E_FC_OVFLW,     /* sender: peer reported buffer overflow            */
    FG_TP_E_FC_WFT,       /* sender: too many consecutive FC.WAIT             */
    FG_TP_E_FC_INVALID,   /* sender: reserved flow status                     */
    FG_TP_E_MALFORMED,    /* receiver: PDU shorter than its PCI announces     */
    FG_TP_E_COUNT
} fg_isotp_err_t;

typedef struct {
    uint32_t rx_id;       /* physical request identifier (also carries peer FC)  */
    uint32_t rx_func_id;  /* functional request identifier, 0 when unused        */
    uint32_t tx_id;       /* identifier for everything we transmit               */
    uint8_t block_size;   /* BS advertised in our flow control (0 = unlimited)   */
    uint8_t st_min;       /* STmin advertised in our flow control (raw encoding) */
    bool pad_frames;      /* pad every transmitted frame to 8 bytes              */
    uint8_t pad_byte;
    uint16_t n_bs_ms;     /* sender: wait for flow control                       */
    uint16_t n_cr_ms;     /* receiver: wait for consecutive frame                */
    uint16_t n_as_ms;     /* sender: wait for the CAN controller to accept       */
    uint8_t wft_max;      /* sender: tolerated consecutive FC.WAIT frames        */
} fg_isotp_cfg_t;

typedef struct {
    int (*can_tx)(void *ctx, const fg_can_frame_t *f);
    void (*on_rx)(void *ctx, const uint8_t *data, uint32_t len, bool functional);
    void (*on_error)(void *ctx, fg_isotp_err_t err, bool tx_side);
    void *ctx;
} fg_isotp_ops_t;

typedef enum { FG_TP_RX_IDLE = 0, FG_TP_RX_WAIT_CF } fg_tp_rx_state_t;
typedef enum {
    FG_TP_TX_IDLE = 0,
    FG_TP_TX_SEND_SF,
    FG_TP_TX_SEND_FF,
    FG_TP_TX_WAIT_FC,
    FG_TP_TX_SEND_CF
} fg_tp_tx_state_t;

typedef struct fg_isotp {
    fg_isotp_cfg_t cfg;
    fg_isotp_ops_t ops;

    uint8_t *rx_buf;
    uint32_t rx_cap;
    uint32_t rx_len;
    uint32_t rx_pos;
    uint8_t rx_sn;
    uint8_t rx_bs_cnt;
    uint64_t rx_deadline;
    fg_tp_rx_state_t rx_state;
    bool fc_pending;
    uint8_t fc_pending_fs;

    uint8_t *tx_buf;
    uint32_t tx_cap;
    uint32_t tx_len;
    uint32_t tx_pos;
    uint8_t tx_sn;
    uint8_t tx_bs;        /* block size granted by the peer */
    uint8_t tx_bs_left;
    uint32_t tx_stmin_us;
    uint8_t tx_wft;
    uint64_t tx_next_cf;
    uint64_t tx_deadline;
    fg_tp_tx_state_t tx_state;

    uint32_t errors[FG_TP_E_COUNT];
    uint32_t rx_messages;
    uint32_t tx_messages;
} fg_isotp_t;

void fg_isotp_init(fg_isotp_t *it, const fg_isotp_cfg_t *cfg, const fg_isotp_ops_t *ops,
                   uint8_t *rx_buf, uint32_t rx_cap, uint8_t *tx_buf, uint32_t tx_cap);
void fg_isotp_reset(fg_isotp_t *it);

/* Feed one received CAN frame. */
void fg_isotp_on_frame(fg_isotp_t *it, const fg_can_frame_t *f, uint64_t now_us);
/* Advance timers and push pending frames. */
void fg_isotp_poll(fg_isotp_t *it, uint64_t now_us);
/* Start transmitting a message (data is copied). FG_ERR_BUSY while a transmission is running. */
int fg_isotp_send(fg_isotp_t *it, const uint8_t *data, uint32_t len, uint64_t now_us);

bool fg_isotp_tx_busy(const fg_isotp_t *it);
bool fg_isotp_rx_busy(const fg_isotp_t *it);
/* Earliest time at which poll() has something to do, or UINT64_MAX. */
uint64_t fg_isotp_next_deadline(const fg_isotp_t *it, uint64_t now_us);

/* Raw STmin encoding (ISO 15765-2 table) to microseconds; reserved values map to 127 ms. */
uint32_t fg_isotp_stmin_to_us(uint8_t raw);

#endif /* FG_ISOTP_H */

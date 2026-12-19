/*
 * FlashGuard - the bootloader: power-up decision, diagnostic server, update services.
 *
 * Entry point of a real port:
 *
 *     fg_bl_start(...)          boot decision; hands over to an image or stays
 *     for (;;) fg_bl_poll(...)  CAN -> ISO-TP -> UDS -> programming engine
 *
 * UDS services served (ISO 14229-1), by session:
 *
 *   default + programming   0x10 session control   0x3E tester present   0x22 read data by id
 *                           0x11 ECU reset
 *   programming only        0x27 security access   0x2E write data by id (fingerprint 0xF15A)
 *                           0x31 routine control   0x34 request download  0x36 transfer data
 *                           0x37 request transfer exit
 *   (0x2E, 0x31, 0x34, 0x36 and 0x37 additionally require a granted SecurityAccess)
 *
 *   routines  0xFF00  erase the update target (long running, NRC 0x78 while it works)
 *             0xFF01  check programming dependencies: verify the downloaded image completely and,
 *                     only if it passes, commit it atomically (long running)
 */
#ifndef FG_BL_H
#define FG_BL_H

#include "fg_boot.h"
#include "fg_isotp.h"
#include "fg_prog.h"
#include "fg_sa.h"
#include "fg_uds.h"

#define FG_BL_TP_RX_CAP 1040u /* one TransferData request: SID + BSC + 1024 data bytes + margin */
#define FG_BL_TP_TX_CAP FG_UDS_RESP_MAX

#define FG_BL_START_IMAGE 0 /* control was handed to an application image */
#define FG_BL_START_STAY 1  /* the bootloader stays and serves diagnostics */

typedef struct {
    uint32_t rx_id;           /* physical request, e.g. 0x7E0   */
    uint32_t func_id;         /* functional request, e.g. 0x7DF */
    uint32_t tx_id;           /* response, e.g. 0x7E8           */
    uint8_t trial_boots;      /* attempts granted to a freshly installed image */
    uint32_t idle_timeout_ms; /* boot a valid image when no tester talks for this long; 0 = never */
    uint8_t hsm_key_id;       /* HSM slot of the SecurityAccess key */
    uint8_t tp_block_size;    /* flow control we advertise to the tester */
    uint8_t tp_st_min;
} fg_bl_cfg_t;

typedef enum { FG_BL_OP_NONE = 0, FG_BL_OP_ERASE, FG_BL_OP_VERIFY } fg_bl_op_t;

typedef struct fg_bl {
    fg_bl_cfg_t cfg;
    const fg_hal_t *hal;
    const fg_layout_t *lay;
    const fg_trust_t *trust;

    fg_meta_t meta;
    fg_boot_env_t env;
    fg_isotp_t tp;
    fg_uds_t uds;
    fg_sa_t sa;
    fg_prog_t prog;

    uint8_t tp_rx[FG_BL_TP_RX_CAP];
    uint8_t tp_tx[FG_BL_TP_TX_CAP];

    bool diag;                 /* true while the bootloader serves diagnostics */
    fg_bl_op_t op;             /* long-running routine being stepped */
    uint64_t last_activity_us;
    int boot_error;            /* FG_OK or the error that made the boot decision fail */
    fg_boot_decision_t decision;
    uint32_t n_tp_errors;
} fg_bl_t;

/* Power-up / reset entry.  Returns FG_BL_START_IMAGE (after hal->start_image), FG_BL_START_STAY,
 * or a negative FG_ERR_* when the boot control block cannot even be read. */
int fg_bl_start(fg_bl_t *bl, const fg_bl_cfg_t *cfg, const fg_hal_t *hal, const fg_layout_t *lay,
                const fg_trust_t *trust);

/* Run the bootloader's cooperative main loop body once. */
void fg_bl_poll(fg_bl_t *bl);

/* Earliest time at which fg_bl_poll() has something to do on its own, or UINT64_MAX. */
uint64_t fg_bl_next_deadline(const fg_bl_t *bl, uint64_t now_us);

static inline bool fg_bl_diag_active(const fg_bl_t *bl)
{
    return bl->diag;
}

#endif /* FG_BL_H */

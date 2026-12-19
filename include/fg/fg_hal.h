/*
 * FlashGuard - hardware abstraction layer.
 *
 * The bootloader core (src/proto, src/boot) is written exclusively against this
 * interface.  A production port implements it for a concrete MCU; this
 * repository implements it on top of the simulator in sim/.
 */
#ifndef FG_HAL_H
#define FG_HAL_H

#include "fg_types.h"

/* Classic CAN (ISO 11898-1) data frame with 11-bit identifier. */
typedef struct {
    uint32_t id;
    uint8_t dlc;
    uint8_t data[8];
} fg_can_frame_t;

typedef struct fg_hal {
    void *ctx;

    /* Memory-mapped NOR flash.  erase works on the whole sector at sector_addr. */
    int (*flash_read)(void *ctx, uint32_t addr, void *dst, uint32_t len);
    int (*flash_write)(void *ctx, uint32_t addr, const void *src, uint32_t len);
    int (*flash_erase)(void *ctx, uint32_t sector_addr);

    /* One-time-programmable fuses: monotonic security version and key revocation mask. */
    uint32_t (*otp_svn_get)(void *ctx);
    int (*otp_svn_burn_to)(void *ctx, uint32_t svn);
    uint32_t (*otp_revoked_get)(void *ctx);

    /* True random number generator. */
    void (*trng_fill)(void *ctx, uint8_t *dst, size_t n);

    /* Hardware security module: AES-128-CMAC with a non-exportable key slot. */
    int (*hsm_cmac)(void *ctx, uint8_t key_id, const uint8_t *msg, size_t len, uint8_t mac[16]);

    /* Free-running microsecond time base. */
    uint64_t (*now_us)(void *ctx);

    /* CAN controller.  can_tx returns FG_OK or FG_ERR_BUSY (mailboxes full);
     * can_rx returns FG_OK and a frame, or FG_ERR_BUSY when the FIFO is empty. */
    int (*can_tx)(void *ctx, const fg_can_frame_t *f);
    int (*can_rx)(void *ctx, fg_can_frame_t *f);
    /* Frames still waiting in (or being sent from) the transmit mailboxes: a reset must not
     * start while a response is still on its way out. */
    int (*can_tx_pending)(void *ctx);

    /* One 32-bit word of RAM that survives a software reset but not a power cycle. */
    uint32_t (*noinit_get)(void *ctx);
    void (*noinit_set)(void *ctx, uint32_t value);

    /* Request a system reset / hand control to a verified application image. */
    void (*system_reset)(void *ctx);
    void (*start_image)(void *ctx, uint32_t slot);
} fg_hal_t;

#endif /* FG_HAL_H */

/*
 * FlashGuard - programming engine: the erase / download / verify / commit state machine behind
 * UDS routines 0xFF00 / 0xFF01 and services 0x34 / 0x36 / 0x37.
 *
 *            erase(FF00)        RequestDownload      last block        TransferExit
 *   IDLE ----------------> ERASING --> ERASED ------> DOWNLOADING ----------------> DOWNLOADED
 *     ^                                                                                  |
 *     |   any error, session change                                  check deps (FF01)   v
 *     +---------------------------------------------------------- VERIFYING --> COMMITTED
 *
 * Safety properties (all exercised by the power-loss campaign):
 *   - the update target is never the only CONFIRMED image: the last known-good fallback survives
 *     every update, whatever happens to it;
 *   - the target is marked WRITING in the boot control block BEFORE its first sector is erased, so
 *     an interrupted update can never be mistaken for a bootable image;
 *   - the only commit that can make new code bootable is ONE atomic boot-control-block record
 *     (state PENDING, active slot, trial counter, version, SVN, fingerprint), written after the
 *     complete signature / anti-rollback / hash verification of the image in flash;
 *   - every programmed page is read back and compared;
 *   - the tester can only reach the "update window", never the bootloader, the control block or
 *     the active image.
 */
#ifndef FG_PROG_H
#define FG_PROG_H

#include "fg_boot.h"

#define FG_PROG_MAX_BLOCK 1024u /* data bytes per TransferData request */

typedef enum {
    FG_PROG_IDLE = 0,
    FG_PROG_ERASING,
    FG_PROG_ERASED,
    FG_PROG_DOWNLOADING,
    FG_PROG_DOWNLOADED,
    FG_PROG_VERIFYING,
    FG_PROG_COMMITTED
} fg_prog_state_t;

typedef struct {
    fg_boot_env_t *env;
    fg_prog_state_t state;
    uint8_t target;               /* slot being reprogrammed */
    bool fingerprint_set;
    uint8_t fingerprint[16];

    uint32_t erase_next;          /* next sector (index within the slot) to erase */
    uint32_t total;               /* announced download length */
    uint32_t received;            /* bytes programmed so far */
    uint8_t next_bsc;             /* block sequence counter expected next */
    bool have_last;
    uint8_t last_bsc;
    uint16_t last_len;
    uint32_t last_crc;

    fg_verify_result_t last_verify;
    uint32_t pages_programmed;
    uint32_t sectors_erased;
} fg_prog_t;

void fg_prog_init(fg_prog_t *p, fg_boot_env_t *env);

/* Abort whatever is in progress (session change, reset request): back to IDLE. */
void fg_prog_abort(fg_prog_t *p);

/* Slot that an update would overwrite, given the persistent state (never the only CONFIRMED one). */
uint8_t fg_prog_select_target(const fg_bcb_t *b);

/* DID 0xF15A */
int fg_prog_set_fingerprint(fg_prog_t *p, const uint8_t fp[16]);

/* Routine 0xFF00.  Returns 0 or an NRC; the erase itself is advanced by fg_prog_step(). */
int fg_prog_begin_erase(fg_prog_t *p);
/* Routine 0xFF01.  Returns 0 or an NRC; verification and commit run in fg_prog_step(). */
int fg_prog_begin_verify(fg_prog_t *p);

/* Advance the running long operation by one bounded step.
 * Returns true when it finished; *nrc is then 0 (success) or the negative response code. */
bool fg_prog_step(fg_prog_t *p, uint8_t *nrc);

/* Service 0x34: addr/len in the logical update window. Returns 0 or an NRC. */
int fg_prog_request_download(fg_prog_t *p, uint32_t addr, uint32_t len);
/* Service 0x36. Returns 0 or an NRC. */
int fg_prog_transfer(fg_prog_t *p, uint8_t bsc, const uint8_t *data, uint16_t len);
/* Service 0x37. Returns 0 or an NRC. */
int fg_prog_transfer_exit(fg_prog_t *p);

#endif /* FG_PROG_H */

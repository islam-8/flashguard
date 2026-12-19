/*
 * FlashGuard simulation - the tester's complete reprogramming procedure over UDS.
 *
 *   detect (22 F180)  ->  [application: 10 03, 85 02, 28 03 01, 10 02 -> ECU resets into the BL]
 *   10 02  27 11/12  2E F15A  31 01 FF00  34  36 x N  37  31 01 FF01  11 01  -> wait for new SW
 *
 * It is what a workshop tester or an OTA client does, written against the blocking request
 * primitive of the virtual world.  Every step reports where and why it failed.
 */
#ifndef SIM_FLASHER_H
#define SIM_FLASHER_H

#include "sim_world.h"

typedef enum {
    FLASH_STEP_NONE = 0,
    FLASH_STEP_DETECT,
    FLASH_STEP_EXT_SESSION,
    FLASH_STEP_DTC_OFF,
    FLASH_STEP_COMM_OFF,
    FLASH_STEP_PROG_SESSION_APP,
    FLASH_STEP_WAIT_BOOTLOADER,
    FLASH_STEP_PROG_SESSION,
    FLASH_STEP_SEED,
    FLASH_STEP_KEY,
    FLASH_STEP_FINGERPRINT,
    FLASH_STEP_ERASE,
    FLASH_STEP_REQUEST_DOWNLOAD,
    FLASH_STEP_TRANSFER,
    FLASH_STEP_TRANSFER_EXIT,
    FLASH_STEP_VERIFY_COMMIT,
    FLASH_STEP_RESET,
    FLASH_STEP_WAIT_SOFTWARE,
    FLASH_STEP_DONE
} sim_flash_step_t;

typedef struct {
    uint32_t block_len;        /* data bytes per TransferData (<= 1024), 0 = 1024 */
    uint8_t fingerprint[16];
    sim_flash_step_t stop_before; /* stop (successfully) before this step, FLASH_STEP_NONE = never */
    bool wrong_key;            /* send a deliberately wrong key */
} sim_flash_opts_t;

typedef struct {
    sim_flash_step_t failed_step; /* FLASH_STEP_NONE when everything worked */
    uint8_t nrc;                  /* negative response code of the failing step, 0 if none */
    bool timeout;                 /* the failing step got no response */
    bool stopped;                 /* stopped on request (opts.stop_before) */
    uint32_t n_blocks;            /* TransferData requests sent */
    uint32_t n_pending;           /* NRC 0x78 seen over the whole procedure */
    uint64_t t_start_us;
    uint64_t t_end_us;
    uint8_t running_slot;         /* after the procedure: slot reported by DID F1A0 (0xFF if unknown) */
    uint32_t running_version;     /* after the procedure: DID F189 */
} sim_flash_report_t;

const char *sim_flash_step_name(sim_flash_step_t s);
void sim_flash_default_opts(sim_flash_opts_t *o);

/* Run the whole procedure.  Returns 0 on success (or when stopped on request), -1 on failure. */
int sim_flash_image(sim_world_t *w, const uint8_t *img, uint32_t len, const sim_flash_opts_t *o,
                    sim_flash_report_t *rep);

/* One-shot helpers shared by tests: send a request and return the response (positive or not). */
sim_req_status_t sim_uds(sim_world_t *w, const uint8_t *req, uint32_t len, uint8_t *resp,
                         uint32_t *resp_len);
/* SecurityAccess exchange (27 11, then 27 12 with the correct key - or a deliberately wrong one).
 * Returns 0 when the server ends up unlocked, the NRC of the request that was refused, 0xFF for
 * an unexpected positive response, or -1 when the ECU does not answer. */
int sim_uds_unlock(sim_world_t *w, bool wrong_key);
/* Read a data identifier; returns data length (>= 0) or -(NRC) / -1000 on timeout. */
int sim_uds_rdbi(sim_world_t *w, uint16_t did, uint8_t *data, uint32_t cap);

#endif /* SIM_FLASHER_H */

/*
 * FlashGuard simulation - application model.
 *
 * Stands in for the ECU's real application software.  It is configured by an 8-byte descriptor
 * at the start of the signed payload (see fg_make_app_payload):
 *
 *     'F' 'G' 'A' 'P'  behaviour(1)  reserved(1)  confirm_after_ms(2, little endian)
 *
 * Behaviours (what a trial boot has to cope with):
 *   GOOD           serves diagnostics and confirms itself after confirm_after_ms
 *   NEVER_CONFIRMS healthy, but never calls confirm: the trial boots run out
 *   CRASH          resets itself (watchdog) shortly after start, before it can confirm
 *   HANG           deadlocks right after start: silent on CAN until the watchdog resets it
 *
 * Diagnostics: 0x10 (extended / programming), 0x11, 0x22, 0x28, 0x3E, 0x85.  A request for the
 * programming session is answered, then the application leaves a request in no-init RAM and
 * resets into the bootloader, exactly like a production ECU.
 */
#ifndef SIM_APP_H
#define SIM_APP_H

#include "fg/fg_boot.h"
#include "fg/fg_isotp.h"
#include "fg/fg_uds.h"
#include "sim_platform.h"

typedef enum {
    SIM_APP_GOOD = 0,
    SIM_APP_NEVER_CONFIRMS = 1,
    SIM_APP_CRASH = 2,
    SIM_APP_HANG = 3
} sim_app_behaviour_t;

#define SIM_APP_CRASH_AFTER_MS 50u
#define SIM_APP_WATCHDOG_MS 500u

typedef struct sim_app {
    sim_platform_t *plat;
    fg_meta_t meta;
    fg_boot_env_t env;
    uint8_t slot;
    uint8_t behaviour;
    uint16_t confirm_ms;
    uint32_t sw_version;
    uint64_t boot_us;
    bool confirmed;
    bool running;

    fg_isotp_t tp;
    fg_uds_t uds;
    uint8_t tp_rx[64];
    uint8_t tp_tx[FG_UDS_RESP_MAX];

    bool prog_pending;   /* programming session accepted: reset into the bootloader after the answer */
    bool reset_pending;  /* ECU reset requested */
    bool comm_disabled;  /* 0x28 */
    bool dtc_off;        /* 0x85 */
} sim_app_t;

/* Start the application that was just handed control in `slot`. */
int sim_app_start(sim_app_t *a, sim_platform_t *p, const fg_layout_t *lay, const fg_trust_t *trust,
                  uint8_t slot, uint32_t rx_id, uint32_t func_id, uint32_t tx_id);
void sim_app_poll(sim_app_t *a);
uint64_t sim_app_next_deadline(const sim_app_t *a, uint64_t now_us);

#endif /* SIM_APP_H */

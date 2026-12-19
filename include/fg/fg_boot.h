/*
 * FlashGuard - boot manager: A/B slot selection, trial boots, rollback, anti-rollback reconciliation.
 *
 * Slot life cycle (persisted in the BCB):
 *
 *   EMPTY --erase--> WRITING --verify+commit--> PENDING --app confirms--> CONFIRMED
 *                       |                          |  trial boots exhausted,
 *                       |                          |  or verification fails
 *                       |                          v
 *                       +-----------------------> INVALID
 *
 *  - A slot is bootable only in state CONFIRMED or PENDING, and only after the
 *    full verification chain (see fg_image.h) succeeded in THIS boot.
 *  - A PENDING slot gets `trial_boots` attempts.  The counter is decremented and
 *    persisted BEFORE control is handed over, so a crashing or hanging image
 *    cannot loop forever: after the last attempt the slot becomes INVALID and the
 *    previous CONFIRMED slot is selected (rollback).
 *  - The OTP security-version counter is advanced only when an image is
 *    CONFIRMED, never at install time, so a faulty update can still be rolled
 *    back.  If power fails between the BCB commit and the fuse burn, the next
 *    boot repeats the burn (reconciliation).
 */
#ifndef FG_BOOT_H
#define FG_BOOT_H

#include "fg_image.h"
#include "fg_meta.h"

#define FG_PROG_REQUEST_MAGIC 0x50524F47u /* "PROG": application asks the bootloader to stay */

typedef enum {
    FG_STAY_NONE = 0,
    FG_STAY_REQUESTED,      /* the application requested a programming session */
    FG_STAY_NO_VALID_IMAGE  /* neither slot is bootable */
} fg_stay_reason_t;

typedef struct {
    const fg_hal_t *hal;
    const fg_layout_t *lay;
    const fg_trust_t *trust;
    fg_meta_t *meta;
    uint8_t trial_boots; /* attempts granted to a freshly installed image */
} fg_boot_env_t;

typedef struct {
    bool run;                      /* true: hand over to `slot` */
    uint8_t slot;
    fg_stay_reason_t reason;       /* valid when run == false */
    fg_verify_result_t verify[2];  /* last verification result per slot, FG_VR_OK if not evaluated */
    bool evaluated[2];
} fg_boot_decision_t;

/* Burn the OTP counter up to the highest SVN of any CONFIRMED slot (idempotent). */
int fg_boot_reconcile_otp(fg_boot_env_t *env);

/* Reconcile, then choose what to run.  Persists every state change it makes. */
int fg_boot_decide(fg_boot_env_t *env, bool programming_requested, fg_boot_decision_t *out);

/* Called by the application once it considers itself healthy. Idempotent. */
int fg_boot_confirm(fg_boot_env_t *env);

#endif /* FG_BOOT_H */

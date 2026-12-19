/*
 * FlashGuard - UDS SecurityAccess (0x27) for the bootloader: seed/key challenge-response with a
 * persistent attempt counter and a lock-out delay.
 *
 *   key = AES-128-CMAC(K_sa, 0x01 || seed)       K_sa lives inside the HSM and is never exported
 *
 *   - every sendKey first increments the attempt counter AND persists it in the boot control
 *     block, only then compares: cutting the power during a guess cannot refund the attempt;
 *   - a successful sendKey clears the counter;
 *   - the third consecutive failure answers NRC 0x36 and starts a lock-out; during the lock-out
 *     requestSeed answers NRC 0x37.  The lock-out is restarted after every power-up that still
 *     finds an exhausted counter, so a reset is no way around it;
 *   - a seed is single use and dies with the session.
 */
#ifndef FG_SA_H
#define FG_SA_H

#include "fg_meta.h"

#define FG_SA_SEED_LEN 16u
#define FG_SA_KEY_LEN 16u
#define FG_SA_MAX_ATTEMPTS 3u
#define FG_SA_LOCKOUT_MS 10000u

typedef struct {
    const fg_hal_t *hal;
    fg_meta_t *meta;
    uint8_t hsm_key_id;
    uint8_t seed[FG_SA_SEED_LEN];
    bool seed_valid;
    uint8_t fails;              /* working copy of the persistent attempt counter */
    uint64_t lockout_until_us;  /* 0 when no lock-out is running */
} fg_sa_t;

void fg_sa_init(fg_sa_t *sa, const fg_hal_t *hal, fg_meta_t *meta, uint8_t hsm_key_id,
                uint64_t now_us);

/* Drop an outstanding seed (session change). */
void fg_sa_reset_challenge(fg_sa_t *sa);

/* Expected key for a seed: what a tester must compute (exposed for the simulator and the tests). */
int fg_sa_compute_key(const fg_hal_t *hal, uint8_t hsm_key_id, const uint8_t seed[FG_SA_SEED_LEN],
                      uint8_t key[FG_SA_KEY_LEN]);

/* requestSeed.  Returns 0 or an NRC.  An already unlocked server answers with an all-zero seed. */
int fg_sa_request_seed(fg_sa_t *sa, bool unlocked, uint8_t seed[FG_SA_SEED_LEN], uint64_t now_us);

/* sendKey.  Returns 0 when access is granted, otherwise an NRC. */
int fg_sa_send_key(fg_sa_t *sa, const uint8_t key[FG_SA_KEY_LEN], uint64_t now_us);

#endif /* FG_SA_H */

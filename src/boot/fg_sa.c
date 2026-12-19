/* FlashGuard - SecurityAccess seed/key with persistent attempt counter and lock-out. */
#include "fg/fg_sa.h"

#include <string.h>

#include "fg/fg_cmac.h"
#include "fg/fg_uds.h"

static uint64_t ms_to_us(uint32_t ms)
{
    return (uint64_t)ms * 1000u;
}

void fg_sa_init(fg_sa_t *sa, const fg_hal_t *hal, fg_meta_t *meta, uint8_t hsm_key_id,
                uint64_t now_us)
{
    memset(sa, 0, sizeof(*sa));
    sa->hal = hal;
    sa->meta = meta;
    sa->hsm_key_id = hsm_key_id;
    sa->fails = meta->cur.sa_fail_count;
    if (sa->fails >= FG_SA_MAX_ATTEMPTS) {
        /* an exhausted counter found at power-up: the delay starts again */
        sa->lockout_until_us = now_us + ms_to_us(FG_SA_LOCKOUT_MS);
    }
}

void fg_sa_reset_challenge(fg_sa_t *sa)
{
    sa->seed_valid = false;
    memset(sa->seed, 0, sizeof(sa->seed));
}

int fg_sa_compute_key(const fg_hal_t *hal, uint8_t hsm_key_id, const uint8_t seed[FG_SA_SEED_LEN],
                      uint8_t key[FG_SA_KEY_LEN])
{
    uint8_t msg[1u + FG_SA_SEED_LEN];

    msg[0] = 0x01u; /* domain separation: this HSM key is only ever used for SecurityAccess */
    memcpy(&msg[1], seed, FG_SA_SEED_LEN);
    return hal->hsm_cmac(hal->ctx, hsm_key_id, msg, sizeof(msg), key);
}

/* Persist the working attempt counter in the boot control block. */
static int persist_fails(fg_sa_t *sa, uint8_t value)
{
    fg_bcb_t next = sa->meta->cur;

    if (next.sa_fail_count == value) {
        return FG_OK; /* nothing to write: saves flash wear on the happy path */
    }
    next.sa_fail_count = value;
    return fg_meta_commit(sa->meta, &next);
}

static bool locked_out(fg_sa_t *sa, uint64_t now_us)
{
    if (sa->lockout_until_us == 0u) {
        return false;
    }
    if (now_us >= sa->lockout_until_us) {
        sa->lockout_until_us = 0;
        /* after the delay exactly one more attempt is granted before the next lock-out */
        if (sa->fails >= FG_SA_MAX_ATTEMPTS) {
            sa->fails = (uint8_t)(FG_SA_MAX_ATTEMPTS - 1u);
        }
        return false;
    }
    return true;
}

int fg_sa_request_seed(fg_sa_t *sa, bool unlocked, uint8_t seed[FG_SA_SEED_LEN], uint64_t now_us)
{
    if (locked_out(sa, now_us)) {
        return FG_NRC_DELAY_NOT_EXPIRED;
    }
    if (unlocked) {
        memset(seed, 0, FG_SA_SEED_LEN); /* ISO 14229-1: an unlocked server answers with a zero seed */
        return 0;
    }
    sa->hal->trng_fill(sa->hal->ctx, sa->seed, FG_SA_SEED_LEN);
    sa->seed_valid = true;
    memcpy(seed, sa->seed, FG_SA_SEED_LEN);
    return 0;
}

int fg_sa_send_key(fg_sa_t *sa, const uint8_t key[FG_SA_KEY_LEN], uint64_t now_us)
{
    uint8_t expect[FG_SA_KEY_LEN];
    uint8_t attempt;
    bool ok;

    if (!sa->seed_valid) {
        return FG_NRC_REQUEST_SEQUENCE_ERROR;
    }
    if (locked_out(sa, now_us)) {
        return FG_NRC_DELAY_NOT_EXPIRED;
    }
    sa->seed_valid = false; /* a seed answers exactly one key */

    attempt = (uint8_t)(sa->fails + 1u);
    if (attempt < sa->fails) { /* counter saturated at 255: stay saturated */
        attempt = sa->fails;
    }
    if (persist_fails(sa, attempt) != FG_OK) {
        return FG_NRC_CONDITIONS_NOT_CORRECT; /* the attempt could not be recorded: refuse to compare */
    }
    sa->fails = attempt;

    if (fg_sa_compute_key(sa->hal, sa->hsm_key_id, sa->seed, expect) != FG_OK) {
        return FG_NRC_CONDITIONS_NOT_CORRECT;
    }
    ok = fg_ct_equal(expect, key, FG_SA_KEY_LEN);
    memset(expect, 0, sizeof(expect));
    memset(sa->seed, 0, sizeof(sa->seed));

    if (ok) {
        sa->fails = 0;
        sa->lockout_until_us = 0;
        if (persist_fails(sa, 0) != FG_OK) {
            return FG_NRC_CONDITIONS_NOT_CORRECT;
        }
        return 0;
    }
    if (sa->fails >= FG_SA_MAX_ATTEMPTS) {
        sa->lockout_until_us = now_us + ms_to_us(FG_SA_LOCKOUT_MS);
        return FG_NRC_EXCEEDED_ATTEMPTS;
    }
    return FG_NRC_INVALID_KEY;
}

/* FlashGuard - boot manager. */
#include "fg/fg_boot.h"

#include <string.h>

int fg_boot_reconcile_otp(fg_boot_env_t *env)
{
    const fg_bcb_t *b = &env->meta->cur;
    uint32_t want = env->hal->otp_svn_get(env->hal->ctx);
    unsigned s;

    for (s = 0; s < 2u; s++) {
        if (b->state[s] == FG_SS_CONFIRMED && b->slot_svn[s] > want) {
            want = b->slot_svn[s];
        }
    }
    if (want > env->hal->otp_svn_get(env->hal->ctx)) {
        return env->hal->otp_svn_burn_to(env->hal->ctx, want);
    }
    return FG_OK;
}

int fg_boot_decide(fg_boot_env_t *env, bool programming_requested, fg_boot_decision_t *out)
{
    fg_bcb_t next;
    bool changed = false;
    int chosen = -1;
    uint8_t order[2];
    unsigned i;
    int rc;

    memset(out, 0, sizeof(*out));
    out->reason = FG_STAY_NONE;

    rc = fg_boot_reconcile_otp(env);
    if (rc != FG_OK) {
        return rc;
    }
    if (programming_requested) {
        out->run = false;
        out->reason = FG_STAY_REQUESTED;
        return FG_OK;
    }

    next = env->meta->cur;
    order[0] = (next.active_slot <= FG_SLOT_B) ? next.active_slot : (uint8_t)FG_SLOT_A;
    order[1] = (uint8_t)fg_other_slot(order[0]);

    for (i = 0; i < 2u && chosen < 0; i++) {
        const uint8_t s = order[i];
        fg_verify_result_t r;

        if (next.state[s] == FG_SS_CONFIRMED) {
            r = fg_img_verify(env->hal, env->lay, env->trust, s, NULL);
            out->verify[s] = r;
            out->evaluated[s] = true;
            if (r == FG_VR_OK) {
                chosen = (int)s;
            } else {
                next.state[s] = FG_SS_INVALID;
                changed = true;
            }
        } else if (next.state[s] == FG_SS_PENDING) {
            if (next.trial_left == 0u) {
                /* the new image used up its trial boots without confirming: roll back */
                next.state[s] = FG_SS_INVALID;
                changed = true;
                continue;
            }
            r = fg_img_verify(env->hal, env->lay, env->trust, s, NULL);
            out->verify[s] = r;
            out->evaluated[s] = true;
            if (r == FG_VR_OK) {
                next.trial_left--; /* persisted before the hand-over */
                changed = true;
                chosen = (int)s;
            } else {
                next.state[s] = FG_SS_INVALID;
                next.trial_left = 0;
                changed = true;
            }
        }
    }

    if (chosen >= 0 && next.active_slot != (uint8_t)chosen) {
        next.active_slot = (uint8_t)chosen;
        changed = true;
    }
    if (changed) {
        rc = fg_meta_commit(env->meta, &next);
        if (rc != FG_OK) {
            return rc; /* never run an image whose trial accounting could not be persisted */
        }
    }
    if (chosen >= 0) {
        out->run = true;
        out->slot = (uint8_t)chosen;
    } else {
        out->run = false;
        out->reason = FG_STAY_NO_VALID_IMAGE;
    }
    return FG_OK;
}

int fg_boot_confirm(fg_boot_env_t *env)
{
    fg_bcb_t next = env->meta->cur;
    const uint8_t a = next.active_slot;
    int rc;

    if (a > FG_SLOT_B) {
        return FG_ERR_STATE;
    }
    if (next.state[a] == FG_SS_CONFIRMED) {
        return fg_boot_reconcile_otp(env);
    }
    if (next.state[a] != FG_SS_PENDING) {
        return FG_ERR_STATE;
    }
    next.state[a] = FG_SS_CONFIRMED;
    next.trial_left = 0;
    rc = fg_meta_commit(env->meta, &next);
    if (rc != FG_OK) {
        return rc;
    }
    return fg_boot_reconcile_otp(env); /* commit first, then burn: a lost burn is redone at boot */
}

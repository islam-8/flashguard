#include "sim_otp.h"

#include <string.h>

#include "fg/fg_types.h"

void sim_otp_init(sim_otp_t *o)
{
    memset(o, 0, sizeof(*o));
    memset(o->svn_fuses, 0xFF, sizeof(o->svn_fuses));
    o->key_fuses = 0xFFu;
}

uint32_t sim_otp_svn_get(void *ctx)
{
    const sim_otp_t *o = (const sim_otp_t *)ctx;
    uint32_t i, zeros = 0;

    for (i = 0; i < 256u; i++) {
        if (((o->svn_fuses[i / 8u] >> (i % 8u)) & 1u) == 0u) {
            zeros++;
        }
    }
    return zeros;
}

/* Burn one fuse; honours an armed power cut (variant 0: before, 1: after the burn). */
static void burn_bit(sim_otp_t *o, uint8_t *byte, unsigned bit, uint32_t tag)
{
    uint32_t variant = 0;
    const bool cut = (o->power != NULL) &&
                     sim_power_begin_op(o->power, SIM_OP_OTP_BURN, tag, 1u, &variant);
    if (cut) {
        if (variant != 0u) {
            *byte = (uint8_t)(*byte & (uint8_t)~(1u << bit));
        }
        sim_power_cut(o->power);
    }
    *byte = (uint8_t)(*byte & (uint8_t)~(1u << bit));
    o->n_burns++;
}

int sim_otp_svn_burn_to(void *ctx, uint32_t svn)
{
    sim_otp_t *o = (sim_otp_t *)ctx;
    uint32_t cur = sim_otp_svn_get(o);

    if (svn > SIM_OTP_SVN_MAX) {
        o->violations++;
        return FG_ERR_RANGE;
    }
    while (cur < svn) {
        burn_bit(o, &o->svn_fuses[cur / 8u], cur % 8u, cur);
        cur++;
    }
    return FG_OK;
}

uint32_t sim_otp_revoked_get(void *ctx)
{
    const sim_otp_t *o = (const sim_otp_t *)ctx;
    return (uint32_t)(uint8_t)~o->key_fuses;
}

int sim_otp_revoke_key(sim_otp_t *o, uint8_t key_id)
{
    if (key_id > 7u) {
        o->violations++;
        return FG_ERR_RANGE;
    }
    if (((o->key_fuses >> key_id) & 1u) != 0u) {
        burn_bit(o, &o->key_fuses, key_id, 0x1000u + key_id);
    }
    return FG_OK;
}

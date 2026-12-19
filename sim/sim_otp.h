/*
 * FlashGuard simulation - one-time-programmable fuse bank.
 *
 *   - 256 anti-rollback fuses used as a thermometer code: the security version
 *     number (SVN) is the count of blown fuses and can never decrease;
 *   - 8 key-revocation fuses, one per trust anchor.
 *
 * Every fuse burn is an atomic persistent operation (either blown or not) that
 * participates in the power-loss campaign.
 */
#ifndef SIM_OTP_H
#define SIM_OTP_H

#include "sim_power.h"

#define SIM_OTP_SVN_MAX 255u

typedef struct sim_otp {
    uint8_t svn_fuses[32];
    uint8_t key_fuses;
    sim_power_t *power;
    uint64_t n_burns;
    uint32_t violations;
} sim_otp_t;

void sim_otp_init(sim_otp_t *o);

/* HAL-compatible accessors (ctx is a sim_otp_t*). */
uint32_t sim_otp_svn_get(void *ctx);
int sim_otp_svn_burn_to(void *ctx, uint32_t svn);
uint32_t sim_otp_revoked_get(void *ctx);

/* Provisioning-side operation: permanently revoke trust anchor key_id (0..7). */
int sim_otp_revoke_key(sim_otp_t *o, uint8_t key_id);

#endif /* SIM_OTP_H */

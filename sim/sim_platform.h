/*
 * FlashGuard simulation - a complete simulated MCU platform behind the HAL.
 *
 * Persistent state (survives any power cycle): NOR flash, OTP fuses, HSM keys.
 * Volatile state: the no-init RAM word, the CPU clock, the CAN controller.
 *
 * The platform also contains the SAFETY ORACLE: every time software hands
 * control to an application image, the oracle re-verifies - independently of
 * the bootloader's own decision logic - that the image passes the whole
 * verification chain and that the boot control block marks it bootable.  A
 * bootloader bug that would run an unverified image therefore shows up as an
 * oracle violation, which every test and fault campaign asserts to be zero.
 */
#ifndef SIM_PLATFORM_H
#define SIM_PLATFORM_H

#include "fg/fg_hal.h"
#include "fg/fg_image.h"
#include "fg/fg_layout.h"
#include "sim_can.h"
#include "sim_flash.h"
#include "sim_otp.h"
#include "sim_power.h"

typedef struct sim_platform {
    sim_flash_t flash;
    sim_otp_t otp;
    sim_power_t power;
    uint64_t cpu_us;
    uint64_t rng_state;
    uint64_t seed;
    uint32_t boot_count;
    uint8_t hsm_key[4][16];
    uint32_t noinit;

    sim_bus_t *bus;
    int bus_node;

    bool reset_requested;
    int started_slot; /* -1 when no image was started since the last power cycle */
    uint32_t image_starts;

    const fg_layout_t *layout;
    const fg_trust_t *trust;
    uint32_t oracle_violations;
    char oracle_msg[120];

    fg_hal_t hal;
} sim_platform_t;

int sim_platform_init(sim_platform_t *p, const fg_layout_t *lay, uint32_t flash_base,
                      uint32_t flash_size, const fg_trust_t *trust, uint64_t seed);
void sim_platform_free(sim_platform_t *p);

/* New platform that shares nothing with src but carries identical persistent state. */
int sim_platform_clone_persistent(sim_platform_t *dst, const sim_platform_t *src);

/* Cold start: volatile state is lost, persistent state is kept. */
void sim_platform_power_cycle(sim_platform_t *p);

void sim_platform_attach_bus(sim_platform_t *p, sim_bus_t *bus, int node);

/* Run fn under an armed power cut; returns 1 if the power was cut inside it, else 0. */
typedef void (*sim_guarded_fn)(void *arg);
int sim_platform_guarded(sim_platform_t *p, sim_guarded_fn fn, void *arg);

#endif /* SIM_PLATFORM_H */

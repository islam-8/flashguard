/*
 * FlashGuard simulation - a complete ECU: simulated MCU platform + bootloader + application.
 *
 * The same code that would run on a target executes here: fg_bl_start / fg_bl_poll for the
 * bootloader and the sim_app model for an application image.  A reset (requested by software,
 * a watchdog, or a UDS ECUReset) re-enters the bootloader, which decides what runs next; a power
 * cycle additionally clears no-init RAM.  Boot time is modelled (boot ROM + one Ed25519/SHA-256
 * verification per image the bootloader had to evaluate).
 */
#ifndef SIM_ECU_H
#define SIM_ECU_H

#include "fg/fg_bl.h"
#include "sim_app.h"
#include "sim_platform.h"

#define SIM_BOOT_BASE_US 8000u
#define SIM_VERIFY_US 25000u

typedef enum { SIM_ECU_OFF = 0, SIM_ECU_BL, SIM_ECU_APP, SIM_ECU_DEAD } sim_ecu_mode_t;

typedef struct sim_ecu {
    sim_platform_t plat;
    sim_bus_t *bus;
    int node;
    fg_bl_cfg_t cfg;
    const fg_layout_t *lay;
    const fg_trust_t *trust;
    fg_bl_t bl;
    sim_app_t app;
    sim_ecu_mode_t mode;
    uint64_t last_step_us;
    uint64_t seen_rx;
    uint32_t n_boots;       /* number of times the bootloader was entered */
    uint32_t n_app_starts;
    int running_slot;       /* slot of the running application, -1 in the bootloader */
} sim_ecu_t;

/* Production-like defaults: 0x7E0 / 0x7DF request, 0x7E8 response, 3 trial boots, 10 s idle boot. */
void sim_ecu_default_cfg(fg_bl_cfg_t *c);

int sim_ecu_init(sim_ecu_t *e, const fg_layout_t *lay, uint32_t flash_base, uint32_t flash_size,
                 const fg_trust_t *trust, uint64_t seed, sim_bus_t *bus, const fg_bl_cfg_t *cfg);
void sim_ecu_free(sim_ecu_t *e);

void sim_ecu_power_on(sim_ecu_t *e, uint64_t now_us);
void sim_ecu_power_off(sim_ecu_t *e);

void sim_ecu_step(sim_ecu_t *e, uint64_t now_us);
/* Time at which the ECU wants to run next, or UINT64_MAX. */
uint64_t sim_ecu_next_wake(const sim_ecu_t *e, uint64_t now_us);

#endif /* SIM_ECU_H */

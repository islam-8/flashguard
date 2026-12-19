/* FlashGuard simulation - ECU model (see sim_ecu.h). */
#include "sim_ecu.h"

#include <string.h>

#include "sim_provision.h"

void sim_ecu_default_cfg(fg_bl_cfg_t *c)
{
    memset(c, 0, sizeof(*c));
    c->rx_id = 0x7E0;
    c->func_id = 0x7DF;
    c->tx_id = 0x7E8;
    c->trial_boots = 3;
    c->idle_timeout_ms = 10000;
    c->hsm_key_id = 0;
    c->tp_block_size = 0;
    c->tp_st_min = 0;
}

int sim_ecu_init(sim_ecu_t *e, const fg_layout_t *lay, uint32_t flash_base, uint32_t flash_size,
                 const fg_trust_t *trust, uint64_t seed, sim_bus_t *bus, const fg_bl_cfg_t *cfg)
{
    int rc;

    memset(e, 0, sizeof(*e));
    rc = sim_platform_init(&e->plat, lay, flash_base, flash_size, trust, seed);
    if (rc != FG_OK) {
        return rc;
    }
    e->bus = bus;
    e->node = sim_bus_add_node(bus);
    if (e->node < 0) {
        sim_platform_free(&e->plat);
        return FG_ERR_RANGE;
    }
    sim_platform_attach_bus(&e->plat, bus, e->node);
    e->lay = lay;
    e->trust = trust;
    e->cfg = *cfg;
    e->mode = SIM_ECU_OFF;
    e->running_slot = -1;
    return FG_OK;
}

void sim_ecu_free(sim_ecu_t *e)
{
    sim_platform_free(&e->plat);
}

static void ecu_boot(sim_ecu_t *e, uint64_t now_us)
{
    sim_platform_t *p = &e->plat;
    int rc;

    if (p->cpu_us < now_us) {
        p->cpu_us = now_us;
    }
    p->reset_requested = false;
    p->started_slot = -1;
    e->running_slot = -1;
    sim_bus_node_reset(e->bus, e->node); /* the CAN controller is reset along with the CPU */
    e->n_boots++;

    rc = fg_bl_start(&e->bl, &e->cfg, &p->hal, e->lay, e->trust);
    p->cpu_us += SIM_BOOT_BASE_US;
    p->cpu_us += (uint64_t)SIM_VERIFY_US *
                 ((e->bl.decision.evaluated[0] ? 1u : 0u) + (e->bl.decision.evaluated[1] ? 1u : 0u));
    if (rc == FG_BL_START_IMAGE && p->started_slot >= 0) {
        e->running_slot = p->started_slot;
        e->n_app_starts++;
        e->mode = (sim_app_start(&e->app, p, e->lay, e->trust, (uint8_t)p->started_slot, e->cfg.rx_id,
                                 e->cfg.func_id, e->cfg.tx_id) == FG_OK)
                      ? SIM_ECU_APP
                      : SIM_ECU_DEAD;
    } else if (rc == FG_BL_START_STAY) {
        e->mode = SIM_ECU_BL;
    } else {
        e->mode = SIM_ECU_DEAD; /* the boot control block could not even be read */
    }
    e->seen_rx = e->bus->nodes[e->node].rx_frames;
    e->last_step_us = p->cpu_us;
}

void sim_ecu_power_on(sim_ecu_t *e, uint64_t now_us)
{
    sim_platform_power_cycle(&e->plat);
    ecu_boot(e, now_us);
}

void sim_ecu_power_off(sim_ecu_t *e)
{
    e->mode = SIM_ECU_OFF;
    e->running_slot = -1;
    sim_bus_node_reset(e->bus, e->node);
}

void sim_ecu_step(sim_ecu_t *e, uint64_t now_us)
{
    sim_platform_t *p = &e->plat;

    if (e->mode == SIM_ECU_OFF || e->mode == SIM_ECU_DEAD) {
        e->seen_rx = e->bus->nodes[e->node].rx_frames;
        return;
    }
    if (p->cpu_us < now_us) {
        p->cpu_us = now_us;
    }
    if (e->mode == SIM_ECU_BL) {
        fg_bl_poll(&e->bl);
        if (p->reset_requested) {
            ecu_boot(e, p->cpu_us);
        } else if (!fg_bl_diag_active(&e->bl) && p->started_slot >= 0) {
            /* idle auto-boot: the bootloader found nobody to talk to and started an image */
            e->running_slot = p->started_slot;
            e->n_app_starts++;
            e->mode = (sim_app_start(&e->app, p, e->lay, e->trust, (uint8_t)p->started_slot,
                                     e->cfg.rx_id, e->cfg.func_id, e->cfg.tx_id) == FG_OK)
                          ? SIM_ECU_APP
                          : SIM_ECU_DEAD;
        }
    } else {
        sim_app_poll(&e->app);
        if (p->reset_requested) {
            ecu_boot(e, p->cpu_us);
        }
    }
    e->seen_rx = e->bus->nodes[e->node].rx_frames;
    e->last_step_us = p->cpu_us;
}

uint64_t sim_ecu_next_wake(const sim_ecu_t *e, uint64_t now_us)
{
    const sim_platform_t *p = &e->plat;
    const uint64_t base = (p->cpu_us > now_us) ? p->cpu_us : now_us;
    uint64_t d;

    if (e->mode == SIM_ECU_OFF || e->mode == SIM_ECU_DEAD) {
        return UINT64_MAX;
    }
    if (e->bus->nodes[e->node].rx_frames != e->seen_rx &&
        !(e->mode == SIM_ECU_APP && e->app.behaviour == SIM_APP_HANG)) {
        return base; /* a frame arrived since the last step */
    }
    d = (e->mode == SIM_ECU_BL) ? fg_bl_next_deadline(&e->bl, base) : sim_app_next_deadline(&e->app, base);
    if (d == UINT64_MAX) {
        return d;
    }
    if (d <= e->last_step_us) {
        d = e->last_step_us + 1u; /* forward progress: never run twice at the same instant */
    }
    return (d > base) ? d : base;
}

#include "sim_platform.h"

#include <stdio.h>
#include <string.h>

#include "fg/fg_boot.h"
#include "fg/fg_cmac.h"
#include "fg/fg_meta.h"
#include "fg_imgbuild.h"

/* ---- HAL glue -------------------------------------------------------------- */

static sim_platform_t *P(void *ctx)
{
    return (sim_platform_t *)ctx;
}

static int h_flash_read(void *c, uint32_t a, void *d, uint32_t n)
{
    return sim_flash_read(&P(c)->flash, a, d, n);
}

static int h_flash_write(void *c, uint32_t a, const void *s, uint32_t n)
{
    return sim_flash_write(&P(c)->flash, a, s, n);
}

static int h_flash_erase(void *c, uint32_t a)
{
    return sim_flash_erase(&P(c)->flash, a);
}

static uint32_t h_otp_svn_get(void *c)
{
    return sim_otp_svn_get(&P(c)->otp);
}

static int h_otp_svn_burn_to(void *c, uint32_t svn)
{
    return sim_otp_svn_burn_to(&P(c)->otp, svn);
}

static uint32_t h_otp_revoked_get(void *c)
{
    return sim_otp_revoked_get(&P(c)->otp);
}

static void h_random(void *c, uint8_t *dst, size_t n)
{
    sim_platform_t *p = P(c);
    size_t i;
    for (i = 0; i < n; i++) {
        if ((i & 7u) == 0u) {
            /* refill one 64-bit word at a time */
            uint64_t w = sim_prng_next(&p->rng_state);
            size_t k;
            for (k = 0; k < 8u && i + k < n; k++) {
                dst[i + k] = (uint8_t)((w >> (8u * k)) & 0xFFu);
            }
        }
    }
}

static int h_hsm_cmac(void *c, uint8_t key_id, const uint8_t *msg, size_t len, uint8_t mac[16])
{
    sim_platform_t *p = P(c);
    if (key_id >= 4u) {
        return FG_ERR_ARG;
    }
    fg_cmac_aes128(p->hsm_key[key_id], msg, len, mac);
    return FG_OK;
}

static uint64_t h_now_us(void *c)
{
    return P(c)->cpu_us;
}

static int h_can_tx(void *c, const fg_can_frame_t *f)
{
    sim_platform_t *p = P(c);
    if (p->bus == NULL) {
        return FG_ERR_BUSY;
    }
    return sim_bus_tx(p->bus, p->bus_node, f, p->cpu_us);
}

static int h_can_rx(void *c, fg_can_frame_t *f)
{
    sim_platform_t *p = P(c);
    if (p->bus == NULL) {
        return FG_ERR_BUSY;
    }
    return sim_bus_rx(p->bus, p->bus_node, f);
}

static int h_can_tx_pending(void *c)
{
    sim_platform_t *p = P(c);
    if (p->bus == NULL) {
        return 0;
    }
    return (int)p->bus->nodes[p->bus_node].tx_len;
}

static uint32_t h_noinit_get(void *c)
{
    return P(c)->noinit;
}

static void h_noinit_set(void *c, uint32_t v)
{
    P(c)->noinit = v;
}

static void h_system_reset(void *c)
{
    P(c)->reset_requested = true;
}

static void oracle_fail(sim_platform_t *p, const char *what, uint32_t slot)
{
    p->oracle_violations++;
    (void)snprintf(p->oracle_msg, sizeof(p->oracle_msg), "image start oracle: %s (slot %u)", what,
                   (unsigned)slot);
}

/* The safety oracle: independent re-check at the moment control leaves the bootloader. */
static void h_start_image(void *c, uint32_t slot)
{
    sim_platform_t *p = P(c);
    const uint64_t saved_clock = p->cpu_us;

    p->started_slot = (int)slot;
    p->image_starts++;
    if (p->trust != NULL && p->layout != NULL) {
        fg_meta_t m;
        const fg_verify_result_t r = fg_img_verify(&p->hal, p->layout, p->trust, slot, NULL);
        if (r != FG_VR_OK) {
            oracle_fail(p, fg_verify_result_name(r), slot);
        }
        if (fg_meta_load(&m, &p->hal, p->layout) != FG_OK || m.cur.active_slot != slot ||
            (m.cur.state[slot] != FG_SS_PENDING && m.cur.state[slot] != FG_SS_CONFIRMED)) {
            oracle_fail(p, "boot control block does not mark the slot bootable", slot);
        }
    }
    p->cpu_us = saved_clock; /* the oracle is free of charge */
}

static void link_hal(sim_platform_t *p)
{
    p->hal.ctx = p;
    p->hal.flash_read = h_flash_read;
    p->hal.flash_write = h_flash_write;
    p->hal.flash_erase = h_flash_erase;
    p->hal.otp_svn_get = h_otp_svn_get;
    p->hal.otp_svn_burn_to = h_otp_svn_burn_to;
    p->hal.otp_revoked_get = h_otp_revoked_get;
    p->hal.trng_fill = h_random;
    p->hal.hsm_cmac = h_hsm_cmac;
    p->hal.now_us = h_now_us;
    p->hal.can_tx = h_can_tx;
    p->hal.can_rx = h_can_rx;
    p->hal.can_tx_pending = h_can_tx_pending;
    p->hal.noinit_get = h_noinit_get;
    p->hal.noinit_set = h_noinit_set;
    p->hal.system_reset = h_system_reset;
    p->hal.start_image = h_start_image;
    p->flash.power = &p->power;
    p->flash.clock = &p->cpu_us;
    p->otp.power = &p->power;
}

int sim_platform_init(sim_platform_t *p, const fg_layout_t *lay, uint32_t flash_base,
                      uint32_t flash_size, const fg_trust_t *trust, uint64_t seed)
{
    int rc;

    memset(p, 0, sizeof(*p));
    rc = sim_flash_init(&p->flash, flash_base, flash_size, lay->sector_size, lay->page_size);
    if (rc != FG_OK) {
        return rc;
    }
    sim_otp_init(&p->otp);
    sim_power_init(&p->power, seed);
    p->seed = seed;
    p->rng_state = seed;
    p->layout = lay;
    p->trust = trust;
    p->started_slot = -1;
    fg_testkey_hsm(p->hsm_key[0]);
    /* the bootloader's own flash region is write protected, like a locked boot block */
    sim_flash_protect(&p->flash, flash_base, lay->bcb_base[0]);
    link_hal(p);
    return FG_OK;
}

void sim_platform_free(sim_platform_t *p)
{
    sim_flash_free(&p->flash);
    sim_power_free(&p->power);
}

int sim_platform_clone_persistent(sim_platform_t *dst, const sim_platform_t *src)
{
    int rc;

    memset(dst, 0, sizeof(*dst));
    rc = sim_flash_clone(&dst->flash, &src->flash);
    if (rc != FG_OK) {
        return rc;
    }
    dst->otp = src->otp;
    sim_power_init(&dst->power, src->seed);
    dst->seed = src->seed;
    dst->rng_state = src->seed ^ ((uint64_t)src->boot_count * 0xA24BAED4963EE407ull);
    dst->boot_count = src->boot_count;
    memcpy(dst->hsm_key, src->hsm_key, sizeof(dst->hsm_key));
    dst->layout = src->layout;
    dst->trust = src->trust;
    dst->started_slot = -1;
    link_hal(dst);
    return FG_OK;
}

void sim_platform_power_cycle(sim_platform_t *p)
{
    p->noinit = 0;
    p->reset_requested = false;
    p->started_slot = -1;
    p->boot_count++;
    p->rng_state = p->seed ^ ((uint64_t)p->boot_count * 0xA24BAED4963EE407ull);
}

void sim_platform_attach_bus(sim_platform_t *p, sim_bus_t *bus, int node)
{
    p->bus = bus;
    p->bus_node = node;
}

int sim_platform_guarded(sim_platform_t *p, sim_guarded_fn fn, void *arg)
{
    p->power.jb_armed = true;
    if (setjmp(p->power.jb) == 0) {
        fn(arg);
        p->power.jb_armed = false;
        return 0;
    }
    p->power.jb_armed = false;
    return 1;
}

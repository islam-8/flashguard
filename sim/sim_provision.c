#include "sim_provision.h"

#include <string.h>

#include "fg/fg_meta.h"

int sim_install_image(sim_platform_t *p, uint32_t slot, const uint8_t *img, uint32_t len)
{
    const fg_layout_t *lay = p->layout;
    const uint32_t base = lay->slot_base[slot];
    const uint32_t sectors = (len + lay->sector_size - 1u) / lay->sector_size;
    uint32_t k, off;

    if (slot > FG_SLOT_B || len == 0u || len > lay->slot_size) {
        return FG_ERR_ARG;
    }
    for (k = 0; k < sectors; k++) {
        const int rc = p->hal.flash_erase(p->hal.ctx, base + k * lay->sector_size);
        if (rc != FG_OK) {
            return rc;
        }
    }
    for (off = 0; off < len; off += lay->page_size) {
        uint8_t buf[512];
        uint32_t n = len - off;
        uint32_t padded;
        int rc;
        if (n > lay->page_size) {
            n = lay->page_size;
        }
        padded = (n + lay->prog_align - 1u) / lay->prog_align * lay->prog_align;
        memset(buf, 0xFF, sizeof(buf));
        memcpy(buf, &img[off], n);
        rc = p->hal.flash_write(p->hal.ctx, base + off, buf, padded);
        if (rc != FG_OK) {
            return rc;
        }
    }
    return FG_OK;
}

static int provision(sim_platform_t *p, uint32_t slot, const uint8_t *img, uint32_t len,
                     uint32_t version, uint32_t svn, uint8_t state, uint8_t trial)
{
    fg_meta_t m;
    fg_bcb_t b;
    int rc = sim_install_image(p, slot, img, len);

    if (rc != FG_OK) {
        return rc;
    }
    rc = fg_meta_load(&m, &p->hal, p->layout);
    if (rc != FG_OK) {
        return rc;
    }
    b = m.cur;
    b.active_slot = (uint8_t)slot;
    b.state[slot] = state;
    b.trial_left = trial;
    b.slot_version[slot] = version;
    b.slot_svn[slot] = svn;
    return fg_meta_commit(&m, &b);
}

int sim_factory_provision(sim_platform_t *p, uint32_t slot, const uint8_t *img, uint32_t len,
                          uint32_t version, uint32_t svn)
{
    return provision(p, slot, img, len, version, svn, FG_SS_CONFIRMED, 0);
}

int sim_provision_pending(sim_platform_t *p, uint32_t slot, const uint8_t *img, uint32_t len,
                          uint32_t version, uint32_t svn, uint8_t trial_boots)
{
    return provision(p, slot, img, len, version, svn, FG_SS_PENDING, trial_boots);
}

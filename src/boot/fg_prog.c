/* FlashGuard - programming engine: erase, download, verify and the atomic commit. */
#include "fg/fg_prog.h"

#include <string.h>

#include "fg/fg_crc32.h"
#include "fg/fg_uds.h"

#define PAGE_BUF_MAX 512u

void fg_prog_init(fg_prog_t *p, fg_boot_env_t *env)
{
    memset(p, 0, sizeof(*p));
    p->env = env;
    p->state = FG_PROG_IDLE;
    p->target = FG_SLOT_NONE;
    p->last_verify = FG_VR_OK;
}

void fg_prog_abort(fg_prog_t *p)
{
    p->state = FG_PROG_IDLE;
    /* one fingerprint per update attempt: it has to be written again before the next erase */
    p->fingerprint_set = false;
    memset(p->fingerprint, 0, sizeof(p->fingerprint));
    p->have_last = false;
    p->total = 0;
    p->received = 0;
    p->erase_next = 0;
}

uint8_t fg_prog_select_target(const fg_bcb_t *b)
{
    const uint8_t a = b->active_slot;

    if (a > FG_SLOT_B) {
        if (b->state[FG_SLOT_A] == FG_SS_CONFIRMED) {
            return FG_SLOT_B;
        }
        if (b->state[FG_SLOT_B] == FG_SS_CONFIRMED) {
            return FG_SLOT_A;
        }
        return FG_SLOT_A;
    }
    if (b->state[a] == FG_SS_CONFIRMED) {
        return (uint8_t)fg_other_slot(a); /* the normal case: replace the older image */
    }
    if (b->state[fg_other_slot(a)] == FG_SS_CONFIRMED) {
        return a; /* the active image is only on trial (or dead): keep the confirmed fallback */
    }
    return (uint8_t)fg_other_slot(a); /* nothing is confirmed: keep the active candidate */
}

int fg_prog_set_fingerprint(fg_prog_t *p, const uint8_t fp[16])
{
    if (p->state != FG_PROG_IDLE && p->state != FG_PROG_ERASED && p->state != FG_PROG_COMMITTED) {
        return FG_NRC_REQUEST_SEQUENCE_ERROR;
    }
    memcpy(p->fingerprint, fp, sizeof(p->fingerprint));
    p->fingerprint_set = true;
    return 0;
}

int fg_prog_begin_erase(fg_prog_t *p)
{
    fg_meta_t *m = p->env->meta;
    fg_bcb_t next;
    uint8_t target;

    if (!p->fingerprint_set) {
        return FG_NRC_REQUEST_SEQUENCE_ERROR;
    }
    if (p->state == FG_PROG_ERASING || p->state == FG_PROG_VERIFYING) {
        return FG_NRC_CONDITIONS_NOT_CORRECT;
    }
    target = fg_prog_select_target(&m->cur);
    if (m->cur.state[target] != FG_SS_WRITING) {
        /* The slot stops being bootable BEFORE its first sector is erased. */
        next = m->cur;
        if (next.state[target] == FG_SS_PENDING) {
            next.trial_left = 0;
        }
        next.state[target] = FG_SS_WRITING;
        next.slot_version[target] = 0;
        next.slot_svn[target] = 0;
        if (fg_meta_commit(m, &next) != FG_OK) {
            fg_prog_abort(p);
            return FG_NRC_GENERAL_PROGRAMMING_FAILURE;
        }
    }
    p->target = target;
    p->erase_next = 0;
    p->total = 0;
    p->received = 0;
    p->have_last = false;
    p->state = FG_PROG_ERASING;
    return 0;
}

static bool blank_check(const fg_hal_t *hal, uint32_t addr, uint32_t len)
{
    uint8_t buf[256];
    uint32_t off = 0;

    while (off < len) {
        uint32_t n = len - off;
        if (n > sizeof(buf)) {
            n = (uint32_t)sizeof(buf);
        }
        if (hal->flash_read(hal->ctx, addr + off, buf, n) != FG_OK || !fg_buf_blank(buf, n)) {
            return false;
        }
        off += n;
    }
    return true;
}

static bool step_erase(fg_prog_t *p, uint8_t *nrc)
{
    const fg_hal_t *hal = p->env->hal;
    const fg_layout_t *lay = p->env->lay;
    const uint32_t sectors = lay->slot_size / lay->sector_size;
    const uint32_t addr = lay->slot_base[p->target] + p->erase_next * lay->sector_size;

    if (hal->flash_erase(hal->ctx, addr) != FG_OK || !blank_check(hal, addr, lay->sector_size)) {
        fg_prog_abort(p);
        *nrc = FG_NRC_GENERAL_PROGRAMMING_FAILURE;
        return true;
    }
    p->erase_next++;
    p->sectors_erased++;
    if (p->erase_next >= sectors) {
        p->state = FG_PROG_ERASED;
        *nrc = 0;
        return true;
    }
    return false;
}

int fg_prog_request_download(fg_prog_t *p, uint32_t addr, uint32_t len)
{
    const fg_layout_t *lay = p->env->lay;

    if (p->state != FG_PROG_ERASED) {
        return FG_NRC_REQUEST_SEQUENCE_ERROR;
    }
    /* a single contiguous image that starts at the beginning of the update window */
    if (addr != lay->window_base || len <= FG_IMG_HDR_SIZE || len > lay->slot_size) {
        return FG_NRC_REQUEST_OUT_OF_RANGE;
    }
    p->total = len;
    p->received = 0;
    p->next_bsc = 1;
    p->have_last = false;
    p->state = FG_PROG_DOWNLOADING;
    return 0;
}

int fg_prog_transfer(fg_prog_t *p, uint8_t bsc, const uint8_t *data, uint16_t len)
{
    const fg_hal_t *hal = p->env->hal;
    const fg_layout_t *lay = p->env->lay;
    uint8_t page[PAGE_BUF_MAX];
    uint8_t back[PAGE_BUF_MAX];
    uint32_t off = 0;
    bool last_block;

    if (p->state != FG_PROG_DOWNLOADING) {
        return FG_NRC_REQUEST_SEQUENCE_ERROR;
    }
    if (p->have_last && bsc == p->last_bsc) {
        /* the tester repeats a block whose acknowledgement it never saw */
        if (len == p->last_len && fg_crc32(data, len) == p->last_crc) {
            return 0; /* acknowledge again, program nothing */
        }
        return FG_NRC_WRONG_BLOCK_SEQUENCE;
    }
    if (bsc != p->next_bsc) {
        return FG_NRC_WRONG_BLOCK_SEQUENCE;
    }
    if (len == 0u || len > FG_PROG_MAX_BLOCK || len > p->total - p->received) {
        return FG_NRC_REQUEST_OUT_OF_RANGE;
    }
    last_block = (p->received + len == p->total);
    if (!last_block && (len % lay->prog_align) != 0u) {
        return FG_NRC_REQUEST_OUT_OF_RANGE; /* only the final block may end inside a flash word */
    }
    if (lay->page_size > PAGE_BUF_MAX) {
        return FG_NRC_GENERAL_PROGRAMMING_FAILURE;
    }

    while (off < len) {
        const uint32_t addr = lay->slot_base[p->target] + p->received + off;
        const uint32_t room = lay->page_size - (addr % lay->page_size);
        uint32_t n = len - off;
        uint32_t padded;

        if (n > room) {
            n = room;
        }
        padded = (n + lay->prog_align - 1u) / lay->prog_align * lay->prog_align;
        memset(page, 0xFF, padded);
        memcpy(page, &data[off], n);
        if (hal->flash_write(hal->ctx, addr, page, padded) != FG_OK ||
            hal->flash_read(hal->ctx, addr, back, padded) != FG_OK || memcmp(page, back, padded) != 0) {
            fg_prog_abort(p);
            return FG_NRC_GENERAL_PROGRAMMING_FAILURE;
        }
        p->pages_programmed++;
        off += n;
    }
    p->received += len;
    p->have_last = true;
    p->last_bsc = bsc;
    p->last_len = len;
    p->last_crc = fg_crc32(data, len);
    p->next_bsc = (uint8_t)(bsc + 1u);
    return 0;
}

int fg_prog_transfer_exit(fg_prog_t *p)
{
    if (p->state != FG_PROG_DOWNLOADING || p->received != p->total) {
        return FG_NRC_REQUEST_SEQUENCE_ERROR;
    }
    p->state = FG_PROG_DOWNLOADED;
    return 0;
}

int fg_prog_begin_verify(fg_prog_t *p)
{
    if (p->state != FG_PROG_DOWNLOADED) {
        return FG_NRC_REQUEST_SEQUENCE_ERROR;
    }
    p->state = FG_PROG_VERIFYING;
    return 0;
}

static bool step_verify(fg_prog_t *p, uint8_t *nrc)
{
    fg_boot_env_t *env = p->env;
    fg_img_hdr_t h;
    fg_bcb_t next;
    fg_verify_result_t r = fg_img_verify(env->hal, env->lay, env->trust, p->target, &h);

    if (r == FG_VR_OK && (uint64_t)h.image_size + FG_IMG_HDR_SIZE != (uint64_t)p->total) {
        r = FG_VR_BAD_SIZE; /* the image must be exactly as long as it says: no unsigned tail */
    }
    p->last_verify = r;
    if (r != FG_VR_OK) {
        fg_prog_abort(p);
        *nrc = FG_NRC_GENERAL_PROGRAMMING_FAILURE;
        return true;
    }
    /* THE commit: one atomic record makes the new image bootable (on trial) */
    next = env->meta->cur;
    next.state[p->target] = FG_SS_PENDING;
    next.active_slot = p->target;
    next.trial_left = env->trial_boots;
    next.slot_version[p->target] = h.version;
    next.slot_svn[p->target] = h.svn;
    memcpy(next.fingerprint, p->fingerprint, sizeof(next.fingerprint));
    if (fg_meta_commit(env->meta, &next) != FG_OK) {
        fg_prog_abort(p);
        *nrc = FG_NRC_GENERAL_PROGRAMMING_FAILURE;
        return true;
    }
    p->state = FG_PROG_COMMITTED;
    p->fingerprint_set = false;
    *nrc = 0;
    return true;
}

bool fg_prog_step(fg_prog_t *p, uint8_t *nrc)
{
    *nrc = 0;
    if (p->state == FG_PROG_ERASING) {
        return step_erase(p, nrc);
    }
    if (p->state == FG_PROG_VERIFYING) {
        return step_verify(p, nrc);
    }
    return true;
}

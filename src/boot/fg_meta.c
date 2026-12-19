/* FlashGuard - boot control block: record format, recovery scan, atomic append. */
#include "fg/fg_meta.h"

#include <string.h>

#include "fg/fg_crc32.h"

/* record layout (little endian)
 *  0 magic   4 sequence   8 active   9 state[0]   10 state[1]   11 trial_left   12 sa_fail
 * 16 version[0] 20 version[1] 24 svn[0] 28 svn[1] 32 fingerprint[16] 60 crc32(0..59) */

void fg_bcb_default(fg_bcb_t *b)
{
    memset(b, 0, sizeof(*b));
    b->active_slot = FG_SLOT_NONE;
    b->state[0] = FG_SS_EMPTY;
    b->state[1] = FG_SS_EMPTY;
}

bool fg_buf_blank(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (p[i] != 0xFFu) {
            return false;
        }
    }
    return true;
}

void fg_bcb_encode(const fg_bcb_t *b, uint8_t out[FG_BCB_REC_SIZE])
{
    memset(out, 0, FG_BCB_REC_SIZE);
    fg_wr_le32(&out[0], FG_BCB_MAGIC);
    fg_wr_le32(&out[4], b->sequence);
    out[8] = b->active_slot;
    out[9] = b->state[0];
    out[10] = b->state[1];
    out[11] = b->trial_left;
    out[12] = b->sa_fail_count;
    fg_wr_le32(&out[16], b->slot_version[0]);
    fg_wr_le32(&out[20], b->slot_version[1]);
    fg_wr_le32(&out[24], b->slot_svn[0]);
    fg_wr_le32(&out[28], b->slot_svn[1]);
    memcpy(&out[32], b->fingerprint, 16);
    fg_wr_le32(&out[60], fg_crc32(out, 60));
}

bool fg_bcb_decode(const uint8_t in[FG_BCB_REC_SIZE], fg_bcb_t *b)
{
    size_t i;

    if (fg_rd_le32(&in[0]) != FG_BCB_MAGIC || fg_rd_le32(&in[60]) != fg_crc32(in, 60)) {
        return false;
    }
    /* defensive semantic validation: a CRC-valid record with impossible content is rejected */
    if (in[8] > FG_SLOT_B && in[8] != FG_SLOT_NONE) {
        return false;
    }
    if (in[9] > FG_SS_INVALID || in[10] > FG_SS_INVALID) {
        return false;
    }
    for (i = 13; i < 16u; i++) {
        if (in[i] != 0u) {
            return false;
        }
    }
    for (i = 48; i < 60u; i++) {
        if (in[i] != 0u) {
            return false;
        }
    }
    b->sequence = fg_rd_le32(&in[4]);
    b->active_slot = in[8];
    b->state[0] = in[9];
    b->state[1] = in[10];
    b->trial_left = in[11];
    b->sa_fail_count = in[12];
    b->slot_version[0] = fg_rd_le32(&in[16]);
    b->slot_version[1] = fg_rd_le32(&in[20]);
    b->slot_svn[0] = fg_rd_le32(&in[24]);
    b->slot_svn[1] = fg_rd_le32(&in[28]);
    memcpy(b->fingerprint, &in[32], 16);
    return true;
}

/* sequence numbers are compared modulo 2^32 */
static bool seq_newer(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b) > 0;
}

int fg_meta_load(fg_meta_t *m, const fg_hal_t *hal, const fg_layout_t *lay)
{
    uint32_t last_used[2] = {0, 0};
    bool any_used[2] = {false, false};
    uint32_t s, i;
    uint8_t buf[FG_BCB_REC_SIZE];
    fg_bcb_t rec;
    uint8_t best_sector = 0;

    memset(m, 0, sizeof(*m));
    m->hal = hal;
    m->lay = lay;
    m->records_per_sector = lay->sector_size / FG_BCB_REC_SIZE;
    fg_bcb_default(&m->cur);

    for (s = 0; s < 2u; s++) {
        for (i = 0; i < m->records_per_sector; i++) {
            const int rc = hal->flash_read(hal->ctx, lay->bcb_base[s] + i * FG_BCB_REC_SIZE, buf,
                                           FG_BCB_REC_SIZE);
            if (rc != FG_OK) {
                return rc;
            }
            if (fg_buf_blank(buf, FG_BCB_REC_SIZE)) {
                continue;
            }
            any_used[s] = true;
            last_used[s] = i;
            if (fg_bcb_decode(buf, &rec) && (!m->found || seq_newer(rec.sequence, m->cur.sequence))) {
                m->cur = rec;
                m->found = true;
                best_sector = (uint8_t)s;
            }
        }
    }
    m->cur_sector = best_sector;
    /* append behind the last non-blank slot, so torn (dirty) slots are never reused */
    m->next_slot = any_used[best_sector] ? last_used[best_sector] + 1u : 0u;
    return FG_OK;
}

int fg_meta_commit(fg_meta_t *m, const fg_bcb_t *next)
{
    fg_bcb_t rec = *next;
    uint8_t buf[FG_BCB_REC_SIZE];
    uint32_t addr;
    int rc;

    rec.sequence = m->cur.sequence + 1u;
    fg_bcb_encode(&rec, buf);

    if (m->next_slot >= m->records_per_sector) {
        /* The current sector is full: switch to the other one, which only holds superseded
         * records.  The newest valid record stays in the old sector until the new one
         * has been written, so power loss anywhere in here loses nothing. */
        const uint8_t other = (uint8_t)(m->cur_sector ^ 1u);
        rc = m->hal->flash_erase(m->hal->ctx, m->lay->bcb_base[other]);
        if (rc != FG_OK) {
            return rc;
        }
        m->cur_sector = other;
        m->next_slot = 0;
        m->n_rollovers++;
    }
    addr = m->lay->bcb_base[m->cur_sector] + m->next_slot * FG_BCB_REC_SIZE;
    m->next_slot++; /* the slot is consumed even if the program fails half way */
    rc = m->hal->flash_write(m->hal->ctx, addr, buf, FG_BCB_REC_SIZE);
    if (rc != FG_OK) {
        return rc;
    }
    m->cur = rec;
    m->found = true;
    m->n_commits++;
    return FG_OK;
}

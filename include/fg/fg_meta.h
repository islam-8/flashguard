/*
 * FlashGuard - boot control block (BCB): the only mutable bootloader state.
 *
 * The BCB is an append-only log of 64-byte CRC-protected records spread over
 * two flash sectors.  A state change appends one record; the valid record with
 * the highest sequence number wins.  This gives the properties the update
 * protocol relies on:
 *
 *   atomic commit   - a record is either completely valid or ignored, because a
 *                     torn program fails the CRC (or never reaches it);
 *   no rewrite      - records are only ever programmed into blank slots, so ECC
 *                     flash rules are respected and wear is spread over the sector;
 *   safe rollover   - when a sector fills up, the OTHER sector (which holds only
 *                     superseded records) is erased and receives the next record,
 *                     so the latest valid record always survives an interrupted
 *                     erase or program.
 */
#ifndef FG_META_H
#define FG_META_H

#include "fg_hal.h"
#include "fg_layout.h"

#define FG_BCB_MAGIC 0x43424746u /* bytes 'F' 'G' 'B' 'C' */
#define FG_BCB_REC_SIZE 64u

typedef enum {
    FG_SS_EMPTY = 0,     /* no image                                            */
    FG_SS_WRITING = 1,   /* being (re)programmed, never bootable                 */
    FG_SS_PENDING = 2,   /* verified, on trial until the application confirms    */
    FG_SS_CONFIRMED = 3, /* permanent                                            */
    FG_SS_INVALID = 4    /* failed verification or exhausted its trial boots     */
} fg_slot_state_t;

typedef struct {
    uint32_t sequence;
    uint8_t active_slot; /* FG_SLOT_A, FG_SLOT_B or FG_SLOT_NONE */
    uint8_t state[2];
    uint8_t trial_left;
    uint8_t sa_fail_count;
    uint32_t slot_version[2];
    uint32_t slot_svn[2];
    uint8_t fingerprint[16];
} fg_bcb_t;

typedef struct {
    const fg_hal_t *hal;
    const fg_layout_t *lay;
    fg_bcb_t cur;
    bool found;           /* a valid record existed when the block was loaded */
    uint8_t cur_sector;
    uint32_t next_slot;   /* next blank record index in cur_sector (== capacity when full) */
    uint32_t records_per_sector;
    uint32_t n_commits;
    uint32_t n_rollovers;
} fg_meta_t;

void fg_bcb_default(fg_bcb_t *b);
void fg_bcb_encode(const fg_bcb_t *b, uint8_t out[FG_BCB_REC_SIZE]);
bool fg_bcb_decode(const uint8_t in[FG_BCB_REC_SIZE], fg_bcb_t *b);
bool fg_buf_blank(const uint8_t *p, size_t n);

/* Scan both sectors and recover the newest valid record (or the factory default). */
int fg_meta_load(fg_meta_t *m, const fg_hal_t *hal, const fg_layout_t *lay);
/* Append a new record carrying `next`; the sequence number is assigned here. */
int fg_meta_commit(fg_meta_t *m, const fg_bcb_t *next);

#endif /* FG_META_H */

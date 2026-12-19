/*
 * FlashGuard - flash memory map and fixed on-flash formats.
 *
 *   [ bootloader ][ BCB sector 0 ][ BCB sector 1 ][ slot A ][ slot B ]
 *
 * The bootloader region is never writable from UDS.  Programming sessions only
 * see the "update window": a logical address range that the bootloader maps
 * onto whichever slot is currently inactive, so a tester can never address the
 * active image, the metadata or the bootloader itself.
 */
#ifndef FG_LAYOUT_H
#define FG_LAYOUT_H

#include "fg_types.h"

typedef struct fg_layout {
    uint32_t sector_size;  /* erase granularity (power of two)            */
    uint32_t prog_align;   /* programming granularity in bytes            */
    uint32_t page_size;    /* maximum bytes per program operation         */
    uint32_t slot_base[2]; /* physical base address of slot A and slot B  */
    uint32_t slot_size;    /* bytes per slot (multiple of sector_size)    */
    uint32_t bcb_base[2];  /* the two boot-control-block sectors          */
    uint32_t window_base;  /* logical address of the UDS update window    */
} fg_layout_t;

#define FG_SLOT_A 0u
#define FG_SLOT_B 1u
#define FG_SLOT_NONE 0xFFu

#define FG_UPDATE_WINDOW_BASE 0x10000000u

static inline uint32_t fg_other_slot(uint32_t slot)
{
    return slot ^ 1u;
}

#endif /* FG_LAYOUT_H */

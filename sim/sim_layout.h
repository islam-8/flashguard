/*
 * FlashGuard simulation - the reference memory map of the virtual ECU.
 *
 *   0x08000000  bootloader (write protected)          32 KiB
 *   0x08008000  boot control block, sector 0           4 KiB
 *   0x08009000  boot control block, sector 1           4 KiB
 *   0x0800A000  (reserved)                            24 KiB
 *   0x08010000  application slot A                    16 KiB
 *   0x08014000  application slot B                    16 KiB
 *   0x08018000  end of flash (96 KiB in total)
 *
 * A UDS RequestDownload addresses the update window 0x10000000, which the bootloader maps to
 * whichever slot is not running: the tester never sees, and can never name, a physical address.
 */
#ifndef SIM_LAYOUT_H
#define SIM_LAYOUT_H

#include "fg/fg_layout.h"

#define SIM_FLASH_BASE 0x08000000u
#define SIM_FLASH_SIZE 0x18000u

static const fg_layout_t SIM_LAYOUT = {
    .sector_size = 4096,
    .prog_align = 8,
    .page_size = 256,
    .slot_base = {0x08010000u, 0x08014000u},
    .slot_size = 0x4000u,
    .bcb_base = {0x08008000u, 0x08009000u},
    .window_base = FG_UPDATE_WINDOW_BASE,
};

#endif /* SIM_LAYOUT_H */

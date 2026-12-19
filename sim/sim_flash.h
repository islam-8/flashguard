/*
 * FlashGuard simulation - NOR flash model with ECC-style programming rules and
 * power-loss tearing.
 *
 * Contract enforced on the software under test (violations are counted, the
 * operation is refused with FG_ERR_*, and every test asserts violations == 0):
 *   - erase unit is a sector, erased state is 0xFF;
 *   - programming granularity is one 8-byte word; address and length must be
 *     multiples of 8, a single operation must stay inside one page;
 *   - a word may be programmed only while still erased (no re-programming:
 *     ECC-protected flash cannot take a second write to the same word);
 *   - the protected window (the bootloader's own code) is never written.
 */
#ifndef SIM_FLASH_H
#define SIM_FLASH_H

#include "sim_power.h"

#define SIM_FLASH_WORD 8u

typedef struct sim_flash {
    uint32_t base;
    uint32_t size;
    uint32_t sector_size;
    uint32_t page_size;
    uint8_t *mem;
    uint32_t *erase_cnt; /* per-sector wear counters */

    /* timing model */
    uint32_t erase_us;         /* per sector */
    uint32_t prog_base_us;     /* per program operation */
    uint32_t prog_ns_per_byte;
    uint32_t read_ns_per_byte;
    uint64_t *clock;           /* CPU clock to advance, may be NULL */

    sim_power_t *power;        /* fault injection engine, may be NULL */

    uint32_t prot_lo;          /* [prot_lo, prot_hi) is write protected */
    uint32_t prot_hi;

    uint64_t n_erase;
    uint64_t n_program;
    uint64_t n_read;
    uint64_t bytes_programmed;
    uint32_t violations;
    char last_violation[96];
} sim_flash_t;

int sim_flash_init(sim_flash_t *f, uint32_t base, uint32_t size, uint32_t sector_size,
                   uint32_t page_size);
void sim_flash_free(sim_flash_t *f);
int sim_flash_clone(sim_flash_t *dst, const sim_flash_t *src);

void sim_flash_protect(sim_flash_t *f, uint32_t lo, uint32_t hi);

/* HAL-compatible accessors: ctx is a sim_flash_t*. */
int sim_flash_read(void *ctx, uint32_t addr, void *dst, uint32_t len);
int sim_flash_write(void *ctx, uint32_t addr, const void *src, uint32_t len);
int sim_flash_erase(void *ctx, uint32_t addr);

/* Number of distinct tear variants for an operation of the given kind/length. */
uint32_t sim_flash_variants(sim_op_kind_t kind, uint32_t len);

/* Test-only fault injection that bypasses the programming rules (bit rot). */
void sim_flash_poke(sim_flash_t *f, uint32_t addr, uint8_t value);
uint8_t sim_flash_peek(const sim_flash_t *f, uint32_t addr);

/* Highest per-sector erase count (wear-levelling metric). */
uint32_t sim_flash_max_wear(const sim_flash_t *f);

#endif /* SIM_FLASH_H */

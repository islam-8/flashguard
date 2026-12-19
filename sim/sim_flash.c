#include "sim_flash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fg/fg_types.h"

int sim_flash_init(sim_flash_t *f, uint32_t base, uint32_t size, uint32_t sector_size,
                   uint32_t page_size)
{
    memset(f, 0, sizeof(*f));
    if (sector_size == 0u || (size % sector_size) != 0u || page_size == 0u ||
        (page_size % SIM_FLASH_WORD) != 0u || (sector_size % page_size) != 0u) {
        return FG_ERR_ARG;
    }
    f->mem = (uint8_t *)malloc(size);
    f->erase_cnt = (uint32_t *)calloc(size / sector_size, sizeof(uint32_t));
    if (f->mem == NULL || f->erase_cnt == NULL) {
        free(f->mem);
        free(f->erase_cnt);
        f->mem = NULL;
        f->erase_cnt = NULL;
        return FG_ERR_FULL;
    }
    memset(f->mem, 0xFF, size);
    f->base = base;
    f->size = size;
    f->sector_size = sector_size;
    f->page_size = page_size;
    f->erase_us = 45000u;
    f->prog_base_us = 50u;
    f->prog_ns_per_byte = 2000u;
    f->read_ns_per_byte = 25u;
    return FG_OK;
}

void sim_flash_free(sim_flash_t *f)
{
    free(f->mem);
    free(f->erase_cnt);
    f->mem = NULL;
    f->erase_cnt = NULL;
}

int sim_flash_clone(sim_flash_t *dst, const sim_flash_t *src)
{
    const int rc = sim_flash_init(dst, src->base, src->size, src->sector_size, src->page_size);
    if (rc != FG_OK) {
        return rc;
    }
    memcpy(dst->mem, src->mem, src->size);
    memcpy(dst->erase_cnt, src->erase_cnt, (src->size / src->sector_size) * sizeof(uint32_t));
    dst->erase_us = src->erase_us;
    dst->prog_base_us = src->prog_base_us;
    dst->prog_ns_per_byte = src->prog_ns_per_byte;
    dst->read_ns_per_byte = src->read_ns_per_byte;
    dst->prot_lo = src->prot_lo;
    dst->prot_hi = src->prot_hi;
    return FG_OK;
}

void sim_flash_protect(sim_flash_t *f, uint32_t lo, uint32_t hi)
{
    f->prot_lo = lo;
    f->prot_hi = hi;
}

static void violation(sim_flash_t *f, const char *what, uint32_t addr, uint32_t len)
{
    f->violations++;
    (void)snprintf(f->last_violation, sizeof(f->last_violation), "%s @0x%08x+%u", what,
                   (unsigned)addr, (unsigned)len);
}

static bool in_range(const sim_flash_t *f, uint32_t addr, uint32_t len)
{
    return addr >= f->base && len <= f->size && (addr - f->base) <= (f->size - len);
}

static bool overlaps_protected(const sim_flash_t *f, uint32_t addr, uint32_t len)
{
    return f->prot_hi > f->prot_lo && addr < f->prot_hi && (addr + len) > f->prot_lo;
}

static void advance(sim_flash_t *f, uint64_t us)
{
    if (f->clock != NULL) {
        *f->clock += us;
    }
}

int sim_flash_read(void *ctx, uint32_t addr, void *dst, uint32_t len)
{
    sim_flash_t *f = (sim_flash_t *)ctx;

    if (!in_range(f, addr, len)) {
        violation(f, "read out of range", addr, len);
        return FG_ERR_RANGE;
    }
    memcpy(dst, &f->mem[addr - f->base], len);
    f->n_read++;
    advance(f, ((uint64_t)len * f->read_ns_per_byte) / 1000u);
    return FG_OK;
}

uint32_t sim_flash_variants(sim_op_kind_t kind, uint32_t len)
{
    switch (kind) {
    case SIM_OP_ERASE:
        return 7u;
    case SIM_OP_PROGRAM: {
        const uint32_t n = len / SIM_FLASH_WORD;
        return (n <= 8u) ? (2u * n + 1u) : 8u;
    }
    case SIM_OP_OTP_BURN:
        return 2u;
    default:
        return 1u;
    }
}

/* Decode a program tear variant into "n clean words, then optionally one torn word". */
static void prog_decode(uint32_t n, uint32_t v, uint32_t *clean, int32_t *torn)
{
    if (n <= 8u) {
        if (v <= n) {
            *clean = v;
            *torn = -1;
        } else {
            *clean = v - n - 1u;
            *torn = (int32_t)*clean;
        }
        return;
    }
    switch (v) {
    case 0: *clean = 0; *torn = -1; break;
    case 1: *clean = 1; *torn = -1; break;
    case 2: *clean = n / 2u; *torn = -1; break;
    case 3: *clean = n - 1u; *torn = -1; break;
    case 4: *clean = n; *torn = -1; break;
    case 5: *clean = 0; *torn = 0; break;
    case 6: *clean = n / 2u; *torn = (int32_t)(n / 2u); break;
    default: *clean = n - 1u; *torn = (int32_t)(n - 1u); break;
    }
}

static void apply_torn_program(sim_flash_t *f, uint32_t addr, const uint8_t *src, uint32_t len,
                               uint32_t variant, uint64_t op_index)
{
    const uint32_t n = len / SIM_FLASH_WORD;
    uint32_t clean = 0;
    int32_t torn = -1;
    uint32_t w, b;
    uint8_t *dst = &f->mem[addr - f->base];

    prog_decode(n, variant, &clean, &torn);
    for (w = 0; w < clean && w < n; w++) {
        for (b = 0; b < SIM_FLASH_WORD; b++) {
            dst[w * SIM_FLASH_WORD + b] &= src[w * SIM_FLASH_WORD + b];
        }
    }
    if (torn >= 0 && (uint32_t)torn < n) {
        uint64_t st = f->power->seed ^ (op_index * 0x2545F4914F6CDD1Dull) ^ variant;
        const uint64_t mask = sim_prng_next(&st);
        for (b = 0; b < SIM_FLASH_WORD; b++) {
            const uint32_t i = (uint32_t)torn * SIM_FLASH_WORD + b;
            const uint8_t m = (uint8_t)((mask >> (8u * b)) & 0xFFu);
            /* only the cleared bits selected by the mask actually flipped */
            dst[i] = (uint8_t)(dst[i] & (uint8_t)~((uint8_t)~src[i] & m));
        }
    }
}

int sim_flash_write(void *ctx, uint32_t addr, const void *src, uint32_t len)
{
    sim_flash_t *f = (sim_flash_t *)ctx;
    const uint8_t *s = (const uint8_t *)src;
    uint32_t i, variant = 0;
    bool cut;

    if (len == 0u) {
        return FG_OK;
    }
    if (!in_range(f, addr, len)) {
        violation(f, "program out of range", addr, len);
        return FG_ERR_RANGE;
    }
    if ((addr % SIM_FLASH_WORD) != 0u || (len % SIM_FLASH_WORD) != 0u) {
        violation(f, "program not word aligned", addr, len);
        return FG_ERR_ALIGN;
    }
    if (len > f->page_size || (addr / f->page_size) != ((addr + len - 1u) / f->page_size)) {
        violation(f, "program crosses page boundary", addr, len);
        return FG_ERR_ALIGN;
    }
    if (overlaps_protected(f, addr, len)) {
        violation(f, "program into protected region", addr, len);
        return FG_ERR_RANGE;
    }
    for (i = 0; i < len; i++) {
        if (f->mem[addr - f->base + i] != 0xFFu) {
            violation(f, "program of non-erased word", addr + i, 1);
            return FG_ERR_FLASH;
        }
    }

    cut = (f->power != NULL) &&
          sim_power_begin_op(f->power, SIM_OP_PROGRAM, addr, len, &variant);
    if (cut) {
        apply_torn_program(f, addr, s, len, variant, (uint64_t)(f->power->op_index - 1));
        sim_power_cut(f->power);
    }
    memcpy(&f->mem[addr - f->base], s, len);
    f->n_program++;
    f->bytes_programmed += len;
    advance(f, (uint64_t)f->prog_base_us + ((uint64_t)len * f->prog_ns_per_byte) / 1000u);
    return FG_OK;
}

static void apply_torn_erase(sim_flash_t *f, uint32_t addr, uint32_t variant, uint64_t op_index)
{
    const uint32_t s = f->sector_size;
    uint8_t *p = &f->mem[addr - f->base];
    uint32_t i;
    uint32_t erased = 0;
    bool garbage_rest = false;
    bool garbage_all = false;

    switch (variant) {
    case 0: erased = 0; break;
    case 1: erased = s / 4u; break;
    case 2: erased = s / 2u; break;
    case 3: erased = (s / 4u) * 3u; break;
    case 4: erased = s; break;
    case 5: garbage_all = true; break;
    default: erased = s / 2u; garbage_rest = true; break;
    }
    if (garbage_all) {
        erased = 0;
        garbage_rest = true;
    }
    memset(p, 0xFF, erased);
    if (garbage_rest) {
        uint64_t st = f->power->seed ^ (op_index * 0xD6E8FEB86659FD93ull) ^ (variant + 77u);
        for (i = erased; i < s; i++) {
            p[i] = (uint8_t)(sim_prng_next(&st) & 0xFFu);
        }
    }
}

int sim_flash_erase(void *ctx, uint32_t addr)
{
    sim_flash_t *f = (sim_flash_t *)ctx;
    uint32_t variant = 0;
    bool cut;

    if (!in_range(f, addr, f->sector_size)) {
        violation(f, "erase out of range", addr, f->sector_size);
        return FG_ERR_RANGE;
    }
    if (((addr - f->base) % f->sector_size) != 0u) {
        violation(f, "erase not sector aligned", addr, 0);
        return FG_ERR_ALIGN;
    }
    if (overlaps_protected(f, addr, f->sector_size)) {
        violation(f, "erase of protected region", addr, f->sector_size);
        return FG_ERR_RANGE;
    }
    cut = (f->power != NULL) &&
          sim_power_begin_op(f->power, SIM_OP_ERASE, addr, f->sector_size, &variant);
    if (cut) {
        apply_torn_erase(f, addr, variant, (uint64_t)(f->power->op_index - 1));
        f->erase_cnt[(addr - f->base) / f->sector_size]++; /* an interrupted erase still wears the cells */
        sim_power_cut(f->power);
    }
    memset(&f->mem[addr - f->base], 0xFF, f->sector_size);
    f->erase_cnt[(addr - f->base) / f->sector_size]++;
    f->n_erase++;
    advance(f, f->erase_us);
    return FG_OK;
}

void sim_flash_poke(sim_flash_t *f, uint32_t addr, uint8_t value)
{
    if (in_range(f, addr, 1u)) {
        f->mem[addr - f->base] = value;
    }
}

uint8_t sim_flash_peek(const sim_flash_t *f, uint32_t addr)
{
    return in_range(f, addr, 1u) ? f->mem[addr - f->base] : 0xFFu;
}

uint32_t sim_flash_max_wear(const sim_flash_t *f)
{
    uint32_t i, m = 0;
    for (i = 0; i < f->size / f->sector_size; i++) {
        if (f->erase_cnt[i] > m) {
            m = f->erase_cnt[i];
        }
    }
    return m;
}

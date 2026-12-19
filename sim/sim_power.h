/*
 * FlashGuard simulation - power domain and fault-injection engine.
 *
 * Every persistent side effect of an ECU (flash program, flash erase, OTP fuse
 * burn) passes through sim_power_begin_op().  The engine numbers these
 * operations; a campaign arms a cut at operation N with a "tear variant"
 * describing how the interrupted operation was left in the silicon, and the
 * flash/OTP models then apply exactly that partial effect and long-jump out of
 * the software under test - instantly, like a real brown-out.
 *
 * Because RAM is lost on power loss and flash/OTP are only ever modified by
 * these operations, cutting power inside or between them covers every
 * distinguishable failure instant.
 */
#ifndef SIM_POWER_H
#define SIM_POWER_H

#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    SIM_OP_ERASE = 1,
    SIM_OP_PROGRAM = 2,
    SIM_OP_OTP_BURN = 3
} sim_op_kind_t;

typedef struct {
    sim_op_kind_t kind;
    uint32_t addr;
    uint32_t len;
} sim_op_rec_t;

typedef struct sim_power {
    int64_t op_index;      /* operations begun since the last reset of the counter */
    int64_t cut_op;        /* operation to interrupt, or -1 */
    uint32_t cut_variant;  /* tear variant for the interrupted operation */
    bool cut_fired;        /* set once the cut happened */
    bool jb_armed;         /* a setjmp target is installed */
    jmp_buf jb;
    bool record;           /* append every operation to the log */
    sim_op_rec_t *log;
    size_t log_len;
    size_t log_cap;
    uint64_t seed;         /* seeds the deterministic torn-data generator */
} sim_power_t;

void sim_power_init(sim_power_t *p, uint64_t seed);
void sim_power_free(sim_power_t *p);

/* Clear the operation counter and log, disarm any cut. */
void sim_power_rearm(sim_power_t *p, bool record);

/* Arm a cut at operation index op with the given tear variant. */
void sim_power_set_cut(sim_power_t *p, int64_t op, uint32_t variant);

/* Called by flash/OTP models at the start of each persistent operation.
 * Returns true when this very operation is the armed one (variant filled in). */
bool sim_power_begin_op(sim_power_t *p, sim_op_kind_t kind, uint32_t addr, uint32_t len,
                        uint32_t *variant);

/* Kill the software under test. Never returns. */
void sim_power_cut(sim_power_t *p);

/* Deterministic PRNG (SplitMix64). */
uint64_t sim_prng_next(uint64_t *state);

#endif /* SIM_POWER_H */

#include "sim_power.h"

#include <stdio.h>
#include <stdlib.h>

uint64_t sim_prng_next(uint64_t *state)
{
    uint64_t z;
    *state += 0x9E3779B97F4A7C15ull;
    z = *state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

void sim_power_init(sim_power_t *p, uint64_t seed)
{
    p->op_index = 0;
    p->cut_op = -1;
    p->cut_variant = 0;
    p->cut_fired = false;
    p->jb_armed = false;
    p->record = false;
    p->log = NULL;
    p->log_len = 0;
    p->log_cap = 0;
    p->seed = seed;
}

void sim_power_free(sim_power_t *p)
{
    free(p->log);
    p->log = NULL;
    p->log_len = 0;
    p->log_cap = 0;
}

void sim_power_rearm(sim_power_t *p, bool record)
{
    p->op_index = 0;
    p->cut_op = -1;
    p->cut_variant = 0;
    p->cut_fired = false;
    p->record = record;
    p->log_len = 0;
}

void sim_power_set_cut(sim_power_t *p, int64_t op, uint32_t variant)
{
    p->cut_op = op;
    p->cut_variant = variant;
    p->cut_fired = false;
}

bool sim_power_begin_op(sim_power_t *p, sim_op_kind_t kind, uint32_t addr, uint32_t len,
                        uint32_t *variant)
{
    const int64_t idx = p->op_index++;

    if (p->record) {
        if (p->log_len == p->log_cap) {
            const size_t ncap = (p->log_cap == 0u) ? 256u : p->log_cap * 2u;
            sim_op_rec_t *n = (sim_op_rec_t *)realloc(p->log, ncap * sizeof(*n));
            if (n == NULL) {
                (void)fprintf(stderr, "sim_power: out of memory\n");
                abort();
            }
            p->log = n;
            p->log_cap = ncap;
        }
        p->log[p->log_len].kind = kind;
        p->log[p->log_len].addr = addr;
        p->log[p->log_len].len = len;
        p->log_len++;
    }
    if (p->cut_op >= 0 && idx == p->cut_op) {
        *variant = p->cut_variant;
        return true;
    }
    return false;
}

void sim_power_cut(sim_power_t *p)
{
    p->cut_fired = true;
    if (!p->jb_armed) {
        (void)fprintf(stderr, "sim_power: power cut with no armed jump target\n");
        abort();
    }
    longjmp(p->jb, 1);
}

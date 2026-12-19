/* Unit tests: boot control block log - append, recovery scan, rollover, power-cut campaigns. */
#include "rig.h"
#include "fg/fg_crc32.h"

static bool same(const fg_bcb_t *a, const fg_bcb_t *b)
{
    return a->sequence == b->sequence && a->active_slot == b->active_slot &&
           a->state[0] == b->state[0] && a->state[1] == b->state[1] &&
           a->trial_left == b->trial_left && a->sa_fail_count == b->sa_fail_count &&
           a->slot_version[0] == b->slot_version[0] && a->slot_version[1] == b->slot_version[1] &&
           a->slot_svn[0] == b->slot_svn[0] && a->slot_svn[1] == b->slot_svn[1] &&
           memcmp(a->fingerprint, b->fingerprint, 16) == 0;
}

/* Append n records, each different from its predecessor. */
static void commit_n(rig_t *r, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; i++) {
        fg_bcb_t nx = r->meta.cur;
        nx.slot_svn[0] = r->meta.cur.slot_svn[0] + 1u;
        nx.state[0] = FG_SS_CONFIRMED;
        nx.active_slot = FG_SLOT_A;
        FG_ASSERT_EQ(fg_meta_commit(&r->meta, &nx), FG_OK);
    }
}

static bool read_record(const rig_t *r, unsigned sector, unsigned slot, fg_bcb_t *out)
{
    uint8_t buf[FG_BCB_REC_SIZE];
    FG_ASSERT_EQ(r->p.hal.flash_read(r->p.hal.ctx, RIG_LAYOUT.bcb_base[sector] + slot * FG_BCB_REC_SIZE,
                                     buf, FG_BCB_REC_SIZE),
                 FG_OK);
    return fg_bcb_decode(buf, out);
}

static bool slot_blank(const rig_t *r, unsigned sector, unsigned slot)
{
    uint8_t buf[FG_BCB_REC_SIZE];
    FG_ASSERT_EQ(r->p.hal.flash_read(r->p.hal.ctx, RIG_LAYOUT.bcb_base[sector] + slot * FG_BCB_REC_SIZE,
                                     buf, FG_BCB_REC_SIZE),
                 FG_OK);
    return fg_buf_blank(buf, sizeof(buf));
}

static void test_blank_flash_loads_as_factory_default(void)
{
    rig_t r;
    rig_init(&r);
    FG_ASSERT(!r.meta.found);
    FG_ASSERT_EQ(r.meta.cur.sequence, 0);
    FG_ASSERT_EQ(r.meta.cur.active_slot, FG_SLOT_NONE);
    FG_ASSERT_EQ(r.meta.cur_sector, 0);
    FG_ASSERT_EQ(r.meta.next_slot, 0);
    FG_ASSERT_EQ(r.meta.records_per_sector, 64);
    rig_free(&r);
}

static void test_commit_assigns_sequence_and_survives_reload(void)
{
    rig_t r;
    fg_bcb_t nx, onflash;

    rig_init(&r);
    nx = r.meta.cur;
    nx.active_slot = FG_SLOT_A;
    nx.state[0] = FG_SS_CONFIRMED;
    nx.slot_version[0] = 0x01000000u;
    nx.slot_svn[0] = 3;
    nx.sequence = 777; /* ignored: the log assigns sequence numbers */
    FG_ASSERT_EQ(fg_meta_commit(&r.meta, &nx), FG_OK);
    FG_ASSERT_EQ(r.meta.cur.sequence, 1);
    FG_ASSERT_EQ(r.meta.n_commits, 1);
    FG_ASSERT(read_record(&r, 0, 0, &onflash));
    FG_ASSERT_EQ(onflash.sequence, 1);

    nx.sequence = 1;
    rig_reload(&r);
    FG_ASSERT(r.meta.found);
    FG_ASSERT(same(&r.meta.cur, &nx));
    FG_ASSERT_EQ(r.meta.next_slot, 1);
    rig_free(&r);
}

static void test_records_are_appended_in_order_and_never_rewritten(void)
{
    rig_t r;
    unsigned i;
    fg_bcb_t rec;

    rig_init(&r);
    commit_n(&r, 10);
    for (i = 0; i < 10u; i++) {
        FG_ASSERT(read_record(&r, 0, i, &rec));
        FG_ASSERT_EQ(rec.sequence, i + 1u);
        FG_ASSERT_EQ(rec.slot_svn[0], i + 1u);
    }
    FG_ASSERT(slot_blank(&r, 0, 10));
    FG_ASSERT(slot_blank(&r, 1, 0));
    FG_ASSERT_EQ(r.p.flash.n_erase, 0);
    FG_ASSERT_EQ(r.p.flash.violations, 0);
    rig_free(&r);
}

static void test_rollover_erases_only_the_other_sector(void)
{
    rig_t r;
    fg_bcb_t rec;
    unsigned i;
    const uint32_t other_idx = (RIG_LAYOUT.bcb_base[1] - RIG_FLASH_BASE) / RIG_LAYOUT.sector_size;

    rig_init(&r);
    commit_n(&r, 64);
    FG_ASSERT_EQ(r.meta.cur_sector, 0);
    FG_ASSERT_EQ(r.meta.next_slot, 64);
    FG_ASSERT_EQ(r.meta.n_rollovers, 0);
    FG_ASSERT_EQ(r.p.flash.erase_cnt[other_idx], 0);

    commit_n(&r, 1);
    FG_ASSERT_EQ(r.meta.n_rollovers, 1);
    FG_ASSERT_EQ(r.meta.cur_sector, 1);
    FG_ASSERT_EQ(r.meta.next_slot, 1);
    FG_ASSERT_EQ(r.p.flash.erase_cnt[other_idx], 1);
    FG_ASSERT(read_record(&r, 1, 0, &rec));
    FG_ASSERT_EQ(rec.sequence, 65);
    for (i = 0; i < 64u; i++) { /* the superseded sector is left intact */
        FG_ASSERT(read_record(&r, 0, i, &rec));
        FG_ASSERT_EQ(rec.sequence, i + 1u);
    }
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur.sequence, 65);
    FG_ASSERT_EQ(r.meta.cur_sector, 1);
    FG_ASSERT_EQ(r.meta.next_slot, 1);
    rig_free(&r);
}

static void test_long_history_keeps_latest_and_spreads_wear(void)
{
    rig_t r;
    unsigned i;

    rig_init(&r);
    for (i = 1; i <= 2000u; i++) {
        commit_n(&r, 1);
        if (i % 97u == 0u || i % 64u == 0u || i % 64u == 1u) {
            const fg_bcb_t before = r.meta.cur;
            rig_reload(&r);
            FG_ASSERT(same(&before, &r.meta.cur));
        }
    }
    FG_ASSERT_EQ(r.meta.cur.sequence, 2000);
    /* record n lives in sector ((n-1)/64) % 2, slot (n-1) % 64: 31 rollovers have happened */
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur_sector, 1);
    FG_ASSERT_EQ(r.meta.next_slot, 16);
    FG_ASSERT(sim_flash_max_wear(&r.p.flash) <= 16u);
    FG_ASSERT_EQ(r.p.flash.violations, 0);
    rig_free(&r);
}

static void test_sequence_numbers_wrap_modulo_2_pow_32(void)
{
    rig_t r;
    unsigned i;

    rig_init(&r);
    r.meta.cur.sequence = 0xFFFFFFFFu - 80u; /* the history crosses the wrap AND a sector rollover */
    for (i = 0; i < 100u; i++) {
        const uint32_t expect = 0xFFFFFFFFu - 80u + 1u + i;
        fg_bcb_t keep;
        commit_n(&r, 1);
        FG_ASSERT_EQ(r.meta.cur.sequence, expect);
        keep = r.meta.cur;
        rig_reload(&r);
        FG_ASSERT(same(&keep, &r.meta.cur));
    }
    FG_ASSERT_EQ(r.meta.cur.sequence, 19); /* wrapped past zero */
    FG_ASSERT_EQ(r.meta.cur_sector, 1);    /* one rollover happened on the way */
    FG_ASSERT_EQ(r.meta.next_slot, 36);
    rig_free(&r);
}

static void test_torn_slot_is_skipped_and_never_reused(void)
{
    rig_t r;
    fg_bcb_t rec;
    uint8_t torn[FG_BCB_REC_SIZE];
    unsigned i;

    rig_init(&r);
    commit_n(&r, 3);
    /* a program that was interrupted after its first words: magic and sequence only */
    memset(torn, 0xFF, sizeof(torn));
    fg_wr_le32(&torn[0], FG_BCB_MAGIC);
    fg_wr_le32(&torn[4], 4);
    for (i = 0; i < 8u; i++) {
        sim_flash_poke(&r.p.flash, RIG_LAYOUT.bcb_base[0] + 3u * FG_BCB_REC_SIZE + i, torn[i]);
    }
    rig_reload(&r);
    FG_ASSERT(r.meta.found);
    FG_ASSERT_EQ(r.meta.cur.sequence, 3);
    FG_ASSERT_EQ(r.meta.next_slot, 4); /* the dirty slot is skipped */

    commit_n(&r, 1);
    FG_ASSERT(read_record(&r, 0, 4, &rec));
    FG_ASSERT_EQ(rec.sequence, 4);
    FG_ASSERT(!slot_blank(&r, 0, 3)); /* still dirty, still untouched */
    FG_ASSERT_EQ(r.p.flash.violations, 0);
    rig_reload(&r);
    FG_ASSERT_EQ(r.meta.cur.sequence, 4);
    rig_free(&r);
}

static void test_a_corrupted_newest_record_falls_back_to_its_predecessor(void)
{
    rig_t r;
    unsigned i;

    rig_init(&r);
    commit_n(&r, 5);
    for (i = 0; i < 8u; i++) { /* bit rot in the newest record */
        sim_flash_poke(&r.p.flash, RIG_LAYOUT.bcb_base[0] + 4u * FG_BCB_REC_SIZE + 4u, 0x55);
    }
    rig_reload(&r);
    FG_ASSERT(r.meta.found);
    FG_ASSERT_EQ(r.meta.cur.sequence, 4);
    FG_ASSERT_EQ(r.meta.cur.slot_svn[0], 4);
    rig_free(&r);
}

/* ---- failing flash --------------------------------------------------------------------- */
typedef struct {
    bool fail_write;
    bool fail_erase;
    unsigned writes, erases;
} stub_t;

static int st_read(void *c, uint32_t a, void *d, uint32_t n)
{
    (void)c;
    (void)a;
    memset(d, 0xFF, n);
    return FG_OK;
}

static int st_write(void *c, uint32_t a, const void *s, uint32_t n)
{
    stub_t *st = (stub_t *)c;
    (void)a;
    (void)s;
    (void)n;
    st->writes++;
    return st->fail_write ? FG_ERR_FLASH : FG_OK;
}

static int st_erase(void *c, uint32_t a)
{
    stub_t *st = (stub_t *)c;
    (void)a;
    st->erases++;
    return st->fail_erase ? FG_ERR_FLASH : FG_OK;
}

static void test_flash_errors_never_corrupt_the_in_memory_state(void)
{
    stub_t st = {false, false, 0, 0};
    fg_hal_t hal;
    fg_meta_t m;
    fg_bcb_t nx;

    memset(&hal, 0, sizeof(hal));
    hal.ctx = &st;
    hal.flash_read = st_read;
    hal.flash_write = st_write;
    hal.flash_erase = st_erase;
    FG_ASSERT_EQ(fg_meta_load(&m, &hal, &RIG_LAYOUT), FG_OK);

    nx = m.cur;
    nx.active_slot = FG_SLOT_A;
    st.fail_write = true;
    FG_ASSERT_EQ(fg_meta_commit(&m, &nx), FG_ERR_FLASH);
    FG_ASSERT(!m.found);
    FG_ASSERT_EQ(m.cur.sequence, 0);
    FG_ASSERT_EQ(m.n_commits, 0);
    FG_ASSERT_EQ(m.next_slot, 1); /* the slot may be dirty, so it is consumed */

    st.fail_write = false;
    FG_ASSERT_EQ(fg_meta_commit(&m, &nx), FG_OK);
    FG_ASSERT_EQ(m.cur.sequence, 1);

    m.next_slot = m.records_per_sector; /* force a rollover whose erase fails */
    st.fail_erase = true;
    {
        const unsigned writes = st.writes;
        FG_ASSERT_EQ(fg_meta_commit(&m, &nx), FG_ERR_FLASH);
        FG_ASSERT_EQ(st.writes, writes); /* nothing is programmed after a failed erase */
        FG_ASSERT_EQ(m.cur_sector, 0);
        FG_ASSERT_EQ(m.next_slot, m.records_per_sector);
        FG_ASSERT_EQ(m.n_rollovers, 0);
    }
}

/* ---- power-cut campaigns --------------------------------------------------------------- */
typedef struct {
    fg_bcb_t old_rec;
    fg_bcb_t new_rec;
    int64_t prog_op; /* index of the record program within the action */
} commit_case_t;

static void act_commit(rig_t *r, void *arg)
{
    commit_case_t *c = (commit_case_t *)arg;
    (void)fg_meta_commit(&r->meta, &c->new_rec);
}

static void keep_committing(rig_t *post)
{
    unsigned i;
    uint32_t seq;

    for (i = 0; i < 70u; i++) { /* long enough to cross a rollover from any starting point */
        fg_bcb_t nx = post->meta.cur;
        nx.trial_left = (uint8_t)(nx.trial_left + 1u);
        FG_ASSERT_EQ(fg_meta_commit(&post->meta, &nx), FG_OK);
    }
    seq = post->meta.cur.sequence;
    FG_ASSERT_EQ(fg_meta_load(&post->meta, &post->p.hal, &RIG_LAYOUT), FG_OK);
    FG_ASSERT_EQ(post->meta.cur.sequence, seq);
    FG_ASSERT_EQ(post->p.flash.violations, 0);
    FG_ASSERT_EQ(post->p.otp.violations, 0);
}

static void check_commit(rig_t *post, bool fired, int64_t op, uint32_t variant, void *arg)
{
    const commit_case_t *c = (const commit_case_t *)arg;
    const bool is_old = same(&post->meta.cur, &c->old_rec);
    const bool is_new = same(&post->meta.cur, &c->new_rec);

    FG_ASSERT(post->meta.found);
    FG_ASSERT(is_old || is_new); /* atomic: never a mixture, never garbage */
    if (!fired) {
        FG_ASSERT(is_new);
    } else if (op == c->prog_op && variant == 8u) {
        FG_ASSERT(is_new); /* all eight words reached the silicon */
    } else if (op != c->prog_op || variant < 8u) {
        FG_ASSERT(is_old); /* erase cut, or at least one word still blank */
    }
    keep_committing(post);
}

static commit_case_t make_case(rig_t *base, unsigned history, int64_t prog_op)
{
    commit_case_t c;
    commit_n(base, history);
    c.old_rec = base->meta.cur;
    c.new_rec = base->meta.cur;
    c.new_rec.sequence = base->meta.cur.sequence + 1u;
    c.new_rec.active_slot = FG_SLOT_B;
    c.new_rec.state[1] = FG_SS_PENDING;
    c.new_rec.trial_left = 3;
    c.new_rec.slot_svn[1] = 9;
    c.prog_op = prog_op;
    return c;
}

static void test_plain_commit_is_atomic_at_every_power_cut(void)
{
    rig_t base;
    commit_case_t c;
    uint64_t points;

    rig_init(&base);
    c = make_case(&base, 5, 0);
    points = rig_cut_campaign(&base, act_commit, check_commit, &c);
    FG_ASSERT_EQ(points, 17); /* one 64-byte program: 9 clean prefixes + 8 torn words */
    rig_free(&base);
}

static void test_rollover_commit_is_atomic_at_every_power_cut(void)
{
    rig_t base;
    commit_case_t c;
    uint64_t points;

    rig_init(&base);
    c = make_case(&base, 64, 1);
    points = rig_cut_campaign(&base, act_commit, check_commit, &c);
    FG_ASSERT_EQ(points, 7 + 17); /* sector erase (7 tear variants) + record program */
    rig_free(&base);
}

static void test_second_rollover_commit_is_atomic_too(void)
{
    rig_t base;
    commit_case_t c;

    rig_init(&base);
    c = make_case(&base, 64 + 64, 1); /* now the NEWER records live in sector 1 and sector 0 is erased */
    FG_ASSERT_EQ(base.meta.cur_sector, 1);
    (void)rig_cut_campaign(&base, act_commit, check_commit, &c);
    rig_free(&base);
}

typedef struct {
    fg_bcb_t snap[4];
    uint32_t steps;
} chain_case_t;

static void act_chain(rig_t *r, void *arg)
{
    chain_case_t *c = (chain_case_t *)arg;
    uint32_t i;
    for (i = 1; i <= c->steps; i++) {
        (void)fg_meta_commit(&r->meta, &c->snap[i]);
    }
}

static void check_chain(rig_t *post, bool fired, int64_t op, uint32_t variant, void *arg)
{
    const chain_case_t *c = (const chain_case_t *)arg;
    uint32_t i;
    bool matched = false;

    (void)op;
    (void)variant;
    for (i = 0; i <= c->steps; i++) {
        if (same(&post->meta.cur, &c->snap[i])) {
            matched = true;
            if (!fired) {
                FG_ASSERT_EQ(i, c->steps);
            }
        }
    }
    FG_ASSERT(matched); /* the survivor is always exactly one state of the committed history */
    keep_committing(post);
}

static void test_chain_of_commits_across_a_rollover_survives_every_cut(void)
{
    rig_t base;
    chain_case_t c;
    uint32_t i;

    rig_init(&base);
    commit_n(&base, 63); /* the 2nd commit below crosses into sector 1 */
    c.steps = 3;
    c.snap[0] = base.meta.cur;
    for (i = 1; i <= 3u; i++) {
        c.snap[i] = c.snap[i - 1u];
        c.snap[i].sequence = c.snap[i - 1u].sequence + 1u;
        c.snap[i].trial_left = (uint8_t)i;
        c.snap[i].slot_svn[1] = 10u + i;
    }
    (void)rig_cut_campaign(&base, act_chain, check_chain, &c);
    rig_free(&base);
}

static const fg_test_case_t cases[] = {
    FG_TEST(test_blank_flash_loads_as_factory_default, "REQ-UPD-001"),
    FG_TEST(test_commit_assigns_sequence_and_survives_reload, "REQ-UPD-001"),
    FG_TEST(test_records_are_appended_in_order_and_never_rewritten, "REQ-UPD-003"),
    FG_TEST(test_rollover_erases_only_the_other_sector, "REQ-UPD-003"),
    FG_TEST(test_long_history_keeps_latest_and_spreads_wear, "REQ-UPD-003"),
    FG_TEST(test_sequence_numbers_wrap_modulo_2_pow_32, "REQ-UPD-003"),
    FG_TEST(test_torn_slot_is_skipped_and_never_reused, "REQ-UPD-004"),
    FG_TEST(test_a_corrupted_newest_record_falls_back_to_its_predecessor, "REQ-UPD-004"),
    FG_TEST(test_flash_errors_never_corrupt_the_in_memory_state, "REQ-UPD-004"),
    FG_TEST(test_plain_commit_is_atomic_at_every_power_cut, "REQ-UPD-005"),
    FG_TEST(test_rollover_commit_is_atomic_at_every_power_cut, "REQ-UPD-005"),
    FG_TEST(test_second_rollover_commit_is_atomic_too, "REQ-UPD-005"),
    FG_TEST(test_chain_of_commits_across_a_rollover_survives_every_cut, "REQ-UPD-005"),
};

FG_TEST_MAIN("meta_log", cases)

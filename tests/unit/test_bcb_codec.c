/* Unit tests: boot control block record format (encode / decode / validation). */
#include "../fg_test.h"
#include "fg/fg_crc32.h"
#include "fg/fg_meta.h"

static fg_bcb_t sample(void)
{
    fg_bcb_t b;
    unsigned i;

    fg_bcb_default(&b);
    b.sequence = 0x01020304u;
    b.active_slot = FG_SLOT_B;
    b.state[0] = FG_SS_CONFIRMED;
    b.state[1] = FG_SS_PENDING;
    b.trial_left = 2;
    b.sa_fail_count = 1;
    b.slot_version[0] = 0x01020003u;
    b.slot_version[1] = 0x01030000u;
    b.slot_svn[0] = 4;
    b.slot_svn[1] = 5;
    for (i = 0; i < 16u; i++) {
        b.fingerprint[i] = (uint8_t)(0xA0u + i);
    }
    return b;
}

static bool same(const fg_bcb_t *a, const fg_bcb_t *b)
{
    return a->sequence == b->sequence && a->active_slot == b->active_slot &&
           a->state[0] == b->state[0] && a->state[1] == b->state[1] &&
           a->trial_left == b->trial_left && a->sa_fail_count == b->sa_fail_count &&
           a->slot_version[0] == b->slot_version[0] && a->slot_version[1] == b->slot_version[1] &&
           a->slot_svn[0] == b->slot_svn[0] && a->slot_svn[1] == b->slot_svn[1] &&
           memcmp(a->fingerprint, b->fingerprint, 16) == 0;
}

static void reseal(uint8_t rec[FG_BCB_REC_SIZE])
{
    fg_wr_le32(&rec[60], fg_crc32(rec, 60));
}

static void test_default_record_describes_an_empty_ecu(void)
{
    fg_bcb_t b;
    fg_bcb_default(&b);
    FG_ASSERT_EQ(b.sequence, 0);
    FG_ASSERT_EQ(b.active_slot, FG_SLOT_NONE);
    FG_ASSERT_EQ(b.state[0], FG_SS_EMPTY);
    FG_ASSERT_EQ(b.state[1], FG_SS_EMPTY);
    FG_ASSERT_EQ(b.trial_left, 0);
    FG_ASSERT_EQ(b.sa_fail_count, 0);
}

static void test_encode_produces_the_documented_layout(void)
{
    const fg_bcb_t b = sample();
    uint8_t rec[FG_BCB_REC_SIZE];

    fg_bcb_encode(&b, rec);
    FG_ASSERT_EQ(rec[0], 'F');
    FG_ASSERT_EQ(rec[1], 'G');
    FG_ASSERT_EQ(rec[2], 'B');
    FG_ASSERT_EQ(rec[3], 'C');
    FG_ASSERT_EQ(fg_rd_le32(&rec[4]), 0x01020304u);
    FG_ASSERT_EQ(rec[8], FG_SLOT_B);
    FG_ASSERT_EQ(rec[9], FG_SS_CONFIRMED);
    FG_ASSERT_EQ(rec[10], FG_SS_PENDING);
    FG_ASSERT_EQ(rec[11], 2);
    FG_ASSERT_EQ(rec[12], 1);
    FG_ASSERT_EQ(fg_rd_le32(&rec[16]), 0x01020003u);
    FG_ASSERT_EQ(fg_rd_le32(&rec[24]), 4);
    FG_ASSERT_EQ(rec[32], 0xA0);
    FG_ASSERT_EQ(rec[47], 0xAF);
    FG_ASSERT_EQ(fg_rd_le32(&rec[60]), fg_crc32(rec, 60));
}

static void test_roundtrip_preserves_every_field(void)
{
    const fg_bcb_t b = sample();
    uint8_t rec[FG_BCB_REC_SIZE];
    fg_bcb_t d;

    fg_bcb_encode(&b, rec);
    FG_ASSERT(fg_bcb_decode(rec, &d));
    FG_ASSERT(same(&b, &d));
}

static void test_every_single_bit_flip_is_detected(void)
{
    const fg_bcb_t b = sample();
    uint8_t rec[FG_BCB_REC_SIZE];
    uint8_t bad[FG_BCB_REC_SIZE];
    fg_bcb_t d;
    unsigned bit;

    fg_bcb_encode(&b, rec);
    for (bit = 0; bit < 8u * FG_BCB_REC_SIZE; bit++) {
        memcpy(bad, rec, sizeof(bad));
        bad[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
        FG_ASSERT(!fg_bcb_decode(bad, &d));
    }
}

static void test_blank_and_zero_records_are_rejected(void)
{
    uint8_t rec[FG_BCB_REC_SIZE];
    fg_bcb_t d;

    memset(rec, 0xFF, sizeof(rec));
    FG_ASSERT(fg_buf_blank(rec, sizeof(rec)));
    FG_ASSERT(!fg_bcb_decode(rec, &d));
    memset(rec, 0x00, sizeof(rec));
    FG_ASSERT(!fg_buf_blank(rec, sizeof(rec)));
    FG_ASSERT(!fg_bcb_decode(rec, &d));
    memset(rec, 0xFF, sizeof(rec));
    rec[63] = 0xFE; /* a single programmed bit makes a slot "used" */
    FG_ASSERT(!fg_buf_blank(rec, sizeof(rec)));
}

static void test_crc_valid_but_impossible_content_is_rejected(void)
{
    const fg_bcb_t b = sample();
    uint8_t rec[FG_BCB_REC_SIZE];
    fg_bcb_t d;

    fg_bcb_encode(&b, rec);
    rec[8] = 2; /* slot index that does not exist */
    reseal(rec);
    FG_ASSERT(!fg_bcb_decode(rec, &d));

    fg_bcb_encode(&b, rec);
    rec[9] = FG_SS_INVALID + 1; /* state outside the enumeration */
    reseal(rec);
    FG_ASSERT(!fg_bcb_decode(rec, &d));

    fg_bcb_encode(&b, rec);
    rec[10] = 0x7F;
    reseal(rec);
    FG_ASSERT(!fg_bcb_decode(rec, &d));

    fg_bcb_encode(&b, rec);
    rec[14] = 1; /* reserved bytes must be zero */
    reseal(rec);
    FG_ASSERT(!fg_bcb_decode(rec, &d));

    fg_bcb_encode(&b, rec);
    rec[55] = 1;
    reseal(rec);
    FG_ASSERT(!fg_bcb_decode(rec, &d));

    fg_bcb_encode(&b, rec); /* control: the same edits left alone still decode */
    FG_ASSERT(fg_bcb_decode(rec, &d));
}

static void test_active_slot_none_is_valid(void)
{
    fg_bcb_t b = sample();
    uint8_t rec[FG_BCB_REC_SIZE];
    fg_bcb_t d;

    b.active_slot = FG_SLOT_NONE;
    fg_bcb_encode(&b, rec);
    FG_ASSERT(fg_bcb_decode(rec, &d));
    FG_ASSERT_EQ(d.active_slot, FG_SLOT_NONE);
}

static const fg_test_case_t cases[] = {
    FG_TEST(test_default_record_describes_an_empty_ecu, "REQ-UPD-001"),
    FG_TEST(test_encode_produces_the_documented_layout, "REQ-UPD-001"),
    FG_TEST(test_roundtrip_preserves_every_field, "REQ-UPD-001"),
    FG_TEST(test_every_single_bit_flip_is_detected, "REQ-UPD-002"),
    FG_TEST(test_blank_and_zero_records_are_rejected, "REQ-UPD-002"),
    FG_TEST(test_crc_valid_but_impossible_content_is_rejected, "REQ-UPD-002"),
    FG_TEST(test_active_slot_none_is_valid, "REQ-UPD-001"),
};

FG_TEST_MAIN("bcb_codec", cases)

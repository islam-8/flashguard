/* Unit tests: ISO 15765-2 transmit path and an end-to-end randomised loopback property test. */
#include "../../sim/sim_power.h"
#include "isotp_harness.h"

static void fill(uint8_t *p, uint32_t n, uint8_t seed)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed + i * 7u);
    }
}

static void test_single_frame_transmission(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    uint8_t d[8];

    fill(d, 8, 1);
    h_init(&h, &c, H_CAP);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 5, 0), FG_OK);
    FG_ASSERT_EQ(h.n_sent, 1);
    FG_ASSERT_EQ(h.sent[0].id, 0x7E8);
    FG_ASSERT_EQ(h.sent[0].dlc, 8);
    FG_ASSERT_EQ(h.sent[0].data[0], 0x05);
    FG_ASSERT_MEM_EQ(&h.sent[0].data[1], d, 5);
    FG_ASSERT_EQ(h.sent[0].data[6], 0xAA); /* padding */
    FG_ASSERT(!fg_isotp_tx_busy(&h.it));
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 7, 0), FG_OK); /* largest single frame */
    FG_ASSERT_EQ(h.sent[1].data[0], 0x07);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 8, 0), FG_OK); /* eight bytes need a first frame */
    FG_ASSERT_EQ(h.sent[2].data[0], 0x10);
    FG_ASSERT_EQ(h.sent[2].data[1], 0x08);
    FG_ASSERT(fg_isotp_tx_busy(&h.it));
}

static void test_unpadded_frames_carry_their_exact_length(void)
{
    h_t h;
    fg_isotp_cfg_t c = h_cfg();
    uint8_t d[20];

    c.pad_frames = false;
    fill(d, 20, 9);
    h_init(&h, &c, H_CAP);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 3, 0), FG_OK);
    FG_ASSERT_EQ(h.sent[0].dlc, 4);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 20, 0), FG_OK);
    H_FEED(&h, 0, 0x7E0, 0x30, 0, 0);
    FG_ASSERT_EQ(h.sent[1].dlc, 8);
    fg_isotp_poll(&h.it, 0);
    FG_ASSERT_EQ(h.sent[2].dlc, 8);
    FG_ASSERT_EQ(h.sent[3].dlc, 8); /* 6 + 7 + 7 = 20: the last frame is full */
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 10, 0), FG_OK);
    H_FEED(&h, 0, 0x7E0, 0x30, 0, 0);
    fg_isotp_poll(&h.it, 0);
    FG_ASSERT_EQ(h.sent[5].dlc, 5); /* 6 + 4: last frame = PCI + 4 bytes */
}

static void test_multi_frame_transmission_waits_for_flow_control(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    uint8_t d[20];

    fill(d, 20, 3);
    h_init(&h, &c, H_CAP);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 20, 0), FG_OK);
    FG_ASSERT_EQ(h.n_sent, 1);
    FG_ASSERT_EQ(h.sent[0].data[0], 0x10);
    FG_ASSERT_EQ(h.sent[0].data[1], 0x14);
    FG_ASSERT_MEM_EQ(&h.sent[0].data[2], d, 6);
    fg_isotp_poll(&h.it, 500);
    FG_ASSERT_EQ(h.n_sent, 1); /* nothing more until the receiver grants clearance */
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 3, 0), FG_ERR_BUSY);
    H_FEED(&h, 600, 0x7E0, 0x30, 0x00, 0x00);
    fg_isotp_poll(&h.it, 600);
    FG_ASSERT_EQ(h.n_sent, 3);
    FG_ASSERT_EQ(h.sent[1].data[0], 0x21);
    FG_ASSERT_MEM_EQ(&h.sent[1].data[1], &d[6], 7);
    FG_ASSERT_EQ(h.sent[2].data[0], 0x22);
    FG_ASSERT_MEM_EQ(&h.sent[2].data[1], &d[13], 7);
    FG_ASSERT(!fg_isotp_tx_busy(&h.it));
}

static void test_sequence_numbers_wrap_after_fifteen(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    uint8_t d[200];
    unsigned i;

    fill(d, 200, 5);
    h_init(&h, &c, H_CAP);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 200, 0), FG_OK);
    H_FEED(&h, 0, 0x7E0, 0x30, 0x00, 0x00);
    fg_isotp_poll(&h.it, 0);
    FG_ASSERT_EQ(h.n_sent, 1u + 28u); /* (200 - 6) / 7 = 27.7 -> 28 consecutive frames */
    for (i = 1; i < h.n_sent; i++) {
        FG_ASSERT_EQ(h.sent[i].data[0], 0x20u | (i & 0xFu));
    }
    FG_ASSERT_EQ(h.sent[16].data[0], 0x20); /* SN wraps 15 -> 0 */
}

static void test_block_size_requires_new_flow_control(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    uint8_t d[60];

    fill(d, 60, 1);
    h_init(&h, &c, H_CAP);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 60, 0), FG_OK);
    H_FEED(&h, 0, 0x7E0, 0x30, 0x02, 0x00);
    fg_isotp_poll(&h.it, 0);
    FG_ASSERT_EQ(h.n_sent, 3); /* FF + 2 CF, then it waits again */
    fg_isotp_poll(&h.it, 100000);
    FG_ASSERT_EQ(h.n_sent, 3);
    H_FEED(&h, 100000, 0x7E0, 0x30, 0x02, 0x00);
    fg_isotp_poll(&h.it, 100000);
    FG_ASSERT_EQ(h.n_sent, 5);
    FG_ASSERT_EQ(h.sent[3].data[0], 0x23); /* sequence continues across blocks */
    /* no flow control arrives: N_Bs expires */
    fg_isotp_poll(&h.it, 100000 + 999999);
    FG_ASSERT(fg_isotp_tx_busy(&h.it));
    fg_isotp_poll(&h.it, 100000 + 1000000);
    FG_ASSERT(!fg_isotp_tx_busy(&h.it));
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_TIMEOUT_BS], 1);
    FG_ASSERT(h.last_err_tx);
}

static void test_separation_time_is_honoured(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    uint8_t d[30];

    fill(d, 30, 2);
    h_init(&h, &c, H_CAP);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 30, 0), FG_OK);
    H_FEED(&h, 1000, 0x7E0, 0x30, 0x00, 0x0A); /* STmin = 10 ms */
    fg_isotp_poll(&h.it, 1000);
    FG_ASSERT_EQ(h.n_sent, 2);                 /* first CF right away */
    fg_isotp_poll(&h.it, 1000 + 9999);
    FG_ASSERT_EQ(h.n_sent, 2);
    FG_ASSERT_EQ(fg_isotp_next_deadline(&h.it, 1000 + 9999), 1000u + 10000u);
    fg_isotp_poll(&h.it, 1000 + 10000);
    FG_ASSERT_EQ(h.n_sent, 3);
    fg_isotp_poll(&h.it, 1000 + 20000);
    FG_ASSERT_EQ(h.n_sent, 4);
}

static void test_stmin_encoding(void)
{
    FG_ASSERT_EQ(fg_isotp_stmin_to_us(0x00), 0);
    FG_ASSERT_EQ(fg_isotp_stmin_to_us(0x01), 1000);
    FG_ASSERT_EQ(fg_isotp_stmin_to_us(0x7F), 127000);
    FG_ASSERT_EQ(fg_isotp_stmin_to_us(0xF1), 100);
    FG_ASSERT_EQ(fg_isotp_stmin_to_us(0xF5), 500);
    FG_ASSERT_EQ(fg_isotp_stmin_to_us(0xF9), 900);
    FG_ASSERT_EQ(fg_isotp_stmin_to_us(0x80), 127000); /* reserved values are treated as the maximum */
    FG_ASSERT_EQ(fg_isotp_stmin_to_us(0xF0), 127000);
    FG_ASSERT_EQ(fg_isotp_stmin_to_us(0xFA), 127000);
    FG_ASSERT_EQ(fg_isotp_stmin_to_us(0xFF), 127000);
}

static void test_flow_status_wait_overflow_and_reserved(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    uint8_t d[40];
    unsigned i;

    fill(d, 40, 4);
    h_init(&h, &c, H_CAP);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 40, 0), FG_OK);
    for (i = 0; i < 3u; i++) { /* wft_max = 3 consecutive WAIT frames are tolerated, each restarts N_Bs */
        H_FEED(&h, 900000u * (i + 1u), 0x7E0, 0x31, 0x00, 0x00);
        fg_isotp_poll(&h.it, 900000u * (i + 1u) + 500000u);
        FG_ASSERT(fg_isotp_tx_busy(&h.it));
    }
    H_FEED(&h, 3000000, 0x7E0, 0x31, 0x00, 0x00);
    FG_ASSERT(!fg_isotp_tx_busy(&h.it));
    FG_ASSERT_EQ(h.last_err, FG_TP_E_FC_WFT);

    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 40, 0), FG_OK);
    H_FEED(&h, 0, 0x7E0, 0x32, 0x00, 0x00); /* receiver reports overflow */
    FG_ASSERT(!fg_isotp_tx_busy(&h.it));
    FG_ASSERT_EQ(h.last_err, FG_TP_E_FC_OVFLW);

    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 40, 0), FG_OK);
    H_FEED(&h, 0, 0x7E0, 0x35, 0x00, 0x00); /* reserved flow status */
    FG_ASSERT(!fg_isotp_tx_busy(&h.it));
    FG_ASSERT_EQ(h.last_err, FG_TP_E_FC_INVALID);

    /* a flow-control frame nobody asked for is ignored */
    {
        const unsigned errs = h.n_err;
        H_FEED(&h, 0, 0x7E0, 0x30, 0x00, 0x00);
        FG_ASSERT_EQ(h.n_err, errs);
    }
}

static void test_a_flow_control_frame_without_its_parameters_is_reported_and_ignored(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    uint8_t d[40];

    fill(d, 40, 6);
    h_init(&h, &c, H_CAP);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 40, 0), FG_OK);
    FG_ASSERT_EQ(h.n_sent, 1);
    H_FEED(&h, 1000, 0x7E0, 0x30, 0x00); /* clear to send, but block size and STmin are missing */
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_MALFORMED], 1);
    FG_ASSERT_EQ(h.n_err, 1);
    FG_ASSERT(h.last_err_tx);
    fg_isotp_poll(&h.it, 1500);
    FG_ASSERT_EQ(h.n_sent, 1); /* nothing was released on the strength of it */
    FG_ASSERT(fg_isotp_tx_busy(&h.it));
    H_FEED(&h, 2000, 0x7E0, 0x30, 0x00, 0x00); /* a proper one lets the message through */
    fg_isotp_poll(&h.it, 2000);
    fg_isotp_poll(&h.it, 3000);
    fg_isotp_poll(&h.it, 4000);
    FG_ASSERT_EQ(h.n_sent, 6); /* first frame (6 bytes) and five consecutive frames (34 bytes) */
    FG_ASSERT(!fg_isotp_tx_busy(&h.it));
    FG_ASSERT_EQ(h.n_err, 1);
}

static void test_controller_busy_is_retried_then_times_out(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    uint8_t d[30];

    fill(d, 30, 8);
    h_init(&h, &c, H_CAP);
    h.block_tx = true;
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 30, 0), FG_OK);
    FG_ASSERT_EQ(h.n_sent, 0);
    fg_isotp_poll(&h.it, 10000);
    fg_isotp_poll(&h.it, 500000);
    h.block_tx = false;
    fg_isotp_poll(&h.it, 600000); /* accepted within N_As */
    FG_ASSERT_EQ(h.n_sent, 1);
    FG_ASSERT_EQ(h.sent[0].data[0], 0x10);
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_TIMEOUT_AS], 0);

    h_init(&h, &c, H_CAP);
    h.block_tx = true;
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 3, 0), FG_OK);
    fg_isotp_poll(&h.it, 1);
    fg_isotp_poll(&h.it, 999999);
    FG_ASSERT(fg_isotp_tx_busy(&h.it));
    fg_isotp_poll(&h.it, 1000000); /* N_As expires exactly at its deadline, like every other timer */
    FG_ASSERT(!fg_isotp_tx_busy(&h.it));
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_TIMEOUT_AS], 1);
}

static void test_send_argument_checking(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    uint8_t d[8] = {0};

    h_init(&h, &c, H_CAP);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 0, 0), FG_ERR_ARG);
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, H_CAP + 1u, 0), FG_ERR_ARG);
}

static void test_full_duplex_operation(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    uint8_t d[20];

    fill(d, 20, 6);
    h_init(&h, &c, H_CAP);
    H_FEED(&h, 0, 0x7E0, 0x10, 0x0A, 1, 2, 3, 4, 5, 6); /* start receiving a request ...       */
    FG_ASSERT_EQ(fg_isotp_send(&h.it, d, 20, 0), FG_OK); /* ... and transmit a response at once */
    H_FEED(&h, 1, 0x7E0, 0x30, 0x00, 0x00);              /* this FC belongs to the transmitter   */
    FG_ASSERT(fg_isotp_rx_busy(&h.it));
    fg_isotp_poll(&h.it, 1);
    FG_ASSERT(!fg_isotp_tx_busy(&h.it));
    H_FEED(&h, 2, 0x7E0, 0x21, 7, 8, 9, 10, 0xAA, 0xAA, 0xAA);
    FG_ASSERT_EQ(h.n_msgs, 1);
    FG_ASSERT_EQ(h.msg_len, 10);
}

/* ---- loopback between two instances ------------------------------------------ */

typedef struct {
    h_t a;
    h_t b;
} pair_t;

static void pump(pair_t *p, uint64_t *now)
{
    unsigned ia = 0, ib = 0;
    unsigned guard;

    for (guard = 0; guard < 200000u; guard++) {
        bool moved = false;
        while (ia < p->a.n_sent) {
            fg_isotp_on_frame(&p->b.it, &p->a.sent[ia++], *now);
            moved = true;
        }
        while (ib < p->b.n_sent) {
            fg_isotp_on_frame(&p->a.it, &p->b.sent[ib++], *now);
            moved = true;
        }
        fg_isotp_poll(&p->a.it, *now);
        fg_isotp_poll(&p->b.it, *now);
        if (!moved && !fg_isotp_tx_busy(&p->a.it) && !fg_isotp_tx_busy(&p->b.it) &&
            ia == p->a.n_sent && ib == p->b.n_sent) {
            return;
        }
        *now += 100u;
    }
    FG_FAIL_("%s", "loopback did not settle");
}

static void test_loopback_integrity_across_lengths_and_flow_parameters(void)
{
    static const struct { uint8_t bs; uint8_t st; } params[] = {
        {0, 0}, {1, 0}, {3, 0}, {8, 2}, {15, 0xF1}, {0, 1}, {255, 0xF9}};
    static pair_t p;
    uint64_t rng = 42;
    unsigned pi, trial;

    for (pi = 0; pi < sizeof(params) / sizeof(params[0]); pi++) {
        for (trial = 0; trial < 60u; trial++) {
            fg_isotp_cfg_t ca = h_cfg(), cb = h_cfg();
            uint8_t *data = p.a.msg; /* scratch for the reference payload */
            uint32_t len;
            uint64_t now = 0;
            static uint8_t ref[H_CAP];

            ca.rx_id = 0x7E8; ca.tx_id = 0x7E0; ca.rx_func_id = 0;
            cb.rx_id = 0x7E0; cb.tx_id = 0x7E8; cb.rx_func_id = 0;
            cb.block_size = params[pi].bs;
            cb.st_min = params[pi].st;
            cb.pad_frames = (trial & 1u) != 0u;
            h_init(&p.a, &ca, H_CAP);
            h_init(&p.b, &cb, H_CAP);
            (void)data;
            len = (trial < 20u) ? (trial + 1u) : (uint32_t)(sim_prng_next(&rng) % H_CAP) + 1u;
            if (trial == 59u) {
                len = H_CAP - 1u;
            }
            { uint32_t i; for (i = 0; i < len; i++) { ref[i] = (uint8_t)sim_prng_next(&rng); } }
            FG_ASSERT_EQ(fg_isotp_send(&p.a.it, ref, len, now), FG_OK);
            pump(&p, &now);
            FG_ASSERT_EQ(p.b.n_msgs, 1);
            FG_ASSERT_EQ(p.b.msg_len, len);
            FG_ASSERT_MEM_EQ(p.b.msg, ref, len);
            FG_ASSERT_EQ(p.a.n_err + p.b.n_err, 0);
        }
    }
}

static const fg_test_case_t tests[] = {
    FG_TEST(test_single_frame_transmission, "REQ-TP-011"),
    FG_TEST(test_unpadded_frames_carry_their_exact_length, "REQ-TP-011"),
    FG_TEST(test_multi_frame_transmission_waits_for_flow_control, "REQ-TP-012"),
    FG_TEST(test_sequence_numbers_wrap_after_fifteen, "REQ-TP-012"),
    FG_TEST(test_block_size_requires_new_flow_control, "REQ-TP-013"),
    FG_TEST(test_separation_time_is_honoured, "REQ-TP-014"),
    FG_TEST(test_stmin_encoding, "REQ-TP-014"),
    FG_TEST(test_flow_status_wait_overflow_and_reserved, "REQ-TP-015"),
    FG_TEST(test_a_flow_control_frame_without_its_parameters_is_reported_and_ignored, "REQ-TP-018"),
    FG_TEST(test_controller_busy_is_retried_then_times_out, "REQ-TP-010"),
    FG_TEST(test_send_argument_checking, "REQ-TP-011"),
    FG_TEST(test_full_duplex_operation, "REQ-TP-016"),
    FG_TEST(test_loopback_integrity_across_lengths_and_flow_parameters, "REQ-TP-017"),
};

FG_TEST_MAIN("isotp_tx", tests)

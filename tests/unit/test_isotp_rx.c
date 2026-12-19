/* Unit tests: ISO 15765-2 receive path (SF, FF, CF, flow control, errors, functional addressing). */
#include "isotp_harness.h"

static void test_single_frame_is_delivered(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();

    h_init(&h, &c, H_CAP);
    H_FEED(&h, 0, 0x7E0, 0x03, 0x22, 0xF1, 0x89, 0xAA, 0xAA, 0xAA, 0xAA);
    FG_ASSERT_EQ(h.n_msgs, 1);
    FG_ASSERT_EQ(h.msg_len, 3);
    FG_ASSERT(!h.msg_func);
    FG_ASSERT_EQ(h.msg[0], 0x22);
    FG_ASSERT_EQ(h.msg[2], 0x89);
    FG_ASSERT_EQ(h.n_sent, 0); /* no flow control for a single frame */
    /* seven-byte boundary and unpadded (short DLC) frames are accepted as well */
    H_FEED(&h, 0, 0x7E0, 0x07, 1, 2, 3, 4, 5, 6, 7);
    FG_ASSERT_EQ(h.msg_len, 7);
    H_FEED(&h, 0, 0x7E0, 0x01, 0x3E);
    FG_ASSERT_EQ(h.n_msgs, 3);
    FG_ASSERT_EQ(h.msg_len, 1);
}

static void test_malformed_single_frames_are_rejected(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();

    h_init(&h, &c, H_CAP);
    H_FEED(&h, 0, 0x7E0, 0x00, 1, 2, 3, 4, 5, 6, 7); /* SF_DL = 0 is invalid           */
    H_FEED(&h, 0, 0x7E0, 0x08, 1, 2, 3, 4, 5, 6, 7); /* SF_DL = 8 does not fit classic CAN */
    H_FEED(&h, 0, 0x7E0, 0x05, 1, 2);                /* DLC shorter than SF_DL         */
    FG_ASSERT_EQ(h.n_msgs, 0);
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_MALFORMED], 3);
    /* frames with an unrelated identifier or empty payload are ignored silently */
    H_FEED(&h, 0, 0x123, 0x02, 1, 2);
    {
        fg_can_frame_t f = h_frame(0x7E0, (const uint8_t[]){0x02}, 0);
        fg_isotp_on_frame(&h.it, &f, 0);
    }
    FG_ASSERT_EQ(h.n_msgs, 0);
}

static void test_malformed_first_and_consecutive_frames_are_rejected(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();

    h_init(&h, &c, H_CAP);
    /* a first frame always fills the CAN frame: seven bytes are malformed and claim nothing */
    H_FEED(&h, 0, 0x7E0, 0x10, 0x14, 0, 1, 2, 3, 4);
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_MALFORMED], 1);
    FG_ASSERT_EQ(h.n_sent, 0); /* no flow control for it */
    FG_ASSERT(!fg_isotp_rx_busy(&h.it));

    /* a consecutive frame shorter than the bytes still owed abandons the message */
    H_FEED(&h, 10, 0x7E0, 0x10, 0x14, 0, 1, 2, 3, 4, 5); /* 20 bytes announced */
    FG_ASSERT_EQ(h.n_sent, 1);
    FG_ASSERT(fg_isotp_rx_busy(&h.it));
    H_FEED(&h, 11, 0x7E0, 0x21, 6, 7, 8, 9); /* 14 bytes are owed, four arrive */
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_MALFORMED], 2);
    FG_ASSERT(!fg_isotp_rx_busy(&h.it));
    H_FEED(&h, 12, 0x7E0, 0x22, 10, 11, 12, 13, 14, 15, 16); /* the rest of that message is stray now */
    FG_ASSERT_EQ(h.n_msgs, 0);
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_MALFORMED], 2);

    /* the last frame may be short, but not shorter than what is left */
    H_FEED(&h, 20, 0x7E0, 0x10, 0x0A, 0, 1, 2, 3, 4, 5); /* 10 bytes: four are owed */
    H_FEED(&h, 21, 0x7E0, 0x21, 6, 7, 8);                /* one byte short */
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_MALFORMED], 3);
    FG_ASSERT_EQ(h.n_msgs, 0);
    H_FEED(&h, 30, 0x7E0, 0x10, 0x0A, 0, 1, 2, 3, 4, 5);
    H_FEED(&h, 31, 0x7E0, 0x21, 6, 7, 8, 9); /* exactly what is left, without padding */
    FG_ASSERT_EQ(h.n_msgs, 1);
    FG_ASSERT_EQ(h.msg_len, 10);
    FG_ASSERT_EQ(h.msg[9], 9);
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_MALFORMED], 3);
}

static void test_functional_addressing_accepts_only_single_frames(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();

    h_init(&h, &c, H_CAP);
    H_FEED(&h, 0, 0x7DF, 0x02, 0x3E, 0x80);
    FG_ASSERT_EQ(h.n_msgs, 1);
    FG_ASSERT(h.msg_func);
    H_FEED(&h, 0, 0x7DF, 0x10, 0x14, 1, 2, 3, 4, 5, 6); /* first frame on the functional id */
    FG_ASSERT_EQ(h.n_msgs, 1);
    FG_ASSERT_EQ(h.n_sent, 0);                          /* and no flow control is ever sent */
    FG_ASSERT(!fg_isotp_rx_busy(&h.it));
}

static void test_multi_frame_reception_and_flow_control(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();
    unsigned i;

    h_init(&h, &c, H_CAP);
    H_FEED(&h, 100, 0x7E0, 0x10, 0x14, 0, 1, 2, 3, 4, 5);
    FG_ASSERT_EQ(h.n_sent, 1);
    FG_ASSERT_EQ(h.sent[0].id, 0x7E8);
    FG_ASSERT_EQ(h.sent[0].dlc, 8); /* padded */
    FG_ASSERT_EQ(h.sent[0].data[0], 0x30);
    FG_ASSERT_EQ(h.sent[0].data[1], 0x00);
    FG_ASSERT_EQ(h.sent[0].data[2], 0x00);
    FG_ASSERT_EQ(h.sent[0].data[3], 0xAA);
    FG_ASSERT(fg_isotp_rx_busy(&h.it));
    H_FEED(&h, 101, 0x7E0, 0x21, 6, 7, 8, 9, 10, 11, 12);
    H_FEED(&h, 102, 0x7E0, 0x22, 13, 14, 15, 16, 17, 18, 19);
    FG_ASSERT_EQ(h.n_msgs, 1);
    FG_ASSERT_EQ(h.msg_len, 20);
    for (i = 0; i < 20u; i++) {
        FG_ASSERT_EQ(h.msg[i], i);
    }
    FG_ASSERT(!fg_isotp_rx_busy(&h.it));
    FG_ASSERT_EQ(h.n_sent, 1);
}

static void test_block_size_triggers_periodic_flow_control(void)
{
    h_t h;
    fg_isotp_cfg_t c = h_cfg();
    uint8_t msg[100];
    unsigned i, sn = 1, pos = 6, fcs;

    c.block_size = 4;
    c.st_min = 0x0A;
    h_init(&h, &c, H_CAP);
    for (i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)(i * 3u);
    }
    H_FEED(&h, 0, 0x7E0, 0x10, 100, msg[0], msg[1], msg[2], msg[3], msg[4], msg[5]);
    FG_ASSERT_EQ(h.sent[0].data[1], 4);
    FG_ASSERT_EQ(h.sent[0].data[2], 0x0A);
    while (pos < sizeof(msg)) {
        fg_can_frame_t f;
        const unsigned n = (sizeof(msg) - pos > 7u) ? 7u : (unsigned)(sizeof(msg) - pos);
        memset(&f, 0xAA, sizeof(f));
        f.id = 0x7E0;
        f.dlc = 8;
        f.data[0] = (uint8_t)(0x20u | (sn & 0xFu));
        memcpy(&f.data[1], &msg[pos], n);
        fg_isotp_on_frame(&h.it, &f, 0);
        pos += n;
        sn++;
    }
    fcs = h.n_sent;
    FG_ASSERT_EQ(fcs, 4); /* initial FC plus one after CF 4, 8 and 12; none after the last CF */
    FG_ASSERT_EQ(h.n_msgs, 1);
    FG_ASSERT_EQ(h.msg_len, 100);
    FG_ASSERT_MEM_EQ(h.msg, msg, 100);
}

static void test_sequence_number_error_aborts_reception(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();

    h_init(&h, &c, H_CAP);
    H_FEED(&h, 0, 0x7E0, 0x10, 0x14, 0, 1, 2, 3, 4, 5);
    H_FEED(&h, 1, 0x7E0, 0x22, 6, 7, 8, 9, 10, 11, 12); /* SN 2 where 1 is due */
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_WRONG_SN], 1);
    FG_ASSERT_EQ(h.n_msgs, 0);
    FG_ASSERT(!fg_isotp_rx_busy(&h.it));
    H_FEED(&h, 2, 0x7E0, 0x21, 6, 7, 8, 9, 10, 11, 12); /* stray CF afterwards: ignored */
    FG_ASSERT_EQ(h.n_msgs, 0);
    H_FEED(&h, 3, 0x7E0, 0x02, 0x3E, 0x00);             /* the channel is usable again */
    FG_ASSERT_EQ(h.n_msgs, 1);
}

static void test_consecutive_frame_timeout(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();

    h_init(&h, &c, H_CAP);
    H_FEED(&h, 1000, 0x7E0, 0x10, 0x14, 0, 1, 2, 3, 4, 5);
    FG_ASSERT_EQ(fg_isotp_next_deadline(&h.it, 1000), 1000u + 1000u * 1000u);
    fg_isotp_poll(&h.it, 1000 + 999999);
    FG_ASSERT(fg_isotp_rx_busy(&h.it));
    fg_isotp_poll(&h.it, 1000 + 1000000);
    FG_ASSERT(!fg_isotp_rx_busy(&h.it));
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_TIMEOUT_CR], 1);
    FG_ASSERT_EQ(h.last_err, FG_TP_E_TIMEOUT_CR);
    FG_ASSERT(!h.last_err_tx);
    H_FEED(&h, 2000000, 0x7E0, 0x21, 6, 7, 8, 9, 10, 11, 12); /* late CF is ignored */
    FG_ASSERT_EQ(h.n_msgs, 0);
}

static void test_buffer_overflow_is_reported_with_flow_status_overflow(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();

    h_init(&h, &c, 64); /* receive buffer of 64 bytes */
    H_FEED(&h, 0, 0x7E0, 0x10, 100, 0, 1, 2, 3, 4, 5);
    FG_ASSERT_EQ(h.n_sent, 1);
    FG_ASSERT_EQ(h.sent[0].data[0], 0x32); /* FC, FS = overflow */
    FG_ASSERT(!fg_isotp_rx_busy(&h.it));
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_RX_OVERFLOW], 1);
    /* the 32-bit length escape (FF_DL = 0) is not supported and is refused the same way */
    H_FEED(&h, 0, 0x7E0, 0x10, 0x00, 0x00, 0x00, 0x10, 0x00, 0x01, 0x02);
    FG_ASSERT_EQ(h.sent[1].data[0], 0x32);
    /* exactly the buffer size is fine */
    H_FEED(&h, 0, 0x7E0, 0x10, 64, 0, 1, 2, 3, 4, 5);
    FG_ASSERT_EQ(h.sent[2].data[0], 0x30);
    /* FF_DL <= 7 is not a valid first frame on classic CAN */
    h_init(&h, &c, H_CAP);
    H_FEED(&h, 0, 0x7E0, 0x10, 0x07, 0, 1, 2, 3, 4, 5);
    FG_ASSERT_EQ(h.n_sent, 0);
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_MALFORMED], 1);
}

static void test_new_first_frame_or_single_frame_preempts_reception(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();

    h_init(&h, &c, H_CAP);
    H_FEED(&h, 0, 0x7E0, 0x10, 0x14, 0, 1, 2, 3, 4, 5);
    H_FEED(&h, 1, 0x7E0, 0x10, 0x0A, 9, 8, 7, 6, 5, 4); /* restart with a new, shorter message */
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_UNEXP_PDU], 1);
    FG_ASSERT_EQ(h.n_sent, 2);
    H_FEED(&h, 2, 0x7E0, 0x21, 3, 2, 1, 0, 0xAA, 0xAA, 0xAA);
    FG_ASSERT_EQ(h.n_msgs, 1);
    FG_ASSERT_EQ(h.msg_len, 10);
    FG_ASSERT_EQ(h.msg[0], 9);
    FG_ASSERT_EQ(h.msg[9], 0);

    H_FEED(&h, 3, 0x7E0, 0x10, 0x14, 0, 1, 2, 3, 4, 5);
    H_FEED(&h, 4, 0x7E0, 0x02, 0x3E, 0x00);             /* SF in the middle of a multi-frame message */
    FG_ASSERT_EQ(h.it.errors[FG_TP_E_UNEXP_PDU], 2);
    FG_ASSERT_EQ(h.n_msgs, 2);
    FG_ASSERT_EQ(h.msg_len, 2);
    FG_ASSERT(!fg_isotp_rx_busy(&h.it));
}

static void test_functional_single_frame_does_not_disturb_physical_reception(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();

    h_init(&h, &c, H_CAP);
    H_FEED(&h, 0, 0x7E0, 0x10, 0x0A, 1, 2, 3, 4, 5, 6);
    H_FEED(&h, 1, 0x7DF, 0x02, 0x3E, 0x80);
    FG_ASSERT_EQ(h.n_msgs, 1);
    FG_ASSERT(h.msg_func);
    FG_ASSERT(fg_isotp_rx_busy(&h.it));
    H_FEED(&h, 2, 0x7E0, 0x21, 7, 8, 9, 10, 0xAA, 0xAA, 0xAA);
    FG_ASSERT_EQ(h.n_msgs, 2);
    FG_ASSERT(!h.msg_func);
    FG_ASSERT_EQ(h.msg_len, 10);
}

static void test_flow_control_is_retried_when_controller_is_busy(void)
{
    h_t h;
    const fg_isotp_cfg_t c = h_cfg();

    h_init(&h, &c, H_CAP);
    h.block_tx = true;
    H_FEED(&h, 0, 0x7E0, 0x10, 0x14, 0, 1, 2, 3, 4, 5);
    FG_ASSERT_EQ(h.n_sent, 0);
    FG_ASSERT_EQ(fg_isotp_next_deadline(&h.it, 5), 5); /* work pending right now */
    fg_isotp_poll(&h.it, 10);
    FG_ASSERT_EQ(h.n_sent, 0);
    h.block_tx = false;
    fg_isotp_poll(&h.it, 20);
    FG_ASSERT_EQ(h.n_sent, 1);
    FG_ASSERT_EQ(h.sent[0].data[0], 0x30);
    fg_isotp_poll(&h.it, 30);
    FG_ASSERT_EQ(h.n_sent, 1); /* sent exactly once */
}

static const fg_test_case_t tests[] = {
    FG_TEST(test_single_frame_is_delivered, "REQ-TP-001"),
    FG_TEST(test_malformed_single_frames_are_rejected, "REQ-TP-002"),
    FG_TEST(test_malformed_first_and_consecutive_frames_are_rejected, "REQ-TP-018"),
    FG_TEST(test_functional_addressing_accepts_only_single_frames, "REQ-TP-003 REQ-UDS-010"),
    FG_TEST(test_multi_frame_reception_and_flow_control, "REQ-TP-004"),
    FG_TEST(test_block_size_triggers_periodic_flow_control, "REQ-TP-005"),
    FG_TEST(test_sequence_number_error_aborts_reception, "REQ-TP-006"),
    FG_TEST(test_consecutive_frame_timeout, "REQ-TP-007"),
    FG_TEST(test_buffer_overflow_is_reported_with_flow_status_overflow, "REQ-TP-008"),
    FG_TEST(test_new_first_frame_or_single_frame_preempts_reception, "REQ-TP-009"),
    FG_TEST(test_functional_single_frame_does_not_disturb_physical_reception, "REQ-TP-003"),
    FG_TEST(test_flow_control_is_retried_when_controller_is_busy, "REQ-TP-010"),
};

FG_TEST_MAIN("isotp_rx", tests)

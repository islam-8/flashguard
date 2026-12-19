/* Unit tests: virtual CAN bus - exact frame timing, arbitration, FIFO and fault injection. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>

#include "../fg_test.h"
#include "sim_can.h"
#include "sim_power.h"

static fg_can_frame_t mk(uint32_t id, const uint8_t *d, uint8_t n)
{
    fg_can_frame_t f;
    memset(&f, 0, sizeof(f));
    f.id = id;
    f.dlc = n;
    if (n > 0u) {
        memcpy(f.data, d, n);
    }
    return f;
}

/* Expected values come from an independent Python model of the CAN bit stream
 * (CRC-15 validated against the CRC catalogue check value 0x059E for "123456789"). */
static void test_frame_length_matches_independent_model(void)
{
    static const uint8_t z8[8] = {0};
    static const uint8_t f8[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    static const uint8_t diag[8] = {0x02, 0x10, 0x02, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA};
    static const uint8_t d4[4] = {0x11, 0x22, 0x33, 0x44};
    static const uint8_t a8[8] = {0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55};
    static const uint8_t tp[3] = {0x02, 0x3E, 0x80};
    fg_can_frame_t f;

    f = mk(0x000, NULL, 0);
    FG_ASSERT_EQ(sim_can_frame_bits(&f), 53);
    f = mk(0x000, z8, 8);
    FG_ASSERT_EQ(sim_can_frame_bits(&f), 127);
    f = mk(0x7FF, f8, 8);
    FG_ASSERT_EQ(sim_can_frame_bits(&f), 126);
    f = mk(0x7E0, diag, 8);
    FG_ASSERT_EQ(sim_can_frame_bits(&f), 117);
    f = mk(0x123, d4, 4);
    FG_ASSERT_EQ(sim_can_frame_bits(&f), 80);
    f = mk(0x555, a8, 8);
    FG_ASSERT_EQ(sim_can_frame_bits(&f), 112);
    f = mk(0x7DF, tp, 3);
    FG_ASSERT_EQ(sim_can_frame_bits(&f), 78);
}

static void test_frame_length_within_theoretical_bounds(void)
{
    uint64_t st = 99;
    int i;

    for (i = 0; i < 2000; i++) {
        fg_can_frame_t f;
        unsigned n, k;
        uint32_t bits, lo, hi;

        memset(&f, 0, sizeof(f));
        f.id = (uint32_t)(sim_prng_next(&st) & 0x7FFu);
        n = (unsigned)(sim_prng_next(&st) % 9u);
        f.dlc = (uint8_t)n;
        for (k = 0; k < n && k < sizeof(f.data); k++) {
            f.data[k] = (uint8_t)sim_prng_next(&st);
        }
        bits = sim_can_frame_bits(&f);
        lo = 47u + 8u * n;                       /* no stuff bits at all             */
        hi = lo + (34u + 8u * n - 1u) / 4u;      /* worst case: one per 4 stuffable bits */
        FG_ASSERT(bits >= lo && bits <= hi);
    }
    {
        static const uint8_t z8[8] = {0};
        fg_can_frame_t f = mk(0, z8, 8);
        FG_ASSERT(sim_can_frame_bits(&f) <= 135u); /* the well-known worst case for 8 data bytes */
    }
}

static void drain(sim_bus_t *b, uint64_t until)
{
    sim_bus_advance(b, until);
}

static void test_arbitration_lowest_identifier_wins(void)
{
    sim_bus_t b;
    int a, c, r;
    fg_can_frame_t hi = mk(0x700, (const uint8_t[]){1}, 1);
    fg_can_frame_t lo = mk(0x100, (const uint8_t[]){2}, 1);
    fg_can_frame_t got;

    sim_bus_init(&b, 500000);
    a = sim_bus_add_node(&b);
    c = sim_bus_add_node(&b);
    r = sim_bus_add_node(&b);
    FG_ASSERT_EQ(sim_bus_tx(&b, a, &hi, 0), FG_OK);
    FG_ASSERT_EQ(sim_bus_tx(&b, c, &lo, 0), FG_OK);
    drain(&b, 10000);
    FG_ASSERT_EQ(sim_bus_rx(&b, r, &got), FG_OK);
    FG_ASSERT_EQ(got.id, 0x100);
    FG_ASSERT_EQ(sim_bus_rx(&b, r, &got), FG_OK);
    FG_ASSERT_EQ(got.id, 0x700);
    FG_ASSERT_EQ(sim_bus_rx(&b, r, &got), FG_ERR_BUSY);
    /* the sender never receives its own frame, the other transmitter does */
    FG_ASSERT_EQ(sim_bus_rx(&b, a, &got), FG_OK);
    FG_ASSERT_EQ(got.id, 0x100);
    FG_ASSERT_EQ(sim_bus_rx(&b, a, &got), FG_ERR_BUSY);
}

static void test_timing_back_to_back_and_ready_time(void)
{
    sim_bus_t b;
    int a, r;
    fg_can_frame_t f1 = mk(0x7E0, (const uint8_t[]){0x02, 0x10, 0x02, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA}, 8);
    fg_can_frame_t f2 = mk(0x7E1, (const uint8_t[]){0x11}, 1);
    fg_can_frame_t got;
    const uint64_t d1 = 117u * 2u; /* 117 bits at 500 kbit/s = 2 us per bit */
    const uint64_t d2 = sim_can_frame_bits(&f2) * 2u;

    sim_bus_init(&b, 500000);
    a = sim_bus_add_node(&b);
    r = sim_bus_add_node(&b);
    FG_ASSERT_EQ(sim_bus_tx(&b, a, &f1, 1000), FG_OK);
    FG_ASSERT_EQ(sim_bus_tx(&b, a, &f2, 1000), FG_OK);
    FG_ASSERT_EQ(sim_bus_next_event(&b), 1000);
    sim_bus_advance(&b, 1000);
    FG_ASSERT_EQ(sim_bus_next_event(&b), 1000 + d1);
    sim_bus_advance(&b, 1000 + d1 - 1u);
    FG_ASSERT_EQ(sim_bus_rx(&b, r, &got), FG_ERR_BUSY); /* not complete yet */
    sim_bus_advance(&b, 1000 + d1);
    FG_ASSERT_EQ(sim_bus_rx(&b, r, &got), FG_OK);
    FG_ASSERT_EQ(got.id, 0x7E0);
    FG_ASSERT_EQ(sim_bus_next_event(&b), 1000 + d1 + d2); /* second frame follows immediately (IFS counted) */
    sim_bus_advance(&b, 1000 + d1 + d2);
    FG_ASSERT_EQ(sim_bus_rx(&b, r, &got), FG_OK);
    FG_ASSERT_EQ(got.id, 0x7E1);
    FG_ASSERT_EQ(sim_bus_next_event(&b), UINT64_MAX);
    FG_ASSERT_EQ(b.busy_time_us, d1 + d2);
}

static void test_tx_mailboxes_and_rx_fifo_overrun(void)
{
    sim_bus_t b;
    int a, r;
    unsigned i;
    fg_can_frame_t f = mk(0x200, (const uint8_t[]){0}, 1);
    fg_can_frame_t got;

    sim_bus_init(&b, 500000);
    a = sim_bus_add_node(&b);
    r = sim_bus_add_node(&b);
    b.nodes[r].rx_depth = 4;
    FG_ASSERT_EQ(sim_bus_tx(&b, a, &f, 0), FG_OK);
    FG_ASSERT_EQ(sim_bus_tx(&b, a, &f, 0), FG_OK);
    FG_ASSERT_EQ(sim_bus_tx(&b, a, &f, 0), FG_OK);
    FG_ASSERT_EQ(sim_bus_tx(&b, a, &f, 0), FG_ERR_BUSY); /* three mailboxes */
    for (i = 0; i < 6u; i++) {
        f.data[0] = (uint8_t)i;
        while (sim_bus_tx(&b, a, &f, b.busy_until) != FG_OK) {
            sim_bus_advance(&b, sim_bus_next_event(&b));
        }
    }
    sim_bus_advance(&b, 1000000);
    FG_ASSERT_EQ(b.nodes[r].rx_len, 4);
    FG_ASSERT_EQ(b.nodes[r].rx_overruns, 5); /* 9 frames sent, FIFO holds 4 */
    FG_ASSERT_EQ(sim_bus_rx(&b, r, &got), FG_OK);
}

static void test_bus_error_causes_retransmission(void)
{
    sim_bus_t clean, noisy;
    int a1, r1, a2, r2;
    fg_can_frame_t f = mk(0x321, (const uint8_t[]){1, 2, 3, 4, 5, 6, 7, 8}, 8);
    fg_can_frame_t got;
    uint64_t t_clean, t_noisy;

    sim_bus_init(&clean, 500000);
    a1 = sim_bus_add_node(&clean);
    r1 = sim_bus_add_node(&clean);
    FG_ASSERT_EQ(sim_bus_tx(&clean, a1, &f, 0), FG_OK);
    t_clean = sim_bus_next_event(&clean);
    sim_bus_advance(&clean, 0);
    t_clean = sim_bus_next_event(&clean);
    sim_bus_advance(&clean, t_clean);

    sim_bus_init(&noisy, 500000);
    a2 = sim_bus_add_node(&noisy);
    r2 = sim_bus_add_node(&noisy);
    noisy.corrupt_next = 2;
    FG_ASSERT_EQ(sim_bus_tx(&noisy, a2, &f, 0), FG_OK);
    t_noisy = 0;
    while (sim_bus_next_event(&noisy) != UINT64_MAX) {
        t_noisy = sim_bus_next_event(&noisy);
        sim_bus_advance(&noisy, t_noisy);
    }
    FG_ASSERT_EQ(noisy.frames_err, 2);
    FG_ASSERT_EQ(noisy.frames_ok, 1);
    FG_ASSERT(t_noisy > t_clean + 2u * 17u * 2u);
    FG_ASSERT_EQ(sim_bus_rx(&noisy, r2, &got), FG_OK); /* delivered exactly once */
    FG_ASSERT_MEM_EQ(got.data, f.data, 8);
    FG_ASSERT_EQ(sim_bus_rx(&noisy, r2, &got), FG_ERR_BUSY);
    FG_ASSERT_EQ(sim_bus_rx(&clean, r1, &got), FG_OK);
}

static void test_receiver_frame_loss_injection(void)
{
    sim_bus_t b;
    int a, r;
    fg_can_frame_t f = mk(0x300, (const uint8_t[]){7}, 1);
    fg_can_frame_t got;

    sim_bus_init(&b, 500000);
    a = sim_bus_add_node(&b);
    r = sim_bus_add_node(&b);
    b.nodes[r].drop_next_rx = 1;
    FG_ASSERT_EQ(sim_bus_tx(&b, a, &f, 0), FG_OK);
    f.data[0] = 8;
    FG_ASSERT_EQ(sim_bus_tx(&b, a, &f, 0), FG_OK);
    sim_bus_advance(&b, 100000);
    FG_ASSERT_EQ(sim_bus_rx(&b, r, &got), FG_OK);
    FG_ASSERT_EQ(got.data[0], 8); /* the first frame never arrived */
    FG_ASSERT_EQ(sim_bus_rx(&b, r, &got), FG_ERR_BUSY);
}

static void test_candump_log_format(void)
{
    sim_bus_t b;
    int a;
    char *buf = NULL;
    size_t len = 0;
    fg_can_frame_t f = mk(0x7E0, (const uint8_t[]){0x02, 0x10, 0x02}, 3);

    sim_bus_init(&b, 500000);
    a = sim_bus_add_node(&b);
    (void)sim_bus_add_node(&b);
    b.log = open_memstream(&buf, &len);
    FG_ASSERT(b.log != NULL);
    FG_ASSERT_EQ(sim_bus_tx(&b, a, &f, 0), FG_OK);
    sim_bus_advance(&b, 1000000);
    (void)fclose(b.log);
    FG_ASSERT(buf != NULL);
    FG_ASSERT(strstr(buf, "vcan0 7E0#021002") != NULL);
    FG_ASSERT(strncmp(buf, "(0.000", 6) == 0);
    free(buf);
}

static const fg_test_case_t tests[] = {
    FG_TEST(test_frame_length_matches_independent_model, "REQ-SIM-005"),
    FG_TEST(test_frame_length_within_theoretical_bounds, "REQ-SIM-005"),
    FG_TEST(test_arbitration_lowest_identifier_wins, "REQ-SIM-006"),
    FG_TEST(test_timing_back_to_back_and_ready_time, "REQ-SIM-005 REQ-SIM-006"),
    FG_TEST(test_tx_mailboxes_and_rx_fifo_overrun, "REQ-SIM-007"),
    FG_TEST(test_bus_error_causes_retransmission, "REQ-SIM-007"),
    FG_TEST(test_receiver_frame_loss_injection, "REQ-SIM-007"),
    FG_TEST(test_candump_log_format, "REQ-SIM-008"),
};

FG_TEST_MAIN("sim_can", tests)

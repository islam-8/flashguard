/* Unit tests: UDS server core - NRC precedence, sessions, S3, suppression, functional addressing, 0x78. */
#include "../fg_test.h"
#include "fg/fg_uds.h"

#define MAXMSG 24u

typedef struct {
    fg_uds_t u;
    uint8_t msg[32][FG_UDS_RESP_MAX];
    uint16_t len[32];
    unsigned n;
    unsigned send_busy; /* refuse this many send() calls */
    uint8_t veto_nrc;   /* session_request returns this */
    unsigned session_changes;
    uint8_t last_from, last_to;
} rig_t;

static int rig_send(void *user, const uint8_t *d, uint16_t len, uint64_t now)
{
    rig_t *r = (rig_t *)user;
    (void)now;
    if (r->send_busy > 0u) {
        r->send_busy--;
        return FG_ERR_BUSY;
    }
    FG_ASSERT(r->n < 32u);
    memcpy(r->msg[r->n], d, len);
    r->len[r->n++] = len;
    return FG_OK;
}

static uint8_t rig_session_request(void *user, uint8_t from, uint8_t to)
{
    rig_t *r = (rig_t *)user;
    (void)from;
    (void)to;
    return r->veto_nrc;
}

static void rig_session_changed(void *user, uint8_t from, uint8_t to)
{
    rig_t *r = (rig_t *)user;
    r->session_changes++;
    r->last_from = from;
    r->last_to = to;
}

/* 0x22: DID 0xF190 returns three bytes, everything else is out of range */
static int h_rdbi(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    (void)u;
    if (rq->data[1] == 0xF1u && rq->data[2] == 0x90u) {
        rs->data[0] = rq->data[1];
        rs->data[1] = rq->data[2];
        rs->data[2] = 0x42;
        rs->len = 3;
        return 0;
    }
    return FG_NRC_REQUEST_OUT_OF_RANGE;
}

static int h_wdbi(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    (void)u;
    rs->data[0] = rq->data[1];
    rs->data[1] = rq->data[2];
    rs->len = 2;
    return 0;
}

static int h_rc(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    (void)u;
    rs->data[0] = rq->data[2];
    rs->data[1] = rq->data[3];
    rs->len = 2;
    if (rq->data[2] == 0xFFu && rq->data[3] == 0x00u) {
        return FG_UDS_PENDING;
    }
    return 0;
}

static int h_er(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs)
{
    (void)rs;
    u->reset_requested = true;
    u->reset_type = rq->sub;
    return 0;
}

static const fg_uds_sub_t rc_subs[] = {
    {0x01, FG_SESM_PROG | FG_SESM_EXT, 0, 4, 4},
    {0x02, FG_SESM_EXT, 0, 4, 4},
};
static const fg_uds_sub_t er_subs[] = {
    {0x01, FG_SESM_ALL, 0, 2, 2},
    {0x03, FG_SESM_ALL, 0, 2, 2},
};
static const fg_uds_service_t table[] = {
    {FG_SID_RDBI, FG_SESM_ALL, 0, 3, 3, NULL, 0, h_rdbi},
    {FG_SID_WDBI, FG_SESM_PROG | FG_SESM_EXT, FG_UDS_F_NEEDS_UNLOCK, 4, 20, NULL, 0, h_wdbi},
    {FG_SID_RC, FG_SESM_PROG | FG_SESM_EXT, FG_UDS_F_SUBFN, 0, 0, rc_subs, 2, h_rc},
    {FG_SID_ER, FG_SESM_ALL, FG_UDS_F_SUBFN, 0, 0, er_subs, 2, h_er},
};

static void rig_init(rig_t *r)
{
    fg_uds_cfg_t c;
    memset(r, 0, sizeof(*r));
    memset(&c, 0, sizeof(c));
    c.services = table;
    c.n_services = (uint8_t)(sizeof(table) / sizeof(table[0]));
    c.supported_sessions = FG_SESM_ALL;
    c.p2_ms = 50;
    c.p2_star_ms = 5000;
    c.s3_ms = 5000;
    c.user = r;
    c.send = rig_send;
    c.session_request = rig_session_request;
    c.session_changed = rig_session_changed;
    fg_uds_init(&r->u, &c, FG_SES_DEFAULT, 0);
}

#define REQ(r, now, ...)                                                          \
    do {                                                                          \
        const uint8_t q_[] = {__VA_ARGS__};                                       \
        fg_uds_on_request(&(r)->u, q_, sizeof(q_), false, (now));                 \
    } while (0)
#define FREQ(r, now, ...)                                                         \
    do {                                                                          \
        const uint8_t q_[] = {__VA_ARGS__};                                       \
        fg_uds_on_request(&(r)->u, q_, sizeof(q_), true, (now));                  \
    } while (0)

static void expect_nrc(const rig_t *r, unsigned idx, uint8_t sid, uint8_t nrc)
{
    FG_ASSERT(idx < r->n);
    FG_ASSERT_EQ(r->len[idx], 3);
    FG_ASSERT_EQ(r->msg[idx][0], 0x7F);
    FG_ASSERT_EQ(r->msg[idx][1], sid);
    FG_ASSERT_EQ(r->msg[idx][2], nrc);
}

static void test_negative_response_evaluation_order(void)
{
    rig_t r;

    rig_init(&r);
    REQ(&r, 0, 0xBA);                          /* unknown service                    */
    expect_nrc(&r, 0, 0xBA, 0x11);
    REQ(&r, 0, 0x2E, 0xF1, 0x5A, 0x00);        /* WDBI is not available in default   */
    expect_nrc(&r, 1, 0x2E, 0x7F);
    REQ(&r, 0, 0x31, 0x09, 0xFF, 0x00);        /* service not in session beats sub-function checks */
    expect_nrc(&r, 2, 0x31, 0x7F);

    fg_uds_set_session(&r.u, FG_SES_PROGRAMMING, 0);
    REQ(&r, 0, 0x31, 0x09, 0xFF);              /* unknown sub-function beats the length check */
    expect_nrc(&r, 3, 0x31, 0x12);
    REQ(&r, 0, 0x31, 0x02, 0xFF, 0x00);        /* sub-function exists, but only in extended   */
    expect_nrc(&r, 4, 0x31, 0x7E);
    REQ(&r, 0, 0x31, 0x01, 0xFF);              /* wrong length                                */
    expect_nrc(&r, 5, 0x31, 0x13);
    REQ(&r, 0, 0x31);                          /* no sub-function byte at all                 */
    expect_nrc(&r, 6, 0x31, 0x13);
    REQ(&r, 0, 0x2E, 0xF1, 0x5A);              /* length error beats the security check       */
    expect_nrc(&r, 7, 0x2E, 0x13);
    REQ(&r, 0, 0x2E, 0xF1, 0x5A, 0x01);        /* correct length, but security locked         */
    expect_nrc(&r, 8, 0x2E, 0x33);
    REQ(&r, 0, 0x22, 0xF1, 0x91);              /* handler-level range error                   */
    expect_nrc(&r, 9, 0x22, 0x31);
    r.u.unlocked = true;
    REQ(&r, 0, 0x2E, 0xF1, 0x5A, 0x01);
    FG_ASSERT_EQ(r.len[10], 3);
    FG_ASSERT_EQ(r.msg[10][0], 0x6E);
    FG_ASSERT_EQ(r.u.n_negative, 10);
    FG_ASSERT_EQ(r.u.n_positive, 1);
}

static void test_session_control_positive_and_negative(void)
{
    rig_t r;
    static const uint8_t p2[4] = {0x00, 0x32, 0x01, 0xF4}; /* 50 ms, 5000 ms in 10 ms units */

    rig_init(&r);
    REQ(&r, 0, 0x10, 0x02);
    FG_ASSERT_EQ(r.len[0], 6);
    FG_ASSERT_EQ(r.msg[0][0], 0x50);
    FG_ASSERT_EQ(r.msg[0][1], 0x02);
    FG_ASSERT_MEM_EQ(&r.msg[0][2], p2, 4);
    FG_ASSERT_EQ(r.u.session, FG_SES_PROGRAMMING);
    FG_ASSERT_EQ(r.last_from, FG_SES_DEFAULT);
    FG_ASSERT_EQ(r.last_to, FG_SES_PROGRAMMING);
    REQ(&r, 0, 0x10, 0x04);
    expect_nrc(&r, 1, 0x10, 0x12);
    REQ(&r, 0, 0x10, 0x01, 0x00);
    expect_nrc(&r, 2, 0x10, 0x13);
    REQ(&r, 0, 0x10);
    expect_nrc(&r, 3, 0x10, 0x13);
    r.veto_nrc = FG_NRC_CONDITIONS_NOT_CORRECT; /* e.g. vehicle is moving */
    REQ(&r, 0, 0x10, 0x03);
    expect_nrc(&r, 4, 0x10, 0x22);
    FG_ASSERT_EQ(r.u.session, FG_SES_PROGRAMMING);
    r.veto_nrc = 0;
    REQ(&r, 0, 0x10, 0x83); /* suppressPosRspMsgIndicationBit: session changes, nothing is sent */
    FG_ASSERT_EQ(r.n, 5);
    FG_ASSERT_EQ(r.u.session, FG_SES_EXTENDED);
    REQ(&r, 0, 0x10, 0x84); /* negative responses are never suppressed */
    FG_ASSERT_EQ(r.n, 6);
    expect_nrc(&r, 5, 0x10, 0x12);
}

static void test_unsupported_session_is_rejected(void)
{
    rig_t r;

    rig_init(&r);
    r.u.cfg.supported_sessions = FG_SESM_DEFAULT | FG_SESM_PROG; /* a bootloader without extended session */
    REQ(&r, 0, 0x10, 0x03);
    expect_nrc(&r, 0, 0x10, 0x12);
    REQ(&r, 0, 0x10, 0x02);
    FG_ASSERT_EQ(r.msg[1][0], 0x50);
}

static void test_s3_timer_and_security_relock(void)
{
    rig_t r;

    rig_init(&r);
    REQ(&r, 1000, 0x10, 0x02);
    r.u.unlocked = true;
    FG_ASSERT_EQ(fg_uds_next_deadline(&r.u, 1000), 1000u + 5000000u);
    fg_uds_poll(&r.u, 1000 + 4999999);
    FG_ASSERT_EQ(r.u.session, FG_SES_PROGRAMMING);
    REQ(&r, 3000000, 0x22, 0xF1, 0x90); /* traffic restarts S3, even without TesterPresent */
    fg_uds_poll(&r.u, 3000000 + 4999999);
    FG_ASSERT_EQ(r.u.session, FG_SES_PROGRAMMING);
    FG_ASSERT(r.u.unlocked);
    fg_uds_poll(&r.u, 3000000 + 5000000);
    FG_ASSERT_EQ(r.u.session, FG_SES_DEFAULT);
    FG_ASSERT(!r.u.unlocked); /* falling back to default re-locks security access */
    FG_ASSERT_EQ(r.last_to, FG_SES_DEFAULT);
    FG_ASSERT_EQ(fg_uds_next_deadline(&r.u, 9000000), UINT64_MAX); /* no S3 in the default session */

    /* selecting the session we are already in keeps the unlock state but restarts S3 */
    REQ(&r, 10000000, 0x10, 0x02);
    r.u.unlocked = true;
    REQ(&r, 10100000, 0x10, 0x02);
    FG_ASSERT(r.u.unlocked);
    FG_ASSERT_EQ(r.u.s3_deadline, 10100000u + 5000000u);
    REQ(&r, 10200000, 0x10, 0x03); /* a genuine change locks again */
    FG_ASSERT(!r.u.unlocked);
}

static void test_tester_present(void)
{
    rig_t r;

    rig_init(&r);
    REQ(&r, 0, 0x10, 0x03);
    REQ(&r, 4000000, 0x3E, 0x00);
    FG_ASSERT_EQ(r.len[1], 2);
    FG_ASSERT_EQ(r.msg[1][0], 0x7E);
    FG_ASSERT_EQ(r.msg[1][1], 0x00);
    FG_ASSERT_EQ(r.u.s3_deadline, 4000000u + 5000000u);
    REQ(&r, 5000000, 0x3E, 0x80); /* suppressed */
    FG_ASSERT_EQ(r.n, 2);
    FG_ASSERT_EQ(r.u.s3_deadline, 5000000u + 5000000u);
    REQ(&r, 5000000, 0x3E, 0x01);
    expect_nrc(&r, 2, 0x3E, 0x12);
    REQ(&r, 5000000, 0x3E);
    expect_nrc(&r, 3, 0x3E, 0x13);
    REQ(&r, 5000000, 0x3E, 0x00, 0x00);
    expect_nrc(&r, 4, 0x3E, 0x13);
}

static void test_suppress_positive_response_bit_on_table_services(void)
{
    rig_t r;

    rig_init(&r);
    REQ(&r, 0, 0x11, 0x81); /* hard reset with suppressPosRspMsgIndicationBit */
    FG_ASSERT_EQ(r.n, 0);
    FG_ASSERT(r.u.reset_requested);
    FG_ASSERT_EQ(r.u.reset_type, 0x01);
    REQ(&r, 0, 0x11, 0x85); /* unsupported sub-function: the NRC is still sent */
    expect_nrc(&r, 0, 0x11, 0x12);
    REQ(&r, 0, 0x11, 0x03);
    FG_ASSERT_EQ(r.msg[1][0], 0x51);
    FG_ASSERT_EQ(r.msg[1][1], 0x03);
}

static void test_functional_addressing_suppresses_selected_negative_responses(void)
{
    rig_t r;

    rig_init(&r);
    FREQ(&r, 0, 0xBA);                 /* serviceNotSupported: silent    */
    FREQ(&r, 0, 0x2E, 0xF1, 0x5A, 1);  /* serviceNotInSession: silent    */
    FREQ(&r, 0, 0x22, 0xF1, 0x91);     /* requestOutOfRange: silent      */
    FREQ(&r, 0, 0x11, 0x09);           /* subFunctionNotSupported: silent */
    FG_ASSERT_EQ(r.n, 0);
    FG_ASSERT_EQ(r.u.n_negative, 4);
    FREQ(&r, 0, 0x22, 0xF1);           /* incorrectMessageLength is answered */
    expect_nrc(&r, 0, 0x22, 0x13);
    fg_uds_set_session(&r.u, FG_SES_EXTENDED, 0);
    FREQ(&r, 0, 0x2E, 0xF1, 0x5A, 0x01); /* securityAccessDenied is answered */
    expect_nrc(&r, 1, 0x2E, 0x33);
    FREQ(&r, 0, 0x22, 0xF1, 0x90);     /* positive responses are sent as usual */
    FG_ASSERT_EQ(r.msg[2][0], 0x62);
    FREQ(&r, 0, 0x3E, 0x80);           /* the classic functional keep-alive: no response */
    FG_ASSERT_EQ(r.n, 3);
}

static void test_response_pending_and_background_completion(void)
{
    rig_t r;
    static const uint8_t payload[3] = {0xFF, 0x00, 0x00}; /* routineIdentifier + status record */

    rig_init(&r);
    REQ(&r, 0, 0x10, 0x02);
    REQ(&r, 1000, 0x31, 0x01, 0xFF, 0x00); /* long running routine */
    FG_ASSERT(fg_uds_busy(&r.u));
    FG_ASSERT_EQ(r.n, 2);
    FG_ASSERT_EQ(r.len[1], 3);
    FG_ASSERT_EQ(r.msg[1][0], 0x7F);
    FG_ASSERT_EQ(r.msg[1][1], 0x31);
    FG_ASSERT_EQ(r.msg[1][2], 0x78);
    /* new physical requests are refused with busyRepeatRequest, functional ones are ignored */
    REQ(&r, 2000, 0x22, 0xF1, 0x90);
    expect_nrc(&r, 2, 0x22, 0x21);
    FREQ(&r, 2100, 0x22, 0xF1, 0x90);
    FG_ASSERT_EQ(r.n, 3);
    REQ(&r, 3000, 0x3E, 0x00);          /* but TesterPresent is still served */
    FG_ASSERT_EQ(r.msg[3][0], 0x7E);
    /* P2* supervision: another 0x78 is sent before 5000 ms elapse */
    fg_uds_poll(&r.u, 1000 + 4499999);
    FG_ASSERT_EQ(r.n, 4);
    fg_uds_poll(&r.u, 1000 + 4500000);
    FG_ASSERT_EQ(r.n, 5);
    FG_ASSERT_EQ(r.msg[4][2], 0x78);
    fg_uds_poll(&r.u, 1000 + 9000000);
    FG_ASSERT_EQ(r.n, 6);
    FG_ASSERT_EQ(fg_uds_next_deadline(&r.u, 1000 + 9000001), 1000u + 9000000u + 4500000u);
    /* S3 must not expire while the server itself is busy */
    fg_uds_poll(&r.u, 20000000);
    FG_ASSERT_EQ(r.u.session, FG_SES_PROGRAMMING);
    fg_uds_finish_ok(&r.u, payload, 3, 20000000);
    FG_ASSERT(!fg_uds_busy(&r.u));
    FG_ASSERT(r.n >= 8u);
    FG_ASSERT_EQ(r.len[r.n - 1u], 5);
    FG_ASSERT_EQ(r.msg[r.n - 1u][0], 0x71);
    FG_ASSERT_EQ(r.msg[r.n - 1u][1], 0x01);
    FG_ASSERT_EQ(r.msg[r.n - 1u][2], 0xFF);
    FG_ASSERT_EQ(r.msg[r.n - 1u][3], 0x00);
    FG_ASSERT_EQ(r.msg[r.n - 1u][4], 0x00);
    FG_ASSERT_EQ(r.u.s3_deadline, 20000000u + 5000000u);
}

static void test_pending_request_can_fail_with_nrc(void)
{
    rig_t r;

    rig_init(&r);
    REQ(&r, 0, 0x10, 0x02);
    REQ(&r, 0, 0x31, 0x01, 0xFF, 0x00);
    fg_uds_finish_nrc(&r.u, FG_NRC_GENERAL_PROGRAMMING_FAILURE, 100);
    expect_nrc(&r, r.n - 1u, 0x31, 0x72);
    FG_ASSERT(!fg_uds_busy(&r.u));
    fg_uds_finish_nrc(&r.u, 0x22, 200); /* not busy: ignored */
    FG_ASSERT_EQ(r.u.last_nrc, 0x72);
}

static void test_transport_backpressure_preserves_order(void)
{
    rig_t r;

    rig_init(&r);
    REQ(&r, 0, 0x10, 0x02);
    r.send_busy = 2; /* the transport refuses twice */
    REQ(&r, 10, 0x31, 0x01, 0xFF, 0x00); /* 0x78 cannot go out yet */
    FG_ASSERT_EQ(r.n, 1);
    FG_ASSERT(fg_uds_tx_pending(&r.u));
    FG_ASSERT_EQ(fg_uds_next_deadline(&r.u, 20), 20);
    fg_uds_poll(&r.u, 20);
    FG_ASSERT_EQ(r.n, 1);
    fg_uds_poll(&r.u, 30);
    FG_ASSERT_EQ(r.n, 2);
    FG_ASSERT_EQ(r.msg[1][2], 0x78);
    FG_ASSERT(!fg_uds_tx_pending(&r.u));
    /* a request that arrives while the previous response is still unsent is dropped */
    r.u.busy = false;
    r.send_busy = 1;
    REQ(&r, 40, 0x22, 0xF1, 0x90);
    FG_ASSERT(r.u.tx_pending);
    REQ(&r, 41, 0x22, 0xF1, 0x90);
    FG_ASSERT_EQ(r.u.n_dropped, 1);
    fg_uds_poll(&r.u, 50);
    FG_ASSERT_EQ(r.n, 3);
    FG_ASSERT_EQ(r.msg[2][0], 0x62);
}

static void test_oversized_completion_payload_is_clipped(void)
{
    rig_t r;
    uint8_t big[FG_UDS_RESP_MAX + 40];

    memset(big, 0x5A, sizeof(big));
    rig_init(&r);
    REQ(&r, 0, 0x10, 0x02);
    REQ(&r, 0, 0x31, 0x01, 0xFF, 0x00);
    fg_uds_finish_ok(&r.u, big, (uint16_t)sizeof(big), 5);
    FG_ASSERT_EQ(r.len[r.n - 1u], FG_UDS_RESP_MAX);
}

static const fg_test_case_t tests[] = {
    FG_TEST(test_negative_response_evaluation_order, "REQ-UDS-001"),
    FG_TEST(test_session_control_positive_and_negative, "REQ-UDS-002"),
    FG_TEST(test_unsupported_session_is_rejected, "REQ-UDS-002"),
    FG_TEST(test_s3_timer_and_security_relock, "REQ-UDS-003"),
    FG_TEST(test_tester_present, "REQ-UDS-004"),
    FG_TEST(test_suppress_positive_response_bit_on_table_services, "REQ-UDS-005"),
    FG_TEST(test_functional_addressing_suppresses_selected_negative_responses, "REQ-UDS-010"),
    FG_TEST(test_response_pending_and_background_completion, "REQ-UDS-006"),
    FG_TEST(test_pending_request_can_fail_with_nrc, "REQ-UDS-006"),
    FG_TEST(test_transport_backpressure_preserves_order, "REQ-UDS-007"),
    FG_TEST(test_oversized_completion_payload_is_clipped, "REQ-UDS-007"),
};

FG_TEST_MAIN("uds_core", tests)

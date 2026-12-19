/*
 * FlashGuard - UDS (ISO 14229-1) server core.
 *
 * The core owns everything that is protocol rather than application:
 *   - sessions and the S3 server timer, security-state reset on session change;
 *   - one fixed negative-response evaluation order (docs/PROTOCOLS.md):
 *       unknown service 0x11 -> service not in session 0x7F -> unknown
 *       sub-function 0x12 -> sub-function not in session 0x7E -> length 0x13 ->
 *       security 0x33 -> service handler (0x22, 0x24, 0x31, 0x72, ...);
 *   - suppressPosRspMsgIndicationBit, and silence for functionally addressed
 *     requests that would produce NRC 0x11/0x12/0x31/0x7E/0x7F;
 *   - NRC 0x78 "response pending" with asynchronous completion, NRC 0x21 for
 *     requests that arrive while a long operation is running.
 * Services are plugged in through a table, so the same core serves the
 * bootloader and the application model.
 */
#ifndef FG_UDS_H
#define FG_UDS_H

#include "fg_types.h"

/* service identifiers */
#define FG_SID_DSC 0x10u
#define FG_SID_ER 0x11u
#define FG_SID_RDBI 0x22u
#define FG_SID_SA 0x27u
#define FG_SID_CC 0x28u
#define FG_SID_WDBI 0x2Eu
#define FG_SID_RC 0x31u
#define FG_SID_RD 0x34u
#define FG_SID_TD 0x36u
#define FG_SID_RTE 0x37u
#define FG_SID_TP 0x3Eu
#define FG_SID_CDTCS 0x85u
#define FG_SID_NEG 0x7Fu

/* negative response codes */
#define FG_NRC_GENERAL_REJECT 0x10u
#define FG_NRC_SERVICE_NOT_SUPPORTED 0x11u
#define FG_NRC_SUBFN_NOT_SUPPORTED 0x12u
#define FG_NRC_INCORRECT_LENGTH 0x13u
#define FG_NRC_BUSY_REPEAT 0x21u
#define FG_NRC_CONDITIONS_NOT_CORRECT 0x22u
#define FG_NRC_REQUEST_SEQUENCE_ERROR 0x24u
#define FG_NRC_REQUEST_OUT_OF_RANGE 0x31u
#define FG_NRC_SECURITY_ACCESS_DENIED 0x33u
#define FG_NRC_INVALID_KEY 0x35u
#define FG_NRC_EXCEEDED_ATTEMPTS 0x36u
#define FG_NRC_DELAY_NOT_EXPIRED 0x37u
#define FG_NRC_UPLOAD_DOWNLOAD_NOT_ACCEPTED 0x70u
#define FG_NRC_GENERAL_PROGRAMMING_FAILURE 0x72u
#define FG_NRC_WRONG_BLOCK_SEQUENCE 0x73u
#define FG_NRC_RESPONSE_PENDING 0x78u
#define FG_NRC_SUBFN_NOT_IN_SESSION 0x7Eu
#define FG_NRC_SERVICE_NOT_IN_SESSION 0x7Fu

/* sessions and session masks */
#define FG_SES_DEFAULT 0x01u
#define FG_SES_PROGRAMMING 0x02u
#define FG_SES_EXTENDED 0x03u
#define FG_SES_BIT(s) ((uint8_t)(1u << ((s)-1u)))
#define FG_SESM_DEFAULT FG_SES_BIT(FG_SES_DEFAULT)
#define FG_SESM_PROG FG_SES_BIT(FG_SES_PROGRAMMING)
#define FG_SESM_EXT FG_SES_BIT(FG_SES_EXTENDED)
#define FG_SESM_ALL ((uint8_t)(FG_SESM_DEFAULT | FG_SESM_PROG | FG_SESM_EXT))

#define FG_UDS_RESP_MAX 160u
#define FG_UDS_PENDING 0x100 /* handler return value: response follows asynchronously */

/* flags */
#define FG_UDS_F_SUBFN 0x01u         /* service has a sub-function byte                   */
#define FG_UDS_F_NEEDS_UNLOCK 0x02u  /* security access must have been granted            */

typedef struct fg_uds fg_uds_t;

typedef struct {
    const uint8_t *data; /* complete request including the SID */
    uint16_t len;
    uint8_t sid;
    uint8_t sub;         /* sub-function with the suppress bit stripped */
    bool functional;
    uint64_t now_us;
} fg_uds_req_t;

typedef struct {
    uint8_t *data; /* payload area behind the response header */
    uint16_t len;  /* bytes written by the handler */
    uint16_t cap;
} fg_uds_resp_t;

/* Return 0 for a positive response, an NRC (1..0xFF), or FG_UDS_PENDING. */
typedef int (*fg_uds_handler_t)(fg_uds_t *u, const fg_uds_req_t *rq, fg_uds_resp_t *rs);

typedef struct {
    uint8_t sub;
    uint8_t session_mask;
    uint8_t flags;      /* FG_UDS_F_NEEDS_UNLOCK */
    uint16_t min_len;   /* total request length including SID and sub-function */
    uint16_t max_len;   /* 0 = unbounded */
} fg_uds_sub_t;

typedef struct {
    uint8_t sid;
    uint8_t session_mask;
    uint8_t flags;
    uint16_t min_len;   /* services without sub-functions: total request length */
    uint16_t max_len;   /* 0 = unbounded */
    const fg_uds_sub_t *subs;
    uint8_t n_subs;
    fg_uds_handler_t handler;
} fg_uds_service_t;

typedef struct {
    const fg_uds_service_t *services;
    uint8_t n_services;
    uint8_t supported_sessions; /* FG_SESM_* of the sessions 0x10 may select */
    uint16_t p2_ms;
    uint16_t p2_star_ms;
    uint16_t s3_ms;
    void *user;
    int (*send)(void *user, const uint8_t *data, uint16_t len, uint64_t now_us);
    uint8_t (*session_request)(void *user, uint8_t from, uint8_t to); /* NRC or 0, may be NULL */
    void (*session_changed)(void *user, uint8_t from, uint8_t to);    /* may be NULL */
} fg_uds_cfg_t;

struct fg_uds {
    fg_uds_cfg_t cfg;
    uint8_t session;
    bool unlocked;
    uint64_t s3_deadline;

    uint8_t tx[FG_UDS_RESP_MAX];
    uint16_t tx_len;
    bool tx_pending;
    bool nrc78_pending;

    bool busy;
    uint8_t busy_sid;
    uint8_t busy_sub;
    bool busy_has_sub;
    bool busy_suppress;
    bool busy_functional;
    uint64_t next_78;

    bool reset_requested;
    uint8_t reset_type;

    uint32_t n_requests;
    uint32_t n_positive;
    uint32_t n_negative;
    uint32_t n_dropped;
    uint8_t last_nrc;
};

void fg_uds_init(fg_uds_t *u, const fg_uds_cfg_t *cfg, uint8_t initial_session, uint64_t now_us);
void fg_uds_on_request(fg_uds_t *u, const uint8_t *data, uint32_t len, bool functional,
                       uint64_t now_us);
void fg_uds_poll(fg_uds_t *u, uint64_t now_us);

/* Complete a request that returned FG_UDS_PENDING. */
void fg_uds_finish_ok(fg_uds_t *u, const uint8_t *payload, uint16_t len, uint64_t now_us);
void fg_uds_finish_nrc(fg_uds_t *u, uint8_t nrc, uint64_t now_us);

void fg_uds_set_session(fg_uds_t *u, uint8_t session, uint64_t now_us);
bool fg_uds_busy(const fg_uds_t *u);
/* true while a response (or 0x78) is still waiting to be handed to the transport */
bool fg_uds_tx_pending(const fg_uds_t *u);
uint64_t fg_uds_next_deadline(const fg_uds_t *u, uint64_t now_us);

#endif /* FG_UDS_H */

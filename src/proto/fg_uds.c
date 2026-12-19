/* FlashGuard - UDS (ISO 14229-1) server core. */
#include "fg/fg_uds.h"

#include <string.h>

static uint64_t ms_to_us(uint16_t ms)
{
    return (uint64_t)ms * 1000u;
}

static void flush(fg_uds_t *u, uint64_t now_us)
{
    if (u->nrc78_pending) {
        const uint8_t m[3] = {FG_SID_NEG, u->busy_sid, FG_NRC_RESPONSE_PENDING};
        if (u->cfg.send(u->cfg.user, m, 3, now_us) != FG_OK) {
            return;
        }
        u->nrc78_pending = false;
    }
    if (u->tx_pending) {
        if (u->cfg.send(u->cfg.user, u->tx, u->tx_len, now_us) != FG_OK) {
            return;
        }
        u->tx_pending = false;
    }
}

/* ISO 14229-1, server response rules: a functionally addressed request must not be answered with these codes. */
static bool silent_when_functional(uint8_t nrc)
{
    return nrc == FG_NRC_SERVICE_NOT_SUPPORTED || nrc == FG_NRC_SUBFN_NOT_SUPPORTED ||
           nrc == FG_NRC_REQUEST_OUT_OF_RANGE || nrc == FG_NRC_SUBFN_NOT_IN_SESSION ||
           nrc == FG_NRC_SERVICE_NOT_IN_SESSION;
}

static void queue_nrc(fg_uds_t *u, uint8_t sid, uint8_t nrc, bool functional, uint64_t now_us)
{
    u->n_negative++;
    u->last_nrc = nrc;
    if (functional && silent_when_functional(nrc)) {
        return;
    }
    u->tx[0] = FG_SID_NEG;
    u->tx[1] = sid;
    u->tx[2] = nrc;
    u->tx_len = 3;
    u->tx_pending = true;
    flush(u, now_us);
}

static void queue_positive(fg_uds_t *u, uint16_t len, uint64_t now_us)
{
    u->n_positive++;
    u->tx_len = len;
    u->tx_pending = true;
    flush(u, now_us);
}

void fg_uds_init(fg_uds_t *u, const fg_uds_cfg_t *cfg, uint8_t initial_session, uint64_t now_us)
{
    memset(u, 0, sizeof(*u));
    u->cfg = *cfg;
    u->session = initial_session;
    u->s3_deadline = (initial_session == FG_SES_DEFAULT) ? 0u : now_us + ms_to_us(cfg->s3_ms);
}

void fg_uds_set_session(fg_uds_t *u, uint8_t session, uint64_t now_us)
{
    const uint8_t old = u->session;

    if (session != old) {
        u->unlocked = false; /* every session change re-locks security access */
        u->session = session;
        if (u->cfg.session_changed != NULL) {
            u->cfg.session_changed(u->cfg.user, old, session);
        }
    }
    u->s3_deadline = (session == FG_SES_DEFAULT) ? 0u : now_us + ms_to_us(u->cfg.s3_ms);
}

bool fg_uds_busy(const fg_uds_t *u)
{
    return u->busy;
}

bool fg_uds_tx_pending(const fg_uds_t *u)
{
    return u->tx_pending || u->nrc78_pending;
}

static const fg_uds_service_t *find_service(const fg_uds_t *u, uint8_t sid)
{
    uint8_t i;
    for (i = 0; i < u->cfg.n_services; i++) {
        if (u->cfg.services[i].sid == sid) {
            return &u->cfg.services[i];
        }
    }
    return NULL;
}

static const fg_uds_sub_t *find_sub(const fg_uds_service_t *s, uint8_t sub)
{
    uint8_t i;
    for (i = 0; i < s->n_subs; i++) {
        if (s->subs[i].sub == sub) {
            return &s->subs[i];
        }
    }
    return NULL;
}

/* 0x10 DiagnosticSessionControl - handled by the core because it owns session state. */
static void handle_dsc(fg_uds_t *u, const uint8_t *req, uint16_t len, bool functional,
                       uint64_t now_us)
{
    uint8_t sub, nrc;
    bool suppress;

    if (len < 2u) {
        queue_nrc(u, FG_SID_DSC, FG_NRC_INCORRECT_LENGTH, functional, now_us);
        return;
    }
    sub = (uint8_t)(req[1] & 0x7Fu);
    suppress = (req[1] & 0x80u) != 0u;
    if (sub < FG_SES_DEFAULT || sub > FG_SES_EXTENDED || (u->cfg.supported_sessions & FG_SES_BIT(sub)) == 0u) {
        queue_nrc(u, FG_SID_DSC, FG_NRC_SUBFN_NOT_SUPPORTED, functional, now_us);
        return;
    }
    if (len != 2u) {
        queue_nrc(u, FG_SID_DSC, FG_NRC_INCORRECT_LENGTH, functional, now_us);
        return;
    }
    if (u->cfg.session_request != NULL) {
        nrc = u->cfg.session_request(u->cfg.user, u->session, sub);
        if (nrc != 0u) {
            queue_nrc(u, FG_SID_DSC, nrc, functional, now_us);
            return;
        }
    }
    fg_uds_set_session(u, sub, now_us);
    if (suppress) {
        u->n_positive++;
        return;
    }
    u->tx[0] = (uint8_t)(FG_SID_DSC + 0x40u);
    u->tx[1] = sub;
    u->tx[2] = (uint8_t)(u->cfg.p2_ms >> 8);
    u->tx[3] = (uint8_t)(u->cfg.p2_ms & 0xFFu);
    u->tx[4] = (uint8_t)((u->cfg.p2_star_ms / 10u) >> 8);
    u->tx[5] = (uint8_t)((u->cfg.p2_star_ms / 10u) & 0xFFu);
    queue_positive(u, 6, now_us);
}

/* 0x3E TesterPresent */
static void handle_tp(fg_uds_t *u, const uint8_t *req, uint16_t len, bool functional,
                      uint64_t now_us)
{
    if (len < 2u) {
        queue_nrc(u, FG_SID_TP, FG_NRC_INCORRECT_LENGTH, functional, now_us);
        return;
    }
    if ((req[1] & 0x7Fu) != 0u) {
        queue_nrc(u, FG_SID_TP, FG_NRC_SUBFN_NOT_SUPPORTED, functional, now_us);
        return;
    }
    if (len != 2u) {
        queue_nrc(u, FG_SID_TP, FG_NRC_INCORRECT_LENGTH, functional, now_us);
        return;
    }
    if ((req[1] & 0x80u) != 0u) {
        u->n_positive++;
        return;
    }
    u->tx[0] = (uint8_t)(FG_SID_TP + 0x40u);
    u->tx[1] = 0x00u;
    queue_positive(u, 2, now_us);
}

void fg_uds_on_request(fg_uds_t *u, const uint8_t *req, uint32_t len, bool functional,
                       uint64_t now_us)
{
    const fg_uds_service_t *svc;
    const fg_uds_sub_t *sd = NULL;
    fg_uds_req_t rq;
    fg_uds_resp_t rs;
    uint8_t sid, sub = 0;
    uint16_t hdr_len = 1;
    bool suppress = false;
    int rc;

    if (len == 0u || len > 0xFFFFu) {
        return;
    }
    u->n_requests++;
    sid = req[0];
    /* any request addressed to us proves the tester is alive */
    if (u->session != FG_SES_DEFAULT && !u->busy) {
        u->s3_deadline = now_us + ms_to_us(u->cfg.s3_ms);
    }
    if (u->tx_pending) {
        u->n_dropped++; /* the tester sent a new request before reading the previous response */
        return;
    }

    if (u->busy) {
        if (sid == FG_SID_TP && len == 2u && (req[1] & 0x7Fu) == 0u) {
            if ((req[1] & 0x80u) == 0u && !functional) {
                u->tx[0] = (uint8_t)(FG_SID_TP + 0x40u);
                u->tx[1] = 0x00u;
                queue_positive(u, 2, now_us);
            }
        } else if (!functional) {
            queue_nrc(u, sid, FG_NRC_BUSY_REPEAT, false, now_us);
        }
        return;
    }

    if (sid == FG_SID_DSC) {
        handle_dsc(u, req, (uint16_t)len, functional, now_us);
        return;
    }
    if (sid == FG_SID_TP) {
        handle_tp(u, req, (uint16_t)len, functional, now_us);
        return;
    }

    svc = find_service(u, sid);
    if (svc == NULL) {
        queue_nrc(u, sid, FG_NRC_SERVICE_NOT_SUPPORTED, functional, now_us);
        return;
    }
    if ((svc->session_mask & FG_SES_BIT(u->session)) == 0u) {
        queue_nrc(u, sid, FG_NRC_SERVICE_NOT_IN_SESSION, functional, now_us);
        return;
    }
    if ((svc->flags & FG_UDS_F_SUBFN) != 0u) {
        if (len < 2u) {
            queue_nrc(u, sid, FG_NRC_INCORRECT_LENGTH, functional, now_us);
            return;
        }
        sub = (uint8_t)(req[1] & 0x7Fu);
        suppress = (req[1] & 0x80u) != 0u;
        sd = find_sub(svc, sub);
        if (sd == NULL) {
            queue_nrc(u, sid, FG_NRC_SUBFN_NOT_SUPPORTED, functional, now_us);
            return;
        }
        if ((sd->session_mask & FG_SES_BIT(u->session)) == 0u) {
            queue_nrc(u, sid, FG_NRC_SUBFN_NOT_IN_SESSION, functional, now_us);
            return;
        }
        if (len < sd->min_len || (sd->max_len != 0u && len > sd->max_len)) {
            queue_nrc(u, sid, FG_NRC_INCORRECT_LENGTH, functional, now_us);
            return;
        }
        hdr_len = 2;
    } else if (len < svc->min_len || (svc->max_len != 0u && len > svc->max_len)) {
        queue_nrc(u, sid, FG_NRC_INCORRECT_LENGTH, functional, now_us);
        return;
    }
    if (((svc->flags & FG_UDS_F_NEEDS_UNLOCK) != 0u ||
         (sd != NULL && (sd->flags & FG_UDS_F_NEEDS_UNLOCK) != 0u)) &&
        !u->unlocked) {
        queue_nrc(u, sid, FG_NRC_SECURITY_ACCESS_DENIED, functional, now_us);
        return;
    }

    rq.data = req;
    rq.len = (uint16_t)len;
    rq.sid = sid;
    rq.sub = sub;
    rq.functional = functional;
    rq.now_us = now_us;
    rs.data = &u->tx[hdr_len];
    rs.len = 0;
    rs.cap = (uint16_t)(FG_UDS_RESP_MAX - hdr_len);

    rc = svc->handler(u, &rq, &rs);
    if (rc == 0) {
        if (suppress) {
            u->n_positive++;
            return;
        }
        u->tx[0] = (uint8_t)(sid + 0x40u);
        if (hdr_len == 2u) {
            u->tx[1] = sub;
        }
        queue_positive(u, (uint16_t)(hdr_len + rs.len), now_us);
    } else if (rc == FG_UDS_PENDING) {
        const uint16_t margin = (u->cfg.p2_star_ms > 1000u) ? 500u : (uint16_t)(u->cfg.p2_star_ms / 2u);
        u->busy = true;
        u->busy_sid = sid;
        u->busy_sub = sub;
        u->busy_has_sub = (hdr_len == 2u);
        u->busy_suppress = suppress;
        u->busy_functional = functional;
        u->nrc78_pending = true;
        u->next_78 = now_us + ms_to_us((uint16_t)(u->cfg.p2_star_ms - margin));
        flush(u, now_us);
    } else {
        queue_nrc(u, sid, (uint8_t)rc, functional, now_us);
    }
}

static void rearm_s3(fg_uds_t *u, uint64_t now_us)
{
    if (u->session != FG_SES_DEFAULT) {
        u->s3_deadline = now_us + ms_to_us(u->cfg.s3_ms);
    }
}

void fg_uds_finish_ok(fg_uds_t *u, const uint8_t *payload, uint16_t len, uint64_t now_us)
{
    uint16_t hdr = 1;

    if (!u->busy) {
        return;
    }
    u->busy = false;
    u->nrc78_pending = false;
    rearm_s3(u, now_us);
    if (u->busy_suppress) {
        u->n_positive++;
        return;
    }
    u->tx[0] = (uint8_t)(u->busy_sid + 0x40u);
    if (u->busy_has_sub) {
        u->tx[1] = u->busy_sub;
        hdr = 2;
    }
    if (len > (uint16_t)(FG_UDS_RESP_MAX - hdr)) {
        len = (uint16_t)(FG_UDS_RESP_MAX - hdr);
    }
    if (len > 0u) {
        memcpy(&u->tx[hdr], payload, len);
    }
    queue_positive(u, (uint16_t)(hdr + len), now_us);
}

void fg_uds_finish_nrc(fg_uds_t *u, uint8_t nrc, uint64_t now_us)
{
    if (!u->busy) {
        return;
    }
    u->busy = false;
    u->nrc78_pending = false;
    rearm_s3(u, now_us);
    queue_nrc(u, u->busy_sid, nrc, u->busy_functional, now_us);
}

void fg_uds_poll(fg_uds_t *u, uint64_t now_us)
{
    if (u->busy) {
        if (now_us >= u->next_78) {
            const uint16_t margin = (u->cfg.p2_star_ms > 1000u) ? 500u : (uint16_t)(u->cfg.p2_star_ms / 2u);
            u->nrc78_pending = true;
            u->next_78 = now_us + ms_to_us((uint16_t)(u->cfg.p2_star_ms - margin));
        }
    } else if (u->session != FG_SES_DEFAULT && u->s3_deadline != 0u && now_us >= u->s3_deadline) {
        fg_uds_set_session(u, FG_SES_DEFAULT, now_us); /* S3 expired: back to the default session */
    }
    flush(u, now_us);
}

uint64_t fg_uds_next_deadline(const fg_uds_t *u, uint64_t now_us)
{
    uint64_t t = UINT64_MAX;

    if (u->tx_pending || u->nrc78_pending) {
        t = now_us;
    }
    if (u->busy) {
        if (u->next_78 < t) {
            t = u->next_78;
        }
    } else if (u->session != FG_SES_DEFAULT && u->s3_deadline != 0u && u->s3_deadline < t) {
        t = u->s3_deadline;
    }
    return t;
}

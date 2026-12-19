/* FlashGuard simulation - the tester's reprogramming procedure (see sim_flasher.h). */
#include "sim_flasher.h"

#include <string.h>

#include "fg/fg_cmac.h"
#include "fg/fg_layout.h"
#include "fg_imgbuild.h"

static const char *const STEP_NAMES[] = {
    "none",           "detect software", "extended session",   "disable DTC setting",
    "disable comms",  "programming session (application)",     "wait for bootloader",
    "programming session", "security access: seed",             "security access: key",
    "write fingerprint", "erase memory (FF00)",                 "request download",
    "transfer data",  "request transfer exit",                  "check programming dependencies (FF01)",
    "ECU reset",      "wait for software",                      "done",
};

const char *sim_flash_step_name(sim_flash_step_t s)
{
    return ((unsigned)s < FG_ARRAY_LEN(STEP_NAMES)) ? STEP_NAMES[s] : "?";
}

void sim_flash_default_opts(sim_flash_opts_t *o)
{
    unsigned i;

    memset(o, 0, sizeof(*o));
    o->block_len = FG_PROG_MAX_BLOCK;
    for (i = 0; i < 16u; i++) {
        o->fingerprint[i] = (uint8_t)(0xF0u + i);
    }
}

sim_req_status_t sim_uds(sim_world_t *w, const uint8_t *req, uint32_t len, uint8_t *resp,
                         uint32_t *resp_len)
{
    return sim_tester_request(w, req, len, resp, resp_len);
}

int sim_uds_rdbi(sim_world_t *w, uint16_t did, uint8_t *data, uint32_t cap)
{
    const uint8_t req[3] = {FG_SID_RDBI, (uint8_t)(did >> 8), (uint8_t)(did & 0xFFu)};
    uint8_t resp[SIM_TESTER_MSG_MAX];
    uint32_t rl = 0;

    if (sim_tester_request(w, req, sizeof(req), resp, &rl) != SIM_REQ_OK) {
        return -1000;
    }
    if (resp[0] == FG_SID_NEG) {
        return (rl >= 3u) ? -(int)resp[2] : -1;
    }
    if (rl < 3u || resp[0] != 0x62u) {
        return -1;
    }
    if (rl - 3u > cap) {
        return -1;
    }
    memcpy(data, &resp[3], rl - 3u);
    return (int)(rl - 3u);
}

typedef struct {
    sim_world_t *w;
    sim_flash_report_t *rep;
} ctx_t;

static bool fail(ctx_t *c, sim_flash_step_t step, bool timeout, uint8_t nrc)
{
    c->rep->failed_step = step;
    c->rep->timeout = timeout;
    c->rep->nrc = nrc;
    return false;
}

/* One request/response pair that must end in the matching positive response. */
static bool exchange(ctx_t *c, sim_flash_step_t step, const uint8_t *req, uint32_t len, uint8_t *resp,
                     uint32_t *rl)
{
    const sim_req_status_t st = sim_tester_request(c->w, req, len, resp, rl);

    c->rep->n_pending += c->w->n_pending;
    if (st != SIM_REQ_OK) {
        return fail(c, step, true, 0);
    }
    if (resp[0] == FG_SID_NEG) {
        return fail(c, step, false, (*rl >= 3u) ? resp[2] : 0u);
    }
    if (resp[0] != (uint8_t)(req[0] + 0x40u)) {
        return fail(c, step, false, 0xFFu);
    }
    return true;
}

static bool is_bootloader_id(const uint8_t *resp, uint32_t rl)
{
    return rl >= 11u && resp[0] == 0x62u && memcmp(&resp[3], "FGBL", 4) == 0;
}

static bool wait_for_bootloader(ctx_t *c)
{
    unsigned tries;
    uint8_t resp[SIM_TESTER_MSG_MAX];
    uint32_t rl;
    const uint8_t req[3] = {FG_SID_RDBI, 0xF1, 0x80};

    for (tries = 0; tries < 60u; tries++) {
        sim_world_run_for(c->w, 10000u);
        if (sim_tester_request(c->w, req, sizeof(req), resp, &rl) == SIM_REQ_OK && is_bootloader_id(resp, rl)) {
            return true;
        }
    }
    return fail(c, FLASH_STEP_WAIT_BOOTLOADER, true, 0);
}

static bool wait_for_software(ctx_t *c)
{
    unsigned tries;
    uint8_t buf[8] = {0};
    int n = -1000;

    for (tries = 0; tries < 80u; tries++) {
        sim_world_run_for(c->w, 20000u);
        n = sim_uds_rdbi(c->w, 0xF186, buf, sizeof(buf));
        if (n >= 0) {
            break;
        }
    }
    if (n < 0) {
        return fail(c, FLASH_STEP_WAIT_SOFTWARE, true, 0);
    }
    if (sim_uds_rdbi(c->w, 0xF1A0, buf, sizeof(buf)) == 1) {
        c->rep->running_slot = buf[0];
    }
    if (sim_uds_rdbi(c->w, 0xF189, buf, sizeof(buf)) == 4) {
        c->rep->running_version = fg_rd_be32(buf);
    }
    return true;
}

static bool stop_here(const sim_flash_opts_t *o, sim_flash_report_t *rep, sim_flash_step_t step)
{
    if (o->stop_before == step) {
        rep->stopped = true;
        return true;
    }
    return false;
}

static bool app_to_bootloader(ctx_t *c)
{
    static const uint8_t ext[2] = {FG_SID_DSC, 0x03};
    static const uint8_t dtc[2] = {FG_SID_CDTCS, 0x02};
    static const uint8_t comm[3] = {FG_SID_CC, 0x03, 0x01};
    static const uint8_t prog[2] = {FG_SID_DSC, 0x02};
    uint8_t resp[SIM_TESTER_MSG_MAX];
    uint32_t rl;

    return exchange(c, FLASH_STEP_EXT_SESSION, ext, sizeof(ext), resp, &rl) &&
           exchange(c, FLASH_STEP_DTC_OFF, dtc, sizeof(dtc), resp, &rl) &&
           exchange(c, FLASH_STEP_COMM_OFF, comm, sizeof(comm), resp, &rl) &&
           exchange(c, FLASH_STEP_PROG_SESSION_APP, prog, sizeof(prog), resp, &rl) && wait_for_bootloader(c);
}

/* key = AES-128-CMAC(K_sa, 0x01 || seed): what an authorised tester's back end computes. */
static void sa_key_for_seed(const uint8_t seed[16], uint8_t key[16])
{
    uint8_t msg[17];
    uint8_t hsm[16];

    fg_testkey_hsm(hsm);
    msg[0] = 0x01;
    memcpy(&msg[1], seed, 16);
    fg_cmac_aes128(hsm, msg, sizeof(msg), key);
}

static bool unlock(ctx_t *c, bool wrong_key)
{
    static const uint8_t seed_req[2] = {FG_SID_SA, 0x11};
    uint8_t req[18] = {FG_SID_SA, 0x12};
    uint8_t resp[SIM_TESTER_MSG_MAX];
    uint32_t rl;

    if (!exchange(c, FLASH_STEP_SEED, seed_req, sizeof(seed_req), resp, &rl) || rl != 18u) {
        return c->rep->failed_step != FLASH_STEP_NONE ? false : fail(c, FLASH_STEP_SEED, false, 0xFE);
    }
    sa_key_for_seed(&resp[2], &req[2]);
    if (wrong_key) {
        req[2] ^= 0x01u;
    }
    return exchange(c, FLASH_STEP_KEY, req, sizeof(req), resp, &rl);
}

int sim_uds_unlock(sim_world_t *w, bool wrong_key)
{
    static const uint8_t seed_req[2] = {FG_SID_SA, 0x11};
    uint8_t req[18] = {FG_SID_SA, 0x12};
    uint8_t resp[SIM_TESTER_MSG_MAX];
    uint32_t rl = 0;

    if (sim_tester_request(w, seed_req, sizeof(seed_req), resp, &rl) != SIM_REQ_OK) {
        return -1;
    }
    if (resp[0] == FG_SID_NEG) {
        return (rl >= 3u) ? resp[2] : 0xFF;
    }
    if (rl != 18u || resp[0] != 0x67u) {
        return 0xFF;
    }
    sa_key_for_seed(&resp[2], &req[2]);
    if (wrong_key) {
        req[2] ^= 0x01u;
    }
    if (sim_tester_request(w, req, sizeof(req), resp, &rl) != SIM_REQ_OK) {
        return -1;
    }
    if (resp[0] == FG_SID_NEG) {
        return (rl >= 3u) ? resp[2] : 0xFF;
    }
    return (rl == 2u && resp[0] == 0x67u && resp[1] == 0x12u) ? 0 : 0xFF;
}

static bool download(ctx_t *c, const uint8_t *img, uint32_t len, uint32_t block)
{
    uint8_t req[1100];
    uint8_t resp[SIM_TESTER_MSG_MAX];
    uint32_t rl, off = 0;
    uint8_t bsc = 1;

    while (off < len) {
        uint32_t n = len - off;
        if (n > block) {
            n = block;
        }
        req[0] = FG_SID_TD;
        req[1] = bsc;
        memcpy(&req[2], &img[off], n);
        if (!exchange(c, FLASH_STEP_TRANSFER, req, n + 2u, resp, &rl)) {
            return false;
        }
        c->rep->n_blocks++;
        off += n;
        bsc = (uint8_t)(bsc + 1u);
    }
    return true;
}

int sim_flash_image(sim_world_t *w, const uint8_t *img, uint32_t len, const sim_flash_opts_t *o,
                    sim_flash_report_t *rep)
{
    ctx_t c;
    uint8_t resp[SIM_TESTER_MSG_MAX];
    uint8_t req[24];
    uint32_t rl;
    bool in_bl;
    uint32_t block = (o->block_len == 0u || o->block_len > FG_PROG_MAX_BLOCK) ? FG_PROG_MAX_BLOCK : o->block_len;
    sim_req_status_t st;

    c.w = w;
    c.rep = rep;
    memset(rep, 0, sizeof(*rep));
    rep->running_slot = 0xFF;
    rep->t_start_us = w->now_us;

    if (stop_here(o, rep, FLASH_STEP_DETECT)) {
        return 0;
    }
    req[0] = FG_SID_RDBI;
    req[1] = 0xF1;
    req[2] = 0x80;
    st = sim_tester_request(w, req, 3, resp, &rl);
    if (st != SIM_REQ_OK) {
        (void)fail(&c, FLASH_STEP_DETECT, true, 0);
        return -1;
    }
    in_bl = is_bootloader_id(resp, rl);
    if (!in_bl && !(resp[0] == FG_SID_NEG && rl >= 3u && resp[2] == FG_NRC_REQUEST_OUT_OF_RANGE)) {
        (void)fail(&c, FLASH_STEP_DETECT, false, (rl >= 3u) ? resp[2] : 0u);
        return -1;
    }
    if (!in_bl) {
        if (stop_here(o, rep, FLASH_STEP_EXT_SESSION)) {
            return 0;
        }
        if (!app_to_bootloader(&c)) {
            return -1;
        }
    }
    if (stop_here(o, rep, FLASH_STEP_PROG_SESSION)) {
        return 0;
    }
    req[0] = FG_SID_DSC;
    req[1] = 0x02;
    if (!exchange(&c, FLASH_STEP_PROG_SESSION, req, 2, resp, &rl)) {
        return -1;
    }
    if (stop_here(o, rep, FLASH_STEP_SEED)) {
        return 0;
    }
    if (!unlock(&c, o->wrong_key)) {
        return -1;
    }
    if (stop_here(o, rep, FLASH_STEP_FINGERPRINT)) {
        return 0;
    }
    req[0] = FG_SID_WDBI;
    req[1] = 0xF1;
    req[2] = 0x5A;
    memcpy(&req[3], o->fingerprint, 16);
    if (!exchange(&c, FLASH_STEP_FINGERPRINT, req, 19, resp, &rl)) {
        return -1;
    }
    if (stop_here(o, rep, FLASH_STEP_ERASE)) {
        return 0;
    }
    req[0] = FG_SID_RC;
    req[1] = 0x01;
    req[2] = 0xFF;
    req[3] = 0x00;
    if (!exchange(&c, FLASH_STEP_ERASE, req, 4, resp, &rl)) {
        return -1;
    }
    if (stop_here(o, rep, FLASH_STEP_REQUEST_DOWNLOAD)) {
        return 0;
    }
    req[0] = FG_SID_RD;
    req[1] = 0x00;
    req[2] = 0x44;
    fg_wr_be32(&req[3], FG_UPDATE_WINDOW_BASE);
    fg_wr_be32(&req[7], len);
    if (!exchange(&c, FLASH_STEP_REQUEST_DOWNLOAD, req, 11, resp, &rl)) {
        return -1;
    }
    if (stop_here(o, rep, FLASH_STEP_TRANSFER)) {
        return 0;
    }
    if (!download(&c, img, len, block)) {
        return -1;
    }
    if (stop_here(o, rep, FLASH_STEP_TRANSFER_EXIT)) {
        return 0;
    }
    req[0] = FG_SID_RTE;
    if (!exchange(&c, FLASH_STEP_TRANSFER_EXIT, req, 1, resp, &rl)) {
        return -1;
    }
    if (stop_here(o, rep, FLASH_STEP_VERIFY_COMMIT)) {
        return 0;
    }
    req[0] = FG_SID_RC;
    req[1] = 0x01;
    req[2] = 0xFF;
    req[3] = 0x01;
    if (!exchange(&c, FLASH_STEP_VERIFY_COMMIT, req, 4, resp, &rl)) {
        return -1;
    }
    if (stop_here(o, rep, FLASH_STEP_RESET)) {
        return 0;
    }
    req[0] = FG_SID_ER;
    req[1] = 0x01;
    if (!exchange(&c, FLASH_STEP_RESET, req, 2, resp, &rl)) {
        return -1;
    }
    if (stop_here(o, rep, FLASH_STEP_WAIT_SOFTWARE)) {
        return 0;
    }
    if (!wait_for_software(&c)) {
        return -1;
    }
    rep->t_end_us = w->now_us;
    return 0;
}

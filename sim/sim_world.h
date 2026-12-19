/*
 * FlashGuard simulation - lock-step virtual-time world: one ECU, one tester, one CAN bus.
 *
 * Everything runs on a single virtual clock.  The event loop jumps to the earliest of "next bus
 * event", "ECU wants to run" and "tester wants to run", so a 30 s update completes in
 * milliseconds of wall time and every run is bit-for-bit reproducible.
 *
 * The tester side is a real ISO-TP endpoint (the same fg_isotp code, opposite addressing) with a
 * blocking UDS request primitive that honours P2 / P2* and NRC 0x78 like a production tester.
 */
#ifndef SIM_WORLD_H
#define SIM_WORLD_H

#include "sim_ecu.h"

#define SIM_TESTER_MSG_MAX 1100u

typedef struct sim_world {
    sim_bus_t bus;
    sim_ecu_t ecu;
    uint64_t now_us;

    int tnode;
    fg_isotp_t tp;
    uint8_t tp_rx[SIM_TESTER_MSG_MAX];
    uint8_t tp_tx[SIM_TESTER_MSG_MAX];
    uint8_t msg[SIM_TESTER_MSG_MAX];
    uint32_t msg_len;
    bool msg_ready;
    uint32_t extra_msgs;     /* messages that arrived while another one was still unread */
    uint64_t msgs_total;     /* every complete message the tester has received */
    uint32_t phys_id;        /* physical request identifier */
    uint32_t func_id;        /* functional request identifier */
    uint32_t tp_errors;
    uint64_t seen_rx;
    uint64_t last_step_us;

    /* statistics of the most recent request */
    uint32_t n_pending;      /* NRC 0x78 received */
    uint64_t t_req_us;       /* request completely transmitted */
    uint64_t t_resp_us;      /* final response received */
} sim_world_t;

int sim_world_init(sim_world_t *w, const fg_layout_t *lay, uint32_t flash_base, uint32_t flash_size,
                   const fg_trust_t *trust, uint64_t seed, const fg_bl_cfg_t *cfg);
void sim_world_free(sim_world_t *w);

void sim_world_run_until(sim_world_t *w, uint64_t t_end_us);
void sim_world_run_for(sim_world_t *w, uint64_t dt_us);

/* Power-cut handling: after sim_platform_guarded() returned 1 call sim_world_after_cut(). */
void sim_world_after_cut(sim_world_t *w);
/* Cold-start the ECU (and give the tester a clean transport). */
void sim_world_power_on(sim_world_t *w);

typedef enum {
    SIM_REQ_OK = 0,
    SIM_REQ_TIMEOUT,   /* no (further) response within P2 / P2* */
    SIM_REQ_TP_ERROR   /* the request itself could not be transmitted */
} sim_req_status_t;

/* Send a request and wait for the final response.  NRC 0x78 extends the wait to p2star_ms. */
sim_req_status_t sim_tester_request(sim_world_t *w, const uint8_t *req, uint32_t len, uint8_t *resp,
                                    uint32_t *resp_len);
/* Send a request that must NOT be answered (functional / suppressed); returns messages seen. */
uint32_t sim_tester_request_silent(sim_world_t *w, bool functional, const uint8_t *req, uint32_t len,
                                   uint32_t wait_ms);

/* Tester timing parameters (defaults: P2 = 50 ms + margin, P2* = 5000 ms + margin). */
#define SIM_TESTER_P2_MS 100u
#define SIM_TESTER_P2STAR_MS 5200u

#endif /* SIM_WORLD_H */

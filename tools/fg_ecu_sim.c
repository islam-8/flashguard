/*
 * fg_ecu_sim - the virtual ECU as a real-time process.
 *
 * The same bootloader and application model that the test-suite drives in lock-step virtual time
 * runs here against the wall clock and exposes its CAN bus on a Unix-domain socket, so that
 * independent tools (python-can, can-isotp, udsoncan, your own flashing client) can talk to it
 * exactly as they would to a CAN adapter.  Every frame that crosses the bus is also written to a
 * candump -L style log.
 *
 *   fg_ecu_sim --socket /tmp/fg.sock [--log bus.log] [--blank] [--software good|never-confirms|crash|hang]
 *              [--seed N] [--bitrate N] [--max-seconds N] [--verbose]
 *
 * Wire protocol on the socket (little endian, fixed 24-byte records, stream socket):
 *
 *     u8  type   1 = CAN frame, 2 = control request, 3 = control reply / event
 *     u8  code   CAN frame: data length code;  control: command
 *     u16 0      reserved
 *     u32 id     CAN frame: 11-bit identifier; control: argument or result
 *     u64 ts_us  frames from the bus: virtual time at the end of the frame; otherwise 0
 *     u8  data[8]
 *
 * Control commands (type 2; the reply is type 3 with the same command code):
 *     1 POWER_OFF    2 POWER_ON    3 POWER_CYCLE    (flash and fuses survive, RAM does not)
 *     4 STATUS       reply id = persistent operations counted, data = mode, boots(le16), violations,
 *                    running slot, OTP security version, 0, 0
 *     5 ARM_CUT      id = operation index (counted from now), data[0] = tear variant: the supply fails
 *                    during that flash/fuse operation; a type 3 event 0x80 announces the cut
 *     6 COUNT_START  start counting and logging persistent operations
 *     7 COUNT_GET    reply id = number of operations since COUNT_START
 *     8 OP_INFO      id = index; reply id = address, data = kind, length(le32), tear variants
 *     9 SHUTDOWN
 *    10 BUS_FAULT    id = number of upcoming frames to corrupt on the wire
 *    11 DROP_RX      id = number of upcoming frames the ECU silently loses
 */
#define _POSIX_C_SOURCE 200809L /* NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): feature-test macro required by POSIX */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "fg_imgbuild.h"
#include "sim_ecu.h"
#include "sim_layout.h"
#include "sim_provision.h"

#define WIRE_SIZE 24u
#define MAX_CLIENTS 5u
#define CLIENT_QUEUE 512u

enum { T_FRAME = 1, T_CTL = 2, T_REPLY = 3 };
enum {
    C_POWER_OFF = 1, C_POWER_ON, C_POWER_CYCLE, C_STATUS, C_ARM_CUT, C_COUNT_START, C_COUNT_GET, C_OP_INFO,
    C_SHUTDOWN, C_BUS_FAULT, C_DROP_RX
};
#define EV_POWER_CUT 0x80u

typedef struct {
    int fd;
    int node;
    uint8_t rx[WIRE_SIZE];
    size_t rx_len;
    fg_can_frame_t q[CLIENT_QUEUE]; /* frames waiting for a free transmit mailbox */
    unsigned q_head, q_len;
} client_t;

static volatile sig_atomic_t g_stop;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static uint64_t g_t0_us;

static uint64_t wall_us(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static uint64_t vnow(void)
{
    return wall_us() - g_t0_us;
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_le64(uint8_t *p, uint64_t v)
{
    unsigned i;

    for (i = 0; i < 8u; i++) {
        p[i] = (uint8_t)(v >> (8u * i));
    }
}

typedef struct {
    sim_bus_t bus;
    sim_ecu_t ecu;
    bool powered;
    bool verbose;
    bool shutdown;
    uint64_t sim_now;
    client_t cl[MAX_CLIENTS];
} gw_t;

static gw_t g;

static void send_record(client_t *c, uint8_t type, uint8_t code, uint32_t id, uint64_t ts, const uint8_t data[8])
{
    uint8_t buf[WIRE_SIZE];
    ssize_t n;

    memset(buf, 0, sizeof(buf));
    buf[0] = type;
    buf[1] = code;
    put_le32(&buf[4], id);
    put_le64(&buf[8], ts);
    if (data != NULL) {
        memcpy(&buf[16], data, 8);
    }
    n = send(c->fd, buf, sizeof(buf), MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n != (ssize_t)sizeof(buf)) { /* the client does not keep up: disconnect it */
        (void)close(c->fd);
        c->fd = -1;
    }
}

static void broadcast_event(uint8_t code, uint32_t id)
{
    unsigned i;

    for (i = 0; i < MAX_CLIENTS; i++) {
        if (g.cl[i].fd >= 0) {
            send_record(&g.cl[i], T_REPLY, code, id, g.sim_now, NULL);
        }
    }
}

/* ---- ECU power handling -------------------------------------------------------------------- */
typedef struct {
    uint64_t t;
    bool power_on;
} step_arg_t;

static void guarded_step(void *a)
{
    const step_arg_t *s = (const step_arg_t *)a;

    if (s->power_on) {
        sim_ecu_power_on(&g.ecu, s->t);
    } else {
        sim_ecu_step(&g.ecu, s->t);
    }
}

static void power_cut_delivered(void)
{
    sim_ecu_power_off(&g.ecu);
    sim_bus_node_reset(&g.bus, g.ecu.node);
    g.ecu.plat.power.cut_op = -1; /* the cut has been delivered; the operation log stays readable */
    g.ecu.plat.power.cut_fired = false;
    g.powered = false;
    if (g.verbose) {
        (void)fprintf(stderr, "[fg_ecu_sim] power cut delivered at %.6f s\n", (double)g.sim_now / 1e6);
    }
    broadcast_event(EV_POWER_CUT, 0);
}

static void ecu_power_on(uint64_t now)
{
    step_arg_t a;

    if (g.powered) {
        return;
    }
    a.t = now;
    a.power_on = true;
    g.powered = true;
    if (sim_platform_guarded(&g.ecu.plat, guarded_step, &a) == 1) {
        power_cut_delivered();
    }
}

static void ecu_power_off(void)
{
    if (!g.powered) {
        return;
    }
    sim_ecu_power_off(&g.ecu);
    sim_bus_node_reset(&g.bus, g.ecu.node);
    g.powered = false;
}

/* ---- simulation clock ---------------------------------------------------------------------- */
static void deliver_to_clients(void)
{
    unsigned i;

    for (i = 0; i < MAX_CLIENTS; i++) {
        client_t *c = &g.cl[i];
        fg_can_frame_t f;

        while (c->fd >= 0 && sim_bus_rx(&g.bus, c->node, &f) == FG_OK) {
            uint8_t d[8];

            memset(d, 0, sizeof(d));
            memcpy(d, f.data, (f.dlc <= 8u) ? f.dlc : 8u);
            send_record(c, T_FRAME, f.dlc, f.id, g.sim_now, d);
        }
    }
}

static void feed_client_queues(uint64_t now)
{
    unsigned i;

    for (i = 0; i < MAX_CLIENTS; i++) {
        client_t *c = &g.cl[i];

        while (c->fd >= 0 && c->q_len > 0u &&
               sim_bus_tx(&g.bus, c->node, &c->q[c->q_head], now) == FG_OK) {
            c->q_head = (c->q_head + 1u) % CLIENT_QUEUE;
            c->q_len--;
        }
    }
}

static uint64_t next_event(void)
{
    uint64_t t = sim_bus_next_event(&g.bus);
    uint64_t x = g.powered ? sim_ecu_next_wake(&g.ecu, g.sim_now) : UINT64_MAX;

    return (x < t) ? x : t;
}

static void run_until(uint64_t now)
{
    for (;;) {
        const uint64_t t = next_event();

        if (t > now) {
            break;
        }
        if (t > g.sim_now) {
            g.sim_now = t;
        }
        sim_bus_advance(&g.bus, g.sim_now);
        if (g.powered) {
            step_arg_t a;

            a.t = g.sim_now;
            a.power_on = false;
            if (sim_platform_guarded(&g.ecu.plat, guarded_step, &a) == 1) {
                power_cut_delivered();
            }
        }
        feed_client_queues(g.sim_now);
        deliver_to_clients();
    }
    if (now > g.sim_now) {
        g.sim_now = now;
    }
}

/* ---- control channel ----------------------------------------------------------------------- */
static void reply(client_t *c, uint8_t cmd, uint32_t id, const uint8_t data[8])
{
    send_record(c, T_REPLY, cmd, id, g.sim_now, data);
}

static unsigned sat(uint64_t v, unsigned max)
{
    return (v > max) ? max : (unsigned)v;
}

static void handle_control(client_t *c, uint8_t cmd, uint32_t arg, const uint8_t *data)
{
    uint8_t out[8];
    uint32_t rid = 0;
    const sim_power_t *pw = &g.ecu.plat.power;

    memset(out, 0, sizeof(out));
    switch (cmd) {
    case C_POWER_OFF:
        ecu_power_off();
        break;
    case C_POWER_ON:
        rid = g.powered ? 1u : 0u;
        ecu_power_on(g.sim_now);
        break;
    case C_POWER_CYCLE:
        ecu_power_off();
        ecu_power_on(g.sim_now);
        break;
    case C_STATUS:
        rid = (uint32_t)pw->op_index;
        out[0] = (uint8_t)(g.powered ? g.ecu.mode : SIM_ECU_OFF);
        out[1] = (uint8_t)sat(g.ecu.n_boots, 0xFFFFu);
        out[2] = (uint8_t)(sat(g.ecu.n_boots, 0xFFFFu) >> 8);
        out[3] = (uint8_t)sat((uint64_t)g.ecu.plat.oracle_violations + g.ecu.plat.flash.violations +
                                  g.ecu.plat.otp.violations,
                              255u);
        out[4] = (uint8_t)((g.powered && g.ecu.running_slot >= 0) ? g.ecu.running_slot : 0xFF);
        out[5] = (uint8_t)sat(sim_otp_svn_get(&g.ecu.plat.otp), 255u);
        break;
    case C_ARM_CUT:
        sim_power_rearm(&g.ecu.plat.power, g.ecu.plat.power.record);
        sim_power_set_cut(&g.ecu.plat.power, (int64_t)arg, data[0]);
        break;
    case C_COUNT_START:
        sim_power_rearm(&g.ecu.plat.power, true);
        break;
    case C_COUNT_GET:
        rid = (uint32_t)pw->log_len;
        break;
    case C_OP_INFO:
        if (arg < pw->log_len) {
            rid = pw->log[arg].addr;
            out[0] = (uint8_t)pw->log[arg].kind;
            put_le32(&out[1], pw->log[arg].len);
            out[5] = (uint8_t)sim_flash_variants(pw->log[arg].kind, pw->log[arg].len);
        } else {
            rid = 0xFFFFFFFFu;
        }
        break;
    case C_SHUTDOWN:
        g.shutdown = true;
        break;
    case C_BUS_FAULT:
        g.bus.corrupt_next = arg;
        break;
    case C_DROP_RX:
        g.bus.nodes[g.ecu.node].drop_next_rx = arg;
        break;
    default:
        rid = 0xFFFFFFFFu;
        break;
    }
    reply(c, cmd, rid, out);
}

static void handle_record(client_t *c, const uint8_t *r)
{
    if (r[0] == T_FRAME) {
        const uint32_t id = get_le32(&r[4]);
        const uint8_t dlc = r[1];
        fg_can_frame_t f;

        if (id > 0x7FFu || dlc > 8u || c->q_len >= CLIENT_QUEUE) {
            return; /* not a classic CAN 2.0A frame, or the client floods the gateway */
        }
        memset(&f, 0, sizeof(f));
        f.id = id;
        f.dlc = dlc;
        memcpy(f.data, &r[16], dlc);
        c->q[(c->q_head + c->q_len) % CLIENT_QUEUE] = f;
        c->q_len++;
    } else if (r[0] == T_CTL) {
        handle_control(c, r[1], get_le32(&r[4]), &r[16]);
    }
}

static void read_client(client_t *c)
{
    ssize_t n = recv(c->fd, c->rx + c->rx_len, WIRE_SIZE - c->rx_len, MSG_DONTWAIT);

    if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
        (void)close(c->fd);
        c->fd = -1;
        return;
    }
    if (n < 0) {
        return;
    }
    c->rx_len += (size_t)n;
    if (c->rx_len == WIRE_SIZE) {
        c->rx_len = 0;
        handle_record(c, c->rx);
    }
}

static void accept_client(int lfd)
{
    const int fd = accept(lfd, NULL, NULL);
    unsigned i;

    if (fd < 0) {
        return;
    }
    for (i = 0; i < MAX_CLIENTS; i++) {
        if (g.cl[i].fd < 0) {
            g.cl[i].fd = fd;
            g.cl[i].rx_len = 0;
            g.cl[i].q_head = 0;
            g.cl[i].q_len = 0;
            sim_bus_node_reset(&g.bus, g.cl[i].node);
            return;
        }
    }
    (void)close(fd); /* all gateway ports are in use */
}

/* ---- start-up ------------------------------------------------------------------------------ */
static bool parse_behaviour(const char *s, uint8_t *out)
{
    if (strcmp(s, "good") == 0) {
        *out = SIM_APP_GOOD;
    } else if (strcmp(s, "never-confirms") == 0) {
        *out = SIM_APP_NEVER_CONFIRMS;
    } else if (strcmp(s, "crash") == 0) {
        *out = SIM_APP_CRASH;
    } else if (strcmp(s, "hang") == 0) {
        *out = SIM_APP_HANG;
    } else {
        return false;
    }
    return true;
}

static int usage(void)
{
    (void)fputs("usage: fg_ecu_sim --socket PATH [--log FILE] [--blank] [--software good|never-confirms|crash|hang]\n"
                "                  [--seed N] [--bitrate N] [--max-seconds N] [--verbose]\n",
                stderr);
    return 2;
}

int main(int argc, char **argv)
{
    const char *sock_path = NULL;
    const char *log_path = NULL;
    uint8_t behaviour = SIM_APP_GOOD;
    bool blank = false;
    uint64_t seed = 1;
    uint32_t bitrate = 500000u;
    uint64_t max_seconds = 0;
    struct sockaddr_un addr;
    fg_bl_cfg_t cfg;
    int lfd, i;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;

        if (strcmp(a, "--blank") == 0) {
            blank = true;
            continue;
        }
        if (strcmp(a, "--verbose") == 0) {
            g.verbose = true;
            continue;
        }
        if (v == NULL) {
            return usage();
        }
        i++; /* every remaining option takes a value */
        if (strcmp(a, "--socket") == 0) {
            sock_path = v;
        } else if (strcmp(a, "--log") == 0) {
            log_path = v;
        } else if (strcmp(a, "--seed") == 0) {
            seed = strtoull(v, NULL, 0);
        } else if (strcmp(a, "--bitrate") == 0) {
            bitrate = (uint32_t)strtoul(v, NULL, 0);
        } else if (strcmp(a, "--max-seconds") == 0) {
            max_seconds = strtoull(v, NULL, 0);
        } else if (strcmp(a, "--software") == 0) {
            if (!parse_behaviour(v, &behaviour)) {
                return usage();
            }
        } else {
            return usage();
        }
    }
    if (sock_path == NULL || strlen(sock_path) >= sizeof(addr.sun_path) || bitrate < 10000u) {
        return usage();
    }

    sim_ecu_default_cfg(&cfg);
    sim_bus_init(&g.bus, bitrate);
    if (sim_ecu_init(&g.ecu, &SIM_LAYOUT, SIM_FLASH_BASE, SIM_FLASH_SIZE, fg_test_trust(), seed, &g.bus, &cfg) !=
        FG_OK) {
        (void)fputs("cannot initialise the virtual ECU\n", stderr);
        return 1;
    }
    for (i = 0; i < (int)MAX_CLIENTS; i++) {
        g.cl[i].fd = -1;
        g.cl[i].node = sim_bus_add_node(&g.bus);
        if (g.cl[i].node < 0) {
            (void)fputs("too many bus nodes\n", stderr);
            return 1;
        }
    }
    if (!blank) { /* the factory flashed v1.0.0 (svn 1) into slot A */
        static uint8_t img[0x4000 + FG_IMG_HDR_SIZE];
        static uint8_t payload[6000];
        fg_imgbuild_params_t prm;
        uint8_t key_seed[32];
        size_t len;

        fg_make_app_payload(payload, sizeof(payload), behaviour, 100, 0x01000000u * 131u + 1u);
        prm.key_id = 0;
        prm.version = 0x01000000u;
        prm.svn = 1;
        prm.hw_id = FG_TEST_HW_ID;
        prm.flags = 0;
        fg_testkey_seed(0, key_seed);
        len = fg_imgbuild(payload, sizeof(payload), &prm, key_seed, img);
        if (sim_factory_provision(&g.ecu.plat, FG_SLOT_A, img, (uint32_t)len, 0x01000000u, 1) != FG_OK) {
            (void)fputs("factory provisioning failed\n", stderr);
            return 1;
        }
    }
    if (log_path != NULL) {
        g.bus.log = fopen(log_path, "w");
        if (g.bus.log == NULL) {
            (void)fprintf(stderr, "cannot write %s: %s\n", log_path, strerror(errno));
            return 1;
        }
        (void)setvbuf(g.bus.log, NULL, _IOLBF, 0);
    }

    (void)signal(SIGINT, on_signal);
    (void)signal(SIGTERM, on_signal);
    (void)signal(SIGPIPE, SIG_IGN);
    lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    (void)strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1u);
    (void)unlink(sock_path);
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 8) != 0) {
        (void)fprintf(stderr, "cannot listen on %s: %s\n", sock_path, strerror(errno));
        return 1;
    }
    (void)fcntl(lfd, F_SETFL, fcntl(lfd, F_GETFL, 0) | O_NONBLOCK);

    g_t0_us = wall_us();
    ecu_power_on(0);
    if (g.verbose) {
        (void)fprintf(stderr, "[fg_ecu_sim] listening on %s, bus %u bit/s, %s\n", sock_path, (unsigned)bitrate,
                      blank ? "no software installed" : "factory software v1.0.0 in slot A");
    }
    (void)printf("ready\n");
    (void)fflush(stdout);

    while (!g_stop && !g.shutdown) {
        struct pollfd pf[MAX_CLIENTS + 1u];
        unsigned n = 0, k;
        uint64_t now = vnow();
        uint64_t t;
        int timeout_ms = 50;

        if (max_seconds != 0u && now > max_seconds * 1000000u) {
            break;
        }
        run_until(now);
        t = next_event();
        if (t != UINT64_MAX && t > now) {
            const uint64_t ms = (t - now + 999u) / 1000u;

            timeout_ms = (ms < 50u) ? (int)ms : 50;
        } else if (t != UINT64_MAX) {
            timeout_ms = 0;
        }
        pf[n].fd = lfd;
        pf[n].events = POLLIN;
        n++;
        for (k = 0; k < MAX_CLIENTS; k++) {
            if (g.cl[k].fd >= 0) {
                pf[n].fd = g.cl[k].fd;
                pf[n].events = POLLIN;
                n++;
            }
        }
        if (poll(pf, n, timeout_ms) > 0) {
            g.sim_now = (vnow() > g.sim_now) ? vnow() : g.sim_now;
            if ((pf[0].revents & POLLIN) != 0) {
                accept_client(lfd);
            }
            for (k = 0; k < MAX_CLIENTS; k++) {
                if (g.cl[k].fd >= 0) {
                    read_client(&g.cl[k]);
                }
            }
            feed_client_queues(g.sim_now);
        }
    }
    if (g.bus.log != NULL) {
        (void)fclose(g.bus.log);
    }
    (void)close(lfd);
    (void)unlink(sock_path);
    return 0;
}

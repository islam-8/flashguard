/*
 * fg_imgtool - build, sign and inspect FlashGuard (FGIMG v1) firmware images.
 *
 *   fg_imgtool build  --key-id N --version V --svn S [--hw-id H] [--behaviour B] [--payload-size N]
 *                     [--confirm-ms N] [--salt N] -o FILE
 *       Builds a signed image around the deterministic simulator application payload.
 *       B is one of: good (default), never-confirms, crash, hang.
 *   fg_imgtool sign   --key-id N --version V --svn S [--hw-id H] --payload FILE -o FILE
 *       Signs an arbitrary payload file.
 *   fg_imgtool info   FILE [--otp-svn N] [--revoked-keys MASK]
 *       Prints the header and runs the bootloader's own verification chain (fg_img_verify) on it,
 *       against the TEST trust anchors and the given state of the anti-rollback / revocation fuses.
 *   fg_imgtool pubkey --key-id N
 *       Prints the public half of TEST signing key N.
 *
 * The signing keys are TEST-ONLY keys derived from public labels (see fg_imgbuild.h): they make
 * every run of this repository reproducible and protect nothing.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fg/fg_ed25519.h"
#include "fg/fg_sha256.h"
#include "fg_imgbuild.h"
#include "sim_app.h"
#include "sim_layout.h"
#include "sim_provision.h"

#define MAX_PAYLOAD 1048576u /* 1 MiB: far above any slot, so oversize inputs reach the verifier's size check */

static int usage(void)
{
    (void)fputs("usage:\n"
                "  fg_imgtool build  --key-id N --version V --svn S [--hw-id H] [--behaviour good|never-confirms|"
                "crash|hang]\n"
                "                    [--payload-size N] [--confirm-ms N] [--salt N] -o FILE\n"
                "  fg_imgtool sign   --key-id N --version V --svn S [--hw-id H] --payload FILE -o FILE\n"
                "  fg_imgtool info   FILE [--otp-svn N] [--revoked-keys MASK]\n"
                "  fg_imgtool pubkey --key-id N\n",
                stderr);
    return 2;
}

typedef struct {
    uint16_t key_id;
    uint32_t version;
    uint32_t svn;
    uint32_t hw_id;
    uint32_t payload_size;
    uint32_t confirm_ms;
    uint32_t salt;
    uint8_t behaviour;
    const char *payload_file;
    const char *out_file;
    bool have_version, have_svn;
} opts_t;

static bool parse_u32(const char *s, uint32_t *out)
{
    char *end = NULL;
    unsigned long v;

    errno = 0;
    v = strtoul(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0' || v > 0xFFFFFFFFul) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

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

/* Parse one "--option value" pair into *o; false for an unknown option or a bad value. */
static bool parse_one_opt(opts_t *o, const char *a, const char *v)
{
    uint32_t n = 0;

    if (strcmp(a, "--key-id") == 0) {
        if (!parse_u32(v, &n) || n >= FG_TEST_KEY_COUNT + 5u) {
            return false;
        }
        o->key_id = (uint16_t)n;
        return true;
    }
    if (strcmp(a, "--version") == 0) {
        o->have_version = parse_u32(v, &o->version);
        return o->have_version;
    }
    if (strcmp(a, "--svn") == 0) {
        o->have_svn = parse_u32(v, &o->svn);
        return o->have_svn;
    }
    if (strcmp(a, "--hw-id") == 0) {
        return parse_u32(v, &o->hw_id);
    }
    if (strcmp(a, "--payload-size") == 0) {
        return parse_u32(v, &o->payload_size) && o->payload_size > 0u && o->payload_size <= MAX_PAYLOAD;
    }
    if (strcmp(a, "--confirm-ms") == 0) {
        return parse_u32(v, &o->confirm_ms) && o->confirm_ms <= 0xFFFFu;
    }
    if (strcmp(a, "--salt") == 0) {
        return parse_u32(v, &o->salt);
    }
    if (strcmp(a, "--behaviour") == 0) {
        return parse_behaviour(v, &o->behaviour);
    }
    if (strcmp(a, "--payload") == 0) {
        o->payload_file = v;
        return true;
    }
    if (strcmp(a, "-o") == 0) {
        o->out_file = v;
        return true;
    }
    return false;
}

static int parse_opts(int argc, char **argv, int first, opts_t *o)
{
    int i;

    memset(o, 0, sizeof(*o));
    o->hw_id = FG_TEST_HW_ID;
    o->payload_size = 4096;
    o->confirm_ms = 100;
    for (i = first; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;

        if (v == NULL) {
            (void)fprintf(stderr, "option %s needs a value\n", a);
            return -1;
        }
        i++;
        if (!parse_one_opt(o, a, v)) {
            (void)fprintf(stderr, "bad option or value: %s %s\n", a, v);
            return -1;
        }
    }
    return 0;
}

static uint8_t *read_file(const char *path, size_t max, size_t *len)
{
    FILE *f = fopen(path, "rb");
    uint8_t *buf;
    size_t n;

    if (f == NULL) {
        (void)fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
        return NULL;
    }
    buf = (uint8_t *)malloc(max + 1u);
    if (buf == NULL) {
        (void)fclose(f);
        return NULL;
    }
    n = fread(buf, 1, max + 1u, f);
    (void)fclose(f);
    if (n > max) {
        (void)fprintf(stderr, "%s is larger than %zu bytes\n", path, max);
        free(buf);
        return NULL;
    }
    *len = n;
    return buf;
}

static int write_file(const char *path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(path, "wb");

    if (f == NULL) {
        (void)fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
        return 1;
    }
    if (fwrite(data, 1, len, f) != len || fclose(f) != 0) {
        (void)fprintf(stderr, "short write to %s\n", path);
        return 1;
    }
    return 0;
}

static int emit(const opts_t *o, const uint8_t *payload, uint32_t payload_len)
{
    fg_imgbuild_params_t prm;
    uint8_t seed[32];
    uint8_t *out;
    size_t n;
    int rc;

    if (!o->have_version || !o->have_svn || o->out_file == NULL) {
        return usage();
    }
    if (o->key_id >= FG_TEST_KEY_COUNT) {
        (void)fprintf(stderr, "key id %u has no test key (0..%u)\n", (unsigned)o->key_id, FG_TEST_KEY_COUNT - 1u);
        return 2;
    }
    out = (uint8_t *)malloc((size_t)payload_len + FG_IMG_HDR_SIZE);
    if (out == NULL) {
        return 1;
    }
    prm.key_id = o->key_id;
    prm.version = o->version;
    prm.svn = o->svn;
    prm.hw_id = o->hw_id;
    prm.flags = 0;
    fg_testkey_seed((uint8_t)o->key_id, seed);
    n = fg_imgbuild(payload, payload_len, &prm, seed, out);
    rc = write_file(o->out_file, out, n);
    if (rc == 0) {
        (void)printf("wrote %s: %zu bytes (header 128 + payload %u), version 0x%08X, svn %u, key %u\n",
                     o->out_file, n, payload_len, (unsigned)o->version, (unsigned)o->svn, (unsigned)o->key_id);
    }
    free(out);
    return rc;
}

static int cmd_build(const opts_t *o)
{
    uint8_t *payload = (uint8_t *)malloc(o->payload_size);
    int rc;

    if (payload == NULL) {
        return 1;
    }
    fg_make_app_payload(payload, o->payload_size, o->behaviour, (uint16_t)o->confirm_ms,
                        o->salt != 0u ? o->salt : (o->version * 131u + o->svn));
    rc = emit(o, payload, o->payload_size);
    free(payload);
    return rc;
}

static int cmd_sign(const opts_t *o)
{
    size_t len = 0;
    uint8_t *payload;
    int rc;

    if (o->payload_file == NULL) {
        return usage();
    }
    payload = read_file(o->payload_file, MAX_PAYLOAD, &len);
    if (payload == NULL) {
        return 1;
    }
    if (len == 0u) {
        (void)fputs("the payload is empty\n", stderr);
        free(payload);
        return 2;
    }
    rc = emit(o, payload, (uint32_t)len);
    free(payload);
    return rc;
}

/*
 * "info" does not re-implement the verification: it installs the file into slot A of a simulated
 * ECU and runs fg_img_verify() - the very function the bootloader runs - against the TEST trust
 * anchors.  --otp-svn and --revoked-keys set the state of the anti-rollback and revocation fuses
 * the image is judged against.  The programming engine's exact-size rule follows the verification.
 */
static int cmd_info(int argc, char **argv)
{
    const char *path = argv[2];
    uint32_t otp_svn = 0, revoked = 0;
    size_t len = 0;
    uint8_t *raw;
    fg_img_hdr_t h;
    fg_verify_result_t r;
    sim_platform_t plat;
    int i, rc = 1;

    for (i = 3; i < argc; i += 2) {
        if (i + 1 >= argc || !((strcmp(argv[i], "--otp-svn") == 0 && parse_u32(argv[i + 1], &otp_svn) &&
                                otp_svn <= FG_SVN_MAX) ||
                               (strcmp(argv[i], "--revoked-keys") == 0 && parse_u32(argv[i + 1], &revoked)))) {
            return usage();
        }
    }
    raw = read_file(path, MAX_PAYLOAD + FG_IMG_HDR_SIZE, &len);
    if (raw == NULL) {
        return 1;
    }
    if (len < FG_IMG_HDR_SIZE) {
        (void)printf("verdict: TRUNCATED (%zu bytes, a header alone needs %u)\n", len, FG_IMG_HDR_SIZE);
        free(raw);
        return 1;
    }
    r = fg_img_parse_header(raw, &h);
    if (r == FG_VR_OK) {
        (void)printf("format:     %u\nkey_id:     %u\nversion:    0x%08X (%u.%u.%u)\nsvn:        %u\n"
                     "hw_id:      0x%08X\nimage_size: %u\nfile_size:  %zu\n",
                     (unsigned)h.fmt_version, (unsigned)h.key_id, (unsigned)h.version, (unsigned)(h.version >> 24),
                     (unsigned)((h.version >> 16) & 0xFFu), (unsigned)(h.version & 0xFFFFu), (unsigned)h.svn,
                     (unsigned)h.hw_id, (unsigned)h.image_size, len);
    }
    if (len > SIM_LAYOUT.slot_size) {
        r = FG_VR_BAD_SIZE; /* the update window refuses a download that does not fit a slot */
    } else if (sim_platform_init(&plat, &SIM_LAYOUT, SIM_FLASH_BASE, SIM_FLASH_SIZE, fg_test_trust(), 1) != FG_OK) {
        (void)fputs("cannot set up the simulated ECU\n", stderr);
        free(raw);
        return 1;
    } else {
        for (i = 0; i < 32; i++) {
            if (((revoked >> i) & 1u) != 0u) {
                (void)sim_otp_revoke_key(&plat.otp, (uint8_t)i);
            }
        }
        if (sim_otp_svn_burn_to(&plat.otp, otp_svn) != FG_OK ||
            sim_install_image(&plat, FG_SLOT_A, raw, (uint32_t)len) != FG_OK) {
            (void)fputs("cannot install the image into the simulated ECU\n", stderr);
            sim_platform_free(&plat);
            free(raw);
            return 1;
        }
        r = fg_img_verify(&plat.hal, &SIM_LAYOUT, fg_test_trust(), FG_SLOT_A, &h);
        if (r == FG_VR_OK && (uint64_t)h.image_size + FG_IMG_HDR_SIZE != (uint64_t)len) {
            r = FG_VR_BAD_SIZE; /* bytes behind the signed image: refused at commit time */
        }
        sim_platform_free(&plat);
    }
    if (r == FG_VR_OK) {
        (void)printf("verdict:    OK (accepted by the bootloader's verification chain)\n");
        rc = 0;
    } else {
        (void)printf("verdict:    %s\n", fg_verify_result_name(r));
    }
    free(raw);
    return rc;
}

static int cmd_pubkey(const opts_t *o)
{
    uint8_t pub[32];
    unsigned i;

    if (o->key_id >= FG_TEST_KEY_COUNT) {
        (void)fprintf(stderr, "key id %u has no test key (0..%u)\n", (unsigned)o->key_id, FG_TEST_KEY_COUNT - 1u);
        return 2;
    }
    fg_testkey_pub((uint8_t)o->key_id, pub);
    for (i = 0; i < sizeof(pub); i++) {
        (void)printf("%02x", pub[i]);
    }
    (void)printf("\n");
    return 0;
}

int main(int argc, char **argv)
{
    opts_t o;

    if (argc < 2) {
        return usage();
    }
    if (strcmp(argv[1], "info") == 0) {
        return (argc >= 3) ? cmd_info(argc, argv) : usage();
    }
    if (parse_opts(argc, argv, 2, &o) != 0) {
        return usage();
    }
    if (strcmp(argv[1], "build") == 0) {
        return cmd_build(&o);
    }
    if (strcmp(argv[1], "sign") == 0) {
        return cmd_sign(&o);
    }
    if (strcmp(argv[1], "pubkey") == 0) {
        return cmd_pubkey(&o);
    }
    return usage();
}

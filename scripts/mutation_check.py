#!/usr/bin/env python3
"""Mutation check for the safety-critical logic of FlashGuard.

A test suite is only worth as much as the bugs it catches.  This script copies the source tree to a
scratch directory, injects one deliberate defect at a time into the bootloader's security and
power-loss logic (the kind of defect a refactoring or a careless review could introduce), rebuilds,
runs the whole ctest suite and demands that at least one test fails.  A mutant that survives means
the test suite has a blind spot and the script exits with status 1.

    python3 scripts/mutation_check.py              # all mutants
    python3 scripts/mutation_check.py --only M02   # one mutant
    python3 scripts/mutation_check.py --list       # show the catalogue
    python3 scripts/mutation_check.py --check      # verify that every mutation site still exists
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (id, file, original text, mutated text, description)
MUTANTS = [
    ("M01", "src/boot/fg_prog.c",
     "    if (m->cur.state[target] != FG_SS_WRITING) {\n        /* The slot stops being bootable BEFORE",
     "    if (m->cur.state[target] != FG_SS_WRITING && 0) {\n        /* The slot stops being bootable BEFORE",
     "the target slot is not taken out of service before it is erased"),
    ("M02", "src/boot/fg_prog.c",
     "        return (uint8_t)fg_other_slot(a); /* the normal case: replace the older image */",
     "        return a; /* MUTANT */",
     "an update overwrites the running, confirmed image"),
    ("M03", "src/boot/fg_prog.c",
     "    p->last_verify = r;\n    if (r != FG_VR_OK) {",
     "    p->last_verify = r;\n    if (r != FG_VR_OK && 0) {",
     "the commit record is written even when the image fails verification"),
    ("M04", "src/boot/fg_prog.c",
     "    if (r == FG_VR_OK && (uint64_t)h.image_size + FG_IMG_HDR_SIZE != (uint64_t)p->total) {",
     "    if (0 && (uint64_t)h.image_size + FG_IMG_HDR_SIZE != (uint64_t)p->total) {",
     "bytes appended behind a signed image are accepted"),
    ("M05", "src/boot/fg_prog.c",
     "    if (!p->fingerprint_set) {\n        return FG_NRC_REQUEST_SEQUENCE_ERROR;\n    }\n    if (p->state == FG_PROG_ERASING",
     "    if (0) {\n        return FG_NRC_REQUEST_SEQUENCE_ERROR;\n    }\n    if (p->state == FG_PROG_ERASING",
     "erase is allowed without a tester fingerprint"),
    ("M06", "src/boot/fg_image.c",
     "    if (h.svn < hal->otp_svn_get(hal->ctx)) {",
     "    if (0 && h.svn < hal->otp_svn_get(hal->ctx)) {",
     "anti-rollback check removed"),
    ("M07", "src/boot/fg_image.c",
     "    if (h.hw_id != trust->hw_id) {",
     "    if (0 && h.hw_id != trust->hw_id) {",
     "hardware binding of images removed"),
    ("M08", "src/boot/fg_image.c",
     "    if (fg_ed25519_verify(h.signature, msg, sizeof(msg), trust->keys[h.key_id]) != FG_OK) {",
     "    if (0 && fg_ed25519_verify(h.signature, msg, sizeof(msg), trust->keys[h.key_id]) != FG_OK) {",
     "image signature is not enforced"),
    ("M09", "src/boot/fg_image.c",
     "    if (!fg_ct_equal(digest, h.digest, sizeof(digest))) {",
     "    if (0 && !fg_ct_equal(digest, h.digest, sizeof(digest))) {",
     "payload hash is not enforced"),
    ("M10", "src/boot/fg_image.c",
     "    if (((hal->otp_revoked_get(hal->ctx) >> h.key_id) & 1u) != 0u) {",
     "    if (0 && ((hal->otp_revoked_get(hal->ctx) >> h.key_id) & 1u) != 0u) {",
     "revoked signing keys are still trusted"),
    ("M11", "src/boot/fg_image.c",
     "    if (h->svn > FG_SVN_MAX) {",
     "    if (0 && h->svn > FG_SVN_MAX) {",
     "images with a security version the fuses cannot record are accepted"),
    ("M12", "src/boot/fg_boot.c",
     "                next.trial_left--; /* persisted before the hand-over */",
     "                /* MUTANT: trial boots are never counted */",
     "an image on trial is never rolled back"),
    ("M13", "src/boot/fg_boot.c",
     "    next.state[a] = FG_SS_CONFIRMED;\n    next.trial_left = 0;\n    rc = fg_meta_commit(env->meta, &next);",
     "    next.state[a] = FG_SS_CONFIRMED;\n    next.trial_left = 0;\n    (void)env->hal->otp_svn_burn_to(env->hal->ctx, next.slot_svn[a]);\n    rc = fg_meta_commit(env->meta, &next);",
     "the anti-rollback fuses are burnt before the confirmation is logged"),
    ("M14", "src/boot/fg_meta.c",
     "        const uint8_t other = (uint8_t)(m->cur_sector ^ 1u);",
     "        const uint8_t other = m->cur_sector;",
     "the boot control block rollover erases the sector that holds the newest record"),
    ("M15", "src/boot/fg_meta.c",
     "    if (fg_rd_le32(&in[0]) != FG_BCB_MAGIC || fg_rd_le32(&in[60]) != fg_crc32(in, 60)) {",
     "    if (fg_rd_le32(&in[0]) != FG_BCB_MAGIC) {",
     "boot control block records are accepted without a valid CRC"),
    ("M16", "src/boot/fg_sa.c",
     "    if (next.sa_fail_count == value) {\n        return FG_OK; /* nothing to write: saves flash wear on the happy path */",
     "    if (1) {\n        return FG_OK; /* MUTANT */",
     "the SecurityAccess attempt counter is never written to flash"),
    ("M17", "src/boot/fg_sa.c",
     "        sa->lockout_until_us = now_us + ms_to_us(FG_SA_LOCKOUT_MS);\n        return FG_NRC_EXCEEDED_ATTEMPTS;",
     "        sa->lockout_until_us = 0;\n        return FG_NRC_EXCEEDED_ATTEMPTS;",
     "no delay after the permitted number of wrong keys"),
    ("M18", "src/boot/fg_sa.c",
     "    ok = fg_ct_equal(expect, key, FG_SA_KEY_LEN);",
     "    ok = true;",
     "any key unlocks the bootloader"),
    ("M19", "src/boot/fg_sa.c",
     "    sa->seed_valid = false; /* a seed answers exactly one key */",
     "    /* MUTANT: seed stays valid */",
     "a seed can be answered more than once"),
    ("M20", "src/boot/fg_bl.c",
     "           bl->hal->can_tx_pending(bl->hal->ctx) == 0;",
     "           true;",
     "the ECU resets before its response has left the CAN controller"),
    ("M21", "src/boot/fg_bl.c",
     "    if (requested == current) {\n        fg_sa_reset_challenge(&bl->sa);",
     "    if (0 && requested == current) {\n        fg_sa_reset_challenge(&bl->sa);",
     "a repeated programming-session request no longer restarts the procedure"),
]


def run(cmd, cwd, env=None, timeout=1800):
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=timeout)


def check_sites():
    bad = 0
    for mid, rel, old, _new, _desc in MUTANTS:
        text = (ROOT / rel).read_text()
        n = text.count(old)
        if n != 1:
            print(f"{mid}: mutation site occurs {n} times in {rel} (must be exactly once)")
            bad += 1
    return bad


def failed_tests(output):
    names = re.findall(r"^\s*\d+\s*-\s*(\S+)\s+\((?:Failed|Timeout|SEGFAULT|Subprocess aborted|Exception)", output, re.M)
    return names


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", action="append", help="run only this mutant id (repeatable)")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--check", action="store_true", help="only verify that every mutation site exists")
    ap.add_argument("--jobs", type=int, default=max(1, os.cpu_count() or 1))
    ap.add_argument("--json", help="write the results to this file")
    args = ap.parse_args()

    if args.list:
        for mid, rel, _o, _n, desc in MUTANTS:
            print(f"{mid}  {rel:<22} {desc}")
        return 0
    if check_sites():
        return 2
    if args.check:
        print(f"all {len(MUTANTS)} mutation sites found")
        return 0

    selected = [m for m in MUTANTS if not args.only or m[0] in args.only]
    work = Path(tempfile.mkdtemp(prefix="fg_mutation_"))
    src = work / "src"
    shutil.copytree(ROOT, src, ignore=shutil.ignore_patterns("build*", ".git", "__pycache__", ".pytest_cache"))
    build = work / "build"
    env = dict(os.environ)

    print(f"scratch tree: {work}")
    r = run(["cmake", "-S", str(src), "-B", str(build), "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release"], str(work))
    if r.returncode != 0:
        print(r.stdout)
        return 2
    r = run(["ninja", "-C", str(build)], str(work))
    if r.returncode != 0:
        print(r.stdout)
        return 2
    t0 = time.time()
    r = run(["ctest", "--test-dir", str(build), "-LE", "python", "-j", str(args.jobs), "--timeout", "600"], str(work))
    if r.returncode != 0:
        print(r.stdout[-3000:])
        print("the unmodified tree does not pass its own tests; refusing to mutate")
        return 2
    print(f"baseline: all tests pass ({time.time() - t0:.0f} s)\n")

    results = []
    survivors = 0
    for mid, rel, old, new, desc in selected:
        path = src / rel
        original = path.read_text()
        path.write_text(original.replace(old, new, 1))
        t1 = time.time()
        try:
            b = run(["ninja", "-C", str(build)], str(work))
            if b.returncode != 0:
                status, by = "BUILD-ERROR", [b.stdout[-600:]]
                survivors += 1
            else:
                t = run(["ctest", "--test-dir", str(build), "-LE", "python", "-j", str(args.jobs), "--timeout", "300"], str(work))
                if t.returncode == 0:
                    status, by = "SURVIVED", []
                    survivors += 1
                else:
                    status, by = "killed", failed_tests(t.stdout)
        finally:
            path.write_text(original)
        results.append({"id": mid, "file": rel, "description": desc, "status": status, "failed_tests": by,
                        "seconds": round(time.time() - t1, 1)})
        shown = ", ".join(by[:4]) + (" ..." if len(by) > 4 else "")
        print(f"{mid}  {status:<9} {desc}\n     {shown}   [{time.time() - t1:.0f} s]", flush=True)

    killed = sum(1 for x in results if x["status"] == "killed")
    print(f"\nmutation score: {killed}/{len(results)} mutants killed")
    if args.json:
        Path(args.json).write_text(json.dumps({"killed": killed, "total": len(results), "mutants": results}, indent=2))
    shutil.rmtree(work, ignore_errors=True)
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())

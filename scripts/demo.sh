#!/usr/bin/env bash
# FlashGuard end-to-end demonstration on the virtual ECU: no hardware, no root, no CAN drivers.
#
#   scripts/demo.sh                      uses ./build (configure and build first, see README.md)
#   FG_BUILD_DIR=/path/to/build scripts/demo.sh
#   FG_DEMO_DIR=/short/dir scripts/demo.sh    keep the CAN log and images there (socket paths must stay short)
#
# What it shows, with the real tools talking real UDS over ISO-TP to the production bootloader:
#   1. identify the ECU, build and pre-check a signed update, update it over the bus
#   2. four hostile images, each refused with its reason while the running software stays untouched
#   3. a power failure in the middle of an update, the recovery, and a clean retry
#   4. an excerpt of the candump log of the whole session
#
# The script is also a smoke test: it checks every exit status and the key lines of every output and
# stops with a non-zero status of its own when one of them is not as expected.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${FG_BUILD_DIR:-$ROOT/build}"
IMGTOOL="$BUILD/fg_imgtool"
ECU_SIM="$BUILD/fg_ecu_sim"

for tool in "$IMGTOOL" "$ECU_SIM"; do
    if [[ ! -x "$tool" ]]; then
        echo "demo: $tool not found - build first: cmake -S . -B build -G Ninja && ninja -C build" >&2
        exit 2
    fi
done
if ! python3 -I -c 'import can, isotp, udsoncan, cryptography' 2>/dev/null; then
    echo "demo: python3 with python-can, can-isotp, udsoncan and cryptography is required:" >&2
    echo "      pip install -r requirements.txt" >&2
    exit 2
fi

WORK="${FG_DEMO_DIR:-$(mktemp -d)}"
mkdir -p "$WORK"
SOCK="$WORK/ecu.sock"
LOG="$WORK/bus.log"
OUT="$WORK/last.out"
ECU_PID=""
CHECKS=0

cleanup() {
    if [[ -n "$ECU_PID" ]] && kill -0 "$ECU_PID" 2>/dev/null; then
        kill "$ECU_PID" 2>/dev/null || true
        wait "$ECU_PID" 2>/dev/null || true
    fi
    if [[ -z "${FG_DEMO_DIR:-}" ]]; then
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

fg_flash() { python3 "$ROOT/tools/fg_flash.py" --interface fgsim --socket "$SOCK" --test-keys "$@"; }

say() { printf '\n== %s\n' "$*"; }

fail() {
    echo "demo: FAILED - $*" >&2
    echo "---- output of the last command:" >&2
    cat "$OUT" >&2
    exit 1
}

# run STATUS "text shown after the prompt" COMMAND...   - runs, shows the output, checks the exit status
run() {
    local expected="$1" shown="$2" status=0
    shift 2
    printf '$ %s\n' "$shown"
    "$@" >"$OUT" 2>&1 || status=$?
    cat "$OUT"
    if [[ "$status" -ne "$expected" ]]; then
        fail "'$shown' exited with $status, expected $expected"
    fi
    if [[ "$status" -ne 0 ]]; then
        printf '[exit status %d]\n' "$status"
    fi
    CHECKS=$((CHECKS + 1))
}

# expect "text" - the output of the last command must contain it
expect() {
    grep -qF -- "$1" "$OUT" || fail "expected \"$1\" in the output"
    CHECKS=$((CHECKS + 1))
}

# poke FILE OFFSET HEXBYTE - overwrite one byte of an image
poke() {
    python3 -I - "$1" "$2" "$3" <<'PY'
import sys

path, offset, value = sys.argv[1], int(sys.argv[2]), int(sys.argv[3], 16)
with open(path, "r+b") as f:
    f.seek(offset)
    f.write(bytes([value]))
PY
}

# wait_for_application - until the ECU answers from its application (after a power-up)
wait_for_application() {
    local i
    for i in $(seq 1 100); do
        if fg_flash --json info 2>/dev/null | grep -q '"mode": "application"'; then
            return 0
        fi
        sleep 0.2
    done
    fail "the ECU did not come back up in its application"
}

cd "$WORK"
"$ECU_SIM" --socket "$SOCK" --log "$LOG" >"$WORK/ecu_sim.out" 2>&1 &
ECU_PID=$!
for _ in $(seq 1 100); do
    if grep -q '^ready' "$WORK/ecu_sim.out" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
grep -q '^ready' "$WORK/ecu_sim.out" || { cat "$WORK/ecu_sim.out" >&2; echo "demo: the virtual ECU did not start" >&2; exit 1; }

say "1. The ECU leaves the factory with software 1.0.0 in slot A"
run 0 "fg_flash info" fg_flash info
expect "software 1.0.0"
expect "application confirmed  True"

say "2. Build a signed update (software 1.1.0, security version 2) and check it the way the bootloader will"
run 0 "fg_imgtool build --key-id 1 --version 0x01010000 --svn 2 --payload-size 3000 -o v2.fgimg" \
    "$IMGTOOL" build --key-id 1 --version 0x01010000 --svn 2 --payload-size 3000 -o v2.fgimg
run 0 "fg_imgtool info v2.fgimg --otp-svn 1" "$IMGTOOL" info v2.fgimg --otp-svn 1
expect "verdict:    OK"

say "3. Update the ECU over UDS on the virtual CAN bus"
run 0 "fg_flash -v flash v2.fgimg --wait-confirm 5" fg_flash -v flash v2.fgimg --wait-confirm 5
expect "SUCCESS: 3128 bytes in 4 blocks"
expect "now running software 1.1.0 from slot B"
expect "the application confirmed itself"
run 0 "fg_flash info" fg_flash info
expect "active slot            B  (software 1.1.0)"
expect "slot A                 CONFIRMED"
expect "slot B                 CONFIRMED"

say "4. Four hostile images: every one is refused, with its reason"
"$IMGTOOL" build --key-id 1 --version 0x01000100 --svn 1 --payload-size 3000 -o rollback.fgimg >/dev/null
"$IMGTOOL" build --key-id 1 --version 0x01020000 --svn 3 --payload-size 3000 -o v3.fgimg >/dev/null
cp v3.fgimg unknown_key.fgimg && poke unknown_key.fgimg 6 03   # names key 3, which no trust anchor holds
cp v3.fgimg tampered.fgimg && poke tampered.fgimg 500 ff      # one payload byte changed after signing
cp v3.fgimg forged.fgimg && poke forged.fgimg 70 55           # one signature byte changed
for pair in "rollback.fgimg:ROLLBACK" "unknown_key.fgimg:UNKNOWN_KEY" "tampered.fgimg:BAD_HASH" \
            "forged.fgimg:BAD_SIGNATURE"; do
    image="${pair%%:*}"
    verdict="${pair##*:}"
    run 1 "fg_flash flash $image" fg_flash flash "$image"
    expect "the ECU rejected the image: $verdict"
done
run 0 "fg_flash info" fg_flash info
expect "mode                       bootloader"
expect "last image verification    BAD_SIGNATURE"
expect "slot B                     CONFIRMED  v1.1.0  svn 2"
run 0 "fg_flash power cycle" fg_flash power cycle
wait_for_application
run 0 "fg_flash info" fg_flash info
expect "active slot            B  (software 1.1.0)"

say "5. The supply fails in the middle of an update (inside flash operation number 9, torn as variant 3)"
run 3 "fg_flash flash v3.fgimg --inject-cut 9:3" fg_flash flash v3.fgimg --inject-cut 9:3
expect "POWER CUT during the update"
run 0 "fg_flash power on" fg_flash power on
wait_for_application
run 0 "fg_flash info" fg_flash info
expect "active slot            B  (software 1.1.0)"
expect "slot A                 WRITING"

say "6. A clean retry"
run 0 "fg_flash flash v3.fgimg --wait-confirm 5" fg_flash flash v3.fgimg --wait-confirm 5
expect "now running software 1.2.0 from slot A"
run 0 "fg_flash info" fg_flash info
expect "slot A                 CONFIRMED"
expect "slot B                 CONFIRMED"

say "7. The CAN log of the session (candump -L format): the first SecurityAccess exchange"
frames="$(wc -l <"$LOG" | tr -d ' ')"
first="$(grep -n -m1 '7E0#0227' "$LOG" | cut -d: -f1)"
printf '$ sed -n "%d,%dp" bus.log      # of %s frames in total\n' "$((first - 1))" "$((first + 9))" "$frames"
sed -n "$((first - 1)),$((first + 9))p" "$LOG"

printf '\ndemo complete: %d checks passed\n' "$CHECKS"

#!/usr/bin/env python3
"""fg_flash - reprogramming client for FlashGuard ECUs (workshop tester / OTA back end).

Everything on the wire is standard ISO 14229 (UDS) over ISO 15765-2 (ISO-TP) on classic CAN and
is implemented with the independent open-source libraries ``udsoncan`` and ``can-isotp`` on top of
python-can - the same stack that would drive a real ECU through SocketCAN, PCAN or Vector hardware.
Against the virtual ECU the bus is the ``fg_ecu_sim`` gateway socket.

    fg_flash.py --socket /tmp/fg.sock info
    fg_flash.py --socket /tmp/fg.sock --test-keys flash app_v2.fgimg --wait-confirm 3
    fg_flash.py --interface socketcan --channel can0 --sa-key 00112233445566778899aabbccddeeff flash app.fgimg

The reprogramming procedure (UN R156 style: the image is only ever written to the *inactive* slot)::

    22 F180            detect: bootloader or application?
    10 03 85 02 28 03 01 10 02     application only: extended session, mute DTCs and comms, programming
    10 02              programming session (in the bootloader)
    27 11 / 27 12      SecurityAccess: key = AES-128-CMAC(K_sa, 0x01 || seed)
    2E F15A            tester fingerprint
    31 01 FF00         erase the inactive slot
    34 00 44 ...       RequestDownload into the update window
    36 nn ...          TransferData (1 KiB blocks)      37   RequestTransferExit
    31 01 FF01         verify (signature, anti-rollback, hash) and commit atomically
    11 01              ECUReset -> the bootloader trial-boots the new image

The ECU decides: a bad signature, an older security version, the wrong hardware or any torn
transfer ends in a negative response and leaves the running software untouched.

Exit status: 0 success, 1 the ECU refused or the procedure failed, 2 a usage error or the bus could not
be reached (one line on stderr, never a stack trace), 3 the simulator's supply was cut as requested by
``--inject-cut``.
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import logging
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import can
import isotp
import udsoncan
from cryptography.hazmat.primitives import cmac as ossl_cmac
from cryptography.hazmat.primitives.ciphers import algorithms
from udsoncan import services
from udsoncan.client import Client
from udsoncan.connections import PythonIsoTpConnection
from udsoncan.exceptions import (InvalidResponseException, NegativeResponseException, TimeoutException,
                                 UnexpectedResponseException)

import fgcan
import fgimage

REQUEST_ID = fgcan.REQUEST_ID
RESPONSE_ID = fgcan.RESPONSE_ID
UPDATE_WINDOW_BASE = 0x10000000
MAX_BLOCK = 1024

SLOT_NAMES = {0: "A", 1: "B"}
SLOT_STATES = {0: "EMPTY", 1: "WRITING", 2: "PENDING", 3: "CONFIRMED", 4: "INVALID"}
PROG_STATES = {0: "IDLE", 1: "ERASING", 2: "ERASED", 3: "DOWNLOADING", 4: "DOWNLOADED", 5: "VERIFYING",
               6: "COMMITTED"}
SESSIONS = {1: "default", 2: "programming", 3: "extended"}
VERIFY_RESULTS = {0: "OK", 1: "BAD_MAGIC", 2: "BAD_FORMAT", 3: "BAD_SIZE", 4: "HW_MISMATCH", 5: "UNKNOWN_KEY",
                  6: "KEY_REVOKED", 7: "BAD_SIGNATURE", 8: "ROLLBACK", 9: "BAD_HASH", 10: "FLASH_ERROR"}

# data identifiers: id -> (description, length in bytes)
DIDS: Dict[int, Tuple[str, int]] = {
    0xF180: ("bootloader identification", 8),
    0xF186: ("active diagnostic session", 1),
    0xF189: ("software version of the active slot", 4),
    0xF15A: ("programming fingerprint", 16),
    0xF1A0: ("active slot", 1),
    0xF1A1: ("slot states (A, B)", 2),
    0xF1A2: ("OTP security version (anti-rollback fuses)", 4),
    0xF1A3: ("result of the last image verification", 1),
    0xF1A4: ("trial boots left", 1),
    0xF1A5: ("boot control block sequence number", 4),
    0xF1A6: ("slot versions (A, B)", 8),
    0xF1A7: ("slot security versions (A, B)", 8),
    0xF1A8: ("SecurityAccess failed attempts", 1),
    0xF1A9: ("programming engine state", 1),
    0xF1AA: ("revoked signing keys (OTP bit mask)", 4),
    0xF1AB: ("application confirmed", 1),
}


class RawDid(udsoncan.DidCodec):
    """A data identifier handled as raw bytes of a fixed length."""

    def __init__(self, length: int) -> None:
        self.length = length

    def encode(self, *did_value: Any) -> bytes:
        return bytes(did_value[0])

    def decode(self, did_payload: bytes) -> bytes:
        return bytes(did_payload)

    def __len__(self) -> int:
        return self.length


class FlashError(Exception):
    """The procedure stopped; ``step`` names where and ``detail`` why."""

    def __init__(self, step: str, detail: str, nrc: Optional[int] = None, timeout: bool = False,
                 verify_result: Optional[str] = None) -> None:
        super().__init__(f"{step}: {detail}")
        self.step = step
        self.detail = detail
        self.nrc = nrc
        self.timeout = timeout
        self.verify_result = verify_result


@dataclasses.dataclass
class FlashReport:
    image_bytes: int = 0
    blocks: int = 0
    block_size: int = 0
    steps: List[Tuple[str, float]] = dataclasses.field(default_factory=list)
    elapsed: float = 0.0
    running_slot: Optional[int] = None
    running_version: Optional[int] = None
    started_in: str = ""


def sa_key_for_seed(sa_key: bytes, seed: bytes) -> bytes:
    """key = AES-128-CMAC(K_sa, 0x01 || seed): what an authorised tester back end computes."""
    mac = ossl_cmac.CMAC(algorithms.AES(sa_key))
    mac.update(b"\x01" + seed)
    return mac.finalize()


def default_fingerprint(today: Optional[datetime.date] = None) -> bytes:
    """16 bytes: BCD date (YYMMDD) + tester identification."""
    d = today or datetime.date.today()
    bcd = bytes(int(f"{v:02d}", 16) for v in (d.year % 100, d.month, d.day))
    return (bcd + b"fg_flash 1.0").ljust(16, b"\0")


def _clean_nrc(exc: NegativeResponseException) -> Tuple[int, str]:
    return exc.response.code, exc.response.code_name


class Flasher:
    """The tester side of the FlashGuard reprogramming procedure."""

    def __init__(self, bus: can.BusABC, sa_key: Optional[bytes] = None, request_timeout: float = 20.0,
                 log: Optional[Callable[[str], None]] = None,
                 on_step: Optional[Callable[[str], None]] = None) -> None:
        self.bus = bus
        self.sa_key = sa_key
        self.log = log or (lambda msg: None)
        self.on_step = on_step  # called with the name of each procedure step just before it starts
        address = isotp.Address(isotp.AddressingMode.Normal_11bits, txid=REQUEST_ID, rxid=RESPONSE_ID)
        params = {"stmin": 0, "blocksize": 0, "wftmax": 0, "tx_padding": 0xAA, "tx_data_length": 8,
                  "rx_flowcontrol_timeout": 2000, "rx_consecutive_frame_timeout": 2000}
        self.stack = isotp.CanStack(bus, address=address, params=params)
        self.conn = PythonIsoTpConnection(self.stack)
        config = dict(udsoncan.configs.default_client_config)
        config.update({
            "exception_on_negative_response": True,
            "exception_on_invalid_response": True,
            "exception_on_unexpected_response": True,
            "use_server_timing": False,
            "p2_timeout": 1.0,
            "p2_star_timeout": 6.0,
            "security_algo": self._security_algo,
            "security_algo_params": None,
            "data_identifiers": {did: RawDid(n) for did, (_, n) in DIDS.items()},
        })
        self.client = Client(self.conn, config=config, request_timeout=request_timeout)

    # -- lifecycle --------------------------------------------------------------------------
    def __enter__(self) -> "Flasher":
        self.client.open()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.client.close()

    def _security_algo(self, level: int, seed: bytes, params: Any) -> bytes:
        if self.sa_key is None:
            raise FlashError("security access", "no SecurityAccess key configured")
        return sa_key_for_seed(self.sa_key, bytes(seed))

    # -- low level --------------------------------------------------------------------------
    def abort_transport(self) -> None:
        """Abandon any message still being sent or received (ISO 15765-2 N_USData abort)."""
        self.conn.empty_txqueue()
        self.conn.empty_rxqueue()

    def poll_did(self, did: int, timeout: float = 0.1) -> Optional[Tuple[str, Any]]:
        """One raw ReadDataByIdentifier without exceptions.

        Returns ("ok", data), ("nrc", code) or None when the ECU does not answer within ``timeout``.
        """
        self.abort_transport()
        self.conn.send(bytes([0x22, did >> 8, did & 0xFF]))
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            payload = self.conn.wait_frame(timeout=left, exception=False)
            if payload is None:
                return None
            if len(payload) >= 3 and payload[0] == 0x62 and payload[1:3] == bytes([did >> 8, did & 0xFF]):
                return "ok", bytes(payload[3:])
            if len(payload) >= 3 and payload[0] == 0x7F and payload[1] == 0x22:
                if payload[2] == 0x78:  # responsePending: keep waiting for the real answer
                    deadline = time.monotonic() + max(timeout, 1.0)
                    continue
                return "nrc", payload[2]

    def read_did(self, did: int) -> bytes:
        try:
            response = self.client.read_data_by_identifier(did)
        except NegativeResponseException as exc:
            code, name = _clean_nrc(exc)
            raise FlashError(f"read DID {did:04X}", f"negative response 0x{code:02X} ({name})", nrc=code) from exc
        except TimeoutException as exc:
            raise FlashError(f"read DID {did:04X}", "no response from the ECU", timeout=True) from exc
        return bytes(response.service_data.values[did])

    def read_dids(self, dids: List[int]) -> Dict[int, bytes]:
        """Read every identifier the ECU in its current state supports; unsupported ones are skipped."""
        out: Dict[int, bytes] = {}
        for did in dids:
            res = self.poll_did(did, timeout=1.0)
            if res is not None and res[0] == "ok":
                out[did] = res[1]
        return out

    # -- information ------------------------------------------------------------------------
    def identify(self) -> str:
        """'bootloader', 'application', or 'silent' when nothing answers."""
        res = self.poll_did(0xF180, timeout=1.0)
        if res is None:
            return "silent"
        if res[0] == "ok" and res[1].startswith(b"FGBL"):
            return "bootloader"
        return "application"

    def info(self) -> Dict[str, Any]:
        mode = self.identify()
        d = self.read_dids(sorted(DIDS))
        out: Dict[str, Any] = {"mode": mode}
        if mode == "silent":
            return out
        if 0xF180 in d:
            out["bootloader"] = d[0xF180].decode("ascii", "replace")
        if 0xF186 in d:
            out["session"] = SESSIONS.get(d[0xF186][0], f"0x{d[0xF186][0]:02X}")
        if 0xF1A0 in d:
            out["active_slot"] = SLOT_NAMES.get(d[0xF1A0][0], "none")
        if 0xF189 in d:
            out["software_version"] = int.from_bytes(d[0xF189], "big")
        if 0xF1A1 in d:
            out["slot_states"] = {SLOT_NAMES[i]: SLOT_STATES.get(d[0xF1A1][i], "?") for i in range(2)}
        if 0xF1A6 in d:
            out["slot_versions"] = {SLOT_NAMES[i]: int.from_bytes(d[0xF1A6][4 * i:4 * i + 4], "big")
                                    for i in range(2)}
        if 0xF1A7 in d:
            out["slot_svns"] = {SLOT_NAMES[i]: int.from_bytes(d[0xF1A7][4 * i:4 * i + 4], "big")
                                for i in range(2)}
        if 0xF1A4 in d:
            out["trial_boots_left"] = d[0xF1A4][0]
        if 0xF1AB in d:
            out["application_confirmed"] = bool(d[0xF1AB][0])
        if 0xF1A2 in d:
            out["otp_svn"] = int.from_bytes(d[0xF1A2], "big")
        if 0xF1AA in d:
            out["revoked_keys"] = int.from_bytes(d[0xF1AA], "big")
        if 0xF1A3 in d:
            out["last_verification"] = VERIFY_RESULTS.get(d[0xF1A3][0], "?")
        if 0xF1A5 in d:
            out["bcb_sequence"] = int.from_bytes(d[0xF1A5], "big")
        if 0xF1A8 in d:
            out["security_access_failures"] = d[0xF1A8][0]
        if 0xF1A9 in d:
            out["programming_state"] = PROG_STATES.get(d[0xF1A9][0], "?")
        return out

    # -- waiting ----------------------------------------------------------------------------
    def reboot(self, timeout: float = 10.0) -> bool:
        """ECUReset (hard reset) and wait until an application answers diagnostics."""
        self.client.ecu_reset(services.ECUReset.ResetType.hardReset)
        return self.wait_for_software(timeout)

    def wait_for_bootloader(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            res = self.poll_did(0xF180, timeout=0.1)
            if res is not None and res[0] == "ok" and res[1].startswith(b"FGBL"):
                return True
            time.sleep(0.01)
        return False

    def wait_for_software(self, timeout: float = 10.0) -> bool:
        """Wait until the application answers diagnostics (F186 readable, F180 refused)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            res = self.poll_did(0xF1AB, timeout=0.1)  # application-only identifier
            if res is not None and res[0] == "ok":
                return True
            time.sleep(0.02)
        return False

    def wait_for_confirmation(self, timeout: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            res = self.poll_did(0xF1AB, timeout=0.2)
            if res is not None and res[0] == "ok" and res[1][0] == 1:
                return True
            time.sleep(0.05)
        return False

    # -- the procedure ----------------------------------------------------------------------
    def _run(self, report: FlashReport, name: str, fn: Callable[[], Any]) -> Any:
        started = time.monotonic()
        self.log(f"  {name} ...")
        if self.on_step is not None:
            self.on_step(name)
        try:
            result = fn()
        except FlashError:
            self.abort_transport()
            raise
        except NegativeResponseException as exc:
            self.abort_transport()
            code, cname = _clean_nrc(exc)
            raise FlashError(name, f"negative response 0x{code:02X} ({cname})", nrc=code) from exc
        except TimeoutException as exc:
            self.abort_transport()
            raise FlashError(name, "no response from the ECU (timeout)", timeout=True) from exc
        except (InvalidResponseException, UnexpectedResponseException) as exc:
            self.abort_transport()
            raise FlashError(name, f"the ECU violated the protocol: {exc}") from exc
        report.steps.append((name, time.monotonic() - started))
        return result

    def flash(self, image: bytes, fingerprint: Optional[bytes] = None, block_size: int = MAX_BLOCK,
              wait_software: bool = True, software_timeout: float = 10.0) -> FlashReport:
        if len(image) <= fgimage.HEADER_SIZE or image[:4] != fgimage.MAGIC:
            raise FlashError("image check", "not a FlashGuard image (bad magic or no payload)")
        fingerprint = default_fingerprint() if fingerprint is None else fingerprint
        if len(fingerprint) != 16:
            raise FlashError("image check", "the fingerprint must be 16 bytes")
        block_size = max(8, min(block_size, MAX_BLOCK) & ~7)  # the bootloader wants multiples of 8 bytes
        report = FlashReport(image_bytes=len(image), block_size=block_size)
        t0 = time.monotonic()
        c = self.client
        S = services

        def detect() -> str:
            mode = self.identify()
            if mode == "silent":
                raise FlashError("detect software", "no response from the ECU", timeout=True)
            return mode

        report.started_in = self._run(report, "detect software", detect)
        if report.started_in == "application":
            self._run(report, "extended session", lambda: c.change_session(S.DiagnosticSessionControl.Session.extendedDiagnosticSession))
            self._run(report, "disable DTC setting", lambda: c.control_dtc_setting(S.ControlDTCSetting.SettingType.off))
            self._run(report, "disable communication", lambda: c.communication_control(
                S.CommunicationControl.ControlType.disableRxAndTx, 0x01))
            self._run(report, "programming session (application)",
                      lambda: c.change_session(S.DiagnosticSessionControl.Session.programmingSession))
            if not self._run(report, "wait for bootloader", self.wait_for_bootloader):
                raise FlashError("wait for bootloader", "the ECU did not enter its bootloader", timeout=True)
        self._run(report, "programming session",
                  lambda: c.change_session(S.DiagnosticSessionControl.Session.programmingSession))
        self._run(report, "security access", lambda: c.unlock_security_access(0x11))
        self._run(report, "write fingerprint", lambda: c.write_data_by_identifier(0xF15A, fingerprint))
        self._run(report, "erase inactive slot", lambda: c.routine_control(0xFF00, S.RoutineControl.ControlType.startRoutine))
        location = udsoncan.MemoryLocation(address=UPDATE_WINDOW_BASE, memorysize=len(image), address_format=32,
                                           memorysize_format=32)
        response = self._run(report, "request download", lambda: c.request_download(location))
        granted = int(response.service_data.max_length) - 2  # SID and block sequence counter
        if granted < 1:
            raise FlashError("request download", f"the ECU offered a block length of {granted + 2}")
        report.block_size = min(block_size, granted)

        def transfer() -> None:
            seq = 1
            for off in range(0, len(image), report.block_size):
                c.transfer_data(seq & 0xFF, image[off:off + report.block_size])
                report.blocks += 1
                seq += 1

        self._run(report, "transfer data", transfer)
        self._run(report, "request transfer exit", c.request_transfer_exit)
        try:
            self._run(report, "verify and commit", lambda: c.routine_control(0xFF01, S.RoutineControl.ControlType.startRoutine))
        except FlashError as exc:
            if exc.nrc == 0x72:  # generalProgrammingFailure: ask the bootloader why it refused the image
                res = self.poll_did(0xF1A3, timeout=1.0)
                if res is not None and res[0] == "ok":
                    exc.verify_result = VERIFY_RESULTS.get(res[1][0], "?")
                    exc.detail += f" - the ECU rejected the image: {exc.verify_result}"
                    exc.args = (f"{exc.step}: {exc.detail}",)
            raise
        self._run(report, "ECU reset", lambda: c.ecu_reset(S.ECUReset.ResetType.hardReset))
        if wait_software:
            if not self._run(report, "wait for software", lambda: self.wait_for_software(software_timeout)):
                raise FlashError("wait for software", "no application answered after the reset", timeout=True)
            state = self.read_dids([0xF1A0, 0xF189])
            if 0xF1A0 in state:
                report.running_slot = state[0xF1A0][0]
            if 0xF189 in state:
                report.running_version = int.from_bytes(state[0xF189], "big")
        report.elapsed = time.monotonic() - t0
        return report


# ---- command line ------------------------------------------------------------------------------
def _version_text(v: int) -> str:
    return f"{v >> 24}.{(v >> 16) & 0xFF}.{v & 0xFFFF}"


def _print_info(info: Dict[str, Any]) -> None:
    mode = info["mode"]
    if mode == "silent":
        print("The ECU does not answer.")
        return
    rows: List[Tuple[str, str]] = [("mode", mode)]
    if "bootloader" in info:
        rows.append(("bootloader", info["bootloader"]))
    if "session" in info:
        rows.append(("diagnostic session", info["session"]))
    if "active_slot" in info:
        sw = info.get("software_version")
        rows.append(("active slot", info["active_slot"] + (f"  (software {_version_text(sw)})" if sw else "")))
    for slot in ("A", "B"):
        if "slot_states" in info:
            text = info["slot_states"][slot]
            if "slot_versions" in info and info["slot_versions"][slot]:
                text += f"  v{_version_text(info['slot_versions'][slot])}"
                text += f"  svn {info['slot_svns'][slot]}"
            rows.append((f"slot {slot}", text))
    for key, label in (("trial_boots_left", "trial boots left"), ("application_confirmed", "application confirmed"),
                       ("otp_svn", "anti-rollback fuses (svn)"), ("revoked_keys", "revoked keys (mask)"),
                       ("last_verification", "last image verification"), ("bcb_sequence", "BCB sequence"),
                       ("security_access_failures", "SecurityAccess failures"),
                       ("programming_state", "programming state")):
        if key in info:
            rows.append((label, str(info[key])))
    width = max(len(k) for k, _ in rows)
    for k, v in rows:
        print(f"  {k:<{width}}  {v}")


def usage_error(message: str) -> SystemExit:
    """One line on stderr and exit status 2: for mistakes in the command line, never a stack trace."""
    print(f"fg_flash: {message}", file=sys.stderr)
    return SystemExit(2)


def open_bus(args: argparse.Namespace) -> can.BusABC:
    if args.interface == "fgsim":
        if not args.socket:
            raise usage_error("--socket PATH is required for the simulator interface")
        return fgcan.FgBus(args.socket)
    return can.Bus(interface=args.interface, channel=args.channel, bitrate=args.bitrate)


def _hex_arg(option: str, text: str, nbytes: int) -> bytes:
    """A fixed-length hex string from the command line, or a one-line error (exit status 2)."""
    try:
        value = bytes.fromhex(text)
    except ValueError:
        raise usage_error(f"{option} must consist of hexadecimal digits") from None
    if len(value) != nbytes:
        raise usage_error(f"{option} must be {nbytes} bytes ({2 * nbytes} hex digits)")
    return value


def _cut_arg(text: str) -> Tuple[int, int]:
    op, _, variant = text.partition(":")
    try:
        return int(op), int(variant or 0)
    except ValueError:
        raise usage_error("--inject-cut takes OP or OP:VARIANT, both decimal numbers") from None


def _sa_key(args: argparse.Namespace) -> Optional[bytes]:
    if args.sa_key:
        return _hex_arg("--sa-key", args.sa_key, 16)
    if args.test_keys:
        return fgimage.test_sa_key()
    return None


def _cmd_info(args: argparse.Namespace, flasher: Flasher, bus: can.BusABC) -> int:
    info = flasher.info()
    if args.json:
        print(json.dumps(info, indent=2, sort_keys=True))
    else:
        _print_info(info)
    return 0 if info["mode"] != "silent" else 1


def _check_flash_args(args: argparse.Namespace) -> None:
    """Read and validate everything the flash command needs from the command line, before any bus is opened."""
    try:
        with open(args.image, "rb") as f:
            args.image_bytes = f.read()
    except OSError as exc:
        raise usage_error(f"cannot read {args.image}: {exc.strerror}") from None
    args.fingerprint_bytes = _hex_arg("--fingerprint", args.fingerprint, 16) if args.fingerprint else None
    args.cut = _cut_arg(args.inject_cut) if args.inject_cut else None


def _cmd_flash(args: argparse.Namespace, flasher: Flasher, bus: can.BusABC) -> int:
    image = args.image_bytes
    fingerprint = args.fingerprint_bytes
    gateway = getattr(bus, "gateway", None)
    if args.cut is not None:
        if gateway is None:
            raise usage_error("--inject-cut only works on the simulator interface")
        gateway.count_start()
        gateway.arm_cut(*args.cut)
    if not args.json:
        print(f"flashing {args.image} ({len(image)} bytes)")
    try:
        report = flasher.flash(image, fingerprint=fingerprint, block_size=args.block_size,
                               wait_software=not args.no_wait)
    except FlashError as exc:
        if gateway is not None and args.cut is not None and gateway.wait_power_cut(timeout=0.5):
            print(f"POWER CUT during the update ({exc.step}): the supply failed while the ECU was writing.")
            print("use 'power on' and 'info' to see how the bootloader recovers")
            return 3
        if args.json:
            print(json.dumps({"ok": False, "step": exc.step, "detail": exc.detail, "nrc": exc.nrc,
                              "timeout": exc.timeout, "verify_result": exc.verify_result}))
        else:
            print(f"FAILED at '{exc.step}': {exc.detail}")
        return 1
    confirmed = None
    if args.wait_confirm and not args.no_wait:
        confirmed = flasher.wait_for_confirmation(args.wait_confirm)
    result = {"ok": True, "image_bytes": report.image_bytes, "blocks": report.blocks,
              "block_size": report.block_size, "elapsed_s": round(report.elapsed, 3),
              "started_in": report.started_in,
              "running_slot": SLOT_NAMES.get(report.running_slot) if report.running_slot is not None else None,
              "running_version": report.running_version, "confirmed": confirmed}
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"SUCCESS: {report.image_bytes} bytes in {report.blocks} blocks of up to {report.block_size}, "
              f"{report.elapsed:.2f} s")
        if report.running_version is not None:
            print(f"  now running software {_version_text(report.running_version)} from slot "
                  f"{SLOT_NAMES.get(report.running_slot, '?')}")
        if confirmed is not None:
            print("  the application confirmed itself" if confirmed else
                  "  the application has not confirmed itself (yet)")
    return 0


def _cmd_power(args: argparse.Namespace, flasher: Flasher, bus: can.BusABC) -> int:
    gateway = getattr(bus, "gateway", None)
    if gateway is None:
        raise usage_error("the power command only works on the simulator interface")
    {"on": gateway.power_on, "off": gateway.power_off, "cycle": gateway.power_cycle,
     "status": lambda: None}[args.action]()
    st = gateway.status()
    print(f"ECU is {st.mode_name}; boots {st.boots}, running slot "
          f"{SLOT_NAMES.get(st.running_slot, '-') if st.running_slot is not None else '-'}, fuses svn {st.otp_svn}, "
          f"violations {st.violations}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="fg_flash", description="FlashGuard reprogramming client (UDS over ISO-TP).")
    p.add_argument("--interface", default="fgsim", help="python-can interface; 'fgsim' = virtual ECU (default)")
    p.add_argument("--socket", help="fg_ecu_sim gateway socket (interface fgsim)")
    p.add_argument("--channel", help="python-can channel (any other interface), e.g. can0")
    p.add_argument("--bitrate", type=int, default=500000)
    key = p.add_mutually_exclusive_group()
    key.add_argument("--sa-key", metavar="HEX", help="16-byte SecurityAccess key as 32 hex digits")
    key.add_argument("--test-keys", action="store_true", help="use the public TEST-ONLY key (simulator)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("-v", "--verbose", action="count", default=0,
                   help="-v shows every step of the procedure, -vv also the libraries' own logging")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info", help="identify the ECU and show its slot states").set_defaults(func=_cmd_info)
    f = sub.add_parser("flash", help="reprogram the ECU with a signed image")
    f.add_argument("image")
    f.add_argument("--block-size", type=int, default=MAX_BLOCK, help="data bytes per TransferData (multiple of 8, <= 1024)")
    f.add_argument("--fingerprint", metavar="HEX", help="16-byte tester fingerprint as 32 hex digits")
    f.add_argument("--no-wait", action="store_true", help="do not wait for the new software after the reset")
    f.add_argument("--wait-confirm", type=float, metavar="SECONDS", default=0.0,
                   help="after the reset, wait up to this long for the application to confirm itself")
    f.add_argument("--inject-cut", metavar="OP[:VARIANT]",
                   help="simulator only: cut the ECU's supply inside flash or fuse operation number OP of the "
                        "update (counted from 0), torn as VARIANT (default 0)")
    f.set_defaults(func=_cmd_flash)
    w = sub.add_parser("power", help="simulator only: switch the ECU's supply")
    w.add_argument("action", choices=["on", "off", "cycle", "status"])
    w.set_defaults(func=_cmd_power)
    args = p.parse_args(argv)

    if args.verbose < 2:  # udsoncan logs every negative response; the CLI reports them itself
        logging.getLogger("UdsClient").setLevel(logging.CRITICAL)
        logging.getLogger("isotp").setLevel(logging.CRITICAL)
    sa_key = _sa_key(args)  # argument errors end the program with status 2 before any bus is touched
    if args.cmd == "flash":
        _check_flash_args(args)
    try:
        bus = open_bus(args)
    except (OSError, can.CanError, fgcan.GatewayError) as exc:
        print(f"fg_flash: cannot open the CAN interface: {exc}", file=sys.stderr)
        return 2
    log = (lambda m: print(m, flush=True)) if args.verbose and not args.json else None
    try:
        with Flasher(bus, sa_key=sa_key, log=log) as flasher:
            return args.func(args, flasher, bus)
    except FlashError as exc:
        print(f"FAILED at '{exc.step}': {exc.detail}", file=sys.stderr)
        return 1
    except (OSError, can.CanError, fgcan.GatewayError) as exc:
        print(f"fg_flash: the connection to the ECU failed: {exc}", file=sys.stderr)
        return 2
    finally:
        bus.shutdown()


if __name__ == "__main__":
    sys.exit(main())

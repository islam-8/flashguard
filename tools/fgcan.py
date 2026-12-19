#!/usr/bin/env python3
"""fgcan - Python access to the FlashGuard virtual ECU (fg_ecu_sim).

``fg_ecu_sim`` runs the production bootloader and an application model against the wall clock and
exposes its CAN bus on a Unix-domain socket.  This module is the client side:

* :class:`Gateway` speaks the 24-byte wire protocol (CAN frames and control commands);
* :class:`FgBus` is a python-can ``BusABC``, so that python-can, can-isotp and udsoncan work on the
  virtual bus unchanged - the very same code would run against SocketCAN, PCAN or Vector hardware;
* the ``Gateway`` control commands switch the ECU's power and inject faults: a supply failure in the
  middle of a flash erase, program or fuse operation, corrupted frames, lost frames.

Wire format (little endian, 24 bytes)::

    u8 type (1 CAN frame, 2 control request, 3 control reply / event)   u8 code (DLC or command)
    u16 reserved   u32 id (CAN id or argument/result)   u64 timestamp in microseconds   u8 data[8]
"""
from __future__ import annotations

import dataclasses
import queue
import socket
import struct
import threading
import time
from typing import Iterator, Optional, Tuple

import can

WIRE = struct.Struct("<BBHIQ8s")
assert WIRE.size == 24

T_FRAME, T_CTL, T_REPLY = 1, 2, 3

(C_POWER_OFF, C_POWER_ON, C_POWER_CYCLE, C_STATUS, C_ARM_CUT, C_COUNT_START, C_COUNT_GET,
 C_OP_INFO, C_SHUTDOWN, C_BUS_FAULT, C_DROP_RX) = range(1, 12)
EV_POWER_CUT = 0x80

MODE_OFF, MODE_BOOTLOADER, MODE_APPLICATION, MODE_DEAD = range(4)
MODE_NAMES = {MODE_OFF: "off", MODE_BOOTLOADER: "bootloader", MODE_APPLICATION: "application",
              MODE_DEAD: "dead"}

OP_ERASE, OP_PROGRAM, OP_FUSE = 1, 2, 3
OP_NAMES = {OP_ERASE: "erase", OP_PROGRAM: "program", OP_FUSE: "fuse"}

REQUEST_ID = 0x7E0
FUNCTIONAL_ID = 0x7DF
RESPONSE_ID = 0x7E8


class GatewayError(RuntimeError):
    """The gateway is gone, refused a command, or did not answer in time."""


@dataclasses.dataclass(frozen=True)
class Status:
    """Snapshot of the virtual ECU."""

    ops: int            # persistent operations (erase/program/fuse) counted since count_start()
    mode: int           # MODE_*
    boots: int          # times the bootloader was entered
    violations: int     # safety-oracle + flash-rule + fuse-rule violations (must stay 0)
    running_slot: Optional[int]
    otp_svn: int        # anti-rollback counter read from the fuses

    @property
    def mode_name(self) -> str:
        return MODE_NAMES.get(self.mode, "?")


@dataclasses.dataclass(frozen=True)
class OpInfo:
    """One logged persistent operation."""

    index: int
    address: int
    kind: int
    length: int
    variants: int       # distinct ways a power cut can tear this operation

    @property
    def kind_name(self) -> str:
        return OP_NAMES.get(self.kind, "?")


class Gateway:
    """Connection to ``fg_ecu_sim``: a CAN frame pipe plus the control channel."""

    def __init__(self, path: str, connect_timeout: float = 10.0) -> None:
        deadline = time.monotonic() + connect_timeout
        while True:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.connect(path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                sock.close()
                if time.monotonic() >= deadline:
                    raise GatewayError(f"cannot connect to {path}") from None
                time.sleep(0.02)
        self._sock = sock
        self._frames: "queue.Queue[Optional[Tuple[int, bytes, float]]]" = queue.Queue()
        self._replies: "queue.Queue[Optional[Tuple[int, int, bytes]]]" = queue.Queue()
        self._events: "queue.Queue[float]" = queue.Queue()
        self._control_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._closed = threading.Event()
        self._reader = threading.Thread(target=self._read_loop, name="fgcan-reader", daemon=True)
        self._reader.start()

    # -- plumbing ---------------------------------------------------------------------------
    def _read_loop(self) -> None:
        buf = bytearray()
        try:
            while True:
                chunk = self._sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while len(buf) >= WIRE.size:
                    rtype, code, _, rid, ts, data = WIRE.unpack_from(buf)
                    del buf[:WIRE.size]
                    if rtype == T_FRAME:
                        self._frames.put((rid, bytes(data[:min(code, 8)]), ts / 1e6))
                    elif rtype == T_REPLY and code == EV_POWER_CUT:
                        self._events.put(ts / 1e6)
                    elif rtype == T_REPLY:
                        self._replies.put((code, rid, bytes(data)))
        except OSError:
            pass
        finally:
            self._closed.set()
            self._frames.put(None)
            self._replies.put(None)

    def close(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._sock.close()
        self._closed.set()

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    # -- CAN frames -------------------------------------------------------------------------
    def send_frame(self, can_id: int, data: bytes) -> None:
        if not 0 <= can_id <= 0x7FF or len(data) > 8:
            raise ValueError("only classic CAN frames with 11-bit identifiers are supported")
        record = WIRE.pack(T_FRAME, len(data), 0, can_id, 0, bytes(data).ljust(8, b"\0"))
        with self._send_lock:
            try:
                self._sock.sendall(record)
            except OSError as exc:
                raise GatewayError("gateway connection lost") from exc

    def recv_frame(self, timeout: Optional[float] = None) -> Optional[Tuple[int, bytes, float]]:
        """Next frame as (id, data, bus timestamp in s), or None on timeout."""
        try:
            item = self._frames.get(timeout=timeout)
        except queue.Empty:
            return None
        if item is None:
            self._frames.put(None)  # keep waking other readers
            raise GatewayError("gateway connection closed")
        return item

    def drain_frames(self) -> int:
        """Throw away everything received so far; returns how many frames were dropped."""
        n = 0
        while True:
            try:
                item = self._frames.get_nowait()
            except queue.Empty:
                return n
            if item is None:
                self._frames.put(None)
                return n
            n += 1

    # -- control ----------------------------------------------------------------------------
    def control(self, cmd: int, arg: int = 0, data: bytes = b"", timeout: float = 5.0) -> Tuple[int, bytes]:
        """Send one control command and wait for its reply; returns (id field, data field)."""
        record = WIRE.pack(T_CTL, cmd, 0, arg & 0xFFFFFFFF, 0, bytes(data).ljust(8, b"\0"))
        with self._control_lock:
            while True:  # discard stale replies (a client that gave up on an earlier command)
                try:
                    self._replies.get_nowait()
                except queue.Empty:
                    break
            with self._send_lock:
                try:
                    self._sock.sendall(record)
                except OSError as exc:
                    raise GatewayError("gateway connection lost") from exc
            deadline = time.monotonic() + timeout
            while True:
                try:
                    item = self._replies.get(timeout=max(0.0, deadline - time.monotonic()))
                except queue.Empty:
                    raise GatewayError(f"no reply to control command {cmd}") from None
                if item is None:
                    self._replies.put(None)
                    raise GatewayError("gateway connection closed")
                code, rid, rdata = item
                if code == cmd:
                    return rid, rdata

    def power_off(self) -> None:
        self.control(C_POWER_OFF)

    def power_on(self) -> None:
        self.control(C_POWER_ON)

    def power_cycle(self) -> None:
        self.control(C_POWER_CYCLE)

    def status(self) -> Status:
        ops, d = self.control(C_STATUS)
        return Status(ops=ops, mode=d[0], boots=d[1] | (d[2] << 8), violations=d[3],
                      running_slot=None if d[4] == 0xFF else d[4], otp_svn=d[5])

    def count_start(self) -> None:
        """Begin counting (and logging) persistent operations from now on."""
        self.control(C_COUNT_START)

    def count_get(self) -> int:
        return self.control(C_COUNT_GET)[0]

    def op_info(self, index: int) -> OpInfo:
        addr, d = self.control(C_OP_INFO, index)
        if addr == 0xFFFFFFFF:
            raise IndexError(index)
        return OpInfo(index=index, address=addr, kind=d[0], length=struct.unpack_from("<I", d, 1)[0],
                      variants=d[5])

    def operations(self) -> Iterator[OpInfo]:
        for i in range(self.count_get()):
            yield self.op_info(i)

    def arm_cut(self, op_index: int, variant: int = 0) -> None:
        """Fail the supply during the op_index-th persistent operation counted from now.

        ``variant`` selects how that operation is torn (see ``OpInfo.variants``): for a flash
        program it is how many words made it into the cells, for an erase how far it got.
        """
        self.control(C_ARM_CUT, op_index, bytes([variant]))

    def wait_power_cut(self, timeout: float = 10.0) -> bool:
        """Block until the ECU reports that an armed cut fired; False on timeout."""
        try:
            self._events.get(timeout=timeout)
            return True
        except queue.Empty:
            return False

    def clear_events(self) -> None:
        while True:
            try:
                self._events.get_nowait()
            except queue.Empty:
                return

    def bus_fault(self, frames: int = 1) -> None:
        """Corrupt the next ``frames`` frames on the wire (every receiver sees an error frame)."""
        self.control(C_BUS_FAULT, frames)

    def drop_rx(self, frames: int = 1) -> None:
        """The ECU's CAN controller silently loses the next ``frames`` frames it should receive."""
        self.control(C_DROP_RX, frames)

    def shutdown(self) -> None:
        try:
            self.control(C_SHUTDOWN, timeout=1.0)
        except GatewayError:
            pass


class FgBus(can.BusABC):
    """python-can bus backed by the virtual ECU gateway.

    >>> bus = FgBus("/tmp/fg.sock")            # doctest: +SKIP
    >>> bus.gateway.status().mode_name          # doctest: +SKIP
    'application'
    """

    def __init__(self, channel: str, can_filters=None, connect_timeout: float = 10.0, **kwargs) -> None:
        self.gateway = Gateway(channel, connect_timeout=connect_timeout)
        self.channel_info = f"fg_ecu_sim gateway {channel}"
        super().__init__(channel, can_filters=can_filters, **kwargs)

    def send(self, msg: can.Message, timeout: Optional[float] = None) -> None:
        if msg.is_extended_id or msg.is_fd or msg.is_remote_frame or msg.is_error_frame:
            raise can.CanOperationError("the virtual bus carries classic data frames with 11-bit ids only")
        try:
            self.gateway.send_frame(msg.arbitration_id, bytes(msg.data))
        except GatewayError as exc:
            raise can.CanOperationError(str(exc)) from exc

    def _recv_internal(self, timeout: Optional[float]):
        try:
            frame = self.gateway.recv_frame(timeout)
        except GatewayError as exc:
            raise can.CanOperationError(str(exc)) from exc
        if frame is None:
            return None, False
        can_id, data, ts = frame
        return can.Message(arbitration_id=can_id, data=data, is_extended_id=False, timestamp=ts,
                           channel=self.channel_info, is_rx=True), False

    def shutdown(self) -> None:
        super().shutdown()
        self.gateway.close()

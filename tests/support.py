"""Helpers shared by the Python test-suites: build-tree lookup and the virtual-ECU process.

The C build tree is located through the FG_BUILD_DIR environment variable and defaults to
<repo>/build, so `cmake -S . -B build && cmake --build build && pytest` works from a clean clone.
A missing binary is a hard failure, not a skip: a forgotten build must never look like a pass.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
from typing import List, Optional

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import fg_flash  # noqa: E402
import fgcan  # noqa: E402
import fgimage  # noqa: E402


def build_dir() -> pathlib.Path:
    return pathlib.Path(os.environ.get("FG_BUILD_DIR", REPO / "build")).resolve()


def binary(name: str) -> pathlib.Path:
    path = build_dir() / name
    if not path.exists():
        pytest.fail(f"{path} does not exist - build the project first (cmake --build build)", pytrace=False)
    return path


class EcuSim:
    """One ``fg_ecu_sim`` process: gateway socket, candump log and a python-can bus on top."""

    def __init__(self, blank: bool = False, software: str = "good", seed: int = 1,
                 bitrate: int = 500000) -> None:
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="fg"))  # short path: AF_UNIX limits it to 107 bytes
        self.sock = str(self.dir / "s")
        self.log_path = self.dir / "bus.log"
        self._stderr = open(self.dir / "stderr.txt", "w")
        argv = [str(binary("fg_ecu_sim")), "--socket", self.sock, "--log", str(self.log_path), "--seed",
                str(seed), "--bitrate", str(bitrate), "--software", software]
        if blank:
            argv.append("--blank")
        self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=self._stderr, text=True)
        assert self.proc.stdout is not None
        if self.proc.stdout.readline().strip() != "ready":
            self.stop()
            raise RuntimeError("fg_ecu_sim did not start")
        self.bus = fgcan.FgBus(self.sock)
        self.gw = self.bus.gateway

    def flasher(self, sa_key: Optional[bytes] = None, log=None, on_step=None) -> fg_flash.Flasher:
        """A tester (udsoncan over can-isotp over python-can) on this ECU's bus."""
        self.gw.drain_frames()
        return fg_flash.Flasher(self.bus, sa_key=fgimage.test_sa_key() if sa_key is None else sa_key, log=log,
                                on_step=on_step)

    def log_lines(self) -> List[str]:
        return self.log_path.read_text().splitlines()

    def wait_for(self, predicate, timeout: float = 10.0, interval: float = 0.05) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(interval)
        return bool(predicate())

    def stop(self) -> None:
        try:
            if getattr(self, "gw", None) is not None and not self.gw.closed:
                self.gw.shutdown()
            if getattr(self, "bus", None) is not None:
                self.bus.shutdown()
        except Exception:  # best effort: the process is terminated below anyway
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        if self.proc.stdout is not None:
            self.proc.stdout.close()
        self._stderr.close()
        shutil.rmtree(self.dir, ignore_errors=True)


# ---- images used throughout the system tests ----------------------------------------------------
V1, V2, V3, V4 = 0x01000000, 0x01010000, 0x01020000, 0x01030000


def make_image(version: int, svn: int, payload_size: int = 2000, key_id: int = 1, behaviour: str = "good",
               hw_id: int = fgimage.TEST_HW_ID, confirm_ms: int = 100) -> bytes:
    """A signed image built with the independent Python implementation of the format."""
    payload = fgimage.app_payload(payload_size, fgimage.BEHAVIOURS[behaviour], confirm_ms,
                                  fgimage.default_salt(version, svn))
    return fgimage.build_image(payload, key_id, version, svn, hw_id)


# ---- raw UDS through the independent ISO-TP stack -------------------------------------------------
def uds(flasher: fg_flash.Flasher, *payload: int, timeout: float = 2.0) -> bytes:
    """Send a raw request and return the raw response (0x78 'response pending' frames are skipped)."""
    flasher.conn.empty_rxqueue()
    flasher.conn.send(bytes(payload))
    deadline = time.monotonic() + timeout
    while True:
        response = flasher.conn.wait_frame(timeout=max(0.0, deadline - time.monotonic()), exception=False)
        assert response is not None, f"no response to {bytes(payload).hex()}"
        if not (len(response) == 3 and response[0] == 0x7F and response[2] == 0x78):
            return bytes(response)


def nrc_of(payload: bytes) -> int:
    """The negative response code of a raw response, decoded by udsoncan."""
    from udsoncan import Response
    response = Response.from_payload(payload)
    assert not response.positive, f"expected a negative response, got {payload.hex()}"
    return response.code


def wait_for_rollback(f: fg_flash.Flasher, timeout: float = 15.0) -> bool:
    """True once the factory software (v1) runs again and slot B was given up (INVALID)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = f.read_dids([0xF189, 0xF1A1])
        if state.get(0xF189) == V1.to_bytes(4, "big") and state.get(0xF1A1) == bytes([3, 4]):
            return True
        time.sleep(0.1)
    return False

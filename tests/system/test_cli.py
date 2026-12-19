"""The command-line tester (tools/fg_flash.py): exit status, one-line errors, machine-readable output.

These tests run the tool as a user would, as a separate process, against the real-time ECU.
"""
import json
import pathlib
import subprocess
import sys
import time

import pytest

from support import V2, make_image

TOOL = str(pathlib.Path(__file__).resolve().parents[2] / "tools" / "fg_flash.py")


def cli(*args: str, timeout: float = 90.0) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True, timeout=timeout)


def write_image(tmp_path: pathlib.Path, name: str = "image.fgimg", **kwargs) -> str:
    path = tmp_path / name
    path.write_bytes(make_image(V2, 2, **kwargs))
    return str(path)


@pytest.mark.req("REQ-SYS-005")
@pytest.mark.parametrize("args, message", [
    (["--socket", "/nonexistent/s", "info"], "cannot open the CAN interface"),
    (["--socket", "/nonexistent/s", "flash", "/nonexistent/image.fgimg"], "cannot read /nonexistent/image.fgimg"),
    (["--socket", "x", "--sa-key", "zz", "info"], "--sa-key must consist of hexadecimal digits"),
    (["--socket", "x", "--sa-key", "0011", "info"], "--sa-key must be 16 bytes (32 hex digits)"),
    (["info"], "--socket PATH is required for the simulator interface"),
    (["--interface", "nosuch", "info"], "cannot open the CAN interface"),
])
def test_usage_errors_are_one_line_with_status_2(args, message):
    r = cli(*args)
    assert r.returncode == 2, r.stdout + r.stderr
    assert message in r.stderr
    assert "Traceback" not in r.stderr
    assert len(r.stderr.strip().splitlines()) == 1


@pytest.mark.req("REQ-SYS-005")
@pytest.mark.parametrize("extra, message", [
    (["--fingerprint", "12"], "--fingerprint must be 16 bytes (32 hex digits)"),
    (["--fingerprint", "not-hex"], "--fingerprint must consist of hexadecimal digits"),
    (["--inject-cut", "seven"], "--inject-cut takes OP or OP:VARIANT, both decimal numbers"),
])
def test_bad_flash_options_are_rejected_before_the_bus_is_opened(tmp_path, extra, message):
    r = cli("--socket", "/nonexistent/s", "flash", write_image(tmp_path), *extra)
    assert r.returncode == 2, r.stdout + r.stderr
    assert message in r.stderr
    assert "Traceback" not in r.stderr


@pytest.mark.req("REQ-SYS-005")
def test_info_json_describes_the_ecu(ecu):
    r = cli("--socket", ecu.sock, "--json", "info")
    assert r.returncode == 0, r.stdout + r.stderr
    info = json.loads(r.stdout)
    assert info["mode"] == "application"
    assert info["active_slot"] == "A"
    assert info["slot_states"] == {"A": "CONFIRMED", "B": "EMPTY"}


@pytest.mark.req("REQ-SYS-005")
def test_successful_update_exits_zero_and_reports_json(ecu, tmp_path):
    r = cli("--socket", ecu.sock, "--test-keys", "--json", "flash", write_image(tmp_path), "--wait-confirm", "5")
    assert r.returncode == 0, r.stdout + r.stderr
    result = json.loads(r.stdout)
    assert result["ok"] is True
    assert result["running_slot"] == "B"
    assert result["running_version"] == V2
    assert result["confirmed"] is True
    assert result["image_bytes"] == 2128


@pytest.mark.req("REQ-SYS-005")
def test_refusal_exits_one_and_names_the_reason(ecu, tmp_path):
    forged = bytearray(make_image(V2, 2))
    forged[70] ^= 0x55  # a byte inside the signature
    path = tmp_path / "forged.fgimg"
    path.write_bytes(forged)
    r = cli("--socket", ecu.sock, "--test-keys", "flash", str(path))
    assert r.returncode == 1, r.stdout + r.stderr
    assert "FAILED at 'verify and commit'" in r.stdout
    assert "BAD_SIGNATURE" in r.stdout
    r = cli("--socket", ecu.sock, "--test-keys", "--json", "flash", str(path))
    assert r.returncode == 1, r.stdout + r.stderr
    result = json.loads(r.stdout)
    assert result["ok"] is False
    assert result["step"] == "verify and commit"
    assert result["nrc"] == 0x72
    assert result["verify_result"] == "BAD_SIGNATURE"


@pytest.mark.req("REQ-SYS-005")
def test_injected_power_cut_exits_three_and_the_ecu_recovers(ecu, tmp_path):
    r = cli("--socket", ecu.sock, "--test-keys", "flash", write_image(tmp_path), "--inject-cut", "9:3")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "POWER CUT during the update" in r.stdout
    r = cli("--socket", ecu.sock, "power", "on")
    assert r.returncode == 0, r.stdout + r.stderr
    deadline = time.monotonic() + 15.0
    info = {}
    while time.monotonic() < deadline:
        r = cli("--socket", ecu.sock, "--json", "info")
        if r.returncode == 0:
            info = json.loads(r.stdout)
            if info["mode"] == "application":
                break
        time.sleep(0.2)
    assert info.get("mode") == "application"
    assert info["active_slot"] == "A"  # the cut left the old software in charge

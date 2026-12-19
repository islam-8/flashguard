"""Over-the-air update, end to end, with an independent tester and an independent image builder.

The image is built and signed by ``fgimage`` (Python on OpenSSL), transported by udsoncan over
can-isotp over python-can, verified and installed by the production bootloader and finally started
by it - the complete path of a signed update, in real time, with every frame logged.
"""
import json
import subprocess
import sys

import can
import pytest

import fgcan
from support import REPO, V1, V2, V3, V4, make_image

FLASH_CLI = str(REPO / "tools" / "fg_flash.py")


@pytest.mark.req("REQ-SYS-004", "REQ-UPD-006", "REQ-UPD-007", "REQ-SEC-001")
def test_signed_update_runs_confirms_and_advances_the_fuses(ecu):
    image = make_image(V2, 2, payload_size=2000)
    with ecu.flasher() as f:
        report = f.flash(image)
        assert report.started_in == "application"
        assert (report.running_slot, report.running_version) == (1, V2)
        assert f.wait_for_confirmation(5.0)
        info = f.info()
    assert info["software_version"] == V2 and info["active_slot"] == "B"
    assert info["slot_states"] == {"A": "CONFIRMED", "B": "CONFIRMED"}
    assert info["trial_boots_left"] == 0 and info["application_confirmed"]
    status = ecu.gw.status()
    assert (status.running_slot, status.otp_svn, status.violations) == (1, 2, 0)

    # what crossed the wire: 6 multi-frame requests (the 18-byte SecurityAccess key, the 19-byte
    # fingerprint, RequestDownload and 3 x TransferData), each answered by one flow-control frame
    # of the ECU; the ECU's own multi-frame responses (bootloader identification, 18-byte seed) are
    # answered by flow control from the tester
    frames = list(can.io.CanutilsLogReader(str(ecu.log_path)))
    first_frames = [m for m in frames if m.arbitration_id == fgcan.REQUEST_ID and m.data[0] >> 4 == 1]
    flow_control = [m for m in frames if m.arbitration_id == fgcan.RESPONSE_ID and m.data[0] >> 4 == 3]
    assert len(first_frames) == 6 and len(flow_control) == 6
    ecu_first_frames = [m for m in frames if m.arbitration_id == fgcan.RESPONSE_ID and m.data[0] >> 4 == 1]
    tester_flow_control = [m for m in frames if m.arbitration_id == fgcan.REQUEST_ID and m.data[0] >> 4 == 3]
    assert [bytes(m.data[2:4]) for m in ecu_first_frames] == [bytes([0x62, 0xF1]), bytes([0x67, 0x11])]
    assert len(tester_flow_control) == len(ecu_first_frames) == 2
    transfer = [m for m in first_frames if m.data[2] == 0x36]
    assert [((m.data[0] & 0x0F) << 8) | m.data[1] for m in transfer] == [1026, 1026, 82]


@pytest.mark.req("REQ-SYS-004", "REQ-UPD-008")
def test_updates_alternate_between_the_slots_and_keep_the_previous_image(ecu):
    running = []
    with ecu.flasher() as f:
        for version, svn in ((V2, 2), (V3, 3), (V4, 4)):
            report = f.flash(make_image(version, svn, payload_size=1500 + svn))
            assert f.wait_for_confirmation(5.0)
            running.append((report.running_slot, report.running_version))
        info = f.info()
    assert running == [(1, V2), (0, V3), (1, V4)]
    assert info["slot_states"] == {"A": "CONFIRMED", "B": "CONFIRMED"}
    status = ecu.gw.status()
    assert (status.otp_svn, status.violations) == (4, 0)


@pytest.mark.req("REQ-SYS-004", "REQ-UPD-010")
@pytest.mark.parametrize("requested,used", [(8, 8), (100, 96), (1000, 1000), (1024, 1024)])
def test_any_block_size_works_including_a_wrapping_block_sequence_counter(ecu, requested, used):
    # 8-byte blocks need 266 TransferData requests: the block sequence counter wraps from 0xFF to 0x00;
    # the tester rounds a request such as 100 down to the multiple of 8 the bootloader insists on
    with ecu.flasher() as f:
        report = f.flash(make_image(V2, 2, payload_size=2000), block_size=requested)
        assert f.wait_for_confirmation(5.0)
    assert report.block_size == used
    assert report.blocks == -(-2128 // used)
    assert report.running_version == V2
    assert ecu.gw.status().violations == 0


@pytest.mark.req("REQ-SYS-004", "REQ-UPD-006")
def test_the_command_line_tool_updates_an_ecu(ecu, tmp_path):
    image_path = tmp_path / "app_v2.fgimg"
    image_path.write_bytes(make_image(V2, 2, payload_size=3000))

    def run(*args):
        return subprocess.run([sys.executable, FLASH_CLI, "--socket", ecu.sock, *args], capture_output=True,
                              text=True, timeout=60)

    before = run("--json", "info")
    assert before.returncode == 0
    assert json.loads(before.stdout)["software_version"] == V1

    flashed = run("--test-keys", "--json", "flash", str(image_path), "--wait-confirm", "5")
    assert flashed.returncode == 0, flashed.stdout + flashed.stderr
    result = json.loads(flashed.stdout)
    assert result["ok"] and result["running_version"] == V2 and result["running_slot"] == "B"
    assert result["confirmed"] is True and result["image_bytes"] == 3128 and result["blocks"] == 4

    after = run("info")
    assert after.returncode == 0 and "1.1.0" in after.stdout and "CONFIRMED" in after.stdout

    # without a SecurityAccess key the tool cannot unlock the bootloader and says so
    refused = run("flash", str(image_path))
    assert refused.returncode == 1 and "no SecurityAccess key" in refused.stderr + refused.stdout


@pytest.mark.req("REQ-SYS-004")
def test_the_command_line_tool_reports_a_refused_image_and_why(ecu, tmp_path):
    forged = bytearray(make_image(V2, 2))
    forged[70] ^= 1
    path = tmp_path / "forged.fgimg"
    path.write_bytes(bytes(forged))
    run = subprocess.run([sys.executable, FLASH_CLI, "--socket", ecu.sock, "--test-keys", "--json", "flash",
                          str(path)], capture_output=True, text=True, timeout=60)
    assert run.returncode == 1
    result = json.loads(run.stdout)
    assert result["ok"] is False and result["step"] == "verify and commit" and result["nrc"] == 0x72
    assert result["verify_result"] == "BAD_SIGNATURE"

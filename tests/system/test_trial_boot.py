"""A new image is only a candidate until it proves itself.

The bootloader starts it for a limited number of trial boots; the application has to confirm
itself, otherwise the bootloader gives the slot up and restarts the previous, confirmed image.
All timing below - application crash, watchdog expiry, boot time - runs on the wall clock.
"""
import time

import pytest

from support import V1, V2, make_image, wait_for_rollback


@pytest.mark.req("REQ-SYS-004", "REQ-BOOT-004", "REQ-BOOT-005")
@pytest.mark.parametrize("behaviour", ["crash", "hang"])
def test_a_crashing_or_hanging_update_is_rolled_back_by_itself(ecu, behaviour):
    with ecu.flasher() as f:
        report = f.flash(make_image(V2, 2, behaviour=behaviour), wait_software=False)
        assert report.running_version is None
        assert wait_for_rollback(f, timeout=20.0)
        info = f.info()
    assert info["software_version"] == V1 and info["active_slot"] == "A"
    assert info["slot_states"] == {"A": "CONFIRMED", "B": "INVALID"}
    status = ecu.gw.status()
    # 1 power-up + 1 reboot into the bootloader + 3 trial boots + 1 rollback boot
    assert status.boots == 6
    assert (status.otp_svn, status.violations) == (1, 0)    # the fuses only move on confirmation


@pytest.mark.req("REQ-SYS-004", "REQ-BOOT-004", "REQ-BOOT-005")
def test_an_application_that_never_confirms_runs_out_of_trial_boots(ecu):
    with ecu.flasher() as f:
        assert f.flash(make_image(V2, 2, behaviour="never-confirms")).running_version == V2
        trials = []
        for _ in range(3):                      # three trial boots in total, the first one just happened
            state = f.read_dids([0xF189, 0xF1A4, 0xF1AB])
            assert state[0xF189] == V2.to_bytes(4, "big") and state[0xF1AB] == b"\x00"
            trials.append(state[0xF1A4][0])
            ecu.gw.power_cycle()
            assert f.wait_for_software(5.0)
        assert trials == [2, 1, 0]
        # the fourth start finds the trial budget spent: back to the confirmed image
        assert f.wait_for_confirmation(5.0)
        state = f.read_dids([0xF189, 0xF1A0, 0xF1A1])
    assert state[0xF189] == V1.to_bytes(4, "big") and state[0xF1A0] == b"\x00"
    assert state[0xF1A1] == bytes([3, 4])
    status = ecu.gw.status()
    assert (status.otp_svn, status.violations) == (1, 0)


@pytest.mark.req("REQ-SYS-004", "REQ-BOOT-004", "REQ-PWR-001")
def test_an_image_that_confirms_in_time_is_kept_across_power_cycles(ecu):
    with ecu.flasher() as f:
        assert f.flash(make_image(V2, 2, confirm_ms=300)).running_version == V2
        assert f.wait_for_confirmation(5.0)
        for _ in range(3):
            ecu.gw.power_cycle()
            assert f.wait_for_software(5.0)
            assert f.read_did(0xF189) == V2.to_bytes(4, "big")
            assert f.wait_for_confirmation(5.0)
        assert f.read_did(0xF1A1) == bytes([3, 3])
    assert ecu.gw.status().violations == 0


@pytest.mark.req("REQ-SYS-004", "REQ-BOOT-004")
def test_power_removed_before_the_application_confirms_costs_one_trial_boot(ecu):
    with ecu.flasher() as f:
        f.flash(make_image(V2, 2, confirm_ms=2000), wait_software=False)
        assert f.wait_for_software(5.0)
        assert f.read_did(0xF1A4) == b"\x02"                   # first trial boot is running
        time.sleep(0.2)
        ecu.gw.power_cycle()                                    # ... and is cut short
        assert f.wait_for_software(5.0)
        assert f.read_did(0xF1A4) == b"\x01"                   # the interrupted attempt was counted
        assert f.wait_for_confirmation(6.0)                     # the next one gets the time it needs
        assert f.read_did(0xF1A1) == bytes([3, 3])
    assert ecu.gw.status().violations == 0

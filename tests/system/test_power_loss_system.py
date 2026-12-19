"""Power failure in the middle of an update, injected through the simulator's control channel.

The lock-step campaign in tests/integration sweeps *every* flash and fuse operation of an update
with every tear variant.  This test repeats a representative sample of those cut points against
the real-time ECU and the independent tester: the supply fails inside the chosen erase, program
or fuse operation, the tester sees a dead ECU, power returns, and the ECU must

* come up running either the old or the new software, never nothing, never an unverified image,
* keep its safety oracle silent (every hand-over to an image was verified), and
* accept a complete new update afterwards.
"""
import pytest

from fg_flash import FlashError
from support import V1, V2, V3, make_image

# Persistent operations of the 2128-byte update, as logged by test_operation_log_describes_a_complete_update:
#   0-2   boot control block records: SecurityAccess counter, counter cleared, slot B -> WRITING
#   3-6   erase of the four sectors of slot B
#   7-15  pages of the image (eight full pages and a short one)
#   16    boot control block: slot B PENDING, active (the atomic commit)
#   17    trial boot counted     18  application confirmed -> CONFIRMED
#   19    anti-rollback fuse burnt to the new security version
# (operation, tear variant): the variants of a 64-byte record are 0..16, of an erase 0..6, of a page
# 0..7 and of a fuse 0..1; the chosen ones are the first, a middle and the last of each kind.
CUTS = [
    (0, 0), (0, 8), (1, 16), (2, 4),                  # attempt counter and WRITING commit
    (3, 0), (3, 3), (5, 6), (6, 2),                   # sector erase
    (7, 0), (7, 4), (11, 7), (15, 3),                 # image pages
    (16, 0), (16, 8), (16, 16),                       # the commit that activates the new image
    (17, 5), (17, 16),                                # trial counter
    (18, 9), (18, 16),                                # confirmation
    (19, 0), (19, 1),                                 # fuse
]


@pytest.mark.slow
@pytest.mark.req("REQ-SYS-003", "REQ-PWR-001", "REQ-PWR-002", "REQ-PWR-003", "REQ-UPD-005")
@pytest.mark.parametrize("op,variant", CUTS, ids=[f"op{op}-variant{v}" for op, v in CUTS])
def test_a_power_cut_anywhere_in_an_update_never_bricks_the_ecu(ecu, op, variant):
    with ecu.flasher() as f:
        assert f.wait_for_confirmation(5.0)
        ecu.gw.count_start()
        ecu.gw.arm_cut(op, variant)
        try:
            f.flash(make_image(V2, 2, payload_size=2000), software_timeout=3.0)
        except FlashError:
            pass                                    # the tester only sees an ECU that fell silent
        if op >= 18:                                # the application confirms itself 100 ms after it started
            f.wait_for_confirmation(3.0)
    assert ecu.gw.wait_power_cut(5.0), "the armed cut never fired"
    torn = list(ecu.gw.operations())[-1]
    assert torn.variants > variant                  # the chosen tear variant exists for this operation
    assert ecu.gw.status().mode_name == "off"

    ecu.gw.power_on()
    with ecu.flasher() as f:
        assert f.wait_for_software(10.0), "the ECU did not come back"
        assert f.wait_for_confirmation(5.0)
        version = int.from_bytes(f.read_did(0xF189), "big")
        states = f.read_did(0xF1A1)
        assert version in (V1, V2)                  # old or new software, nothing else
        assert states[int.from_bytes(f.read_did(0xF1A0), "big")] == 3       # the running image is confirmed
        if version == V2:
            assert ecu.wait_for(lambda: ecu.gw.status().otp_svn == 2, 3.0)   # the fuses caught up
        else:
            assert ecu.gw.status().otp_svn == 1
        assert ecu.gw.status().violations == 0

        # whatever state the cut left behind, a complete update still works
        report = f.flash(make_image(V3, 3, payload_size=2000))
        assert report.running_version == V3 and f.wait_for_confirmation(5.0)
    status = ecu.gw.status()
    assert (status.otp_svn, status.violations) == (3, 0)

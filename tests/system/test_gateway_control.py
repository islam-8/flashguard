"""The simulator's control channel: power, status, operation log and fault injection."""
import pytest

import fg_flash
from support import V2, make_image


def app_is_up(ecu) -> bool:
    return ecu.gw.status().mode_name == "application"


@pytest.mark.req("REQ-SYS-003")
def test_power_switching_and_status(ecu):
    st = ecu.gw.status()
    assert (st.mode_name, st.running_slot, st.otp_svn, st.boots, st.violations) == ("application", 0, 1, 1, 0)

    ecu.gw.power_off()
    assert ecu.gw.status().mode_name == "off"
    with ecu.flasher() as f:
        assert f.identify() == "silent"             # an ECU without supply says nothing

    ecu.gw.power_on()
    assert ecu.wait_for(lambda: app_is_up(ecu), 5.0)
    assert ecu.gw.status().boots == 2

    ecu.gw.power_cycle()
    assert ecu.wait_for(lambda: app_is_up(ecu) and ecu.gw.status().boots == 3, 5.0)
    with ecu.flasher() as f:
        assert f.wait_for_confirmation(5.0)
        assert f.read_did(0xF189) == bytes.fromhex("01000000")
    assert ecu.gw.status().violations == 0


@pytest.mark.req("REQ-SYS-003", "REQ-UPD-006", "REQ-UPD-009")
def test_operation_log_describes_a_complete_update(ecu):
    with ecu.flasher() as f:
        ecu.gw.count_start()
        f.flash(make_image(V2, 2, payload_size=2000))
        assert f.wait_for_confirmation(5.0)
    ops = list(ecu.gw.operations())
    assert [o.kind_name for o in ops] == ["program"] * 3 + ["erase"] * 4 + ["program"] * 12 + ["fuse"]
    assert ecu.gw.count_get() == 20
    # SecurityAccess attempt counter (2 records) and the WRITING commit, then the four sectors of slot B
    assert [o.address for o in ops[:3]] == [0x08008040, 0x08008080, 0x080080C0]
    assert [o.address for o in ops[3:7]] == [0x08014000, 0x08015000, 0x08016000, 0x08017000]
    # 2128 bytes of image: eight full 256-byte pages and a short last one, then PENDING / trial / CONFIRMED
    assert [o.length for o in ops[7:16]] == [256] * 8 + [80]
    assert [o.length for o in ops[16:19]] == [64, 64, 64]
    assert all(o.variants == 17 for o in ops[:3] + ops[16:19])      # 64-byte record: 2 * 8 words + 1
    assert all(o.variants == 7 for o in ops[3:7])
    assert all(o.variants == 8 for o in ops[7:16])
    assert ops[-1].kind_name == "fuse" and ops[-1].variants == 2
    # nothing outside slot B, the boot control block and the fuses was ever touched
    for o in ops[3:16]:
        assert 0x08014000 <= o.address < 0x08018000
    st = ecu.gw.status()
    assert (st.running_slot, st.otp_svn, st.violations) == (1, 2, 0)
    with pytest.raises(IndexError):
        ecu.gw.op_info(10_000)


@pytest.mark.req("REQ-SYS-003", "REQ-PWR-003")
def test_an_armed_power_cut_fires_in_the_chosen_operation(ecu):
    with ecu.flasher() as f:
        f.wait_for_confirmation(5.0)
        ecu.gw.count_start()
        ecu.gw.arm_cut(8, 3)             # the second page programmed into slot B, three words in
        with pytest.raises(fg_flash.FlashError) as err:
            f.flash(make_image(V2, 2, payload_size=2000))
        assert err.value.step == "transfer data" and err.value.timeout
    assert ecu.gw.wait_power_cut(2.0)
    st = ecu.gw.status()
    assert st.mode_name == "off" and st.violations == 0
    ops = list(ecu.gw.operations())
    assert len(ops) == 9 and ops[-1].address == 0x08014100     # the torn operation is the last one logged


@pytest.mark.req("REQ-SYS-003", "REQ-SIM-004")
def test_corrupted_frames_are_retransmitted_by_the_can_protocol(ecu):
    with ecu.flasher() as f:
        ecu.gw.bus_fault(8)
        report = f.flash(make_image(V2, 2, payload_size=3000))
        assert f.wait_for_confirmation(5.0)
    assert report.running_version == V2
    assert ecu.gw.status().violations == 0


@pytest.mark.req("REQ-SYS-003", "REQ-UPD-012")
def test_a_lost_frame_is_a_clean_timeout_and_the_next_attempt_succeeds(ecu):
    image = make_image(V2, 2, payload_size=3000)

    def lose_the_first_block(step: str) -> None:
        if step == "transfer data":
            ecu.gw.drop_rx(1)           # the ECU's CAN controller loses the first frame of block 1

    with ecu.flasher(on_step=lose_the_first_block) as f:
        assert f.wait_for_confirmation(5.0)
        with pytest.raises(fg_flash.FlashError) as err:
            f.flash(image)
        assert err.value.step == "transfer data" and err.value.timeout
        f.on_step = None
        # the ECU is still in its bootloader; a new programming-session request restarts the procedure
        report = f.flash(image)
        assert report.started_in == "bootloader"
        assert f.wait_for_confirmation(5.0)
    assert report.running_version == V2
    assert ecu.gw.status().violations == 0

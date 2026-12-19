"""The ECU's CAN, ISO-TP and UDS behaviour as seen by independent implementations.

The C code under test and the tools below share no code and no author: python-can moves the frames,
can-isotp segments and reassembles messages, udsoncan encodes requests and parses responses.
"""
import time

import can
import isotp
import pytest

import fgcan
from support import nrc_of, uds


@pytest.mark.req("REQ-SYS-001", "REQ-UDS-008")
def test_application_identification_is_readable_with_udsoncan(ecu):
    with ecu.flasher() as f:
        values = f.read_dids([0xF186, 0xF189, 0xF1A0, 0xF1A1, 0xF1A4, 0xF1AB])
    assert values == {
        0xF186: b"\x01",                    # default session
        0xF189: bytes.fromhex("01000000"),  # software 1.0.0
        0xF1A0: b"\x00",                    # running from slot A
        0xF1A1: bytes([3, 0]),              # slot A confirmed, slot B empty
        0xF1A4: b"\x00",                    # no trial boots pending
        0xF1AB: b"\x01",                    # confirmed
    }


@pytest.mark.req("REQ-SYS-001", "REQ-TP-001")
def test_multi_frame_responses_are_reassembled_by_can_isotp(blank_ecu):
    with blank_ecu.flasher() as f:
        assert f.identify() == "bootloader"
        # 19 and 11 byte responses: a first frame, the tester's flow control, consecutive frames
        assert f.read_did(0xF15A) == bytes(16)
        assert f.read_did(0xF1A6) == bytes(8)
        assert f.read_did(0xF1A7) == bytes(8)
        assert f.read_did(0xF180) == b"FGBL-1.0"


@pytest.mark.req("REQ-SYS-001", "REQ-UDS-001", "REQ-UDS-002")
def test_negative_responses_decode_with_udsoncan(blank_ecu):
    with blank_ecu.flasher() as f:
        assert nrc_of(uds(f, 0x19, 0x02, 0x09)) == 0x11          # service not supported
        assert nrc_of(uds(f, 0x22, 0xF1)) == 0x13                # incorrect message length
        assert nrc_of(uds(f, 0x22, 0xF1, 0xFF)) == 0x31          # request out of range
        assert nrc_of(uds(f, 0x10, 0x7F)) == 0x12                # sub-function not supported
        assert nrc_of(uds(f, 0x27, 0x11)) == 0x7F                # programming service in default session
        assert nrc_of(uds(f, 0x31, 0x01, 0xFF, 0x00)) == 0x7F
        assert nrc_of(uds(f, 0x34, 0x00, 0x44, 0x10, 0, 0, 0, 0, 0, 0x10, 0)) == 0x7F
        # in the programming session the gated services insist on SecurityAccess
        assert uds(f, 0x10, 0x02)[:2] == bytes([0x50, 0x02])
        assert nrc_of(uds(f, 0x31, 0x01, 0xFF, 0x00)) == 0x33    # security access denied
        assert nrc_of(uds(f, 0x2E, 0xF1, 0x5A)) == 0x13          # wrong length is reported before the lock
        assert nrc_of(uds(f, 0x2E, 0xF1, 0x5A, *range(16))) == 0x33
        assert nrc_of(uds(f, 0x36, 0x01, 0xAA)) == 0x33


@pytest.mark.req("REQ-SYS-001", "REQ-UDS-010")
def test_functional_addressing_answers_only_what_it_supports(blank_ecu):
    stack_addr = isotp.Address(isotp.AddressingMode.Normal_11bits, txid=fgcan.FUNCTIONAL_ID,
                               rxid=fgcan.RESPONSE_ID)
    stack = isotp.CanStack(blank_ecu.bus, address=stack_addr, params={"tx_padding": 0xAA})
    stack.start()
    try:
        def ask(payload: bytes):
            blank_ecu.gw.drain_frames()
            stack.send(payload)
            return stack.recv(block=True, timeout=0.5)

        assert ask(bytes([0x3E, 0x00])) == bytes([0x7E, 0x00])          # TesterPresent: answered
        assert ask(bytes([0x22, 0xF1, 0x86])) == bytes([0x62, 0xF1, 0x86, 0x01])
        assert ask(bytes([0x3E, 0x80])) is None                          # suppressPosRspMsgIndicationBit
        assert ask(bytes([0x19, 0x01, 0xFF])) is None                    # unsupported: functional => silence
        assert ask(bytes([0x22, 0xF1, 0xFF])) is None                    # out of range: silence as well
    finally:
        stack.stop()


@pytest.mark.slow
@pytest.mark.req("REQ-SYS-001", "REQ-UDS-003", "REQ-UDS-004")
def test_s3_timer_and_tester_present_run_in_real_time(blank_ecu):
    with blank_ecu.flasher() as f:
        assert uds(f, 0x10, 0x02)[:2] == bytes([0x50, 0x02])
        started = time.monotonic()
        while time.monotonic() - started < 6.5:           # longer than S3 = 5 s, kept alive
            time.sleep(1.5)
            assert uds(f, 0x3E, 0x00) == bytes([0x7E, 0x00])
        assert uds(f, 0x22, 0xF1, 0x86) == bytes([0x62, 0xF1, 0x86, 0x02])   # still programming
        time.sleep(5.6)                                    # silence for longer than S3
        assert uds(f, 0x22, 0xF1, 0x86) == bytes([0x62, 0xF1, 0x86, 0x01])   # back in the default session


@pytest.mark.req("REQ-SYS-003", "REQ-SIM-008")
def test_candump_log_matches_what_a_second_node_sees_on_the_wire(ecu):
    sniffer = fgcan.Gateway(ecu.sock)       # a passive third node: sees both directions
    try:
        with ecu.flasher() as f:
            assert set(f.read_dids([0xF186, 0xF189, 0xF1A0, 0xF1A1, 0xF1A4, 0xF1AB])) == {
                0xF186, 0xF189, 0xF1A0, 0xF1A1, 0xF1A4, 0xF1AB}
            assert uds(f, 0x10, 0x03)[:2] == bytes([0x50, 0x03])
            assert uds(f, 0x3E, 0x00) == bytes([0x7E, 0x00])
        time.sleep(0.3)
        seen = []
        while True:
            frame = sniffer.recv_frame(0.2)
            if frame is None:
                break
            seen.append(frame)
    finally:
        sniffer.close()
    logged = list(can.io.CanutilsLogReader(str(ecu.log_path)))
    assert len(seen) == 16                  # 8 single-frame requests and 8 single-frame responses
    # the ECU's own start-up traffic precedes the sniffer: compare the tail that both observed
    tail = logged[-len(seen):]
    assert [(m.arbitration_id, bytes(m.data)) for m in tail] == [(i, d) for i, d, _ in seen]
    for message, (_, _, ts) in zip(tail, seen):
        assert abs(message.timestamp - ts) < 2e-6
    assert all(m.arbitration_id in (fgcan.REQUEST_ID, fgcan.RESPONSE_ID) for m in logged)
    stamps = [m.timestamp for m in logged]
    assert stamps == sorted(stamps)
    # classic CAN at 500 kbit/s: the end of two 8-byte frames is at least ~200 us apart
    for a, b in zip(logged, logged[1:]):
        if len(b.data) == 8:
            assert b.timestamp - a.timestamp > 200e-6

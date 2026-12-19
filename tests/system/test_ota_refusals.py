"""Images the ECU must refuse - and the proof that refusing them costs nothing.

Every image below reaches the production bootloader over the real protocol.  The tester has no
say: the ECU verifies the signature chain, the hardware binding and the anti-rollback counter
itself and answers generalProgrammingFailure.  Afterwards the running software, the slot states
and the fuses must be exactly as before.
"""
import pytest

from fg_flash import FlashError
from support import V1, V2, V3, make_image


def damaged(image: bytes, offset: int, mask: int = 0x01) -> bytes:
    data = bytearray(image)
    data[offset] ^= mask
    return bytes(data)


REFUSED = [
    ("forged signature", lambda: damaged(make_image(V2, 2), 70), "BAD_SIGNATURE"),
    ("tampered header", lambda: damaged(make_image(V2, 2), 12), "BAD_SIGNATURE"),
    ("tampered payload", lambda: damaged(make_image(V2, 2), 500), "BAD_HASH"),
    ("other hardware", lambda: make_image(V2, 2, hw_id=0xF6A0D002), "HW_MISMATCH"),
    ("signed by an unknown key", lambda: make_image(V2, 2, key_id=3), "UNKNOWN_KEY"),
    ("security version beyond the fuse range", lambda: make_image(V2, 256), "BAD_FORMAT"),
    ("bytes behind the signed image", lambda: make_image(V2, 2) + bytes(8), "BAD_SIZE"),
    ("image cut short", lambda: make_image(V2, 2)[:-16], "BAD_HASH"),
]


@pytest.mark.req("REQ-SYS-004", "REQ-SEC-001", "REQ-SEC-002", "REQ-UPD-011", "REQ-UPD-012")
@pytest.mark.parametrize("name,build,expected", REFUSED, ids=[r[0] for r in REFUSED])
def test_a_refused_image_leaves_the_running_software_untouched(ecu, name, build, expected):
    with ecu.flasher() as f:
        with pytest.raises(FlashError) as err:
            f.flash(build())
        assert err.value.step == "verify and commit"
        assert err.value.nrc == 0x72 and err.value.verify_result == expected

        # the bootloader still holds the programming session: leave it, the old software must run
        assert f.reboot(10.0)
        state = f.read_dids([0xF189, 0xF1A0, 0xF1A1, 0xF1AB])
        assert state[0xF189] == V1.to_bytes(4, "big")
        assert state[0xF1A0] == b"\x00"                  # slot A
        assert state[0xF1A1] == bytes([3, 1])            # A confirmed, B abandoned while WRITING

        # a good image goes into the same slot afterwards
        report = f.flash(make_image(V2, 2))
        assert report.running_version == V2 and f.wait_for_confirmation(5.0)
    status = ecu.gw.status()
    assert (status.otp_svn, status.violations) == (2, 0)


@pytest.mark.req("REQ-SYS-004", "REQ-SEC-004", "REQ-SEC-006")
def test_the_fuses_forbid_going_back_to_an_older_security_version(ecu):
    with ecu.flasher() as f:
        assert f.flash(make_image(V2, 3)).running_version == V2
        assert f.wait_for_confirmation(5.0)
        assert ecu.wait_for(lambda: ecu.gw.status().otp_svn == 3, 3.0)

        with pytest.raises(FlashError) as err:           # newer version number, older security version
            f.flash(make_image(V3, 2))
        assert err.value.nrc == 0x72 and err.value.verify_result == "ROLLBACK"
        assert f.reboot(10.0) and f.read_did(0xF189) == V2.to_bytes(4, "big")

        # the counter is the security version, not the version label: a re-release of the same
        # security level with a lower label is allowed, one level up is allowed too
        assert f.flash(make_image(0x01000500, 3)).running_version == 0x01000500
        assert f.wait_for_confirmation(5.0)
        assert f.flash(make_image(V3, 4)).running_version == V3
        assert f.wait_for_confirmation(5.0)
    status = ecu.gw.status()
    assert (status.otp_svn, status.violations) == (4, 0)


@pytest.mark.req("REQ-SYS-004", "REQ-UPD-008")
def test_an_unconfirmed_update_never_overwrites_the_only_confirmed_image(ecu):
    # the update is verified and installed but never confirmed; a second update must not destroy
    # slot A, the only image known to work
    with ecu.flasher() as f:
        assert f.flash(make_image(V2, 2, behaviour="never-confirms")).running_version == V2
        assert f.read_did(0xF1A1) == bytes([3, 2])       # A confirmed, B pending
        f.flash(make_image(V3, 3))
        assert f.wait_for_confirmation(5.0)
        state = f.read_dids([0xF189, 0xF1A0, 0xF1A1])
    assert state[0xF189] == V3.to_bytes(4, "big")
    assert state[0xF1A0] == b"\x01"      # the new image replaced the pending slot B ...
    assert state[0xF1A1] == bytes([3, 3])  # ... and slot A kept the confirmed one
    assert ecu.gw.status().violations == 0

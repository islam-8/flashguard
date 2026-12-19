"""SecurityAccess, the bootloader's gate to reprogramming, with an independent key computation.

The tester computes key = AES-128-CMAC(K, 0x01 || seed) with OpenSSL; the bootloader asks its HSM
for the same value.  The failed-attempt counter lives in the boot control block, so a lock-out
cannot be escaped by switching the supply off, and its delay runs on the wall clock.
"""
import time

import pytest

from cryptography.hazmat.primitives import cmac as ossl_cmac
from cryptography.hazmat.primitives.ciphers import algorithms

import fgimage
from fg_flash import FlashError, sa_key_for_seed
from support import V2, make_image, nrc_of, uds

KEY = fgimage.test_sa_key()


def request_seed(f) -> bytes:
    response = uds(f, 0x27, 0x11)
    assert response[:2] == bytes([0x67, 0x11]) and len(response) == 18, response.hex()
    return response[2:]


def send_key(f, key: bytes) -> bytes:
    return uds(f, 0x27, 0x12, *key)


def programming_session(f) -> None:
    assert uds(f, 0x10, 0x02)[:2] == bytes([0x50, 0x02])


@pytest.mark.req("REQ-SYS-004", "REQ-SEC-007")
def test_seed_and_key_follow_the_cmac_construction(blank_ecu):
    def cmac_without_domain_byte(key: bytes, seed: bytes) -> bytes:
        mac = ossl_cmac.CMAC(algorithms.AES(key))
        mac.update(seed)
        return mac.finalize()

    with blank_ecu.flasher() as f:
        programming_session(f)
        assert nrc_of(send_key(f, bytes(16))) == 0x24             # a key without a seed: sequence error

        seed = request_seed(f)
        good = sa_key_for_seed(KEY, seed)
        assert nrc_of(send_key(f, bytes([good[0] ^ 1]) + good[1:])) == 0x35        # one bit off: invalid key
        assert nrc_of(send_key(f, good)) == 0x24                  # the seed died with the failed attempt

        seed = request_seed(f)
        assert request_seed(f) != seed                            # every request draws a fresh seed
        seed = request_seed(f)
        assert nrc_of(send_key(f, cmac_without_domain_byte(KEY, seed))) == 0x35    # no 0x01 prefix: wrong
        seed = request_seed(f)
        assert send_key(f, sa_key_for_seed(KEY, seed)) == bytes([0x67, 0x12])      # unlocked
        assert uds(f, 0x27, 0x11) == bytes([0x67, 0x11]) + bytes(16)               # zero seed: already unlocked
        assert uds(f, 0x2E, 0xF1, 0x5A, *range(16)) == bytes([0x6E, 0xF1, 0x5A])   # a gated service works

        programming_session(f)                                    # a repeated session request relocks
        assert nrc_of(uds(f, 0x2E, 0xF1, 0x5A, *range(16))) == 0x33
        seed = request_seed(f)
        assert nrc_of(send_key(f, sa_key_for_seed(bytes(range(16)), seed))) == 0x35   # another HSM key
        seed = request_seed(f)
        assert send_key(f, sa_key_for_seed(KEY, seed)) == bytes([0x67, 0x12])
        assert f.read_did(0xF1A8) == b"\x00"                      # every success clears the counter
    assert blank_ecu.gw.status().violations == 0


@pytest.mark.req("REQ-SYS-004", "REQ-SEC-007", "REQ-UPD-012")
def test_a_tester_with_the_wrong_key_cannot_start_an_update(ecu):
    with ecu.flasher() as f:
        assert f.wait_for_confirmation(5.0)
        ecu.gw.count_start()
    with ecu.flasher(sa_key=bytes(16)) as f:
        with pytest.raises(FlashError) as err:
            f.flash(make_image(V2, 2))
        assert err.value.step == "security access" and err.value.nrc == 0x35
        assert f.read_did(0xF1A8) == b"\x01"                      # the failed attempt is on record
    # nothing but the attempt counter was written: no erase, no flash outside the boot control block
    ops = list(ecu.gw.operations())
    assert ops and all(o.kind_name == "program" and o.length == 64 for o in ops)
    assert all(0x08008000 <= o.address < 0x0800A000 for o in ops)

    with ecu.flasher() as f:                                      # the right key still works
        assert f.flash(make_image(V2, 2)).running_version == V2
    assert ecu.gw.status().violations == 0


@pytest.mark.slow
@pytest.mark.req("REQ-SYS-004", "REQ-SEC-008", "REQ-UDS-003")
def test_three_wrong_keys_lock_the_bootloader_out_and_a_power_cycle_does_not_help(blank_ecu):
    with blank_ecu.flasher() as f:
        programming_session(f)
        assert nrc_of(send_key(f, bytes(16))) == 0x24
        for expected in (0x35, 0x35, 0x36):                       # invalid, invalid, exceeded number of attempts
            request_seed(f)
            assert nrc_of(send_key(f, bytes(16))) == expected
        assert nrc_of(uds(f, 0x27, 0x11)) == 0x37                 # required time delay has not expired
        assert f.read_did(0xF1A8) == b"\x03"

        blank_ecu.gw.power_cycle()                                # try to shake the counter off
        assert f.wait_for_bootloader(5.0)
        started = time.monotonic()
        programming_session(f)
        assert nrc_of(uds(f, 0x27, 0x11)) == 0x37                 # still locked: the counter is in flash
        assert f.read_did(0xF1A8) == b"\x03"

        while time.monotonic() - started < 10.3:                  # wait out the delay, stay in the session
            time.sleep(1.0)
            assert uds(f, 0x3E, 0x00) == bytes([0x7E, 0x00])
        seed = request_seed(f)                                    # the delay is over: one more attempt
        assert send_key(f, sa_key_for_seed(KEY, seed)) == bytes([0x67, 0x12])
        assert f.read_did(0xF1A8) == b"\x00"                      # success clears the counter
    assert blank_ecu.gw.status().violations == 0

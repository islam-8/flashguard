"""Differential tests of the firmware image format: C implementation against an independent one.

``fg_imgtool`` (C, links the bootloader's own image code and the sources of its crypto) and
``tools/fgimage.py`` (Python on OpenSSL, written from the written specification) must

* build byte-for-byte identical images - Ed25519 signatures are deterministic, so one wrong bit in
  the header layout, the signed message or the digest shows up immediately, and
* reach the same verdict about every image, for the whole space of single and multiple faults.
"""
import pathlib
import random
import subprocess

import pytest

import fgimage
from support import V2, binary, make_image

TRUST = fgimage.test_trust_anchors()


@pytest.fixture(scope="module")
def imgtool():
    return str(binary("fg_imgtool"))


def c_build(imgtool, tmp_path, key_id, version, svn, behaviour, payload_size, confirm_ms, hw_id=None):
    out = tmp_path / "c.fgimg"
    argv = [imgtool, "build", "--key-id", str(key_id), "--version", hex(version), "--svn", str(svn),
            "--behaviour", behaviour, "--payload-size", str(payload_size), "--confirm-ms", str(confirm_ms),
            "-o", str(out)]
    if hw_id is not None:
        argv += ["--hw-id", hex(hw_id)]
    subprocess.run(argv, check=True, capture_output=True)
    return out.read_bytes()


def c_verdict(imgtool, tmp_path, image, otp_svn=0, revoked=0):
    path = tmp_path / "x.fgimg"
    path.write_bytes(image)
    run = subprocess.run([imgtool, "info", str(path), "--otp-svn", str(otp_svn), "--revoked-keys", str(revoked)],
                         capture_output=True, text=True)
    line = [ln for ln in run.stdout.splitlines() if ln.startswith("verdict:")]
    assert len(line) == 1, run.stdout + run.stderr
    verdict = line[0].split()[1]
    assert (run.returncode == 0) == (verdict == "OK")
    return verdict


def py_verdict(image, otp_svn=0, revoked=0):
    return fgimage.verify_image(image, TRUST, otp_svn=otp_svn,
                                revoked=frozenset(k for k in range(32) if (revoked >> k) & 1))


@pytest.mark.req("REQ-SYS-002", "REQ-SEC-001")
@pytest.mark.parametrize("key_id,version,svn,behaviour,payload_size,confirm_ms", [
    (0, 0x01000000, 1, "good", 6000, 100),
    (1, 0x01010000, 2, "good", 2000, 100),
    (2, 0x02030004, 255, "never-confirms", 1234, 5),
    (1, 0x01010001, 3, "crash", 4096, 100),
    (0, 0x7FFF1234, 7, "hang", 9, 0xFFFF),
    (1, 0x01000000, 1, "good", 8, 100),
    (1, 0x01000000, 1, "good", 7, 100),     # too short for a descriptor: all zeros
    (1, 0x01000000, 1, "good", 1, 100),
    (2, 0x01000000, 1, "good", 0x4000 - 128, 100),   # fills the slot exactly
])
def test_builders_agree_byte_for_byte(imgtool, tmp_path, key_id, version, svn, behaviour, payload_size,
                                      confirm_ms):
    c_image = c_build(imgtool, tmp_path, key_id, version, svn, behaviour, payload_size, confirm_ms)
    salt = fgimage.default_salt(version, svn)
    payload = fgimage.app_payload(payload_size, fgimage.BEHAVIOURS[behaviour], confirm_ms, salt)
    assert fgimage.build_image(payload, key_id, version, svn) == c_image


@pytest.mark.req("REQ-SYS-002", "REQ-SEC-002")
def test_hardware_id_is_part_of_the_signed_header(imgtool, tmp_path):
    c_image = c_build(imgtool, tmp_path, 1, V2, 2, "good", 500, 100, hw_id=0x12345678)
    payload = fgimage.app_payload(500, 0, 100, fgimage.default_salt(V2, 2))
    assert fgimage.build_image(payload, 1, V2, 2, hw_id=0x12345678) == c_image


def flip(image: bytes, offset: int, mask: int = 0x01) -> bytes:
    data = bytearray(image)
    data[offset] ^= mask
    return bytes(data)


def put(image: bytes, offset: int, value: int, size: int) -> bytes:
    data = bytearray(image)
    data[offset:offset + size] = value.to_bytes(size, "little")
    return bytes(data)


GOOD = make_image(V2, 2, payload_size=2000)

# (name, image, fuse svn, revoked-key mask, expected verdict)
CASES = [
    ("good", GOOD, 0, 0, "OK"),
    ("equal svn is not a rollback", GOOD, 2, 0, "OK"),
    ("old svn", GOOD, 3, 0, "ROLLBACK"),
    ("revoked key", GOOD, 0, 0b010, "KEY_REVOKED"),
    ("another key revoked", GOOD, 0, 0b101, "OK"),
    ("magic", flip(GOOD, 0), 0, 0, "BAD_MAGIC"),
    ("format version", put(GOOD, 4, 2, 2), 0, 0, "BAD_FORMAT"),
    ("flags", put(GOOD, 24, 1, 4), 0, 0, "BAD_FORMAT"),
    ("reserved", put(GOOD, 28, 1, 4), 0, 0, "BAD_FORMAT"),
    ("svn 256", make_image(V2, 256), 0, 0, "BAD_FORMAT"),
    ("svn 255", make_image(V2, 255), 0, 0, "OK"),
    ("key id 7", put(GOOD, 6, 7, 2), 0, 0, "UNKNOWN_KEY"),
    ("key without trust anchor", make_image(V2, 2, key_id=3), 0, 0, "UNKNOWN_KEY"),
    ("hardware id", make_image(V2, 2, hw_id=0xF6A0D002), 0, 0, "HW_MISMATCH"),
    ("size field", put(GOOD, 8, 2001, 4), 0, 0, "BAD_SIGNATURE"),
    ("size zero", put(GOOD, 8, 0, 4), 0, 0, "BAD_SIZE"),
    ("size beyond the slot", put(GOOD, 8, 0x4000, 4), 0, 0, "BAD_SIZE"),
    ("version field", flip(GOOD, 12), 0, 0, "BAD_SIGNATURE"),
    ("digest", flip(GOOD, 40), 0, 0, "BAD_SIGNATURE"),
    ("signature first byte", flip(GOOD, 64), 0, 0, "BAD_SIGNATURE"),
    ("signature last byte", flip(GOOD, 127, 0x80), 0, 0, "BAD_SIGNATURE"),
    ("payload first byte", flip(GOOD, 128), 0, 0, "BAD_HASH"),
    ("payload last byte", flip(GOOD, len(GOOD) - 1, 0x80), 0, 0, "BAD_HASH"),
    ("byte behind the image", GOOD + b"\x00", 0, 0, "BAD_SIZE"),
    ("erased byte behind the image", GOOD + b"\xff", 0, 0, "BAD_SIZE"),
    ("one byte short", GOOD[:-1], 0, 0, "BAD_HASH"),
    ("header only", GOOD[:128], 0, 0, "BAD_HASH"),
    ("less than a header", GOOD[:100], 0, 0, "TRUNCATED"),
    ("larger than a slot", make_image(V2, 2, payload_size=0x4000), 0, 0, "BAD_SIZE"),
    # precedence of the checks: the first failing one is reported
    ("rollback before hash", flip(GOOD, 200), 3, 0, "ROLLBACK"),
    ("signature before rollback", flip(GOOD, 40), 3, 0, "BAD_SIGNATURE"),
    ("revocation before signature", flip(GOOD, 70), 0, 0b010, "KEY_REVOKED"),
    ("hardware before key", make_image(V2, 2, key_id=3, hw_id=0xF6A0D002), 0, 0, "HW_MISMATCH"),
    ("format before size", put(put(GOOD, 4, 9, 2), 8, 0, 4), 0, 0, "BAD_FORMAT"),
    ("signature before the size rule", flip(GOOD + b"\x00", 70), 0, 0, "BAD_SIGNATURE"),
    ("rollback before the size rule", GOOD + b"\x00", 3, 0, "ROLLBACK"),
]


@pytest.mark.req("REQ-SYS-002", "REQ-SEC-001", "REQ-SEC-004", "REQ-SEC-005")
@pytest.mark.parametrize("name,image,otp_svn,revoked,expected", CASES, ids=[c[0] for c in CASES])
def test_verdicts_agree_with_the_bootloader_verification(imgtool, tmp_path, name, image, otp_svn, revoked,
                                                         expected):
    assert c_verdict(imgtool, tmp_path, image, otp_svn, revoked) == expected
    assert py_verdict(image, otp_svn, revoked) == expected


@pytest.mark.req("REQ-SYS-002", "REQ-SEC-001")
def test_random_damage_is_judged_identically(imgtool, tmp_path):
    rng = random.Random(0xF1A5)
    bases = [make_image(V2, 2, 300), make_image(V2, 2, 2000), make_image(V2, 2, 4000, key_id=0),
             make_image(V2, 254, 100, key_id=2)]
    verdicts = {}
    for _ in range(250):
        image = bytearray(rng.choice(bases))
        for _ in range(rng.choice([1, 1, 2, 3])):
            pos = rng.choice([rng.randrange(0, 128), rng.randrange(0, len(image))])
            image[pos] ^= 1 << rng.randrange(8)
        if rng.random() < 0.1:
            del image[rng.randrange(1, len(image)):]
        elif rng.random() < 0.1:
            image += bytes(rng.randrange(1, 5))
        otp_svn = rng.choice([0, 1, 2, 3, 254, 255])
        revoked = rng.choice([0, 0, 0, 1, 2, 4, 6, 7])
        data = bytes(image)
        expected = py_verdict(data, otp_svn, revoked)
        assert c_verdict(imgtool, tmp_path, data, otp_svn, revoked) == expected
        verdicts[expected] = verdicts.get(expected, 0) + 1
    # the campaign must actually exercise a wide range of verdicts, not just one
    assert len(verdicts) >= 7, verdicts

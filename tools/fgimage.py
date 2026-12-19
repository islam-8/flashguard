#!/usr/bin/env python3
"""fgimage - an independent implementation of the FlashGuard firmware image format (FGIMG v1).

Written from the format specification (docs/PROTOCOLS.md, include/fg/fg_image.h) and *not* from the
C sources, using OpenSSL's Ed25519 and SHA-256 through the ``cryptography`` package.  The test-suite
uses it two ways: images built here must be accepted by the C bootloader, and - because Ed25519 is
deterministic - they must be byte-for-byte identical to what the C tool ``fg_imgtool`` builds.

    0   4  magic 'FGIM'          16  4  svn                       64  64  Ed25519 signature
    4   2  format version (1)    20  4  hw_id                    128   N  payload
    6   2  key_id                24  4  flags (0)
    8   4  image_size            28  4  reserved (0)
    12  4  version               32 32  SHA-256 of the payload
    The signature covers  b"FGIMG-v1" || header[0:64].   All integers are little endian.

The signing keys below are TEST-ONLY keys derived from public labels: they exist so that every run
is reproducible and they protect nothing.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import struct
import sys
from typing import Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MAGIC = b"FGIM"
HEADER_SIZE = 128
CONTEXT = b"FGIMG-v1"
FORMAT_VERSION = 1
SVN_MAX = 255
TEST_HW_ID = 0xF6A0D001
TEST_KEY_COUNT = 3

_HEADER = struct.Struct("<4sHHIIIIII32s64s")
assert _HEADER.size == HEADER_SIZE

BEHAVIOURS = {"good": 0, "never-confirms": 1, "crash": 2, "hang": 3}


# ---- TEST-ONLY key material --------------------------------------------------------------------
def test_signing_seed(key_id: int) -> bytes:
    return hashlib.sha256(f"flashguard-test-signing-key-{key_id}".encode()).digest()


def test_public_key(key_id: int) -> bytes:
    key = Ed25519PrivateKey.from_private_bytes(test_signing_seed(key_id))
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def test_trust_anchors() -> Dict[int, bytes]:
    return {i: test_public_key(i) for i in range(TEST_KEY_COUNT)}


def test_sa_key() -> bytes:
    """TEST-ONLY SecurityAccess key (what a tester back end would keep in its HSM)."""
    return hashlib.sha256(b"flashguard-test-hsm-key").digest()[:16]


# ---- payload and image construction ------------------------------------------------------------
def default_salt(version: int, svn: int) -> int:
    """Filler seed used when none is given, so that every release has a distinct payload."""
    return (version * 131 + svn) & 0xFFFFFFFF


def app_payload(length: int, behaviour: int = 0, confirm_ms: int = 100, salt: int = 0) -> bytes:
    """Payload the simulator's application model understands: 'FGAP' descriptor + xorshift filler."""
    if length < 8:
        return bytes(length)
    out = bytearray(length)
    out[0:4] = b"FGAP"
    out[4] = behaviour
    struct.pack_into("<H", out, 6, confirm_ms)
    x = (salt ^ 0x9E3779B9) & 0xFFFFFFFF
    for i in range(8, length):
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        out[i] = (x >> 11) & 0xFF
    return bytes(out)


def build_header(payload: bytes, key_id: int, version: int, svn: int, hw_id: int = TEST_HW_ID,
                 flags: int = 0, seed: Optional[bytes] = None) -> bytes:
    seed = test_signing_seed(key_id) if seed is None else seed
    digest = hashlib.sha256(payload).digest()
    unsigned = _HEADER.pack(MAGIC, FORMAT_VERSION, key_id, len(payload), version, svn, hw_id, flags, 0,
                            digest, bytes(64))
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(CONTEXT + unsigned[:64])
    return unsigned[:64] + signature


def build_image(payload: bytes, key_id: int, version: int, svn: int, hw_id: int = TEST_HW_ID,
                flags: int = 0, seed: Optional[bytes] = None) -> bytes:
    return build_header(payload, key_id, version, svn, hw_id, flags, seed) + payload


# ---- parsing and verification ------------------------------------------------------------------
@dataclasses.dataclass(frozen=True)
class Header:
    magic: bytes
    fmt_version: int
    key_id: int
    image_size: int
    version: int
    svn: int
    hw_id: int
    flags: int
    reserved: int
    digest: bytes
    signature: bytes

    @property
    def version_text(self) -> str:
        return f"{self.version >> 24}.{(self.version >> 16) & 0xFF}.{self.version & 0xFFFF}"


def parse_header(raw: bytes) -> Header:
    if len(raw) < HEADER_SIZE:
        raise ValueError("a header needs 128 bytes")
    return Header(*_HEADER.unpack_from(raw))


SLOT_SIZE = 0x4000  # a slot of the simulated ECU (include/fg/fg_layout.h, sim/sim_layout.h)


def verify_image(image: bytes, trust: Dict[int, bytes], hw_id: int = TEST_HW_ID, otp_svn: int = 0,
                 revoked: frozenset = frozenset(), slot_size: int = SLOT_SIZE) -> str:
    """Judge a complete image the way the bootloader does; returns the name of the C enumerator.

    The chain of fg_img_verify() - magic and format, size, hardware id, trust anchor present and not
    revoked, signature, anti-rollback against the fuse counter, payload digest - followed by the
    programming engine's exact-size rule (no bytes may follow the signed image).  Bytes that a
    short file leaves out read back as erased flash (0xFF), exactly as in a real slot.
    """
    if len(image) < HEADER_SIZE:
        return "TRUNCATED"
    h = parse_header(image)
    if h.magic != MAGIC:
        return "BAD_MAGIC"
    if h.fmt_version != FORMAT_VERSION or h.flags != 0 or h.reserved != 0 or h.svn > SVN_MAX:
        return "BAD_FORMAT"
    if len(image) > slot_size or h.image_size == 0 or h.image_size > slot_size - HEADER_SIZE:
        return "BAD_SIZE"
    if h.hw_id != hw_id:
        return "HW_MISMATCH"
    if h.key_id not in trust:
        return "UNKNOWN_KEY"
    if h.key_id in revoked:
        return "KEY_REVOKED"
    try:
        Ed25519PublicKey.from_public_bytes(trust[h.key_id]).verify(h.signature, CONTEXT + image[:64])
    except InvalidSignature:
        return "BAD_SIGNATURE"
    if h.svn < otp_svn:
        return "ROLLBACK"
    payload = (image[HEADER_SIZE:] + b"\xff" * h.image_size)[:h.image_size]
    if hashlib.sha256(payload).digest() != h.digest:
        return "BAD_HASH"
    if HEADER_SIZE + h.image_size != len(image):
        return "BAD_SIZE"
    return "OK"


# ---- command line ------------------------------------------------------------------------------
def _cmd_build(a: argparse.Namespace) -> int:
    salt = a.salt if a.salt != 0 else default_salt(a.version, a.svn)
    payload = app_payload(a.payload_size, BEHAVIOURS[a.behaviour], a.confirm_ms, salt)
    image = build_image(payload, a.key_id, a.version, a.svn, a.hw_id)
    with open(a.output, "wb") as f:
        f.write(image)
    print(f"wrote {a.output}: {len(image)} bytes (header {HEADER_SIZE} + payload {len(payload)}), "
          f"version 0x{a.version:08X}, svn {a.svn}, key {a.key_id}")
    return 0


def _cmd_info(a: argparse.Namespace) -> int:
    with open(a.file, "rb") as f:
        image = f.read()
    verdict = verify_image(image, test_trust_anchors(), otp_svn=a.otp_svn,
                           revoked=frozenset(k for k in range(32) if (a.revoked_keys >> k) & 1))
    if len(image) >= HEADER_SIZE:
        h = parse_header(image)
        print(f"key_id {h.key_id}  version 0x{h.version:08X} ({h.version_text})  svn {h.svn}  "
              f"hw_id 0x{h.hw_id:08X}  payload {h.image_size} bytes")
    print(f"verdict: {verdict}")
    return 0 if verdict == "OK" else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Build and inspect FlashGuard images (TEST keys only).")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build a signed image around the simulator application payload")
    b.add_argument("--key-id", type=int, required=True)
    b.add_argument("--version", type=lambda s: int(s, 0), required=True)
    b.add_argument("--svn", type=int, required=True)
    b.add_argument("--hw-id", type=lambda s: int(s, 0), default=TEST_HW_ID)
    b.add_argument("--behaviour", choices=sorted(BEHAVIOURS), default="good")
    b.add_argument("--payload-size", type=int, default=4096)
    b.add_argument("--confirm-ms", type=int, default=100)
    b.add_argument("--salt", type=lambda s: int(s, 0), default=0)
    b.add_argument("-o", "--output", required=True)
    b.set_defaults(func=_cmd_build)
    i = sub.add_parser("info", help="verify an image against the TEST trust anchors")
    i.add_argument("file")
    i.add_argument("--otp-svn", type=int, default=0, help="state of the anti-rollback fuses")
    i.add_argument("--revoked-keys", type=lambda s: int(s, 0), default=0, help="bit mask of revoked keys")
    i.set_defaults(func=_cmd_info)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

"""Cross-validation of the FlashGuard crypto primitives against independent implementations.

Reference implementations: Python hashlib / zlib (OpenSSL backed) and the
"cryptography" package (OpenSSL).  All randomness is seeded, so every run
exercises exactly the same inputs.
"""
import hashlib
import random
import zlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import cmac as ossl_cmac
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

pytestmark = pytest.mark.req("REQ-SEC-009")

L_ORDER = 2**252 + 27742317777372353535851937790883648493


def hx(b: bytes) -> str:
    return b.hex() if b else "-"


BOUNDARY_LENGTHS = [0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 54, 55, 56, 57, 63, 64, 65, 111, 112,
                    113, 119, 120, 127, 128, 129, 191, 192, 255, 256, 1000, 4096, 65536]


@pytest.fixture(scope="module")
def rng():
    return random.Random(0xF1A5)


# ---------------------------------------------------------------- hashes / crc


@pytest.mark.parametrize("n", BOUNDARY_LENGTHS)
def test_sha256_matches_openssl(crypto_cli, rng, n):
    data = bytes(rng.getrandbits(8) for _ in range(n))
    assert crypto_cli.ask(f"sha256 {hx(data)}") == hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("n", BOUNDARY_LENGTHS)
def test_sha512_matches_openssl(crypto_cli, rng, n):
    data = bytes(rng.getrandbits(8) for _ in range(n))
    assert crypto_cli.ask(f"sha512 {hx(data)}") == hashlib.sha512(data).hexdigest()


def test_sha_nist_known_answers(crypto_cli):
    assert crypto_cli.ask(f"sha256 {hx(b'abc')}") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assert crypto_cli.ask(f"sha512 {hx(b'abc')}") == (
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")


@pytest.mark.parametrize("n", BOUNDARY_LENGTHS)
def test_crc32_matches_zlib(crypto_cli, rng, n):
    data = bytes(rng.getrandbits(8) for _ in range(n))
    assert crypto_cli.ask(f"crc32 {hx(data)}") == f"{zlib.crc32(data):08x}"


# ---------------------------------------------------------------- AES-CMAC

RFC4493_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
RFC4493_MSG = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")


@pytest.mark.parametrize("length,expected", [
    (0, "bb1d6929e95937287fa37d129b756746"),
    (16, "070a16b46b4d4144f79bdd9dd04a287c"),
    (40, "dfa66747de9ae63030ca32611497c827"),
    (64, "51f0bebf7e3b9d92fc49741779363cfe"),
])
def test_cmac_rfc4493_vectors(crypto_cli, length, expected):
    assert crypto_cli.ask(f"cmac {RFC4493_KEY.hex()} {hx(RFC4493_MSG[:length])}") == expected


@pytest.mark.parametrize("n", [0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 100, 255, 256, 1025])
def test_cmac_matches_openssl(crypto_cli, rng, n):
    key = bytes(rng.getrandbits(8) for _ in range(16))
    data = bytes(rng.getrandbits(8) for _ in range(n))
    ref = ossl_cmac.CMAC(algorithms.AES(key))
    ref.update(data)
    assert crypto_cli.ask(f"cmac {key.hex()} {hx(data)}") == ref.finalize().hex()


# ---------------------------------------------------------------- Ed25519

RFC8032_TEST1 = dict(
    seed="9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    pk="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    msg=b"",
    sig="e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
)


def ossl_pub(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)


def test_ed25519_rfc8032_test1(crypto_cli):
    v = RFC8032_TEST1
    assert crypto_cli.ask(f"ed25519-pub {v['seed']}") == v["pk"]
    assert crypto_cli.ask(f"ed25519-sign {v['seed']} {hx(v['msg'])}") == v["sig"]
    assert crypto_cli.ask(f"ed25519-verify {v['sig']} {v['pk']} {hx(v['msg'])}") == "OK"


def test_ed25519_keygen_matches_openssl(crypto_cli, rng):
    for _ in range(40):
        seed = bytes(rng.getrandbits(8) for _ in range(32))
        assert crypto_cli.ask(f"ed25519-pub {seed.hex()}") == ossl_pub(seed).hex()


@pytest.mark.parametrize("n", [0, 1, 2, 31, 32, 33, 64, 72, 100, 1023, 4096])
def test_ed25519_sign_matches_openssl_bit_exact(crypto_cli, rng, n):
    # Ed25519 signatures are deterministic, so the C and OpenSSL outputs must be identical.
    for _ in range(4):
        seed = bytes(rng.getrandbits(8) for _ in range(32))
        msg = bytes(rng.getrandbits(8) for _ in range(n))
        ref = Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
        assert crypto_cli.ask(f"ed25519-sign {seed.hex()} {hx(msg)}") == ref.hex()


@pytest.mark.parametrize("n", [0, 1, 72, 500])
def test_ed25519_verify_accepts_openssl_signatures(crypto_cli, rng, n):
    for _ in range(6):
        seed = bytes(rng.getrandbits(8) for _ in range(32))
        msg = bytes(rng.getrandbits(8) for _ in range(n))
        sk = Ed25519PrivateKey.from_private_bytes(seed)
        sig = sk.sign(msg)
        pk = ossl_pub(seed)
        assert crypto_cli.ask(f"ed25519-verify {sig.hex()} {pk.hex()} {hx(msg)}") == "OK"


def test_ed25519_verify_rejects_every_single_bit_flip_sample(crypto_cli, rng):
    seed = bytes(rng.getrandbits(8) for _ in range(32))
    msg = bytes(rng.getrandbits(8) for _ in range(72))
    sig = Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    pk = ossl_pub(seed)
    assert crypto_cli.ask(f"ed25519-verify {sig.hex()} {pk.hex()} {hx(msg)}") == "OK"
    # every bit of the signature
    for bit in range(512):
        bad = bytearray(sig)
        bad[bit // 8] ^= 1 << (bit % 8)
        assert crypto_cli.ask(f"ed25519-verify {bytes(bad).hex()} {pk.hex()} {hx(msg)}") == "FAIL", bit
    # every bit of the message
    for bit in range(len(msg) * 8):
        bad = bytearray(msg)
        bad[bit // 8] ^= 1 << (bit % 8)
        assert crypto_cli.ask(f"ed25519-verify {sig.hex()} {pk.hex()} {hx(bytes(bad))}") == "FAIL", bit
    # a sample of public-key bit flips
    for bit in range(0, 256, 7):
        bad = bytearray(pk)
        bad[bit // 8] ^= 1 << (bit % 8)
        assert crypto_cli.ask(f"ed25519-verify {sig.hex()} {bytes(bad).hex()} {hx(msg)}") == "FAIL", bit


def test_ed25519_rejects_malleated_s_plus_l(crypto_cli, rng):
    """RFC 8032 5.1.7: S must be < L.  S' = S + L is a different encoding of the same scalar."""
    for _ in range(8):
        seed = bytes(rng.getrandbits(8) for _ in range(32))
        msg = bytes(rng.getrandbits(8) for _ in range(40))
        sig = Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
        pk = ossl_pub(seed)
        s = int.from_bytes(sig[32:], "little")
        assert s < L_ORDER
        malleated = sig[:32] + (s + L_ORDER).to_bytes(32, "little")
        assert crypto_cli.ask(f"ed25519-verify {sig.hex()} {pk.hex()} {hx(msg)}") == "OK"
        assert crypto_cli.ask(f"ed25519-verify {malleated.hex()} {pk.hex()} {hx(msg)}") == "FAIL"


def test_ed25519_rejects_s_equal_l_and_all_ones(crypto_cli):
    seed = bytes(range(32))
    pk = ossl_pub(seed)
    r = bytes(32)
    for s in (L_ORDER, 2**256 - 1):
        sig = r + s.to_bytes(32, "little")
        assert crypto_cli.ask(f"ed25519-verify {sig.hex()} {pk.hex()} {hx(b'x')}") == "FAIL"


def test_ed25519_rejects_off_curve_public_key(crypto_cli):
    # y = 2 is not the y-coordinate of any curve point on edwards25519
    bad_pk = (2).to_bytes(32, "little")
    with pytest.raises(Exception):
        Ed25519PublicKey.from_public_bytes(bad_pk).verify(bytes(64), b"")
    assert crypto_cli.ask(f"ed25519-verify {bytes(64).hex()} {bad_pk.hex()} -") == "FAIL"


def test_ed25519_cross_signature_agreement_on_wrong_key(crypto_cli, rng):
    seed_a = bytes(rng.getrandbits(8) for _ in range(32))
    seed_b = bytes(rng.getrandbits(8) for _ in range(32))
    msg = b"flashguard"
    sig = Ed25519PrivateKey.from_private_bytes(seed_a).sign(msg)
    pk_b = ossl_pub(seed_b)
    with pytest.raises(InvalidSignature):
        Ed25519PublicKey.from_public_bytes(pk_b).verify(sig, msg)
    assert crypto_cli.ask(f"ed25519-verify {sig.hex()} {pk_b.hex()} {hx(msg)}") == "FAIL"

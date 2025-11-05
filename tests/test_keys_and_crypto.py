"""Curve25519, preshared-key, and encryption-at-rest tests."""

from __future__ import annotations

import base64

import pytest

from wg.crypto import DecryptionError, SecretBox, SecretBoxError
from wg.key_and_ipam import (
    KeyFormatError,
    decode_key,
    derive_public_key,
    generate_keypair,
    generate_preshared_key,
    generate_private_key,
)


def test_generated_keys_are_32_byte_base64():
    keys = generate_keypair()
    assert len(decode_key(keys.private_key)) == 32
    assert len(decode_key(keys.public_key)) == 32
    assert len(decode_key(keys.preshared_key)) == 32
    assert len(keys.private_key) == 44
    assert keys.private_key.endswith("=")


def test_public_key_matches_rfc7748_vector():
    private = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    )
    expected = bytes.fromhex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    )
    encoded_private = base64.b64encode(private).decode()
    assert derive_public_key(encoded_private) == base64.b64encode(expected).decode()


def test_private_keys_unique_and_clamped():
    keys = [generate_private_key() for _ in range(32)]
    assert len({key.hex() for key in keys}) == 32
    for key in keys:
        assert key[0] & 7 == 0
        assert key[31] & 128 == 0
        assert key[31] & 64 == 64


def test_preshared_keys_are_unique_and_raw():
    keys = [generate_preshared_key() for _ in range(16)]
    assert len(set(keys)) == 16
    assert all(len(decode_key(key)) == 32 for key in keys)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "not-base64!",
        base64.b64encode(b"short").decode(),
        base64.b64encode(b"x" * 33).decode(),
        "AAAA\nAAAA",
    ],
)
def test_invalid_key_material_rejected(value):
    with pytest.raises(KeyFormatError):
        decode_key(value)


def test_secret_box_roundtrip_does_not_expose_plaintext():
    box = SecretBox.from_key(SecretBox.generate_key())
    plaintext = generate_private_key()
    ciphertext = box.encrypt(plaintext)
    assert plaintext not in ciphertext.encode("ascii", errors="ignore")
    assert box.decrypt(ciphertext) == plaintext
    assert ciphertext != box.encrypt(plaintext)


def test_secret_box_rejects_wrong_key_and_tampering():
    first = SecretBox.from_key(SecretBox.generate_key())
    second = SecretBox.from_key(SecretBox.generate_key())
    ciphertext = first.encrypt(b"x" * 32)
    with pytest.raises(DecryptionError):
        second.decrypt(ciphertext)
    with pytest.raises(DecryptionError):
        first.decrypt(ciphertext[:-2] + "AA")


def test_secret_box_rejects_invalid_configuration():
    with pytest.raises(SecretBoxError):
        SecretBox.from_key("")
    with pytest.raises(SecretBoxError):
        SecretBox.from_key("not-a-fernet-key")

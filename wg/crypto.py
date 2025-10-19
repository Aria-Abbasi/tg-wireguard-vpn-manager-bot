"""Encryption of peer key material at rest."""

from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken


class SecretBoxError(RuntimeError):
    """Raised when secret-box key material is missing or a ciphertext is invalid."""


class DecryptionError(SecretBoxError):
    """Raised when ciphertext cannot be authenticated with the configured key."""


class SecretBox:
    """Authenticated symmetric encryption for WireGuard private and preshared keys."""

    def __init__(self, cipher: Fernet) -> None:
        self._cipher = cipher

    @classmethod
    def from_key(cls, key: str | bytes) -> SecretBox:
        raw = key.encode("ascii") if isinstance(key, str) else key
        if not raw:
            raise SecretBoxError("WG_SECRET_KEY is not configured")
        try:
            cipher = Fernet(raw)
        except (ValueError, TypeError) as exc:
            raise SecretBoxError("WG_SECRET_KEY is not a valid Fernet key") from exc
        return cls(cipher)

    @staticmethod
    def generate_key() -> str:
        return Fernet.generate_key().decode("ascii")

    def encrypt(self, plaintext: bytes) -> str:
        if not isinstance(plaintext, (bytes, bytearray)) or not plaintext:
            raise SecretBoxError("Refusing to encrypt empty key material")
        return self._cipher.encrypt(bytes(plaintext)).decode("ascii")

    def decrypt(self, token: str) -> bytes:
        if not isinstance(token, str) or not token:
            raise DecryptionError("Ciphertext is empty")
        try:
            return self._cipher.decrypt(token.encode("ascii"))
        except (InvalidToken, UnicodeEncodeError, ValueError) as exc:
            raise DecryptionError("Ciphertext cannot be decrypted with the configured key") from exc

"""Curve25519 key generation and collision-free address allocation."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import os
from collections.abc import Iterable
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

KEY_BYTES = 32


class KeyFormatError(ValueError):
    """Raised when WireGuard key material is not 32 base64-encoded bytes."""


def decode_key(value: str) -> bytes:
    """Decode and validate a WireGuard base64 key."""
    if not isinstance(value, str):
        raise KeyFormatError("WireGuard key must be base64 text")
    if len(value) > 64 or any(ch in value for ch in "\r\n\x00"):
        raise KeyFormatError("WireGuard key contains invalid characters")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeyFormatError("WireGuard key is not valid base64") from exc
    if len(raw) != KEY_BYTES:
        raise KeyFormatError("WireGuard key must decode to exactly 32 bytes")
    return raw


def encode_key(raw: bytes) -> str:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != KEY_BYTES:
        raise KeyFormatError("WireGuard key material must be exactly 32 bytes")
    return base64.b64encode(bytes(raw)).decode("ascii")


def clamp_private_key(raw: bytes) -> bytes:
    """Apply the X25519 clamping used by WireGuard private keys."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != KEY_BYTES:
        raise KeyFormatError("X25519 private key material must be exactly 32 bytes")
    key = bytearray(raw)
    key[0] &= 248
    key[31] &= 127
    key[31] |= 64
    return bytes(key)


def generate_private_key() -> bytes:
    """Generate a clamped X25519 private key."""
    return clamp_private_key(os.urandom(KEY_BYTES))


def derive_public_key(private_key: str | bytes) -> str:
    """Derive the base64 X25519 public key from a private key."""
    raw = decode_key(private_key) if isinstance(private_key, str) else bytes(private_key)
    if len(raw) != KEY_BYTES:
        raise KeyFormatError("X25519 private key material must be exactly 32 bytes")
    public = X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes_raw()
    return encode_key(public)


def generate_preshared_key() -> str:
    """Generate a 32-byte preshared key encoded as base64."""
    return encode_key(os.urandom(KEY_BYTES))


@dataclass(frozen=True, slots=True)
class KeyPair:
    private_key: str
    public_key: str
    preshared_key: str


def generate_keypair() -> KeyPair:
    private_raw = generate_private_key()
    return KeyPair(
        private_key=encode_key(private_raw),
        public_key=derive_public_key(private_raw),
        preshared_key=generate_preshared_key(),
    )


class IPAMError(ValueError):
    """Base class for address allocation failures."""


class IPPoolExhausted(IPAMError):
    """Raised when no peer address remains in the configured pool."""


@dataclass(frozen=True, slots=True)
class AddressAllocation:
    ipv4: str
    ipv6: str | None


@dataclass(frozen=True, slots=True)
class PoolUsage:
    used_ipv4: int
    capacity_ipv4: int
    used_ipv6: int
    capacity_ipv6: int


def _collect_used(values: Iterable[str], version: int, network: ipaddress._BaseNetwork) -> set[str]:
    used: set[str] = set()
    for value in values:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise IPAMError(f"Allocation record contains an invalid address: {value}") from exc
        if address.version != version or address not in network:
            raise IPAMError(f"Allocation record is outside the configured subnet: {value}")
        used.add(str(address))
    return used


class IPAM:
    """Deterministic IPv4/IPv6 allocator.

    The network address, IPv4 broadcast address, and the server address are never handed to
    peers. The lowest free address is always selected, so a revoked address is reused before a
    higher unused one.
    """

    def __init__(self, ipv4_subnet: str = "10.8.0.0/24", ipv6_subnet: str | None = None) -> None:
        try:
            v4 = ipaddress.ip_network(ipv4_subnet, strict=True)
        except ValueError as exc:
            raise IPAMError("IPv4 subnet must be a valid network in CIDR notation") from exc
        if v4.version != 4 or v4.prefixlen > 30:
            raise IPAMError("IPv4 subnet must be /30 or wider and contain peer addresses")
        self.ipv4_network = v4
        self.ipv4_server = v4.network_address + 1
        self._v4_first = int(v4.network_address) + 2
        self._v4_last = int(v4.broadcast_address) - 1
        self.ipv6_network: ipaddress.IPv6Network | None = None
        self.ipv6_server: ipaddress.IPv6Address | None = None
        self._v6_first = 0
        self._v6_last = 0
        if ipv6_subnet:
            try:
                v6 = ipaddress.ip_network(ipv6_subnet, strict=True)
            except ValueError as exc:
                raise IPAMError("IPv6 subnet must be a valid network in CIDR notation") from exc
            if v6.version != 6 or not v6.subnet_of(ipaddress.ip_network("fc00::/7")):
                raise IPAMError("IPv6 subnet must be a ULA network under fc00::/7")
            if v6.prefixlen > 126:
                raise IPAMError("IPv6 subnet must be /126 or wider and contain peer addresses")
            self.ipv6_network = v6
            self.ipv6_server = v6.network_address + 1
            self._v6_first = int(v6.network_address) + 2
            self._v6_last = int(v6.network_address) + (1 << (128 - v6.prefixlen)) - 1

    @property
    def capacity_ipv4(self) -> int:
        return max(0, self._v4_last - self._v4_first + 1)

    @property
    def capacity_ipv6(self) -> int:
        if self.ipv6_network is None:
            return 0
        return max(0, self._v6_last - self._v6_first + 1)

    def allocate(
        self,
        used_ipv4: Iterable[str] = (),
        used_ipv6: Iterable[str] = (),
    ) -> AddressAllocation:
        used_v4 = _collect_used(used_ipv4, 4, self.ipv4_network)
        used_v6 = (
            _collect_used(used_ipv6, 6, self.ipv6_network)
            if self.ipv6_network is not None
            else set()
        )
        ipv4: ipaddress.IPv4Address | None = None
        for value in range(self._v4_first, self._v4_last + 1):
            candidate = ipaddress.IPv4Address(value)
            if str(candidate) not in used_v4:
                ipv4 = candidate
                break
        if ipv4 is None:
            raise IPPoolExhausted("IPv4 peer pool is exhausted")
        ipv6: ipaddress.IPv6Address | None = None
        if self.ipv6_network is not None:
            for value in range(self._v6_first, self._v6_last + 1):
                candidate_v6 = ipaddress.IPv6Address(value)
                if str(candidate_v6) not in used_v6:
                    ipv6 = candidate_v6
                    break
            if ipv6 is None:
                raise IPPoolExhausted("IPv6 peer pool is exhausted")
        return AddressAllocation(ipv4=str(ipv4), ipv6=str(ipv6) if ipv6 else None)

    def usage(
        self,
        used_ipv4: Iterable[str] = (),
        used_ipv6: Iterable[str] = (),
    ) -> PoolUsage:
        used_v4 = _collect_used(used_ipv4, 4, self.ipv4_network)
        used_v6 = (
            _collect_used(used_ipv6, 6, self.ipv6_network)
            if self.ipv6_network is not None
            else set()
        )
        return PoolUsage(
            used_ipv4=len(used_v4),
            capacity_ipv4=self.capacity_ipv4,
            used_ipv6=len(used_v6),
            capacity_ipv6=self.capacity_ipv6,
        )

    def address_in_pool(self, value: str) -> bool:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        if address.version == 4:
            return address in self.ipv4_network
        return self.ipv6_network is not None and address in self.ipv6_network

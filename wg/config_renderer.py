"""Strict rendering and parsing of WireGuard client and server configuration."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from wg.key_and_ipam import KeyFormatError, decode_key
from wg.validation import ValidationError, normalize_peer_name, parse_endpoint

_CLIENT_KEYS = {
    "Interface": {"PrivateKey", "Address", "DNS"},
    "Peer": {
        "PublicKey",
        "PresharedKey",
        "Endpoint",
        "AllowedIPs",
        "PersistentKeepalive",
    },
}
_REQUIRED_INTERFACE = {"PrivateKey", "Address"}
_REQUIRED_PEER = {"PublicKey", "PresharedKey", "Endpoint", "AllowedIPs"}
_SLUG_RE = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True, slots=True)
class ClientProfile:
    name: str
    private_key: str
    address_v4: str
    address_v6: str | None
    dns: tuple[str, ...]
    server_public_key: str
    preshared_key: str
    endpoint: str
    allowed_ips: tuple[str, ...]
    persistent_keepalive: int


@dataclass(frozen=True, slots=True)
class ParsedClientConfig:
    interface: dict[str, str]
    peer: dict[str, str]

    def required_present(self) -> bool:
        return _REQUIRED_INTERFACE <= set(self.interface) and _REQUIRED_PEER <= set(
            self.peer
        )


@dataclass(frozen=True, slots=True)
class ServerPeerConfig:
    public_key: str
    preshared_key: str | None
    allowed_ips: tuple[str, ...]


def _single_line(value: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} is empty")
    if any(ch in value for ch in "\r\n\x00"):
        raise ValidationError(f"{field} cannot contain line breaks or control characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValidationError(f"{field} contains control characters")
    return value


def _key(value: str, field: str) -> str:
    try:
        decode_key(value)
    except KeyFormatError as exc:
        raise ValidationError(f"{field} is not a valid WireGuard key") from exc
    return value


def _address(value: str, version: int) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValidationError("Peer address is not a valid IP address") from exc
    if address.version != version:
        raise ValidationError("Peer address has the wrong address family")
    return f"{address}/{'32' if version == 4 else '128'}"


def _networks(values: tuple[str, ...], field: str) -> tuple[str, ...]:
    if not values:
        raise ValidationError(f"{field} cannot be empty")
    result: list[str] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError as exc:
            raise ValidationError(f"{field} contains an invalid network") from exc
        result.append(str(network))
    return tuple(result)


def render_client_config(profile: ClientProfile) -> str:
    """Render a complete client profile and validate it with the strict parser."""
    name = normalize_peer_name(profile.name)
    private_key = _key(profile.private_key, "PrivateKey")
    server_public_key = _key(profile.server_public_key, "PublicKey")
    preshared_key = _key(profile.preshared_key, "PresharedKey")
    address_v4 = _address(profile.address_v4, 4)
    addresses = [address_v4]
    if profile.address_v6:
        addresses.append(_address(profile.address_v6, 6))
    if not profile.dns:
        raise ValidationError("DNS cannot be empty")
    dns: list[str] = []
    for server in profile.dns:
        try:
            ipaddress.ip_address(server)
        except ValueError as exc:
            raise ValidationError("DNS entries must be IP addresses") from exc
        dns.append(server)
    parse_endpoint(profile.endpoint)
    allowed_ips = _networks(profile.allowed_ips, "AllowedIPs")
    if not 1 <= profile.persistent_keepalive <= 65535:
        raise ValidationError("PersistentKeepalive must be between 1 and 65535")
    lines = [
        f"# Peer: {name}",
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {', '.join(addresses)}",
        f"DNS = {', '.join(dns)}",
        "",
        "[Peer]",
        f"PublicKey = {server_public_key}",
        f"PresharedKey = {preshared_key}",
        f"Endpoint = {_single_line(profile.endpoint, 'Endpoint')}",
        f"AllowedIPs = {', '.join(allowed_ips)}",
        f"PersistentKeepalive = {profile.persistent_keepalive}",
        "",
    ]
    text = "\n".join(lines)
    parsed = parse_client_config(text)
    if not parsed.required_present():
        raise ValidationError("Rendered profile is missing required fields")
    return text


def parse_client_config(text: str) -> ParsedClientConfig:
    """Parse a one-interface, one-peer client profile with duplicate-key rejection."""
    if not isinstance(text, str) or not text.strip():
        raise ValidationError("Configuration is empty")
    sections: list[dict[str, str]] = []
    names: list[str] = []
    current: dict[str, str] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                raise ValidationError("Malformed section header")
            section = line[1:-1].strip()
            if section not in _CLIENT_KEYS:
                raise ValidationError(f"Unknown section: {section}")
            if section in names:
                raise ValidationError(f"Duplicate section: {section}")
            names.append(section)
            current = {}
            sections.append(current)
            continue
        if current is None:
            raise ValidationError("Key/value pair appears before any section")
        if "=" not in line:
            raise ValidationError("Configuration line is missing an equals sign")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key not in _CLIENT_KEYS[names[-1]]:
            raise ValidationError(f"Unsupported key {key} in section {names[-1]}")
        if key in current:
            raise ValidationError(f"Duplicate key: {key}")
        if not value:
            raise ValidationError(f"Empty value for {key}")
        current[key] = value
    if names != ["Interface", "Peer"] or len(sections) != 2:
        raise ValidationError("Client profile must contain exactly one Interface and one Peer")
    interface, peer = sections
    if not _REQUIRED_INTERFACE <= set(interface):
        raise ValidationError("Interface section is missing required keys")
    if not _REQUIRED_PEER <= set(peer):
        raise ValidationError("Peer section is missing required keys")
    _key(interface["PrivateKey"], "PrivateKey")
    _key(peer["PublicKey"], "PublicKey")
    _key(peer["PresharedKey"], "PresharedKey")
    for raw_address in interface["Address"].split(","):
        try:
            ipaddress.ip_interface(raw_address.strip())
        except ValueError as exc:
            raise ValidationError("Address contains an invalid interface address") from exc
    for dns_server in interface["DNS"].split(","):
        try:
            ipaddress.ip_address(dns_server.strip())
        except ValueError as exc:
            raise ValidationError("DNS contains an invalid address") from exc
    _networks(tuple(peer["AllowedIPs"].split(",")), "AllowedIPs")
    parse_endpoint(peer["Endpoint"])
    if not peer["PersistentKeepalive"].isdigit():
        raise ValidationError("PersistentKeepalive must be numeric")
    keepalive = int(peer["PersistentKeepalive"])
    if not 1 <= keepalive <= 65535:
        raise ValidationError("PersistentKeepalive is out of range")
    return ParsedClientConfig(interface=interface, peer=peer)


def render_server_config(
    *,
    private_key: str,
    address_v4: str,
    address_v6: str | None,
    listen_port: int,
    peers: tuple[ServerPeerConfig, ...],
) -> str:
    """Render the complete desired server configuration from database state."""
    _key(private_key, "Server PrivateKey")
    try:
        ipaddress.ip_interface(address_v4)
    except ValueError as exc:
        raise ValidationError("Server IPv4 address is invalid") from exc
    addresses = [address_v4]
    if address_v6:
        try:
            ipaddress.ip_interface(address_v6)
        except ValueError as exc:
            raise ValidationError("Server IPv6 address is invalid") from exc
        addresses.append(address_v6)
    if not 1 <= listen_port <= 65535:
        raise ValidationError("ListenPort must be between 1 and 65535")
    lines = [
        "# Managed by the Telegram WireGuard manager. Changes are overwritten.",
        "[Interface]",
        f"PrivateKey = {_single_line(private_key, 'Server PrivateKey')}",
        f"Address = {', '.join(addresses)}",
        f"ListenPort = {listen_port}",
        "",
    ]
    seen: set[str] = set()
    for peer in peers:
        public_key = _key(peer.public_key, "Peer PublicKey")
        if public_key in seen:
            raise ValidationError("Duplicate peer public key in server configuration")
        seen.add(public_key)
        if peer.preshared_key is not None:
            _key(peer.preshared_key, "Peer PresharedKey")
        allowed = _networks(peer.allowed_ips, "Peer AllowedIPs")
        lines.extend(
            [
                "[Peer]",
                f"PublicKey = {public_key}",
            ]
        )
        if peer.preshared_key is not None:
            lines.append(f"PresharedKey = {peer.preshared_key}")
        lines.extend([f"AllowedIPs = {', '.join(allowed)}", ""])
    return "\n".join(lines)


def config_filename(name: str, peer_id: int) -> str:
    """Return a portable, sanitised filename for a downloaded profile."""
    slug = _SLUG_RE.sub("-", name.lower()).strip("-")[:24] or "peer"
    return f"{slug}-{int(peer_id)}.conf"


def server_peer_allowed_ips(address_v4: str, address_v6: str | None) -> tuple[str, ...]:
    entries = [f"{ipaddress.ip_address(address_v4)}/32"]
    if address_v6:
        entries.append(f"{ipaddress.ip_address(address_v6)}/128")
    return tuple(entries)

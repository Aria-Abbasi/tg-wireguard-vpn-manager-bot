"""Shared validation helpers for names, endpoints, and interface identifiers."""

from __future__ import annotations

import ipaddress
import re

INTERFACE_RE = re.compile(r"^[A-Za-z0-9_=+.-]{1,15}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}$")
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class ValidationError(ValueError):
    """Raised when user or configuration input is unsafe or malformed."""


def normalize_peer_name(value: str) -> str:
    """Return a normalised peer name or reject characters unsafe for comments and files."""
    if not isinstance(value, str):
        raise ValidationError("Peer name must be text")
    if any(ch in value for ch in "\r\n\x00"):
        raise ValidationError("Peer name cannot contain line breaks or control characters")
    name = " ".join(value.strip().split())
    if not name:
        raise ValidationError("Peer name cannot be empty")
    if not _NAME_RE.match(name):
        raise ValidationError(
            "Peer name must start with a letter or digit and use letters, digits, spaces, dots, "
            "dashes, or underscores (maximum 32 characters)"
        )
    return name


def validate_interface(value: str) -> str:
    if not isinstance(value, str) or not INTERFACE_RE.match(value):
        raise ValidationError("Interface name contains unsupported characters")
    return value


def parse_endpoint(value: str) -> tuple[str, int]:
    """Validate a host:port endpoint and return its host and port parts."""
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        raise ValidationError("Endpoint must be a host:port value without whitespace")
    host: str
    port_text: str
    if value.startswith("["):
        closing = value.find("]")
        if closing <= 1 or closing + 2 > len(value) or value[closing + 1] != ":":
            raise ValidationError("Endpoint has an invalid bracketed IPv6 form")
        host = value[1:closing]
        port_text = value[closing + 2 :]
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ValidationError("Endpoint contains an invalid IPv6 address") from exc
    else:
        if value.count(":") != 1:
            raise ValidationError("Endpoint must contain exactly one port separator")
        host, port_text = value.rsplit(":", 1)
        if not host:
            raise ValidationError("Endpoint host is empty")
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            labels = host.rstrip(".").split(".")
            if not labels or not all(_HOST_LABEL_RE.match(label) for label in labels):
                raise ValidationError("Endpoint host is not a valid name or address") from None
    if not port_text.isdigit():
        raise ValidationError("Endpoint port must be numeric")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValidationError("Endpoint port must be between 1 and 65535")
    return host, port

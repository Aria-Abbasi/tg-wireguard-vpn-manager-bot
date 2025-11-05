"""Pydantic boundary validation for peer and guest input."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from db.models import GuestRequest, NewPeerRequest, parse_iso, to_iso, utcnow


def test_peer_name_is_normalised():
    request = NewPeerRequest(name="  Aria   laptop  ")
    assert request.name == "Aria laptop"


@pytest.mark.parametrize("name", ["", "\n", "bad\nname", "!danger", "x" * 40])
def test_peer_name_rejects_unsafe_values(name):
    with pytest.raises(ValidationError):
        NewPeerRequest(name=name)


def test_guest_request_validation():
    request = GuestRequest(hours=4, label="Visitor")
    assert request.label == "Visitor"
    assert GuestRequest(hours=1).label is None
    with pytest.raises(ValidationError):
        GuestRequest(hours=0)
    with pytest.raises(ValidationError):
        GuestRequest(hours=721)
    with pytest.raises(ValidationError):
        GuestRequest(hours=2, label="bad\nlabel")


def test_iso_roundtrip_is_utc():
    value = utcnow()
    encoded = to_iso(value)
    assert encoded.endswith("+00:00")
    assert parse_iso(encoded) == value.replace(microsecond=0)
    with pytest.raises(ValueError):
        parse_iso("2025-01-01T00:00:00")

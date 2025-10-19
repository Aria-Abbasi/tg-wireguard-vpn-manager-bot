"""Domain records and Pydantic validation for input boundaries."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from wg.validation import ValidationError, normalize_peer_name


def utcnow() -> datetime:
    return datetime.now(UTC)


def to_iso(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("Timestamps must be timezone-aware")
    return value.astimezone(UTC).isoformat(timespec="seconds")


def parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Stored timestamps must include a timezone")
    return parsed.astimezone(UTC)


class NewPeerRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=1, max_length=32)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        try:
            return normalize_peer_name(value)
        except ValidationError as exc:
            raise ValueError(str(exc)) from exc


class GuestRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    hours: int = Field(ge=1, le=168)
    label: str | None = Field(default=None, max_length=32)

    @field_validator("label")
    @classmethod
    def _validate_label(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        try:
            return normalize_peer_name(value)
        except ValidationError as exc:
            raise ValueError(str(exc)) from exc


@dataclass(frozen=True, slots=True)
class Peer:
    id: int
    name: str
    owner_id: int
    public_key: str
    private_key_enc: str
    preshared_key_enc: str | None
    address_v4: str
    address_v6: str | None
    enabled: bool
    is_guest: bool
    created_at: str
    updated_at: str
    expires_at: str | None
    last_handshake: int | None
    rx_bytes: int
    tx_bytes: int
    revoked_at: str | None

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None


@dataclass(frozen=True, slots=True)
class PeerInsert:
    name: str
    owner_id: int
    public_key: str
    private_key_enc: str
    preshared_key_enc: str | None
    enabled: bool
    is_guest: bool
    expires_at: str | None
    created_at: str


@dataclass(frozen=True, slots=True)
class PeerPage:
    peers: tuple[Peer, ...]
    page: int
    per_page: int
    total: int

    @property
    def pages(self) -> int:
        return max(1, math.ceil(self.total / self.per_page))

    @property
    def has_previous(self) -> bool:
        return self.page > 1

    @property
    def has_next(self) -> bool:
        return self.page < self.pages


@dataclass(frozen=True, slots=True)
class AuditEntry:
    id: int
    actor_id: int
    action: str
    peer_id: int | None
    detail: str
    created_at: str


@dataclass(frozen=True, slots=True)
class UserRecord:
    user_id: int
    username: str | None
    first_name: str | None
    is_admin: bool
    created_at: str
    last_seen_at: str

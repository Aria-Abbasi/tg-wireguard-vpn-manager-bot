"""Peer lifecycle service enforcing ownership, allocation, and encryption rules."""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from pydantic import ValidationError as PydanticValidationError

from config import Settings
from db.models import (
    GuestRequest,
    NewPeerRequest,
    Peer,
    PeerInsert,
    PeerPage,
    to_iso,
    utcnow,
)
from db.store import Store
from wg.config_renderer import ClientProfile, config_filename, render_client_config
from wg.crypto import DecryptionError, SecretBox, SecretBoxError
from wg.key_and_ipam import (
    IPAM,
    IPPoolExhausted,
    KeyFormatError,
    decode_key,
    derive_public_key,
    encode_key,
    generate_keypair,
)
from wg.qr import render_qr_png
from wg.validation import ValidationError


class PeerAdminError(RuntimeError):
    """Base class for user-facing peer administration failures."""


class PeerPermissionError(PeerAdminError):
    """Raised when an actor is neither the owner nor an administrator."""


class PeerUnavailable(PeerAdminError):
    """Raised when a peer is missing, revoked, or otherwise unusable."""


class GuestDisabled(PeerAdminError):
    """Raised when guest passes are disabled in configuration."""


class GuestDurationError(PeerAdminError):
    """Raised when a guest duration exceeds the configured maximum."""


@dataclass(frozen=True, slots=True)
class Preview:
    ipv4: str
    ipv6: str | None


class PeerAdminService:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        secrets: SecretBox,
        ipam: IPAM,
        *,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.settings = settings
        self.store = store
        self.secrets = secrets
        self.ipam = ipam
        self._clock = clock

    def _assert_manageable(self, peer: Peer, *, actor_id: int, is_admin: bool) -> None:
        if peer.revoked_at is not None:
            raise PeerUnavailable("That peer is already revoked")
        if not is_admin and peer.owner_id != actor_id:
            raise PeerPermissionError("Only the owner or an administrator can do that")

    def _allocator(self, used_v4, used_v6):
        allocation = self.ipam.allocate(used_v4, used_v6)
        return allocation.ipv4, allocation.ipv6

    async def preview_allocation(self) -> Preview:
        allocations = await self.store.list_allocations()
        used_v4 = [ip for ip, family in allocations if family == "ipv4"]
        used_v6 = [ip for ip, family in allocations if family == "ipv6"]
        try:
            allocation = self.ipam.allocate(used_v4, used_v6)
        except IPPoolExhausted as exc:
            raise PeerAdminError("No free addresses remain in the peer pool") from exc
        return Preview(ipv4=allocation.ipv4, ipv6=allocation.ipv6)

    async def _create(
        self,
        *,
        actor_id: int,
        name: str,
        is_guest: bool,
        expires_at: str | None,
        audit_action: str,
    ) -> Peer:
        try:
            normalized = NewPeerRequest(name=name).name
        except PydanticValidationError as exc:
            raise PeerAdminError("Peer name is invalid") from exc
        keys = generate_keypair()
        try:
            private_raw = decode_key(keys.private_key)
            preshared_raw = decode_key(keys.preshared_key)
        except KeyFormatError as exc:
            raise PeerAdminError("Key generation produced invalid material") from exc
        insert = PeerInsert(
            name=normalized,
            owner_id=actor_id,
            public_key=keys.public_key,
            private_key_enc=self.secrets.encrypt(private_raw),
            preshared_key_enc=self.secrets.encrypt(preshared_raw),
            enabled=True,
            is_guest=is_guest,
            expires_at=expires_at,
            created_at=to_iso(self._clock()),
        )
        try:
            peer = await self.store.create_peer(insert, self._allocator)
        except IPPoolExhausted as exc:
            raise PeerAdminError("No free addresses remain in the peer pool") from exc
        detail = f"{peer.name} {peer.address_v4}"
        if peer.address_v6:
            detail += f" {peer.address_v6}"
        if expires_at:
            detail += f" expires={expires_at}"
        await self.store.add_audit(actor_id, audit_action, peer.id, detail)
        return peer

    async def create_peer(self, actor_id: int, name: str) -> Peer:
        return await self._create(
            actor_id=actor_id,
            name=name,
            is_guest=False,
            expires_at=None,
            audit_action="peer.create",
        )

    async def create_guest(self, actor_id: int, hours: int, label: str | None) -> Peer:
        if not self.settings.guest_enabled:
            raise GuestDisabled("Guest passes are disabled on this server")
        try:
            request = GuestRequest(hours=hours, label=label)
        except PydanticValidationError as exc:
            raise GuestDurationError("Guest duration or label is invalid") from exc
        if request.hours > self.settings.guest_max_hours:
            raise GuestDurationError(
                f"Guest passes are limited to {self.settings.guest_max_hours} hours"
            )
        expiry = self._clock() + timedelta(hours=request.hours)
        name = request.label or f"guest-{actor_id}"
        peer = await self._create(
            actor_id=actor_id,
            name=name,
            is_guest=True,
            expires_at=to_iso(expiry),
            audit_action="guest.create",
        )
        return peer

    async def get_for_actor(self, peer_id: int, *, actor_id: int, is_admin: bool) -> Peer:
        peer = await self.store.get_peer(peer_id)
        if peer is None:
            raise PeerUnavailable("Peer not found")
        if not is_admin and peer.owner_id != actor_id:
            raise PeerPermissionError("Only the owner or an administrator can do that")
        return peer

    async def rotate_keys(self, peer_id: int, *, actor_id: int, is_admin: bool) -> Peer:
        peer = await self.get_for_actor(peer_id, actor_id=actor_id, is_admin=is_admin)
        self._assert_manageable(peer, actor_id=actor_id, is_admin=is_admin)
        keys = generate_keypair()
        try:
            private_raw = decode_key(keys.private_key)
            preshared_raw = decode_key(keys.preshared_key)
        except KeyFormatError as exc:
            raise PeerAdminError("Key generation produced invalid material") from exc
        changed = await self.store.rotate_keys(
            peer.id,
            keys.public_key,
            self.secrets.encrypt(private_raw),
            self.secrets.encrypt(preshared_raw),
            now=to_iso(self._clock()),
        )
        if not changed:
            raise PeerUnavailable("That peer is no longer available")
        await self.store.add_audit(actor_id, "peer.rotate", peer.id, peer.name)
        updated = await self.store.get_peer(peer.id)
        if updated is None:
            raise PeerUnavailable("Peer not found after rotation")
        return updated

    async def set_enabled(
        self, peer_id: int, enabled: bool, *, actor_id: int, is_admin: bool
    ) -> Peer:
        peer = await self.get_for_actor(peer_id, actor_id=actor_id, is_admin=is_admin)
        self._assert_manageable(peer, actor_id=actor_id, is_admin=is_admin)
        changed = await self.store.set_enabled(
            peer.id, enabled, now=to_iso(self._clock())
        )
        if not changed:
            raise PeerUnavailable("That peer is no longer available")
        await self.store.add_audit(
            actor_id, "peer.enable" if enabled else "peer.disable", peer.id, peer.name
        )
        updated = await self.store.get_peer(peer.id)
        if updated is None:
            raise PeerUnavailable("Peer not found after update")
        return updated

    async def revoke(self, peer_id: int, *, actor_id: int, is_admin: bool) -> bool:
        peer = await self.store.get_peer(peer_id)
        if peer is None:
            raise PeerUnavailable("Peer not found")
        if not is_admin and peer.owner_id != actor_id:
            raise PeerPermissionError("Only the owner or an administrator can do that")
        revoked = await self.store.revoke_peer(peer.id, now=to_iso(self._clock()))
        if revoked:
            await self.store.add_audit(actor_id, "peer.revoke", peer.id, peer.name)
        return revoked

    async def list_page(
        self,
        *,
        actor_id: int,
        is_admin: bool,
        page: int,
        scope: str,
    ) -> PeerPage:
        if scope not in {"all", "mine"}:
            raise PeerAdminError("Unknown peer list scope")
        if scope == "all" and not is_admin:
            raise PeerPermissionError("Only administrators can list every peer")
        requested = max(1, int(page))
        result = await self.store.list_peers(
            page=requested,
            per_page=6,
            owner_id=None if scope == "all" else actor_id,
        )
        pages = max(1, math.ceil(result.total / result.per_page))
        if requested > pages:
            result = await self.store.list_peers(
                page=pages,
                per_page=6,
                owner_id=None if scope == "all" else actor_id,
            )
        return result

    def render_client(self, peer: Peer) -> str:
        if peer.revoked_at is not None:
            raise PeerUnavailable("Revoked peers have no usable profile")
        try:
            private_raw = self.secrets.decrypt(peer.private_key_enc)
            preshared_raw = self.secrets.decrypt(peer.preshared_key_enc or "")
            private_key = encode_key(private_raw)
            preshared_key = encode_key(preshared_raw)
            server_public = derive_public_key(self.settings.wg_server_private_key)
        except (DecryptionError, SecretBoxError, KeyFormatError, ValidationError) as exc:
            raise PeerAdminError("Stored key material cannot be rendered") from exc
        profile = ClientProfile(
            name=peer.name,
            private_key=private_key,
            address_v4=peer.address_v4,
            address_v6=peer.address_v6,
            dns=self.settings.wg_dns,
            server_public_key=server_public,
            preshared_key=preshared_key,
            endpoint=self.settings.wg_endpoint,
            allowed_ips=self.settings.wg_allowed_ips,
            persistent_keepalive=self.settings.wg_persistent_keepalive,
        )
        return render_client_config(profile)

    def qr_png(self, peer: Peer) -> bytes:
        return render_qr_png(self.render_client(peer))

    @staticmethod
    def filename(peer: Peer) -> str:
        return config_filename(peer.name, peer.id)

    async def usage(self):
        allocations = await self.store.list_allocations()
        used_v4 = [ip for ip, family in allocations if family == "ipv4"]
        used_v6 = [ip for ip, family in allocations if family == "ipv6"]
        return self.ipam.usage(used_v4, used_v6)

    async def owner_label(self, owner_id: int) -> str:
        user = await self.store.get_user(owner_id)
        if user is None:
            return str(owner_id)
        return user.username or user.first_name or str(owner_id)

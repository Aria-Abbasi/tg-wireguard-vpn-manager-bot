"""Render, apply, and reconcile the complete WireGuard server configuration."""

from __future__ import annotations

import asyncio
import logging
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from config import Settings
from db.models import Peer, to_iso, utcnow
from db.store import Store
from wg.config_renderer import (
    ServerPeerConfig,
    render_server_config,
    server_peer_allowed_ips,
)
from wg.crypto import DecryptionError, SecretBox
from wg.driver import DriverError, WireGuardDriver
from wg.key_and_ipam import (
    KeyFormatError,
    decode_key,
    derive_public_key,
    encode_key,
)
from wg.validation import parse_endpoint

logger = logging.getLogger(__name__)


class SyncError(RuntimeError):
    """Raised when desired state cannot be applied; peer rows are not mutated."""


class SyncConfigurationError(SyncError):
    """Raised when stored key material or server settings cannot be rendered safely."""


class SyncParseError(SyncError):
    """Raised when wg show dump output is unusable."""


@dataclass(frozen=True, slots=True)
class DumpPeer:
    public_key: str
    latest_handshake: int
    rx_bytes: int
    tx_bytes: int
    allowed_ips: str


@dataclass(frozen=True, slots=True)
class DumpSnapshot:
    interface_public_key: str
    listen_port: int
    peers: dict[str, DumpPeer]
    malformed_lines: int


@dataclass(frozen=True, slots=True)
class SyncResult:
    config_peers: int
    installed_peers: int
    stats_updated: int
    unknown_public_keys: tuple[str, ...]
    missing_public_keys: tuple[str, ...]
    malformed_lines: int
    synced_at: str
    dry_run: bool


def parse_wg_dump(text: str, *, expected_public_key: str | None = None) -> DumpSnapshot:
    """Parse wg show dump output without trusting or logging the interface private key."""
    if not isinstance(text, str) or not text.strip():
        raise SyncParseError("wg show dump returned no interface data")
    lines = [line for line in text.splitlines() if line.strip()]
    header = lines[0].split("\t")
    if len(header) < 4:
        raise SyncParseError("wg show dump header is malformed")
    interface_public_key = header[1].strip()
    if expected_public_key is not None and interface_public_key != expected_public_key:
        raise SyncParseError("wg show dump belongs to a different server key")
    listen_port = int(header[2]) if header[2].isdigit() else 0
    peers: dict[str, DumpPeer] = {}
    malformed = 0
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) < 8:
            malformed += 1
            continue
        try:
            handshake = int(parts[4])
            rx_bytes = int(parts[5])
            tx_bytes = int(parts[6])
        except ValueError:
            malformed += 1
            continue
        public_key = parts[0].strip()
        if not public_key:
            malformed += 1
            continue
        peers[public_key] = DumpPeer(
            public_key=public_key,
            latest_handshake=max(0, handshake),
            rx_bytes=max(0, rx_bytes),
            tx_bytes=max(0, tx_bytes),
            allowed_ips=parts[3],
        )
    return DumpSnapshot(
        interface_public_key=interface_public_key,
        listen_port=listen_port,
        peers=peers,
        malformed_lines=malformed,
    )


class InterfaceSyncService:
    """Apply the database's desired peer set to the host interface atomically."""

    def __init__(
        self,
        store: Store,
        settings: Settings,
        secrets: SecretBox,
        driver: WireGuardDriver,
        *,
        clock=utcnow,
    ) -> None:
        self.store = store
        self.settings = settings
        self.secrets = secrets
        self.driver = driver
        self._clock = clock
        self._sync_lock = asyncio.Lock()

    def _decrypt(self, token: str | None, label: str) -> str:
        if not token:
            raise SyncConfigurationError(f"Peer {label} key material is missing")
        try:
            raw = self.secrets.decrypt(token)
        except DecryptionError as exc:
            raise SyncConfigurationError(
                f"Peer {label} key material cannot be decrypted with WG_SECRET_KEY"
            ) from exc
        if len(raw) != 32:
            raise SyncConfigurationError(
                f"Peer {label} key material is not a valid WireGuard key"
            )
        return encode_key(raw)

    def _server_peer(self, peer: Peer) -> ServerPeerConfig:
        preshared = self._decrypt(peer.preshared_key_enc, "preshared")
        try:
            psk = encode_key(decode_key(preshared))
        except (KeyFormatError, UnicodeDecodeError) as exc:
            raise SyncConfigurationError("Peer preshared key is invalid") from exc
        return ServerPeerConfig(
            public_key=peer.public_key,
            preshared_key=psk,
            allowed_ips=server_peer_allowed_ips(peer.address_v4, peer.address_v6),
        )

    def _render(self, peers: list[Peer]) -> tuple[str, str]:
        try:
            decode_key(self.settings.wg_server_private_key)
            server_public = derive_public_key(self.settings.wg_server_private_key)
        except (KeyFormatError, ValueError) as exc:
            raise SyncConfigurationError("WG_SERVER_PRIVATE_KEY is invalid") from exc
        prefix_v4 = self.settings.wg_ipv4_subnet.split("/")[1]
        address_v4 = f"{self.settings.server_ipv4}/{prefix_v4}"
        address_v6 = None
        if self.settings.server_ipv6 and self.settings.wg_ipv6_subnet:
            address_v6 = (
                f"{self.settings.server_ipv6}/{self.settings.wg_ipv6_subnet.split('/')[1]}"
            )
        _, listen_port = parse_endpoint(self.settings.wg_endpoint)
        server_peers = tuple(
            self._server_peer(peer) for peer in peers if peer.enabled and peer.is_active
        )
        config = render_server_config(
            private_key=self.settings.wg_server_private_key,
            address_v4=address_v4,
            address_v6=address_v6,
            listen_port=listen_port,
            peers=server_peers,
        )
        return config, server_public

    def _write_atomic(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            logger.warning("could not tighten state directory permissions")
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".conf", dir=path.parent
        )
        temporary_path = Path(temporary)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                descriptor = -1
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_path, path)
            os.chmod(path, 0o600)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary_path.exists():
                temporary_path.unlink()

    async def sync(self) -> SyncResult:
        """Serialise desired-state application so a stale sync cannot win a race."""
        async with self._sync_lock:
            return await self._sync_locked()

    async def _sync_locked(self) -> SyncResult:
        peers = await self.store.list_active_peers()
        config, server_public = self._render(peers)
        path = self.settings.server_config_path
        self._write_atomic(path, config)
        now = self._clock()
        try:
            await self.driver.sync_conf(self.settings.wg_interface, path)
            if self.driver.dry_run:
                logger.warning(
                    "WireGuard dry-run generated desired state without applying it",
                    extra={"peers": len([peer for peer in peers if peer.enabled])},
                )
                return SyncResult(
                    config_peers=len([peer for peer in peers if peer.enabled]),
                    installed_peers=0,
                    stats_updated=0,
                    unknown_public_keys=(),
                    missing_public_keys=(),
                    malformed_lines=0,
                    synced_at=to_iso(now),
                    dry_run=True,
                )
            dump = await self.driver.show_dump(self.settings.wg_interface)
        except DriverError as exc:
            logger.error(
                "WireGuard synchronization failed; database peer rows were left unchanged",
                extra={"error_type": type(exc).__name__},
            )
            raise SyncError("WireGuard synchronization failed") from exc
        snapshot = parse_wg_dump(dump, expected_public_key=server_public)
        enabled = [peer for peer in peers if peer.enabled and peer.is_active]
        known = {peer.public_key for peer in peers}
        measurements: dict[int, tuple[int | None, int, int]] = {}
        missing: list[str] = []
        for peer in enabled:
            measurement = snapshot.peers.get(peer.public_key)
            if measurement is None:
                missing.append(peer.public_key)
                continue
            measurements[peer.id] = (
                measurement.latest_handshake or None,
                measurement.rx_bytes,
                measurement.tx_bytes,
            )
        unknown = tuple(
            key
            for key in snapshot.peers
            if key not in known and key != snapshot.interface_public_key
        )
        if missing:
            logger.warning(
                "configured peers are absent from the interface dump",
                extra={"missing": len(missing)},
            )
        await self.store.apply_sync_results(measurements, to_iso(now))
        return SyncResult(
            config_peers=len(enabled),
            installed_peers=len(enabled) - len(missing),
            stats_updated=len(measurements),
            unknown_public_keys=unknown,
            missing_public_keys=tuple(missing),
            malformed_lines=snapshot.malformed_lines,
            synced_at=to_iso(now),
            dry_run=False,
        )

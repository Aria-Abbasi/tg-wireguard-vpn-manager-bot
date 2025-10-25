"""Dependency container shared by dispatcher handlers."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass, field

from bot.peer_admin import PeerAdminService
from config import Settings
from db.store import Store
from wg.crypto import SecretBox
from wg.driver import WireGuardDriver
from wg.interface_sync import InterfaceSyncService
from wg.key_and_ipam import IPAM


@dataclass(slots=True)
class AppContext:
    settings: Settings
    store: Store
    secrets: SecretBox
    ipam: IPAM
    driver: WireGuardDriver
    sync: InterfaceSyncService
    admin: PeerAdminService
    _actor_locks: dict[int, asyncio.Lock] = field(default_factory=dict, repr=False)
    _seen_operations: OrderedDict[tuple[str, int, int], None] = field(
        default_factory=OrderedDict, repr=False
    )

    @property
    def guest_enabled(self) -> bool:
        return self.settings.guest_enabled

    def actor_lock(self, actor_id: int) -> asyncio.Lock:
        """Return the per-actor lock that serialises state-consuming actions."""
        lock = self._actor_locks.get(actor_id)
        if lock is None:
            lock = asyncio.Lock()
            self._actor_locks[actor_id] = lock
        return lock

    def claim_operation(self, namespace: str, actor_id: int, source_id: int) -> bool:
        """Atomically claim a Telegram message/card for one state-changing action.

        Duplicate updates can be delivered with distinct update ids while carrying the same
        message or callback card. The key is intentionally in-process: SQLite remains the source
        of truth for peers, while this guard prevents a second concurrent click from consuming
        the same FSM confirmation.
        """
        key = (namespace, actor_id, source_id)
        if key in self._seen_operations:
            return False
        self._seen_operations[key] = None
        while len(self._seen_operations) > 4096:
            self._seen_operations.popitem(last=False)
        return True

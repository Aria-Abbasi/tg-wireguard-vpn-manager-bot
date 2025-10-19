"""Async SQLite store with WAL, foreign keys, and transactional allocation."""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from pathlib import Path

import aiosqlite

from db.models import (
    AuditEntry,
    Peer,
    PeerInsert,
    PeerPage,
    UserRecord,
    to_iso,
    utcnow,
)

SCHEMA_PATH = Path(__file__).with_name("schema.sql")


class StoreError(RuntimeError):
    """Base class for persistence failures."""


class PeerNotFound(StoreError):
    """Raised when a peer id does not exist."""


class AllocationConflict(StoreError):
    """Raised when concurrent writers keep colliding on an address or public key."""


Allocator = Callable[[Sequence[str], Sequence[str]], tuple[str, str | None]]


class Store:
    """A small repository layer over one WAL-enabled SQLite connection."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._connection: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

    @property
    def connection(self) -> aiosqlite.Connection:
        if self._connection is None:
            raise StoreError("Store is not connected")
        return self._connection

    async def connect(self) -> None:
        if self._connection is not None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = await aiosqlite.connect(self.path)
        connection.row_factory = aiosqlite.Row
        self._connection = connection
        await connection.execute("PRAGMA journal_mode=WAL")
        await connection.execute("PRAGMA foreign_keys=ON")
        await connection.execute("PRAGMA busy_timeout=5000")
        await connection.execute("PRAGMA synchronous=NORMAL")
        schema = SCHEMA_PATH.read_text(encoding="utf-8")
        await connection.executescript(schema)
        await connection.commit()

    async def close(self) -> None:
        if self._connection is not None:
            await self._connection.close()
            self._connection = None

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[aiosqlite.Connection]:
        """Run a write transaction with an immediate lock and explicit rollback."""
        connection = self.connection
        async with self._lock:
            await connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
            except BaseException:
                await connection.rollback()
                raise
            else:
                await connection.commit()

    async def _fetchone(
        self, sql: str, params: Sequence[object] = ()
    ) -> aiosqlite.Row | None:
        async with self._lock:
            cursor = await self.connection.execute(sql, tuple(params))
            row = await cursor.fetchone()
            await cursor.close()
            return row

    async def _fetchall(
        self, sql: str, params: Sequence[object] = ()
    ) -> list[aiosqlite.Row]:
        async with self._lock:
            cursor = await self.connection.execute(sql, tuple(params))
            rows = await cursor.fetchall()
            await cursor.close()
            return list(rows)

    @staticmethod
    async def _column(
        connection: aiosqlite.Connection, sql: str, params: Sequence[object] = ()
    ) -> list[str]:
        cursor = await connection.execute(sql, tuple(params))
        rows = await cursor.fetchall()
        await cursor.close()
        return [str(row[0]) for row in rows]

    async def _set_state(
        self, connection: aiosqlite.Connection, key: str, value: str, now: str
    ) -> None:
        await connection.execute(
            """
            INSERT INTO app_state (key, value, updated_at) VALUES (?, ?, ?)
            ON CONFLICT (key) DO UPDATE SET value = excluded.value,
                updated_at = excluded.updated_at
            """,
            (key, value, now),
        )

    @staticmethod
    def _row_to_peer(row: aiosqlite.Row) -> Peer:
        return Peer(
            id=int(row["id"]),
            name=str(row["name"]),
            owner_id=int(row["owner_id"]),
            public_key=str(row["public_key"]),
            private_key_enc=str(row["private_key_enc"]),
            preshared_key_enc=row["preshared_key_enc"],
            address_v4=str(row["address_v4"]),
            address_v6=row["address_v6"],
            enabled=bool(row["enabled"]),
            is_guest=bool(row["is_guest"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            expires_at=row["expires_at"],
            last_handshake=row["last_handshake"],
            rx_bytes=int(row["rx_bytes"]),
            tx_bytes=int(row["tx_bytes"]),
            revoked_at=row["revoked_at"],
        )

    # Users -----------------------------------------------------------------
    async def upsert_user(
        self,
        user_id: int,
        username: str | None,
        first_name: str | None,
        is_admin: bool,
        now: str | None = None,
    ) -> UserRecord:
        timestamp = now or to_iso(utcnow())
        async with self.transaction() as connection:
            await connection.execute(
                """
                INSERT INTO users (user_id, username, first_name, is_admin, created_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (user_id) DO UPDATE SET
                    username = excluded.username,
                    first_name = excluded.first_name,
                    is_admin = excluded.is_admin,
                    last_seen_at = excluded.last_seen_at
                """,
                (user_id, username, first_name, int(is_admin), timestamp, timestamp),
            )
        record = await self.get_user(user_id)
        if record is None:
            raise StoreError("User disappeared immediately after upsert")
        return record

    async def get_user(self, user_id: int) -> UserRecord | None:
        row = await self._fetchone("SELECT * FROM users WHERE user_id = ?", (user_id,))
        if row is None:
            return None
        return UserRecord(
            user_id=int(row["user_id"]),
            username=row["username"],
            first_name=row["first_name"],
            is_admin=bool(row["is_admin"]),
            created_at=str(row["created_at"]),
            last_seen_at=str(row["last_seen_at"]),
        )

    # Peers -----------------------------------------------------------------
    async def create_peer(self, data: PeerInsert, allocator: Allocator) -> Peer:
        for attempt in range(3):
            try:
                async with self.transaction() as tx:
                    used_v4 = await self._column(
                        tx, "SELECT ip FROM ip_allocations WHERE family = 'ipv4'"
                    )
                    used_v6 = await self._column(
                        tx, "SELECT ip FROM ip_allocations WHERE family = 'ipv6'"
                    )
                    address_v4, address_v6 = allocator(used_v4, used_v6)
                    cursor = await tx.execute(
                        """
                        INSERT INTO peers (
                            name, owner_id, public_key, private_key_enc, preshared_key_enc,
                            address_v4, address_v6, enabled, is_guest, created_at, updated_at,
                            expires_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            data.name,
                            data.owner_id,
                            data.public_key,
                            data.private_key_enc,
                            data.preshared_key_enc,
                            address_v4,
                            address_v6,
                            int(data.enabled),
                            int(data.is_guest),
                            data.created_at,
                            data.created_at,
                            data.expires_at,
                        ),
                    )
                    peer_id = cursor.lastrowid
                    await cursor.close()
                    if peer_id is None:
                        raise StoreError("Peer insert did not return an id")
                    await tx.execute(
                        """
                        INSERT INTO ip_allocations (ip, family, peer_id, allocated_at)
                        VALUES (?, 'ipv4', ?, ?)
                        """,
                        (address_v4, peer_id, data.created_at),
                    )
                    if address_v6 is not None:
                        await tx.execute(
                            """
                            INSERT INTO ip_allocations (ip, family, peer_id, allocated_at)
                            VALUES (?, 'ipv6', ?, ?)
                            """,
                            (address_v6, peer_id, data.created_at),
                        )
                    await self._set_state(tx, "pending_sync", "1", data.created_at)
            except sqlite3.IntegrityError as exc:
                if attempt == 2:
                    raise AllocationConflict(
                        "Address or public key allocation collided with another writer"
                    ) from exc
                continue
            peer = await self.get_peer(int(peer_id))
            if peer is None:
                raise StoreError("Peer disappeared immediately after creation")
            return peer
        raise AllocationConflict("Could not allocate a unique peer record")

    async def get_peer(self, peer_id: int) -> Peer | None:
        row = await self._fetchone("SELECT * FROM peers WHERE id = ?", (peer_id,))
        return self._row_to_peer(row) if row else None

    async def require_peer(self, peer_id: int) -> Peer:
        peer = await self.get_peer(peer_id)
        if peer is None:
            raise PeerNotFound(f"Peer {peer_id} does not exist")
        return peer

    async def list_peers(
        self,
        *,
        page: int = 1,
        per_page: int = 6,
        owner_id: int | None = None,
        include_revoked: bool = False,
        guests_only: bool = False,
    ) -> PeerPage:
        page = max(1, int(page))
        per_page = min(50, max(1, int(per_page)))
        conditions: list[str] = []
        params: list[object] = []
        if not include_revoked:
            conditions.append("revoked_at IS NULL")
        if owner_id is not None:
            conditions.append("owner_id = ?")
            params.append(owner_id)
        if guests_only:
            conditions.append("is_guest = 1")
        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        count_row = await self._fetchone(
            f"SELECT COUNT(*) AS total FROM peers {where}", params
        )
        total = int(count_row["total"]) if count_row else 0
        rows = await self._fetchall(
            f"SELECT * FROM peers {where} ORDER BY id ASC LIMIT ? OFFSET ?",
            [*params, per_page, (page - 1) * per_page],
        )
        peers = tuple(self._row_to_peer(row) for row in rows)
        return PeerPage(peers=peers, page=page, per_page=per_page, total=total)

    async def list_active_peers(self) -> list[Peer]:
        rows = await self._fetchall(
            "SELECT * FROM peers WHERE revoked_at IS NULL ORDER BY id ASC"
        )
        return [self._row_to_peer(row) for row in rows]

    async def list_allocations(self) -> list[tuple[str, str]]:
        rows = await self._fetchall("SELECT ip, family FROM ip_allocations ORDER BY ip ASC")
        return [(str(row["ip"]), str(row["family"])) for row in rows]

    async def count_peers(
        self,
        *,
        owner_id: int | None = None,
        include_revoked: bool = False,
        guests_only: bool = False,
        enabled_only: bool = False,
    ) -> int:
        conditions: list[str] = []
        params: list[object] = []
        if not include_revoked:
            conditions.append("revoked_at IS NULL")
        if owner_id is not None:
            conditions.append("owner_id = ?")
            params.append(owner_id)
        if guests_only:
            conditions.append("is_guest = 1")
        if enabled_only:
            conditions.append("enabled = 1")
        where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        row = await self._fetchone(f"SELECT COUNT(*) AS total FROM peers {where}", params)
        return int(row["total"]) if row else 0

    async def set_enabled(self, peer_id: int, enabled: bool, now: str | None = None) -> bool:
        timestamp = now or to_iso(utcnow())
        async with self.transaction() as connection:
            cursor = await connection.execute(
                """
                UPDATE peers SET enabled = ?, updated_at = ?
                WHERE id = ? AND revoked_at IS NULL
                """,
                (int(enabled), timestamp, peer_id),
            )
            changed = cursor.rowcount
            await cursor.close()
            if changed:
                await self._set_state(connection, "pending_sync", "1", timestamp)
        return bool(changed)

    async def rotate_keys(
        self,
        peer_id: int,
        public_key: str,
        private_key_enc: str,
        preshared_key_enc: str,
        now: str | None = None,
    ) -> bool:
        timestamp = now or to_iso(utcnow())
        async with self.transaction() as connection:
            cursor = await connection.execute(
                """
                UPDATE peers
                SET public_key = ?, private_key_enc = ?, preshared_key_enc = ?,
                    updated_at = ?, last_handshake = NULL, rx_bytes = 0, tx_bytes = 0
                WHERE id = ? AND revoked_at IS NULL
                """,
                (
                    public_key,
                    private_key_enc,
                    preshared_key_enc,
                    timestamp,
                    peer_id,
                ),
            )
            changed = cursor.rowcount
            await cursor.close()
            if changed:
                await self._set_state(connection, "pending_sync", "1", timestamp)
        return bool(changed)

    async def revoke_peer(self, peer_id: int, now: str | None = None) -> bool:
        timestamp = now or to_iso(utcnow())
        async with self.transaction() as connection:
            cursor = await connection.execute(
                """
                UPDATE peers
                SET revoked_at = ?, enabled = 0, updated_at = ?
                WHERE id = ? AND revoked_at IS NULL
                """,
                (timestamp, timestamp, peer_id),
            )
            changed = cursor.rowcount
            await cursor.close()
            if changed:
                await connection.execute(
                    "DELETE FROM ip_allocations WHERE peer_id = ?", (peer_id,)
                )
                await self._set_state(connection, "pending_sync", "1", timestamp)
        return bool(changed)

    async def expired_guest_peers(self, now: str | None = None) -> list[Peer]:
        timestamp = now or to_iso(utcnow())
        rows = await self._fetchall(
            """
            SELECT * FROM peers
            WHERE is_guest = 1 AND revoked_at IS NULL AND expires_at IS NOT NULL
              AND expires_at <= ?
            ORDER BY expires_at ASC
            """,
            (timestamp,),
        )
        return [self._row_to_peer(row) for row in rows]

    async def update_stats(
        self,
        peer_id: int,
        last_handshake: int | None,
        rx_bytes: int,
        tx_bytes: int,
    ) -> None:
        async with self.transaction() as connection:
            await connection.execute(
                """
                UPDATE peers SET last_handshake = ?, rx_bytes = ?, tx_bytes = ?
                WHERE id = ? AND revoked_at IS NULL
                """,
                (last_handshake, max(0, rx_bytes), max(0, tx_bytes), peer_id),
            )

    # Operational state -----------------------------------------------------
    async def get_state(self, key: str) -> str | None:
        row = await self._fetchone("SELECT value FROM app_state WHERE key = ?", (key,))
        return str(row["value"]) if row else None

    async def set_state(self, key: str, value: str, now: str | None = None) -> None:
        timestamp = now or to_iso(utcnow())
        async with self.transaction() as connection:
            await self._set_state(connection, key, value, timestamp)

    async def pending_sync(self) -> bool:
        return (await self.get_state("pending_sync")) == "1"

    async def mark_sync_success(self, now: str | None = None) -> None:
        timestamp = now or to_iso(utcnow())
        async with self.transaction() as connection:
            await self._set_state(connection, "pending_sync", "0", timestamp)
            await self._set_state(connection, "last_sync_at", timestamp, timestamp)
            await connection.execute("DELETE FROM app_state WHERE key = 'last_sync_error'")

    async def apply_sync_results(
        self,
        measurements: Mapping[int, tuple[int | None, int, int]],
        now: str | None = None,
    ) -> None:
        timestamp = now or to_iso(utcnow())
        async with self.transaction() as connection:
            if measurements:
                await connection.executemany(
                    """
                    UPDATE peers SET last_handshake = ?, rx_bytes = ?, tx_bytes = ?
                    WHERE id = ? AND revoked_at IS NULL
                    """,
                    [
                        (handshake, max(0, rx), max(0, tx), peer_id)
                        for peer_id, (handshake, rx, tx) in measurements.items()
                    ],
                )
            await self._set_state(connection, "pending_sync", "0", timestamp)
            await self._set_state(connection, "last_sync_at", timestamp, timestamp)
            await connection.execute("DELETE FROM app_state WHERE key = 'last_sync_error'")

    async def record_sync_failure(self, message: str, now: str | None = None) -> None:
        timestamp = now or to_iso(utcnow())
        async with self.transaction() as connection:
            await self._set_state(connection, "last_sync_error", message[:400], timestamp)
            await self._set_state(connection, "last_sync_attempt_at", timestamp, timestamp)

    async def schema_version(self) -> int:
        row = await self._fetchone("SELECT MAX(version) AS version FROM schema_migrations")
        return int(row["version"]) if row and row["version"] is not None else 0

    # Audit -----------------------------------------------------------------
    async def add_audit(
        self,
        actor_id: int,
        action: str,
        peer_id: int | None,
        detail: str = "",
        now: str | None = None,
    ) -> None:
        timestamp = now or to_iso(utcnow())
        async with self.transaction() as connection:
            await connection.execute(
                """
                INSERT INTO audit_log (actor_id, action, peer_id, detail, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (actor_id, action, peer_id, detail[:500], timestamp),
            )

    async def list_audit(self, limit: int = 50) -> list[AuditEntry]:
        limit = min(200, max(1, int(limit)))
        rows = await self._fetchall(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        )
        return [
            AuditEntry(
                id=int(row["id"]),
                actor_id=int(row["actor_id"]),
                action=str(row["action"]),
                peer_id=int(row["peer_id"]) if row["peer_id"] is not None else None,
                detail=str(row["detail"]),
                created_at=str(row["created_at"]),
            )
            for row in rows
        ]

    async def count_audit(self) -> int:
        row = await self._fetchone("SELECT COUNT(*) AS total FROM audit_log")
        return int(row["total"]) if row else 0

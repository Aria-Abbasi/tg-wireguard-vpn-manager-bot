"""SQLite persistence, transaction, pagination, and audit tests."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from db.models import to_iso
from tests.conftest import ADMIN_ID, MEMBER_ID


async def test_wal_foreign_keys_and_schema_are_enabled(store):
    cursor = await store.connection.execute("PRAGMA journal_mode")
    journal = await cursor.fetchone()
    await cursor.close()
    cursor = await store.connection.execute("PRAGMA foreign_keys")
    foreign_keys = await cursor.fetchone()
    await cursor.close()
    assert journal[0].lower() == "wal"
    assert foreign_keys[0] == 1
    assert await store.schema_version() == 1


async def test_peer_creation_encrypts_keys_and_records_allocations(context):
    peer = await context.admin.create_peer(ADMIN_ID, "Aria laptop")
    stored = await context.store.require_peer(peer.id)
    assert stored.name == "Aria laptop"
    assert stored.owner_id == ADMIN_ID
    assert stored.private_key_enc != stored.public_key
    assert "PRIVATE" not in stored.private_key_enc
    assert stored.address_v4 == "10.8.0.2"
    assert stored.address_v6 == "fd00:8::2"
    allocations = await context.store.list_allocations()
    assert {family for _ip, family in allocations} == {"ipv4", "ipv6"}
    audit = await context.store.list_audit()
    assert audit[0].action == "peer.create"
    assert await context.store.pending_sync() is True


async def test_revoke_releases_address_and_is_idempotent(context):
    first = await context.admin.create_peer(ADMIN_ID, "First")
    second = await context.admin.create_peer(ADMIN_ID, "Second")
    assert first.address_v4 != second.address_v4
    assert await context.admin.revoke(first.id, actor_id=ADMIN_ID, is_admin=True) is True
    assert await context.admin.revoke(first.id, actor_id=ADMIN_ID, is_admin=True) is False
    assert await context.store.list_allocations() == [
        (second.address_v4, "ipv4"),
        (second.address_v6, "ipv6"),
    ]
    third = await context.admin.create_peer(ADMIN_ID, "Third")
    assert third.address_v4 == first.address_v4
    assert third.address_v6 == first.address_v6
    revoked = await context.store.get_peer(first.id)
    assert revoked is not None and revoked.revoked_at is not None


async def test_pagination_and_owner_scoping(context):
    for index in range(7):
        await context.admin.create_peer(ADMIN_ID, f"Admin peer {index}")
    await context.admin.create_peer(MEMBER_ID, "Member peer")
    first = await context.store.list_peers(page=1, per_page=6)
    second = await context.store.list_peers(page=2, per_page=6)
    assert first.total == 8
    assert len(first.peers) == 6
    assert len(second.peers) == 2
    assert first.pages == 2
    assert first.has_next and not first.has_previous
    assert second.has_previous and not second.has_next
    mine = await context.store.list_peers(page=1, per_page=6, owner_id=MEMBER_ID)
    assert mine.total == 1
    assert mine.peers[0].owner_id == MEMBER_ID
    admin_page = await context.admin.list_page(
        actor_id=ADMIN_ID, is_admin=True, page=99, scope="all"
    )
    assert admin_page.page == 2


async def test_rotation_and_interface_statistics(context):
    peer = await context.admin.create_peer(ADMIN_ID, "Rotating peer")
    original_public = peer.public_key
    rotated = await context.admin.rotate_keys(peer.id, actor_id=ADMIN_ID, is_admin=True)
    assert rotated.public_key != original_public
    await context.store.update_stats(peer.id, 1700000000, 2048, 4096)
    updated = await context.store.require_peer(peer.id)
    assert updated.last_handshake == 1700000000
    assert updated.rx_bytes == 2048
    assert updated.tx_bytes == 4096
    assert updated.private_key_enc != peer.private_key_enc


async def test_guest_expiry_query_and_revocation_audit(context):
    guest = await context.admin.create_guest(ADMIN_ID, 1, "Visitor")
    assert guest.is_guest is True
    assert guest.expires_at is not None
    future = to_iso(datetime.now(UTC) + timedelta(hours=2))
    due = await context.store.expired_guest_peers(future)
    assert [peer.id for peer in due] == [guest.id]
    assert await context.store.expired_guest_peers(to_iso(datetime.now(UTC))) == []
    assert await context.store.revoke_peer(guest.id) is True
    assert await context.store.expired_guest_peers(future) == []
    audit = await context.store.list_audit()
    assert any(entry.action == "guest.create" for entry in audit)


async def test_app_state_roundtrip_and_sync_flags(context):
    await context.store.set_state("custom", "value")
    assert await context.store.get_state("custom") == "value"
    assert await context.store.get_state("missing") is None
    await context.admin.create_peer(ADMIN_ID, "State peer")
    assert await context.store.pending_sync() is True
    await context.store.mark_sync_success("2025-01-01T00:00:00+00:00")
    assert await context.store.pending_sync() is False
    assert await context.store.get_state("last_sync_at") == "2025-01-01T00:00:00+00:00"
    await context.store.record_sync_failure("driver unavailable")
    assert await context.store.get_state("last_sync_error") == "driver unavailable"
    assert await context.store.pending_sync() is False


async def test_foreign_key_constraint_is_enforced(store):
    with pytest.raises(sqlite3.IntegrityError):
        async with store.transaction() as connection:
            await connection.execute(
                "INSERT INTO ip_allocations (ip, family, peer_id, allocated_at) "
                "VALUES ('10.8.0.99', 'ipv4', 9999, '2025-01-01T00:00:00+00:00')"
            )


async def test_pending_peer_page_handles_empty_store(store):
    page = await store.list_peers(page=1, per_page=6)
    assert page.total == 0
    assert page.peers == ()
    assert page.pages == 1
    assert not page.has_next


async def test_count_queries_and_audit_totals(context):
    peer = await context.admin.create_peer(ADMIN_ID, "Counted peer")
    await context.admin.create_peer(MEMBER_ID, "Member counted")
    assert await context.store.count_peers() == 2
    assert await context.store.count_peers(owner_id=ADMIN_ID) == 1
    assert await context.store.count_peers(enabled_only=True) == 2
    await context.admin.revoke(peer.id, actor_id=ADMIN_ID, is_admin=True)
    assert await context.store.count_peers() == 1
    assert await context.store.count_peers(include_revoked=True) == 2
    assert await context.store.count_audit() == 3

"""Scheduled guest expiry, restart safety, and notification tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from aiogram import Bot

from bot.peer_admin import PeerAdminService
from db.models import to_iso
from db.store import Store
from scheduler.jobs import BotScheduler, schedule_preview
from tests.conftest import (
    ADMIN_ID,
    TEST_TOKEN,
    FakeTelegramSession,
    build_context,
    make_dump,
)
from wg.crypto import SecretBox
from wg.driver import DryRunDriver
from wg.key_and_ipam import IPAM


def future(hours: int = 2) -> datetime:
    return datetime.now(UTC) + timedelta(hours=hours)


async def test_due_guest_is_revoked_and_notified_once(settings, store, driver):
    session = FakeTelegramSession()
    bot = Bot(token=TEST_TOKEN, session=session)
    context = build_context(settings, store, driver)
    admin = PeerAdminService(
        settings, store, SecretBox.from_key(settings.wg_secret_key), IPAM(settings.wg_ipv4_subnet)
    )
    guest = await admin.create_guest(ADMIN_ID, 1, "Visitor")
    driver.dump = make_dump(settings, [])
    scheduler = BotScheduler(context, context.sync, bot=bot, clock=lambda: future(2))
    first = await scheduler.tick()
    assert [peer.id for peer in first.revoked_peers] == [guest.id]
    assert first.notified == 1
    assert first.sync_error is None
    stored = await store.require_peer(guest.id)
    assert stored.revoked_at is not None
    assert await store.list_allocations() == []
    again = await scheduler.tick()
    assert again.revoked_peers == ()
    assert again.notified == 0
    sends = session.named("SendMessage")
    assert len([message for message in sends if "expired" in (message.text or "")]) == 1
    audits = [entry for entry in await store.list_audit() if entry.action == "guest.expire"]
    assert len(audits) == 1
    await bot.session.close()


async def test_expiry_survives_store_restart(settings, driver):
    first_store = Store(settings.database_path)
    await first_store.connect()
    admin = PeerAdminService(
        settings,
        first_store,
        SecretBox.from_key(settings.wg_secret_key),
        IPAM(settings.wg_ipv4_subnet, settings.wg_ipv6_subnet),
    )
    guest = await admin.create_guest(ADMIN_ID, 1, "Restart guest")
    await first_store.close()

    reopened = Store(settings.database_path)
    await reopened.connect()
    context = build_context(settings, reopened, driver)
    driver.dump = make_dump(settings, [])
    scheduler = BotScheduler(context, context.sync, bot=None, clock=lambda: future(2))
    report = await scheduler.tick()
    assert [peer.id for peer in report.revoked_peers] == [guest.id]
    stored = await reopened.require_peer(guest.id)
    assert stored.revoked_at is not None
    assert report.notified == 0
    await reopened.close()


async def test_sync_failure_is_recorded_and_pending_remains(settings, store, driver):
    context = build_context(settings, store, driver)
    admin = context.admin
    await admin.create_guest(ADMIN_ID, 1, "Failing guest")
    driver.fail_sync = True
    scheduler = BotScheduler(context, context.sync, clock=lambda: future(2))
    report = await scheduler.tick()
    assert report.sync_error is not None
    assert len(report.revoked_peers) == 1
    assert await store.pending_sync() is True
    assert await store.get_state("last_sync_error") is not None


async def test_dry_run_scheduler_never_claims_installation(settings, store):
    driver = DryRunDriver(settings.wg_state_dir)
    context = build_context(settings, store, driver)
    await context.admin.create_guest(ADMIN_ID, 1, "Dry guest")
    scheduler = BotScheduler(context, context.sync, clock=lambda: future(2))
    report = await scheduler.tick()
    assert report.sync_result is not None
    assert report.sync_result.dry_run is True
    assert report.sync_result.installed_peers == 0
    assert await store.pending_sync() is True


def test_schedule_preview_and_next_run_before_start(settings, store, driver):
    context = build_context(settings, store, driver)
    scheduler = BotScheduler(context, context.sync)
    assert scheduler.next_sync_at() is None
    now = datetime(2025, 10, 13, 10, 18, tzinfo=UTC)
    assert schedule_preview(60, now) == now + timedelta(seconds=60)
    assert to_iso(now).endswith("+00:00")

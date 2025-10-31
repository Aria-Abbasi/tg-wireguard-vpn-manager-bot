"""Periodic reconciliation and idempotent guest expiry."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from aiogram import Bot
from aiogram.exceptions import TelegramAPIError
from apscheduler.schedulers.asyncio import AsyncIOScheduler

from bot.context import AppContext
from db.models import Peer, to_iso, utcnow
from wg.interface_sync import InterfaceSyncService, SyncError, SyncResult

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class TickReport:
    revoked_peers: tuple[Peer, ...]
    notified: int
    sync_result: SyncResult | None
    sync_error: str | None
    synced_at: str


class BotScheduler:
    """Run guest expiry and interface reconciliation on a fixed interval."""

    def __init__(
        self,
        context: AppContext,
        sync: InterfaceSyncService,
        *,
        bot: Bot | None = None,
        clock=utcnow,
    ) -> None:
        self.context = context
        self.sync = sync
        self.bot = bot
        self._clock = clock
        self._scheduler: AsyncIOScheduler | None = None

    async def expire_due_guests(self, now: datetime | None = None) -> list[Peer]:
        moment = now or self._clock()
        due = await self.context.store.expired_guest_peers(to_iso(moment))
        revoked: list[Peer] = []
        for peer in due:
            changed = await self.context.store.revoke_peer(peer.id, now=to_iso(moment))
            if not changed:
                continue
            await self.context.store.add_audit(
                0,
                "guest.expire",
                peer.id,
                f"{peer.name} expired at {peer.expires_at}",
                now=to_iso(moment),
            )
            revoked.append(peer)
        return revoked

    async def _notify(self, peers: list[Peer]) -> int:
        if self.bot is None:
            return 0
        notified = 0
        for peer in peers:
            try:
                await self.bot.send_message(
                    peer.owner_id,
                    f"Guest pass {peer.name} expired and was revoked. "
                    "Its address is available for reuse.",
                )
            except TelegramAPIError:
                logger.warning(
                    "could not notify guest owner",
                    extra={"user_id": peer.owner_id, "peer_id": peer.id},
                )
            else:
                notified += 1
        return notified

    async def tick(self) -> TickReport:
        now = self._clock()
        revoked = await self.expire_due_guests(now)
        sync_result: SyncResult | None = None
        sync_error: str | None = None
        try:
            sync_result = await self.sync.sync()
        except SyncError as exc:
            sync_error = str(exc)
            await self.context.store.record_sync_failure(
                f"{type(exc).__name__}: {sync_error}", now=to_iso(now)
            )
            logger.error(
                "scheduled interface sync failed",
                extra={"error_type": type(exc).__name__},
            )
        notified = await self._notify(revoked)
        return TickReport(
            revoked_peers=tuple(revoked),
            notified=notified,
            sync_result=sync_result,
            sync_error=sync_error,
            synced_at=to_iso(now),
        )

    def start(self) -> None:
        if self._scheduler is not None:
            return
        scheduler = AsyncIOScheduler(timezone=UTC)
        scheduler.add_job(
            self.tick,
            trigger="interval",
            seconds=self.context.settings.sync_interval_seconds,
            id="wg-reconcile",
            name="Reconcile WireGuard interface and expire guest passes",
            max_instances=1,
            coalesce=True,
            next_run_time=datetime.now(UTC),
        )
        scheduler.start()
        self._scheduler = scheduler
        logger.info(
            "scheduler started",
            extra={"interval_seconds": self.context.settings.sync_interval_seconds},
        )

    def next_sync_at(self) -> datetime | None:
        if self._scheduler is None:
            return None
        job = self._scheduler.get_job("wg-reconcile")
        if job is None or job.next_run_time is None:
            return None
        return job.next_run_time

    async def shutdown(self) -> None:
        if self._scheduler is None:
            return
        self._scheduler.shutdown(wait=False)
        self._scheduler = None
        logger.info("scheduler stopped")


def schedule_preview(interval_seconds: int, now: datetime | None = None) -> datetime:
    moment = now or datetime.now(UTC)
    return moment + timedelta(seconds=interval_seconds)

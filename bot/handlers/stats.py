"""Interface and allocation statistics."""

from __future__ import annotations

import logging
from datetime import timedelta

from aiogram import Bot, F, Router
from aiogram.enums import ChatAction
from aiogram.filters import Command
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from bot.context import AppContext
from bot.formatting import (
    clip,
    format_timestamp,
    handshake_age,
    html,
    human_bytes,
    peer_status,
)
from bot.handlers.common import answer_callback, edit_or_send
from bot.keyboards import NavCB
from db.models import parse_iso, to_iso, utcnow
from wg.driver import DriverError
from wg.interface_sync import SyncError, parse_wg_dump
from wg.key_and_ipam import KeyFormatError, derive_public_key

logger = logging.getLogger(__name__)
router = Router(name="stats")


def _stats_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="Refresh", callback_data=NavCB(view="stats").pack())],
            [InlineKeyboardButton(text="Main menu", callback_data=NavCB(view="menu").pack())],
        ]
    )


async def _interface_state(context: AppContext) -> str:
    if context.driver.dry_run:
        return "dry-run (not applied)"
    try:
        dump = await context.driver.show_dump(context.settings.wg_interface)
    except DriverError:
        logger.warning("could not read interface state", exc_info=True)
        return "unavailable"
    try:
        server_public = derive_public_key(context.settings.wg_server_private_key)
        snapshot = parse_wg_dump(dump, expected_public_key=server_public)
    except (SyncError, KeyFormatError):
        logger.warning("could not parse interface state", exc_info=True)
        return "unavailable"
    return f"up, {len(snapshot.peers)} peer(s) installed"


async def build_stats(context: AppContext) -> str:
    peers = await context.store.list_active_peers()
    now = utcnow()
    statuses = [peer_status(peer, now) for peer in peers]
    usage = await context.admin.usage()
    last_sync = await context.store.get_state("last_sync_at")
    pending = await context.store.pending_sync()
    last_error = await context.store.get_state("last_sync_error")
    transfer = sum(peer.rx_bytes + peer.tx_bytes for peer in peers)
    latest = max((peer.last_handshake or 0 for peer in peers), default=0)
    latest_text = handshake_age(
        max(peers, key=lambda peer: peer.last_handshake or 0), now
    ) if latest and peers else "never"
    lines = [
        "<b>WireGuard statistics</b>",
        "",
        f"Interface: <b>{html(await _interface_state(context))}</b>",
        f"Peers: {len(peers)} active, {sum(1 for p in statuses if p == 'online')} online, "
        f"{sum(1 for p in statuses if p == 'idle')} idle",
        f"Guests: {sum(1 for peer in peers if peer.is_guest)}",
        f"Transfer: {human_bytes(transfer)} total, latest handshake {html(latest_text)}",
        "",
        f"IPv4 pool: {usage.used_ipv4}/{usage.capacity_ipv4} allocated",
    ]
    if usage.capacity_ipv6:
        lines.append(f"IPv6 pool: {usage.used_ipv6}/{usage.capacity_ipv6} allocated")
    else:
        lines.append("IPv6 pool: disabled")
    next_sync_text = "waiting for the first scheduled run"
    if pending:
        next_sync_text = "due now (changes pending)"
    elif last_sync:
        try:
            next_sync_text = format_timestamp(
                to_iso(
                    parse_iso(last_sync)
                    + timedelta(seconds=context.settings.sync_interval_seconds)
                )
            )
        except ValueError:
            next_sync_text = "unknown"
    lines.extend(
        [
            "",
            f"Last successful sync: {html(format_timestamp(last_sync))}",
            f"Next scheduled sync: {html(next_sync_text)}",
            f"Pending changes: {'yes' if pending else 'no'}",
            f"Sync interval: {context.settings.sync_interval_seconds}s",
        ]
    )
    if last_error:
        lines.append(f"Last sync error: <code>{html(last_error)}</code>")
    if context.driver.dry_run:
        lines.append("")
        lines.append(
            "Dry-run is active. Counters from wg show are unavailable and no peer is installed."
        )
    return clip("\n".join(lines))


@router.message(Command("stats"))
async def cmd_stats(
    message: Message,
    context: AppContext,
    bot: Bot,
) -> None:
    await bot.send_chat_action(message.chat.id, ChatAction.TYPING)
    await bot.send_message(
        message.chat.id,
        await build_stats(context),
        reply_markup=_stats_keyboard(),
    )


@router.callback_query(NavCB.filter(F.view == "stats"))
async def on_stats(
    callback: CallbackQuery,
    context: AppContext,
    bot: Bot,
) -> None:
    await answer_callback(bot, callback)
    await edit_or_send(bot, callback, await build_stats(context), _stats_keyboard())
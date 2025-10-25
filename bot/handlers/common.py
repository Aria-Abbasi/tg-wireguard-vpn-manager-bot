"""Shared response helpers for routers."""

from __future__ import annotations

import logging

from aiogram import Bot
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
from aiogram.types import BufferedInputFile, CallbackQuery

from bot.context import AppContext
from bot.formatting import clip, html
from bot.peer_admin import PeerAdminService
from db.models import Peer
from wg.interface_sync import SyncError

logger = logging.getLogger(__name__)


async def answer_callback(
    bot: Bot,
    callback: CallbackQuery,
    text: str | None = None,
    *,
    alert: bool = False,
) -> None:
    try:
        await bot.answer_callback_query(callback.id, text=text, show_alert=alert)
    except TelegramAPIError:
        logger.warning("could not answer callback query")


async def edit_or_send(
    bot: Bot,
    callback: CallbackQuery,
    text: str,
    reply_markup=None,
) -> None:
    text = clip(text)
    if callback.message is not None:
        try:
            await bot.edit_message_text(
                chat_id=callback.message.chat.id,
                message_id=callback.message.message_id,
                text=text,
                reply_markup=reply_markup,
                parse_mode=ParseMode.HTML,
            )
            return
        except TelegramBadRequest:
            logger.info("message edit was rejected; sending a fresh message")
    try:
        await bot.send_message(
            callback.from_user.id,
            text,
            reply_markup=reply_markup,
            parse_mode=ParseMode.HTML,
        )
    except TelegramAPIError:
        logger.warning("could not send fallback message")


def profile_caption(peer: Peer, *, extra: str = "") -> str:
    lines = [
        f"<b>{html(peer.name)}</b>",
        f"IPv4: <code>{html(peer.address_v4)}</code>",
    ]
    if peer.address_v6:
        lines.append(f"IPv6: <code>{html(peer.address_v6)}</code>")
    if peer.expires_at:
        lines.append(f"Expires: <code>{html(peer.expires_at)}</code>")
    if extra:
        lines.append(html(extra))
    return "\n".join(lines)


async def send_profile_document(
    bot: Bot,
    chat_id: int,
    admin: PeerAdminService,
    peer: Peer,
) -> None:
    config = admin.render_client(peer)
    document = BufferedInputFile(config.encode("utf-8"), filename=admin.filename(peer))
    await bot.send_document(
        chat_id=chat_id,
        document=document,
        caption=profile_caption(peer, extra="WireGuard profile. Treat this file as a secret."),
        parse_mode=ParseMode.HTML,
        protect_content=True,
    )


async def send_profile_qr(
    bot: Bot,
    chat_id: int,
    admin: PeerAdminService,
    peer: Peer,
) -> None:
    png = admin.qr_png(peer)
    photo = BufferedInputFile(png, filename=f"peer-{peer.id}-qr.png")
    await bot.send_photo(
        chat_id=chat_id,
        photo=photo,
        caption=profile_caption(peer, extra="Scan this QR code in the WireGuard app."),
        parse_mode=ParseMode.HTML,
        protect_content=True,
    )


async def send_profile_artifacts(
    bot: Bot,
    chat_id: int,
    admin: PeerAdminService,
    peer: Peer,
) -> None:
    await send_profile_document(bot, chat_id, admin, peer)
    await send_profile_qr(bot, chat_id, admin, peer)


async def sync_after_change(context: AppContext) -> str:
    """Apply desired state and return a user-safe note when it is deferred."""
    try:
        result = await context.sync.sync()
    except SyncError:
        logger.warning("interface sync failed; the scheduler will retry", exc_info=True)
        return "Interface sync is pending; the scheduler will retry automatically."
    if result.dry_run:
        return "Dry-run mode: the profile was generated but not applied to the interface."
    return ""

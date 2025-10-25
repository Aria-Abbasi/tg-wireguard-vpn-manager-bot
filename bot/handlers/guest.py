"""Time-limited guest pass creation."""

from __future__ import annotations

import logging

from aiogram import Bot, F, Router
from aiogram.enums import ChatAction
from aiogram.exceptions import TelegramAPIError
from aiogram.filters import Command, CommandObject
from aiogram.fsm.context import FSMContext
from aiogram.types import CallbackQuery, Message
from pydantic import ValidationError as PydanticValidationError

from bot.context import AppContext
from bot.formatting import html
from bot.handlers.common import (
    answer_callback,
    edit_or_send,
    send_profile_artifacts,
    sync_after_change,
)
from bot.keyboards import NavCB, back_to_list_keyboard
from bot.peer_admin import GuestDisabled, GuestDurationError, PeerAdminError
from bot.states import GuestFlow
from db.models import GuestRequest, Peer

logger = logging.getLogger(__name__)
router = Router(name="guest")


async def _typing(bot: Bot, chat_id: int) -> None:
    await bot.send_chat_action(chat_id, ChatAction.TYPING)


def _guest_question(context: AppContext) -> str:
    return (
        "<b>Guest pass</b>\n\n"
        f"How many hours should the pass last? Enter a whole number from 1 to "
        f"{context.settings.guest_max_hours}. Send /cancel to stop."
    )


async def _finish_guest(
    bot: Bot,
    chat_id: int,
    context: AppContext,
    actor_id: int,
    hours: int,
    label: str | None,
    *,
    source_id: int,
) -> Peer | None:
    if not context.claim_operation("guest.create", actor_id, source_id):
        return None
    async with context.actor_lock(actor_id):
        try:
            peer = await context.admin.create_guest(actor_id, hours, label)
        except GuestDisabled as exc:
            await bot.send_message(chat_id, html(str(exc)))
            return None
        except (GuestDurationError, PeerAdminError) as exc:
            await bot.send_message(chat_id, f"Guest pass not created: {html(str(exc))}")
            return None
    note = await sync_after_change(context)
    expires = peer.expires_at or "unknown"
    delivery = (
        "The profile and QR code follow in separate messages."
        if chat_id == actor_id
        else "The profile and QR code are sent to your private chat."
    )
    text = (
        "<b>Guest pass created</b>\n\n"
        f"Label: <b>{html(peer.name)}</b>\n"
        f"IPv4: <code>{html(peer.address_v4)}</code>\n"
        f"Expires: <code>{html(expires)}</code>\n\n"
        f"{delivery} The peer is revoked automatically at expiry."
    )
    if note:
        text += f"\n\n{html(note)}"
    await bot.send_message(
        chat_id,
        text,
        reply_markup=back_to_list_keyboard(1, "mine"),
    )
    try:
        await send_profile_artifacts(bot, actor_id, context.admin, peer)
    except TelegramAPIError:
        logger.warning(
            "could not deliver guest profile privately",
            extra={"user_id": actor_id, "peer_id": peer.id},
        )
        await bot.send_message(
            chat_id,
            "The guest was created, but I could not send the profile privately. "
            "Open a private chat with me and use /mypeers to retrieve it.",
        )
    return peer


@router.message(Command("guest"))
async def cmd_guest(
    message: Message,
    command: CommandObject,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
) -> None:
    if not context.settings.guest_enabled:
        await bot.send_message(message.chat.id, "Guest passes are disabled on this server.")
        return
    await _typing(bot, message.chat.id)
    await state.clear()
    argument = (command.args or "").strip()
    if not argument:
        await state.set_state(GuestFlow.hours)
        await bot.send_message(message.chat.id, _guest_question(context))
        return
    parts = argument.split(maxsplit=1)
    try:
        hours = int(parts[0])
        request = GuestRequest(hours=hours, label=parts[1] if len(parts) > 1 else None)
    except (ValueError, PydanticValidationError):
        await bot.send_message(
            message.chat.id,
            f"Usage: /guest &lt;hours&gt; [label], where hours is 1-"
            f"{context.settings.guest_max_hours}.",
        )
        return
    await _finish_guest(
        bot,
        message.chat.id,
        context,
        message.from_user.id,
        request.hours,
        request.label,
        source_id=message.message_id,
    )


@router.message(GuestFlow.hours, F.text)
async def receive_hours(
    message: Message,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
) -> None:
    try:
        hours = int((message.text or "").strip())
    except ValueError:
        await bot.send_message(
            message.chat.id,
            f"Enter a whole number from 1 to {context.settings.guest_max_hours}, or /cancel.",
        )
        return
    if not 1 <= hours <= context.settings.guest_max_hours:
        await bot.send_message(
            message.chat.id,
            f"Hours must be between 1 and {context.settings.guest_max_hours}, or /cancel.",
        )
        return
    await state.update_data(hours=hours)
    await state.set_state(GuestFlow.label)
    await bot.send_message(
        message.chat.id,
        "Send a short label for the guest, or /skip to use the default.",
    )


@router.message(GuestFlow.label, Command("skip"))
async def skip_label(
    message: Message,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
) -> None:
    data = await state.get_data()
    hours = data.get("hours")
    if not isinstance(hours, int):
        await state.clear()
        await bot.send_message(message.chat.id, "Guest flow expired. Use /guest again.")
        return
    await state.clear()
    await _finish_guest(
        bot,
        message.chat.id,
        context,
        message.from_user.id,
        hours,
        None,
        source_id=message.message_id,
    )


@router.message(GuestFlow.label, F.text)
async def receive_label(
    message: Message,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
) -> None:
    data = await state.get_data()
    hours = data.get("hours")
    if not isinstance(hours, int):
        await state.clear()
        await bot.send_message(message.chat.id, "Guest flow expired. Use /guest again.")
        return
    try:
        request = GuestRequest(hours=hours, label=message.text or "")
    except PydanticValidationError:
        await bot.send_message(
            message.chat.id,
            "That label is not valid. Use 1-32 letters, digits, spaces, dots, dashes, or "
            "underscores, or /skip.",
        )
        return
    await state.clear()
    await _finish_guest(
        bot,
        message.chat.id,
        context,
        message.from_user.id,
        request.hours,
        request.label,
        source_id=message.message_id,
    )


@router.callback_query(NavCB.filter(F.view == "guest"))
async def on_guest_button(
    callback: CallbackQuery,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
) -> None:
    if not context.settings.guest_enabled:
        await answer_callback(bot, callback, "Guest passes are disabled.", alert=True)
        return
    await state.clear()
    await state.set_state(GuestFlow.hours)
    await answer_callback(bot, callback)
    await edit_or_send(bot, callback, _guest_question(context))
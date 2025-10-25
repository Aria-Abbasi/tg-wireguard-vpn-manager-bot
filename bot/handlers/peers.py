"""Peer creation, listing, detail, and destructive actions."""

from __future__ import annotations

import logging

from aiogram import Bot, F, Router
from aiogram.enums import ChatAction
from aiogram.filters import Command, CommandObject
from aiogram.fsm.context import FSMContext
from aiogram.types import CallbackQuery, Message
from pydantic import ValidationError as PydanticValidationError

from bot.context import AppContext
from bot.formatting import clip, html, peer_detail, peer_list_text
from bot.handlers.common import (
    answer_callback,
    edit_or_send,
    send_profile_artifacts,
    send_profile_document,
    send_profile_qr,
    sync_after_change,
)
from bot.keyboards import (
    ListCB,
    NavCB,
    PeerCB,
    back_to_list_keyboard,
    confirmation_keyboard,
    peer_keyboard,
    peer_list_keyboard,
    revoke_keyboard,
)
from bot.peer_admin import PeerAdminError, PeerPermissionError
from bot.states import NewPeerFlow
from db.models import NewPeerRequest, Peer, utcnow

logger = logging.getLogger(__name__)
router = Router(name="peers")
ADMIN_ONLY = "Only administrators can list every peer."


async def _typing(bot: Bot, chat_id: int) -> None:
    await bot.send_chat_action(chat_id, ChatAction.TYPING)


def _confirmation_text(name: str, ipv4: str, ipv6: str | None) -> str:
    addresses = f"<code>{html(ipv4)}</code>"
    if ipv6:
        addresses += f" and <code>{html(ipv6)}</code>"
    return (
        "<b>Confirm new peer</b>\n\n"
        f"Name: <b>{html(name)}</b>\n"
        f"Address: {addresses}\n"
        "Expiry: none\n\n"
        "The address is reserved when you press <b>Create peer</b>. You will receive a "
        ".conf profile and a QR code immediately afterwards."
    )


async def _send_confirmation(
    bot: Bot,
    chat_id: int,
    state: FSMContext,
    context: AppContext,
    name: str,
) -> None:
    try:
        preview = await context.admin.preview_allocation()
    except PeerAdminError as exc:
        await bot.send_message(chat_id, html(str(exc)))
        return
    await state.update_data(name=name)
    await state.set_state(NewPeerFlow.confirm)
    await bot.send_message(
        chat_id,
        _confirmation_text(name, preview.ipv4, preview.ipv6),
        reply_markup=confirmation_keyboard(),
    )


@router.message(Command("newpeer"))
async def cmd_newpeer(
    message: Message,
    command: CommandObject,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
) -> None:
    await _typing(bot, message.chat.id)
    await state.clear()
    argument = (command.args or "").strip()
    if not argument:
        await state.set_state(NewPeerFlow.name)
        await bot.send_message(
            message.chat.id,
            "Send the name for the new peer. Use 1-32 letters, digits, spaces, dots, dashes, "
            "or underscores. Send /cancel to stop.",
        )
        return
    try:
        name = NewPeerRequest(name=argument).name
    except PydanticValidationError:
        await state.set_state(NewPeerFlow.name)
        await bot.send_message(
            message.chat.id,
            "That name is not valid. Use 1-32 letters, digits, spaces, dots, dashes, or "
            "underscores. Send the name again or /cancel.",
        )
        return
    await _send_confirmation(bot, message.chat.id, state, context, name)


@router.message(NewPeerFlow.name, F.text)
async def receive_name(
    message: Message,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
) -> None:
    text = message.text or ""
    try:
        name = NewPeerRequest(name=text).name
    except PydanticValidationError:
        await bot.send_message(
            message.chat.id,
            "That name is not valid. Use 1-32 letters, digits, spaces, dots, dashes, or "
            "underscores. Try again or send /cancel.",
        )
        return
    await _send_confirmation(bot, message.chat.id, state, context, name)


@router.callback_query(NavCB.filter(F.view == "newpeer"))
async def on_newpeer_button(
    callback: CallbackQuery,
    state: FSMContext,
    bot: Bot,
) -> None:
    await state.clear()
    await state.set_state(NewPeerFlow.name)
    await answer_callback(bot, callback)
    await edit_or_send(
        bot,
        callback,
        "Send the name for the new peer. Use 1-32 letters, digits, spaces, dots, dashes, "
        "or underscores. Send /cancel to stop.",
    )


@router.callback_query(PeerCB.filter(F.action == "create"))
async def on_create(
    callback: CallbackQuery,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
) -> None:
    actor_id = callback.from_user.id
    card_id = callback.message.message_id if callback.message is not None else 0
    async with context.actor_lock(actor_id):
        if not context.claim_operation("peer.create", actor_id, card_id):
            await answer_callback(
                bot,
                callback,
                "This confirmation was already processed.",
                alert=True,
            )
            return
        current = await state.get_state()
        if current != NewPeerFlow.confirm.state:
            await answer_callback(
                bot,
                callback,
                "This confirmation has expired. Use /newpeer to start again.",
                alert=True,
            )
            return
        data = await state.get_data()
        name = data.get("name")
        if not isinstance(name, str):
            await state.clear()
            await answer_callback(bot, callback, "This confirmation is invalid.", alert=True)
            return
        # Consume the confirmation before any further await so a duplicate update cannot reuse it.
        await state.clear()
    try:
        peer = await context.admin.create_peer(actor_id, name)
    except PeerAdminError as exc:
        await answer_callback(bot, callback, str(exc), alert=True)
        await edit_or_send(
            bot,
            callback,
            f"Peer was not created: {html(str(exc))}\n\nUse /newpeer to try again.",
            back_to_list_keyboard(1, "mine"),
        )
        return
    await answer_callback(bot, callback, "Peer created")
    note = await sync_after_change(context)
    text = (
        "<b>Peer created</b>\n\n"
        f"Name: <b>{html(peer.name)}</b>\n"
        f"IPv4: <code>{html(peer.address_v4)}</code>\n"
        + (f"IPv6: <code>{html(peer.address_v6)}</code>\n" if peer.address_v6 else "")
        + "\nThe profile and QR code follow in separate messages."
    )
    if note:
        text += f"\n\n{html(note)}"
    await edit_or_send(bot, callback, text, peer_keyboard(peer, 1, "mine"))
    await send_profile_artifacts(bot, callback.from_user.id, context.admin, peer)


async def _render_list(
    context: AppContext,
    *,
    actor_id: int,
    is_admin: bool,
    page: int,
    scope: str,
) -> tuple[str, object] | None:
    try:
        peers_page = await context.admin.list_page(
            actor_id=actor_id,
            is_admin=is_admin,
            page=page,
            scope=scope,
        )
    except PeerPermissionError:
        return None
    now = utcnow()
    return peer_list_text(peers_page, scope, now), peer_list_keyboard(peers_page, scope)


async def _send_list(
    bot: Bot,
    chat_id: int,
    context: AppContext,
    *,
    actor_id: int,
    is_admin: bool,
    scope: str,
) -> None:
    rendered = await _render_list(
        context, actor_id=actor_id, is_admin=is_admin, page=1, scope=scope
    )
    if rendered is None:
        await bot.send_message(chat_id, ADMIN_ONLY)
        return
    text, keyboard = rendered
    await bot.send_message(chat_id, text, reply_markup=keyboard)


@router.message(Command("peers"))
async def cmd_peers(
    message: Message,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    if not is_admin:
        await bot.send_message(message.chat.id, ADMIN_ONLY)
        return
    await _typing(bot, message.chat.id)
    await _send_list(
        bot,
        message.chat.id,
        context,
        actor_id=message.from_user.id,
        is_admin=True,
        scope="all",
    )


@router.message(Command("mypeers"))
async def cmd_mypeers(
    message: Message,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    await _typing(bot, message.chat.id)
    await _send_list(
        bot,
        message.chat.id,
        context,
        actor_id=message.from_user.id,
        is_admin=is_admin,
        scope="mine",
    )


async def _scope_from_nav(
    callback: CallbackQuery,
    context: AppContext,
    bot: Bot,
    *,
    scope: str,
    is_admin: bool,
) -> None:
    if scope == "all" and not is_admin:
        await answer_callback(bot, callback, ADMIN_ONLY, alert=True)
        return
    rendered = await _render_list(
        context,
        actor_id=callback.from_user.id,
        is_admin=is_admin,
        page=1,
        scope=scope,
    )
    if rendered is None:
        await answer_callback(bot, callback, ADMIN_ONLY, alert=True)
        return
    text, keyboard = rendered
    await answer_callback(bot, callback)
    await edit_or_send(bot, callback, text, keyboard)


@router.callback_query(NavCB.filter(F.view == "peers"))
async def on_all_peers(
    callback: CallbackQuery,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    await _scope_from_nav(callback, context, bot, scope="all", is_admin=is_admin)


@router.callback_query(NavCB.filter(F.view == "mypeers"))
async def on_my_peers(
    callback: CallbackQuery,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    await _scope_from_nav(callback, context, bot, scope="mine", is_admin=is_admin)


@router.callback_query(ListCB.filter())
async def on_list_page(
    callback: CallbackQuery,
    callback_data: ListCB,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    if callback_data.scope == "all" and not is_admin:
        await answer_callback(bot, callback, ADMIN_ONLY, alert=True)
        return
    rendered = await _render_list(
        context,
        actor_id=callback.from_user.id,
        is_admin=is_admin,
        page=callback_data.page,
        scope=callback_data.scope,
    )
    if rendered is None:
        await answer_callback(bot, callback, ADMIN_ONLY, alert=True)
        return
    text, keyboard = rendered
    await answer_callback(bot, callback)
    await edit_or_send(bot, callback, text, keyboard)


async def _peer_for(
    callback: CallbackQuery,
    callback_data: PeerCB,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> Peer | None:
    try:
        return await context.admin.get_for_actor(
            callback_data.peer_id,
            actor_id=callback.from_user.id,
            is_admin=is_admin,
        )
    except PeerAdminError as exc:
        await answer_callback(bot, callback, str(exc), alert=True)
        return None


async def _show_detail(
    bot: Bot,
    target: CallbackQuery,
    context: AppContext,
    peer: Peer,
    callback_data: PeerCB,
) -> None:
    now = utcnow()
    owner = await context.admin.owner_label(peer.owner_id)
    await edit_or_send(
        bot,
        target,
        clip(peer_detail(peer, now, owner)),
        peer_keyboard(peer, callback_data.page, callback_data.scope),
    )


@router.callback_query(PeerCB.filter(F.action == "view"))
async def on_view(
    callback: CallbackQuery,
    callback_data: PeerCB,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    peer = await _peer_for(callback, callback_data, context, bot, is_admin)
    if peer is None:
        return
    await answer_callback(bot, callback)
    await _show_detail(bot, callback, context, peer, callback_data)


@router.callback_query(PeerCB.filter(F.action == "qr"))
async def on_qr(
    callback: CallbackQuery,
    callback_data: PeerCB,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    peer = await _peer_for(callback, callback_data, context, bot, is_admin)
    if peer is None:
        return
    if peer.revoked_at:
        await answer_callback(bot, callback, "Revoked peers have no usable profile.", alert=True)
        return
    await answer_callback(bot, callback)
    await send_profile_qr(bot, callback.from_user.id, context.admin, peer)


@router.callback_query(PeerCB.filter(F.action == "config"))
async def on_config(
    callback: CallbackQuery,
    callback_data: PeerCB,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    peer = await _peer_for(callback, callback_data, context, bot, is_admin)
    if peer is None:
        return
    if peer.revoked_at:
        await answer_callback(bot, callback, "Revoked peers have no usable profile.", alert=True)
        return
    await answer_callback(bot, callback)
    await send_profile_document(bot, callback.from_user.id, context.admin, peer)


@router.callback_query(PeerCB.filter(F.action == "rotate"))
async def on_rotate(
    callback: CallbackQuery,
    callback_data: PeerCB,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    peer = await _peer_for(callback, callback_data, context, bot, is_admin)
    if peer is None:
        return
    try:
        rotated = await context.admin.rotate_keys(
            peer.id, actor_id=callback.from_user.id, is_admin=is_admin
        )
    except PeerAdminError as exc:
        await answer_callback(bot, callback, str(exc), alert=True)
        return
    note = await sync_after_change(context)
    await answer_callback(bot, callback, "Keys rotated")
    text = (
        "<b>Keys rotated</b>\n\n"
        "The previous profile is no longer valid. Use the new document and QR code that follow."
    )
    if note:
        text += f"\n\n{html(note)}"
    await edit_or_send(
        bot,
        callback,
        text,
        peer_keyboard(rotated, callback_data.page, callback_data.scope),
    )
    await send_profile_artifacts(bot, callback.from_user.id, context.admin, rotated)


@router.callback_query(PeerCB.filter(F.action == "toggle"))
async def on_toggle(
    callback: CallbackQuery,
    callback_data: PeerCB,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    peer = await _peer_for(callback, callback_data, context, bot, is_admin)
    if peer is None:
        return
    try:
        updated = await context.admin.set_enabled(
            peer.id,
            not peer.enabled,
            actor_id=callback.from_user.id,
            is_admin=is_admin,
        )
    except PeerAdminError as exc:
        await answer_callback(bot, callback, str(exc), alert=True)
        return
    note = await sync_after_change(context)
    await answer_callback(bot, callback, "Peer enabled" if updated.enabled else "Peer disabled")
    text = f"Peer is now <b>{'enabled' if updated.enabled else 'disabled'}</b>."
    if note:
        text += f"\n\n{html(note)}"
    owner = await context.admin.owner_label(updated.owner_id)
    await edit_or_send(
        bot,
        callback,
        text + "\n\n" + peer_detail(updated, utcnow(), owner),
        peer_keyboard(updated, callback_data.page, callback_data.scope),
    )


@router.callback_query(PeerCB.filter(F.action == "revoke"))
async def on_revoke_confirmation(
    callback: CallbackQuery,
    callback_data: PeerCB,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    peer = await _peer_for(callback, callback_data, context, bot, is_admin)
    if peer is None:
        return
    if peer.revoked_at:
        await answer_callback(bot, callback, "That peer is already revoked.", alert=True)
        await _show_detail(bot, callback, context, peer, callback_data)
        return
    await answer_callback(bot, callback)
    text = (
        f"<b>Revoke {html(peer.name)}?</b>\n\n"
        f"The peer loses access immediately, its address <code>{html(peer.address_v4)}</code> "
        "is released for reuse, and its configuration stops working after the next interface "
        "sync. This cannot be undone."
    )
    await edit_or_send(
        bot,
        callback,
        text,
        revoke_keyboard(peer, callback_data.page, callback_data.scope),
    )


@router.callback_query(PeerCB.filter(F.action == "revoke_yes"))
async def on_revoke_confirm(
    callback: CallbackQuery,
    callback_data: PeerCB,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    peer = await _peer_for(callback, callback_data, context, bot, is_admin)
    if peer is None:
        return
    try:
        revoked = await context.admin.revoke(
            peer.id, actor_id=callback.from_user.id, is_admin=is_admin
        )
    except PeerAdminError as exc:
        await answer_callback(bot, callback, str(exc), alert=True)
        return
    if not revoked:
        await answer_callback(bot, callback, "That peer was already revoked.", alert=True)
        return
    note = await sync_after_change(context)
    await answer_callback(bot, callback, "Peer revoked")
    text = (
        "<b>Peer revoked</b>\n\n"
        f"{html(peer.name)} can no longer connect. Its address was released and the change "
        "is applied by the next interface sync."
    )
    if note:
        text += f"\n\n{html(note)}"
    await edit_or_send(
        bot,
        callback,
        text,
        back_to_list_keyboard(callback_data.page, callback_data.scope),
    )


@router.callback_query(PeerCB.filter(F.action == "revoke_no"))
async def on_revoke_cancel(
    callback: CallbackQuery,
    callback_data: PeerCB,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    peer = await _peer_for(callback, callback_data, context, bot, is_admin)
    if peer is None:
        return
    await answer_callback(bot, callback, "Peer kept")
    await _show_detail(bot, callback, context, peer, callback_data)
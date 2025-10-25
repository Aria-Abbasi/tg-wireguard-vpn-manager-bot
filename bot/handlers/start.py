"""Start, help, menu, and cancellation handlers."""

from __future__ import annotations

from aiogram import Bot, F, Router
from aiogram.enums import ChatAction
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.types import CallbackQuery, Message

from bot.context import AppContext
from bot.formatting import html
from bot.handlers.common import answer_callback, edit_or_send
from bot.keyboards import NavCB, help_keyboard, main_menu

router = Router(name="start")

def help_text(context: AppContext) -> str:
    return f"""<b>WireGuard Manager</b>

<b>Commands</b>
/start - open the main menu
/help - show this reference
/newpeer &lt;name&gt; - create a peer and receive its profile
/guest &lt;hours&gt; [label] - create a guest pass (1-{context.settings.guest_max_hours} hours)
/peers - list every peer (administrators)
/mypeers - list only your peers
/stats - interface health, counts, transfer, and pool usage
/cancel - abandon the current input flow

<b>Peer controls</b>
Use the inline buttons on a peer card to show its QR code or configuration, rotate keys,
disable or enable it, and revoke it. Revocation asks for confirmation and releases the address.
Guest passes are revoked automatically when they expire.

<b>Safety</b>
Configurations contain a private key. Share them only with the device owner and remove them
from chat history when they are no longer needed."""


def welcome_text(context: AppContext, is_admin: bool) -> str:
    role = "administrator" if is_admin else "member"
    return (
        "<b>WireGuard Manager</b>\n"
        f"You are signed in as a <b>{html(role)}</b>.\n\n"
        "Create a peer to receive a ready-to-import WireGuard profile, inspect handshake and "
        "transfer statistics, or issue a guest pass that expires automatically.\n\n"
        "Use the buttons below or /help for the full command list."
    )


async def _typing(bot: Bot, chat_id: int) -> None:
    await bot.send_chat_action(chat_id, ChatAction.TYPING)


@router.message(CommandStart())
async def cmd_start(
    message: Message,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    await _typing(bot, message.chat.id)
    await state.clear()
    await bot.send_message(
        message.chat.id,
        welcome_text(context, is_admin),
        reply_markup=main_menu(is_admin=is_admin, guest_enabled=context.guest_enabled),
    )


@router.message(Command("help"))
async def cmd_help(message: Message, context: AppContext, bot: Bot, is_admin: bool) -> None:
    await _typing(bot, message.chat.id)
    await bot.send_message(
        message.chat.id,
        help_text(context),
        reply_markup=help_keyboard(is_admin=is_admin, guest_enabled=context.guest_enabled),
    )


@router.message(Command("cancel"))
async def cmd_cancel(
    message: Message,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    await state.clear()
    await bot.send_message(
        message.chat.id,
        "Cancelled. Nothing was changed.",
        reply_markup=main_menu(is_admin=is_admin, guest_enabled=context.guest_enabled),
    )


@router.callback_query(NavCB.filter(F.view == "menu"))
async def on_menu(
    callback: CallbackQuery,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    await state.clear()
    await answer_callback(bot, callback)
    await edit_or_send(
        bot,
        callback,
        welcome_text(context, is_admin),
        main_menu(is_admin=is_admin, guest_enabled=context.guest_enabled),
    )


@router.callback_query(NavCB.filter(F.view == "help"))
async def on_help(callback: CallbackQuery, context: AppContext, bot: Bot, is_admin: bool) -> None:
    await answer_callback(bot, callback)
    await edit_or_send(
        bot,
        callback,
        help_text(context),
        help_keyboard(is_admin=is_admin, guest_enabled=context.guest_enabled),
    )


@router.callback_query(NavCB.filter(F.view == "cancel"))
async def on_cancel(
    callback: CallbackQuery,
    state: FSMContext,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    await state.clear()
    await answer_callback(bot, callback, "Cancelled")
    await edit_or_send(
        bot,
        callback,
        "Cancelled. Nothing was changed.",
        main_menu(is_admin=is_admin, guest_enabled=context.guest_enabled),
    )
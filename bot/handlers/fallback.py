"""Graceful responses for stale callbacks and unknown messages."""

from __future__ import annotations

from aiogram import Bot, F, Router
from aiogram.types import CallbackQuery, Message

from bot.context import AppContext
from bot.handlers.common import answer_callback
from bot.keyboards import main_menu

router = Router(name="fallback")


@router.callback_query()
async def on_stale_callback(
    callback: CallbackQuery,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    await answer_callback(
        bot,
        callback,
        "That action is no longer available. Use /start to open a fresh menu.",
        alert=True,
    )


@router.message(F.text)
async def on_unknown_message(
    message: Message,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    await bot.send_message(
        message.chat.id,
        "I do not recognise that input. Use /help for commands or /start for the menu.",
        reply_markup=main_menu(is_admin=is_admin, guest_enabled=context.guest_enabled),
    )


@router.message()
async def on_unsupported_content(
    message: Message,
    context: AppContext,
    bot: Bot,
    is_admin: bool,
) -> None:
    await bot.send_message(
        message.chat.id,
        "Only text commands and the inline buttons are supported here. Use /help to continue.",
        reply_markup=main_menu(is_admin=is_admin, guest_enabled=context.guest_enabled),
    )

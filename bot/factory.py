"""Bot and dispatcher construction independent of process startup."""

from __future__ import annotations

import logging

from aiogram import Bot, Dispatcher, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import BotCommand, ErrorEvent

from bot.context import AppContext
from bot.handlers import fallback, guest, peers, start, stats
from bot.middlewares import AuthMiddleware
from config import ConfigError, Settings

logger = logging.getLogger(__name__)

COMMANDS = [
    BotCommand(command="start", description="Open the main menu"),
    BotCommand(command="help", description="Show commands and usage"),
    BotCommand(command="newpeer", description="Create a peer and receive its profile"),
    BotCommand(command="guest", description="Create a time-limited guest pass"),
    BotCommand(command="peers", description="List every peer (administrators)"),
    BotCommand(command="mypeers", description="List only your peers"),
    BotCommand(command="stats", description="Interface, peers, transfer, and pool usage"),
    BotCommand(command="cancel", description="Cancel the current input flow"),
]


def build_bot(settings: Settings) -> Bot:
    if not settings.bot_token:
        raise ConfigError("BOT_TOKEN is required to start the bot")
    return Bot(
        token=settings.bot_token,
        default=DefaultBotProperties(
            parse_mode=ParseMode.HTML,
            link_preview_is_disabled=True,
        ),
    )


async def set_bot_commands(bot: Bot) -> None:
    await bot.set_my_commands(COMMANDS)


async def handle_error(event: ErrorEvent, bot: Bot) -> bool:
    exception = event.exception
    update = event.update
    user_id = None
    if update.message is not None and update.message.from_user is not None:
        user_id = update.message.from_user.id
    elif update.callback_query is not None:
        user_id = update.callback_query.from_user.id
    logger.error(
        "unhandled update error",
        exc_info=(type(exception), exception, exception.__traceback__),
        extra={"update_id": update.update_id},
    )
    message = "Something went wrong. No changes were confirmed. Try again or use /help."
    try:
        if update.callback_query is not None:
            await bot.answer_callback_query(update.callback_query.id, text=message, show_alert=True)
        elif update.message is not None:
            await bot.send_message(update.message.chat.id, message)
    except Exception:
        logger.warning("could not deliver the error notice", extra={"user_id": user_id})
    return True


def _clone_router(source: Router) -> Router:
    """Clone handler registrations so one process can build isolated dispatchers.

    Router objects cannot be attached to a second dispatcher. Cloning keeps the module-level
    handler definitions immutable while allowing tests and embedded uses to construct a
    dispatcher per database and bot session.
    """
    clone = Router(name=source.name)
    for event_name, observer in source.observers.items():
        target = clone.observers.get(event_name)
        if target is None:
            continue
        target.handlers.extend(observer.handlers)
    for child in source.sub_routers:
        clone.include_router(_clone_router(child))
    return clone


def create_dispatcher(context: AppContext) -> Dispatcher:
    dispatcher = Dispatcher(storage=MemoryStorage())
    dispatcher["context"] = context
    dispatcher["settings"] = context.settings
    dispatcher["store"] = context.store
    auth = AuthMiddleware(context.settings, context.store)
    dispatcher.message.outer_middleware(auth)
    dispatcher.callback_query.outer_middleware(auth)
    dispatcher.errors.register(handle_error)
    dispatcher.include_routers(
        *[
            _clone_router(router)
            for router in (
                start.router,
                guest.router,
                peers.router,
                stats.router,
                fallback.router,
            )
        ]
    )
    return dispatcher

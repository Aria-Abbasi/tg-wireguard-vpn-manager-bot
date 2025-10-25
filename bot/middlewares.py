"""Allowlist authentication middleware for messages and callbacks."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from aiogram import BaseMiddleware, Bot
from aiogram.exceptions import TelegramAPIError
from aiogram.types import CallbackQuery, Message, TelegramObject, User

from config import Settings
from db.store import Store

logger = logging.getLogger(__name__)


class AuthMiddleware(BaseMiddleware):
    """Reject every update from a user who is not on the configured allowlist."""

    def __init__(self, settings: Settings, store: Store) -> None:
        self.settings = settings
        self.store = store

    async def __call__(
        self,
        handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: dict[str, Any],
    ) -> Any:
        user = data.get("event_from_user")
        if not isinstance(user, User):
            user = getattr(event, "from_user", None)
        bot = data.get("bot")
        if not isinstance(user, User) or user.is_bot:
            logger.warning("rejected update without a human sender")
            return None
        if user.id not in self.settings.allowed_user_ids:
            logger.warning("rejected update from non-allowlisted user", extra={"user_id": user.id})
            await self._reject(bot, event)
            return None
        is_admin = self.settings.is_admin(user.id)
        try:
            await self.store.upsert_user(
                user.id,
                user.username,
                user.first_name,
                is_admin,
            )
        except Exception:
            logger.exception("could not persist user activity", extra={"user_id": user.id})
            raise
        data["actor_id"] = user.id
        data["is_admin"] = is_admin
        data["actor_user"] = user
        return await handler(event, data)

    @staticmethod
    async def _reject(bot: Any, event: TelegramObject) -> None:
        if not isinstance(bot, Bot):
            return
        if isinstance(event, CallbackQuery):
            try:
                await bot.answer_callback_query(
                    event.id,
                    text="Access denied. Ask the administrator to add your Telegram id.",
                    show_alert=True,
                )
            except TelegramAPIError:
                logger.warning("could not answer rejected callback query")
            return
        if isinstance(event, Message):
            try:
                await bot.send_message(
                    event.chat.id,
                    "Access denied. Ask the administrator to add your Telegram id.",
                )
            except TelegramAPIError:
                logger.warning("could not report rejected message")

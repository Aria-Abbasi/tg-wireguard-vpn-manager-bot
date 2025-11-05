"""Shared fixtures and an offline Telegram transport for handler tests."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from aiogram import Bot, Dispatcher
from aiogram.client.session.base import BaseSession
from aiogram.enums import ChatType
from aiogram.methods import TelegramMethod
from aiogram.types import CallbackQuery, Chat, Message, Update, User

from bot.context import AppContext
from bot.factory import create_dispatcher
from bot.peer_admin import PeerAdminService
from config import Settings
from db.store import Store
from wg.crypto import SecretBox
from wg.driver import DriverCommandError, WireGuardDriver
from wg.interface_sync import InterfaceSyncService
from wg.key_and_ipam import IPAM, encode_key, generate_private_key

TEST_TOKEN = "123456789:AAHtest-token-for-offline-handlers"
ADMIN_ID = 1001
MEMBER_ID = 1002
STRANGER_ID = 9999


class FakeTelegramSession(BaseSession):
    """Capture Bot API methods and return plausible typed results without networking."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[TelegramMethod[Any]] = []
        self.closed = False
        self._message_id = 500

    async def close(self) -> None:
        self.closed = True

    async def stream_content(
        self,
        url: str,
        headers: dict[str, Any] | None = None,
        timeout: int = 30,
        chunk_size: int = 65536,
        raise_for_status: bool = True,
    ):
        yield b""

    def _result_message(self, bot: Bot, chat_id: int, text: str | None = None) -> Message:
        self._message_id += 1
        return Message(
            message_id=self._message_id,
            date=datetime.now(UTC),
            chat=Chat(id=chat_id, type=ChatType.PRIVATE),
            from_user=User(
                id=bot.id,
                is_bot=True,
                first_name="WireGuard Manager",
                username="wg_manager_bot",
            ),
            text=text,
        )

    async def make_request(
        self,
        bot: Bot,
        method: TelegramMethod[Any],
        timeout: int | None = None,
    ) -> Any:
        self.calls.append(method)
        name = type(method).__name__
        if name == "GetMe":
            return User(
                id=bot.id,
                is_bot=True,
                first_name="WireGuard Manager",
                username="wg_manager_bot",
            )
        if name in {
            "SendMessage",
            "SendDocument",
            "SendPhoto",
            "EditMessageText",
            "EditMessageReplyMarkup",
            "EditMessageCaption",
        }:
            chat_id = int(getattr(method, "chat_id", 0) or 0)
            text = getattr(method, "text", None) or getattr(method, "caption", None)
            return self._result_message(bot, chat_id, text)
        return True

    def named(self, name: str) -> list[TelegramMethod[Any]]:
        return [call for call in self.calls if type(call).__name__ == name]

    def last(self, name: str) -> TelegramMethod[Any] | None:
        matches = self.named(name)
        return matches[-1] if matches else None


class RecordingDriver(WireGuardDriver):
    """Test adapter with explicit dump and failure controls."""

    def __init__(self, dump: str = "") -> None:
        self.dump = dump
        self.fail_sync = False
        self.fail_show = False
        self.synced_paths: list[str] = []
        self.actions: list[tuple[str, ...]] = []

    async def show_dump(self, interface: str) -> str:
        self.actions.append(("show", interface))
        if self.fail_show:
            raise DriverCommandError(("wg", "show", interface, "dump"), 1, "boom")
        return self.dump

    async def sync_conf(self, interface: str, path) -> str:
        self.actions.append(("syncconf", interface, str(path)))
        if self.fail_sync:
            raise DriverCommandError(("wg", "syncconf", interface, str(path)), 1, "boom")
        self.synced_paths.append(str(path))
        return ""

    async def set_peer(self, interface, public_key, allowed_ips=(), *, preshared_key_path=None, remove=False):
        self.actions.append(("set", interface, public_key))
        return ""

    async def ipv4_routes(self) -> str:
        self.actions.append(("ip", "-4", "route"))
        return ""

    async def strip_config(self, path) -> str:
        self.actions.append(("strip", str(path)))
        return ""


class BotScenario:
    def __init__(self, bot: Bot, session: FakeTelegramSession, dispatcher: Dispatcher, context: AppContext):
        self.bot = bot
        self.session = session
        self.dispatcher = dispatcher
        self.context = context
        self._update_id = 0
        self.chat_id = ADMIN_ID

    def _next_update(self) -> int:
        self._update_id += 1
        return self._update_id

    @staticmethod
    def user(user_id: int) -> User:
        names = {ADMIN_ID: "Aria", MEMBER_ID: "Sara", STRANGER_ID: "Mallory"}
        return User(id=user_id, is_bot=False, first_name=names.get(user_id, "User"), username=None)

    def inbound(
        self,
        text: str,
        user_id: int = ADMIN_ID,
        message_id: int = 10,
        chat_id: int | None = None,
    ) -> Message:
        resolved_chat_id = user_id if chat_id is None else chat_id
        return Message(
            message_id=message_id,
            date=datetime.now(UTC),
            chat=Chat(id=resolved_chat_id, type=ChatType.PRIVATE),
            from_user=self.user(user_id),
            text=text,
        )

    def button_message(self, user_id: int = ADMIN_ID, message_id: int = 10) -> Message:
        return Message(
            message_id=message_id,
            date=datetime.now(UTC),
            chat=Chat(id=user_id, type=ChatType.PRIVATE),
            from_user=User(id=self.bot.id, is_bot=True, first_name="WireGuard Manager"),
            text="menu",
        )

    async def send(
        self,
        text: str,
        user_id: int = ADMIN_ID,
        *,
        message_id: int = 10,
        chat_id: int | None = None,
    ) -> None:
        update = Update(
            update_id=self._next_update(),
            message=self.inbound(text, user_id, message_id, chat_id),
        )
        await self.dispatcher.feed_update(self.bot, update)

    async def click(
        self,
        data,
        user_id: int = ADMIN_ID,
        *,
        message_id: int = 10,
    ) -> None:
        payload = data.pack() if hasattr(data, "pack") else str(data)
        callback = CallbackQuery(
            id=f"callback-{self._next_update()}",
            from_user=self.user(user_id),
            chat_instance="test-chat-instance",
            message=self.button_message(user_id, message_id),
            data=payload,
        )
        update = Update(update_id=self._next_update(), callback_query=callback)
        await self.dispatcher.feed_update(self.bot, update)

    async def state(self, user_id: int = ADMIN_ID) -> str | None:
        context = self.dispatcher.fsm.get_context(
            bot=self.bot, chat_id=user_id, user_id=user_id
        )
        return await context.get_state()

    async def clear_state(self, user_id: int = ADMIN_ID) -> None:
        context = self.dispatcher.fsm.get_context(
            bot=self.bot, chat_id=user_id, user_id=user_id
        )
        await context.clear()


def settings_for(tmp_path) -> Settings:
    return Settings(
        bot_token=TEST_TOKEN,
        allowed_user_ids=frozenset({ADMIN_ID, MEMBER_ID}),
        admin_user_ids=frozenset({ADMIN_ID}),
        owner_id=ADMIN_ID,
        wg_secret_key=SecretBox.generate_key(),
        wg_server_private_key=encode_key(generate_private_key()),
        wg_state_dir=tmp_path / "state",
        database_path=tmp_path / "db" / "manager.sqlite3",
        wg_ipv4_subnet="10.8.0.0/24",
        wg_ipv6_subnet="fd00:8::/64",
        guest_max_hours=168,
        sync_interval_seconds=60,
    )


def build_context(
    settings: Settings,
    store: Store,
    driver: WireGuardDriver,
) -> AppContext:
    secrets = SecretBox.from_key(settings.wg_secret_key)
    ipam = IPAM(settings.wg_ipv4_subnet, settings.wg_ipv6_subnet)
    sync = InterfaceSyncService(store, settings, secrets, driver)
    admin = PeerAdminService(settings, store, secrets, ipam)
    return AppContext(
        settings=settings,
        store=store,
        secrets=secrets,
        ipam=ipam,
        driver=driver,
        sync=sync,
        admin=admin,
    )


@pytest.fixture
def settings(tmp_path) -> Settings:
    return settings_for(tmp_path)


@pytest.fixture
async def store(settings):
    instance = Store(settings.database_path)
    await instance.connect()
    try:
        yield instance
    finally:
        await instance.close()


@pytest.fixture
def driver() -> RecordingDriver:
    return RecordingDriver()


@pytest.fixture
def context(settings, store, driver) -> AppContext:
    return build_context(settings, store, driver)


@pytest.fixture
async def scenario(context):
    session = FakeTelegramSession()
    bot = Bot(token=TEST_TOKEN, session=session)
    dispatcher = create_dispatcher(context)
    scenario = BotScenario(bot, session, dispatcher, context)
    try:
        yield scenario
    finally:
        await bot.session.close()


def wg_dump(settings: Settings) -> str:
    from wg.key_and_ipam import derive_public_key

    public_key = derive_public_key(settings.wg_server_private_key)
    return f"server-private\t{public_key}\t51820\toff"


def make_dump(settings: Settings, peers) -> str:
    from wg.key_and_ipam import derive_public_key

    public_key = derive_public_key(settings.wg_server_private_key)
    lines = [f"server-private\t{public_key}\t51820\toff"]
    for peer, handshake, rx, tx in peers:
        lines.append(
            f"{peer.public_key}\t(none)\t(none)\t{peer.address_v4}/32\t"
            f"{handshake}\t{rx}\t{tx}\t25"
        )
    return "\n".join(lines) + "\n"

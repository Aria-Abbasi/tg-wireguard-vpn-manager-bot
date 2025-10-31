"""Executable entrypoint for the Telegram WireGuard manager."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import tempfile
from datetime import UTC, datetime

from aiogram import Bot

from bot.context import AppContext
from bot.factory import build_bot, create_dispatcher, set_bot_commands
from bot.peer_admin import PeerAdminService
from config import ConfigError, Settings
from db.store import Store
from scheduler.jobs import BotScheduler
from wg.crypto import SecretBox, SecretBoxError
from wg.driver import DryRunDriver, ShellWireGuardDriver, WireGuardDriver
from wg.interface_sync import InterfaceSyncService
from wg.key_and_ipam import IPAM, IPAMError, KeyFormatError, derive_public_key

logger = logging.getLogger(__name__)
LOG_KEYS = (
    "user_id",
    "interface",
    "command",
    "returncode",
    "error_type",
    "peers",
    "missing",
    "update_id",
    "interval_seconds",
    "allowlisted_users",
)


class StructuredFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in LOG_KEYS:
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception"] = record.exc_info[0].__name__
            text = str(record.exc_info[1])
            if text:
                payload["exception_message"] = text[:300]
        return json.dumps(payload, ensure_ascii=True)


def configure_logging(level: str) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(StructuredFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    logging.getLogger("aiogram.event").setLevel(logging.WARNING)
    logging.getLogger("apscheduler").setLevel(logging.WARNING)


def build_runtime(settings: Settings) -> tuple[AppContext, WireGuardDriver]:
    settings.wg_state_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(settings.wg_state_dir, 0o700)
    except OSError:
        logger.warning("could not tighten state directory permissions")
    secrets = SecretBox.from_key(settings.wg_secret_key)
    ipam = IPAM(settings.wg_ipv4_subnet, settings.wg_ipv6_subnet)
    driver: WireGuardDriver
    if settings.wg_dry_run:
        driver = DryRunDriver(settings.wg_state_dir)
    else:
        driver = ShellWireGuardDriver(
            settings.wg_state_dir,
            timeout_seconds=settings.wg_command_timeout_seconds,
        )
    store = Store(settings.database_path)
    sync = InterfaceSyncService(store, settings, secrets, driver)
    admin = PeerAdminService(settings, store, secrets, ipam)
    context = AppContext(
        settings=settings,
        store=store,
        secrets=secrets,
        ipam=ipam,
        driver=driver,
        sync=sync,
        admin=admin,
    )
    return context, driver


async def serve(settings: Settings) -> None:
    settings.validate_runtime()
    context, _driver = build_runtime(settings)
    await context.store.connect()
    bot: Bot | None = None
    scheduler: BotScheduler | None = None
    try:
        bot = build_bot(settings)
        dispatcher = create_dispatcher(context)
        scheduler = BotScheduler(context, context.sync, bot=bot)
        await set_bot_commands(bot)
        scheduler.start()
        logger.info(
            "bot starting",
            extra={
                "interface": settings.wg_interface,
                "allowlisted_users": len(settings.allowed_user_ids),
            },
        )
        await dispatcher.start_polling(
            bot,
            allowed_updates=dispatcher.resolve_used_update_types(),
        )
    finally:
        if scheduler is not None:
            await scheduler.shutdown()
        if bot is not None:
            await bot.session.close()
        await context.store.close()
        logger.info("bot stopped")


async def check_configuration(settings: Settings) -> None:
    settings.validate_runtime()
    SecretBox.from_key(settings.wg_secret_key)
    ipam = IPAM(settings.wg_ipv4_subnet, settings.wg_ipv6_subnet)
    derive_public_key(settings.wg_server_private_key)
    settings.wg_state_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        prefix=".health-", dir=settings.wg_state_dir, delete=True
    ) as handle:
        handle.write(b"ok")
        handle.flush()
    store = Store(settings.database_path)
    await store.connect()
    try:
        version = await store.schema_version()
        if version < 1:
            raise ConfigError("Database schema was not initialised")
        allocations = await store.list_allocations()
        _ = ipam.usage(
            [ip for ip, family in allocations if family == "ipv4"],
            [ip for ip, family in allocations if family == "ipv6"],
        )
    finally:
        await store.close()
    print("configuration ok")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Telegram WireGuard peer manager")
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate configuration, secrets, directories, and database, then exit",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        settings = Settings.from_env()
        if args.check:
            asyncio.run(check_configuration(settings))
            return 0
        configure_logging(settings.log_level)
        asyncio.run(serve(settings))
        return 0
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except (SecretBoxError, IPAMError, KeyFormatError) as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except Exception:
        logging.getLogger(__name__).exception("fatal startup failure")
        return 1


def cli() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    cli()

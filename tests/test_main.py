"""Configuration-check and runtime wiring tests that never contact Telegram."""

from __future__ import annotations

from main import build_runtime, check_configuration, main, parse_args
from tests.conftest import settings_for


async def test_check_configuration_builds_database_and_secret_bindings(settings, capsys):
    await check_configuration(settings)
    captured = capsys.readouterr()
    assert "configuration ok" in captured.out


def test_build_runtime_wires_services_and_permissions(tmp_path):
    settings = settings_for(tmp_path)
    context, driver = build_runtime(settings)
    assert context.sync is not None
    assert context.admin is not None
    assert context.ipam is not None
    assert driver is context.driver
    assert (settings.wg_state_dir.stat().st_mode & 0o777) == 0o700


def test_parse_args_and_cli_configuration_error(monkeypatch, capsys):
    assert parse_args(["--check"]).check is True
    for name in (
        "BOT_TOKEN",
        "ALLOWED_USER_IDS",
        "WG_SECRET_KEY",
        "WG_SERVER_PRIVATE_KEY",
        "WG_STATE_DIR",
        "WG_DB_PATH",
    ):
        monkeypatch.delenv(name, raising=False)
    code = main(["--check"])
    captured = capsys.readouterr()
    assert code == 2
    assert "configuration error" in captured.err


def test_main_check_succeeds_with_environment(monkeypatch, tmp_path, capsys):
    settings = settings_for(tmp_path)
    for key, value in {
        "BOT_TOKEN": settings.bot_token,
        "ALLOWED_USER_IDS": "1001,1002",
        "ADMIN_USER_IDS": "1001",
        "OWNER_ID": "1001",
        "WG_SECRET_KEY": settings.wg_secret_key,
        "WG_SERVER_PRIVATE_KEY": settings.wg_server_private_key,
        "WG_STATE_DIR": str(settings.wg_state_dir),
        "WG_DB_PATH": str(settings.database_path),
        "WG_IPV6_SUBNET": "fd00:8::/64",
    }.items():
        monkeypatch.setenv(key, value)
    assert main(["--check"]) == 0
    assert "configuration ok" in capsys.readouterr().out

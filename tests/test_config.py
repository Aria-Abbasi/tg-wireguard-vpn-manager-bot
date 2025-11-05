"""Environment parsing, validation, and runtime refusal tests."""

from __future__ import annotations

import pytest

from config import ConfigError, Settings, parse_endpoint
from tests.conftest import settings_for
from wg.crypto import SecretBox
from wg.key_and_ipam import encode_key, generate_private_key


def base_env(tmp_path) -> dict[str, str]:
    return {
        "BOT_TOKEN": "123456789:AAHtest-token",
        "ALLOWED_USER_IDS": "1001, 1002",
        "ADMIN_USER_IDS": "1001",
        "OWNER_ID": "1001",
        "WG_SECRET_KEY": SecretBox.generate_key(),
        "WG_SERVER_PRIVATE_KEY": encode_key(generate_private_key()),
        "WG_STATE_DIR": str(tmp_path / "state"),
        "WG_DB_PATH": str(tmp_path / "db.sqlite3"),
        "WG_IPV6_SUBNET": "fd00:8::/64",
        "GUEST_MAX_HOURS": "24",
        "SYNC_INTERVAL_SECONDS": "30",
    }


def test_full_environment_parses(tmp_path):
    settings = Settings.from_env(base_env(tmp_path), require_runtime=True)
    assert settings.allowed_user_ids == frozenset({1001, 1002})
    assert settings.admin_user_ids == frozenset({1001})
    assert settings.owner_id == 1001
    assert settings.wg_ipv6_subnet == "fd00:8::/64"
    assert settings.guest_max_hours == 24
    assert settings.sync_interval_seconds == 30
    assert settings.is_admin(1001) is True
    assert settings.is_admin(1002) is False
    assert str(settings.server_ipv4) == "10.8.0.1"
    assert str(settings.server_ipv6) == "fd00:8::1"
    assert settings.server_config_path.name == "wg0.conf"


@pytest.mark.parametrize(
    "key,value",
    [
        ("ALLOWED_USER_IDS", "1001,not-a-number"),
        ("ADMIN_USER_IDS", "3000"),
        ("WG_IPV4_SUBNET", "10.8.0.0/31"),
        ("WG_IPV6_SUBNET", "2001:db8::/64"),
        ("WG_ENDPOINT", "vpn.example.com"),
        ("GUEST_MAX_HOURS", "0"),
        ("LOG_LEVEL", "LOUD"),
    ],
)
def test_invalid_environment_is_rejected(tmp_path, key, value):
    env = base_env(tmp_path)
    env[key] = value
    with pytest.raises(ConfigError):
        Settings.from_env(env)


def test_runtime_requires_token_encryption_and_server_key(tmp_path):
    settings = settings_for(tmp_path)
    assert settings.runtime_errors() == []
    missing = Settings(
        allowed_user_ids=frozenset({1001}),
        owner_id=1001,
        wg_state_dir=tmp_path / "state",
        database_path=tmp_path / "db.sqlite3",
    )
    errors = missing.runtime_errors()
    assert any("BOT_TOKEN" in error for error in errors)
    assert any("WG_SECRET_KEY" in error for error in errors)
    assert any("WG_SERVER_PRIVATE_KEY" in error for error in errors)
    with pytest.raises(ConfigError):
        missing.validate_runtime()


def test_parse_endpoint_accepts_dns_ipv4_and_ipv6():
    assert parse_endpoint("vpn.example.com:51820") == ("vpn.example.com", 51820)
    assert parse_endpoint("203.0.113.5:443") == ("203.0.113.5", 443)
    assert parse_endpoint("[2001:db8::1]:51820") == ("2001:db8::1", 51820)
    for bad in ("", "host", "[::1]", "host:0", "host:70000", "host:abc"):
        with pytest.raises(ConfigError):
            parse_endpoint(bad)

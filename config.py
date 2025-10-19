"""Environment-backed configuration for the WireGuard manager.

The module imports without a bot token or any network access. Runtime checks are explicit so
tests and configuration validation can construct settings without contacting Telegram.
"""

from __future__ import annotations

import base64
import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from wg.key_and_ipam import KeyFormatError, decode_key, derive_public_key
from wg.validation import INTERFACE_RE, ValidationError
from wg.validation import parse_endpoint as _validate_endpoint

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}


class ConfigError(RuntimeError):
    """Raised when configuration is missing or invalid."""


def parse_endpoint(value: str) -> tuple[str, int]:
    """Validate a host:port endpoint and raise ConfigError on failure."""
    try:
        return _validate_endpoint(value)
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc


def _parse_bool(raw: str, name: str) -> bool:
    value = raw.strip().lower()
    if value in _TRUE_VALUES:
        return True
    if value in _FALSE_VALUES:
        return False
    raise ConfigError(f"{name} must be a boolean (true/false)")


def _parse_int(raw: str, name: str, minimum: int, maximum: int) -> int:
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return value


def _parse_id_set(raw: str, name: str) -> frozenset[int]:
    ids: set[int] = set()
    for chunk in raw.replace(";", ",").split(","):
        item = chunk.strip()
        if not item:
            continue
        try:
            value = int(item)
        except ValueError as exc:
            raise ConfigError(f"{name} contains a non-numeric Telegram id") from exc
        if value <= 0:
            raise ConfigError(f"{name} contains a non-positive Telegram id")
        ids.add(value)
    return frozenset(ids)


def _parse_csv(raw: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in raw.replace(";", ",").split(",") if item.strip())


def _validate_network(
    value: str, name: str, max_prefix: int
) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        network = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError as exc:
        raise ConfigError(f"{name} is not a valid network in CIDR notation") from exc
    if network.prefixlen > max_prefix:
        raise ConfigError(f"{name} prefix is too small for peer addresses")
    return network


@dataclass(frozen=True, slots=True)
class Settings:
    """Validated application settings.

    Secret-looking values remain optional at import time. The executable entrypoint calls
    validate_runtime and refuses to start a production process without them.
    """

    bot_token: str = ""
    allowed_user_ids: frozenset[int] = frozenset()
    admin_user_ids: frozenset[int] = frozenset()
    owner_id: int | None = None
    wg_interface: str = "wg0"
    wg_ipv4_subnet: str = "10.8.0.0/24"
    wg_ipv6_subnet: str | None = None
    wg_dns: tuple[str, ...] = ("1.1.1.1", "1.0.0.1")
    wg_endpoint: str = "vpn.example.com:51820"
    wg_allowed_ips: tuple[str, ...] = ("0.0.0.0/0", "::/0")
    wg_persistent_keepalive: int = 25
    wg_server_private_key: str = ""
    wg_secret_key: str = ""
    wg_dry_run: bool = False
    wg_command_timeout_seconds: int = 15
    wg_state_dir: Path = Path("/var/lib/wg-manager")
    database_path: Path = Path("data/wg-manager.sqlite3")
    guest_enabled: bool = True
    guest_max_hours: int = 168
    sync_interval_seconds: int = 60
    log_level: str = "INFO"

    def __post_init__(self) -> None:
        if not INTERFACE_RE.match(self.wg_interface):
            raise ConfigError("WG_INTERFACE contains unsupported characters")
        ipv4 = _validate_network(self.wg_ipv4_subnet, "WG_IPV4_SUBNET", 30)
        if ipv4.version != 4:
            raise ConfigError("WG_IPV4_SUBNET must be an IPv4 network")
        if self.wg_ipv6_subnet:
            ipv6 = _validate_network(self.wg_ipv6_subnet, "WG_IPV6_SUBNET", 126)
            if ipv6.version != 6 or not ipv6.subnet_of(ipaddress.ip_network("fc00::/7")):
                raise ConfigError("WG_IPV6_SUBNET must be an IPv6 ULA network")
        for server in self.wg_dns:
            try:
                ipaddress.ip_address(server)
            except ValueError as exc:
                raise ConfigError("WG_DNS entries must be IP addresses") from exc
        for network in self.wg_allowed_ips:
            try:
                ipaddress.ip_network(network, strict=False)
            except ValueError as exc:
                raise ConfigError("WG_ALLOWED_IPS contains an invalid network") from exc
        parse_endpoint(self.wg_endpoint)
        if not 1 <= self.wg_persistent_keepalive <= 65535:
            raise ConfigError("WG_PERSISTENT_KEEPALIVE must be between 1 and 65535")
        if not 1 <= self.guest_max_hours <= 168:
            raise ConfigError("GUEST_MAX_HOURS must be between 1 and 168")
        if not 5 <= self.sync_interval_seconds <= 3600:
            raise ConfigError("SYNC_INTERVAL_SECONDS must be between 5 and 3600")
        if not 1 <= self.wg_command_timeout_seconds <= 120:
            raise ConfigError("WG_COMMAND_TIMEOUT_SECONDS must be between 1 and 120")
        if self.log_level.upper() not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ConfigError("LOG_LEVEL is not a recognised level")
        if self.owner_id is not None and self.owner_id not in self.allowed_user_ids:
            raise ConfigError("OWNER_ID must also be present in ALLOWED_USER_IDS")
        unknown_admins = self.admin_user_ids - self.allowed_user_ids
        if unknown_admins:
            raise ConfigError("ADMIN_USER_IDS must be a subset of ALLOWED_USER_IDS")

    @property
    def server_config_path(self) -> Path:
        return self.wg_state_dir / "server" / f"{self.wg_interface}.conf"

    @property
    def server_ipv4(self) -> ipaddress.IPv4Address:
        return ipaddress.ip_network(self.wg_ipv4_subnet).network_address + 1

    @property
    def server_ipv6(self) -> ipaddress.IPv6Address | None:
        if not self.wg_ipv6_subnet:
            return None
        return ipaddress.ip_network(self.wg_ipv6_subnet).network_address + 1

    def is_admin(self, user_id: int) -> bool:
        return user_id in self.admin_user_ids or (
            self.owner_id is not None and user_id == self.owner_id
        )

    def runtime_errors(self) -> list[str]:
        errors: list[str] = []
        if not self.bot_token or ":" not in self.bot_token:
            errors.append("BOT_TOKEN is missing or malformed")
        if not self.allowed_user_ids:
            errors.append("ALLOWED_USER_IDS must contain at least one Telegram user id")
        if not self.wg_secret_key:
            errors.append("WG_SECRET_KEY is required to encrypt peer private keys")
        else:
            try:
                key = base64.urlsafe_b64decode(self.wg_secret_key.encode("ascii"))
            except (ValueError, UnicodeEncodeError):
                errors.append("WG_SECRET_KEY is not valid Fernet key material")
            else:
                if len(key) != 32:
                    errors.append("WG_SECRET_KEY must decode to exactly 32 bytes")
        if not self.wg_server_private_key:
            errors.append("WG_SERVER_PRIVATE_KEY is required")
        else:
            try:
                decode_key(self.wg_server_private_key)
                derive_public_key(self.wg_server_private_key)
            except (KeyFormatError, ValueError):
                errors.append("WG_SERVER_PRIVATE_KEY is not a valid 32-byte base64 key")
        return errors

    def validate_runtime(self) -> None:
        errors = self.runtime_errors()
        if errors:
            raise ConfigError("; ".join(errors))

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        require_runtime: bool = False,
    ) -> Settings:
        env = os.environ if environ is None else environ
        raw_token = env.get("BOT_TOKEN", "")
        owner_text = env.get("OWNER_ID", "").strip()
        owner_id: int | None = None
        if owner_text:
            try:
                owner_id = int(owner_text)
            except ValueError as exc:
                raise ConfigError("OWNER_ID must be numeric") from exc
        settings = cls(
            bot_token=raw_token,
            allowed_user_ids=_parse_id_set(env.get("ALLOWED_USER_IDS", ""), "ALLOWED_USER_IDS"),
            admin_user_ids=_parse_id_set(env.get("ADMIN_USER_IDS", ""), "ADMIN_USER_IDS"),
            owner_id=owner_id,
            wg_interface=env.get("WG_INTERFACE", "wg0").strip(),
            wg_ipv4_subnet=env.get("WG_IPV4_SUBNET", "10.8.0.0/24").strip(),
            wg_ipv6_subnet=(env.get("WG_IPV6_SUBNET", "").strip() or None),
            wg_dns=_parse_csv(env.get("WG_DNS", "1.1.1.1, 1.0.0.1")),
            wg_endpoint=env.get("WG_ENDPOINT", "vpn.example.com:51820").strip(),
            wg_allowed_ips=_parse_csv(env.get("WG_ALLOWED_IPS", "0.0.0.0/0, ::/0")),
            wg_persistent_keepalive=_parse_int(
                env.get("WG_PERSISTENT_KEEPALIVE", "25"),
                "WG_PERSISTENT_KEEPALIVE",
                1,
                65535,
            ),
            wg_server_private_key=env.get("WG_SERVER_PRIVATE_KEY", "").strip(),
            wg_secret_key=env.get("WG_SECRET_KEY", "").strip(),
            wg_dry_run=_parse_bool(env.get("WG_DRY_RUN", "false"), "WG_DRY_RUN"),
            wg_command_timeout_seconds=_parse_int(
                env.get("WG_COMMAND_TIMEOUT_SECONDS", "15"),
                "WG_COMMAND_TIMEOUT_SECONDS",
                1,
                120,
            ),
            wg_state_dir=Path(env.get("WG_STATE_DIR", "/var/lib/wg-manager")).expanduser(),
            database_path=Path(env.get("WG_DB_PATH", "data/wg-manager.sqlite3")).expanduser(),
            guest_enabled=_parse_bool(env.get("GUEST_ENABLED", "true"), "GUEST_ENABLED"),
            guest_max_hours=_parse_int(
                env.get("GUEST_MAX_HOURS", "168"), "GUEST_MAX_HOURS", 1, 168
            ),
            sync_interval_seconds=_parse_int(
                env.get("SYNC_INTERVAL_SECONDS", "60"), "SYNC_INTERVAL_SECONDS", 5, 3600
            ),
            log_level=env.get("LOG_LEVEL", "INFO").strip().upper(),
        )
        if require_runtime:
            settings.validate_runtime()
        return settings

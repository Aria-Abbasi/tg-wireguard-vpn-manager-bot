"""WireGuard command adapters with argv-only subprocess execution."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import tempfile
from abc import ABC, abstractmethod
from collections.abc import Sequence
from pathlib import Path

from wg.key_and_ipam import KeyFormatError, decode_key
from wg.validation import ValidationError, validate_interface

logger = logging.getLogger(__name__)


class DriverError(RuntimeError):
    """Base class for WireGuard adapter failures."""


class DriverConfigurationError(DriverError):
    """Raised when an interface, path, or binary is unsafe or unavailable."""


class DriverCommandError(DriverError):
    """Raised when a wg or ip command exits unsuccessfully."""

    def __init__(self, argv: Sequence[str], returncode: int, stderr: str) -> None:
        self.argv = tuple(argv)
        self.returncode = returncode
        self.stderr = stderr.strip()[:500]
        super().__init__(f"{argv[0]} exited with status {returncode}: {self.stderr}")


class DriverTimeoutError(DriverError):
    """Raised when a wg or ip command exceeds its timeout."""


class WireGuardDriver(ABC):
    """Interface implemented by the real shell driver and the explicit dry-run driver."""

    dry_run: bool = False

    @abstractmethod
    async def show_dump(self, interface: str) -> str:
        """Return the output of wg show INTERFACE dump."""

    @abstractmethod
    async def sync_conf(self, interface: str, path: Path) -> str:
        """Apply a complete server configuration with wg syncconf."""

    @abstractmethod
    async def set_peer(
        self,
        interface: str,
        public_key: str,
        allowed_ips: Sequence[str] = (),
        *,
        preshared_key_path: Path | None = None,
        remove: bool = False,
    ) -> str:
        """Apply an incremental peer update with wg set."""

    @abstractmethod
    async def ipv4_routes(self) -> str:
        """Return the IPv4 route table for diagnostics."""

    @abstractmethod
    async def strip_config(self, path: Path) -> str:
        """Return wg-quick strip output for a configuration file."""


def _validate_allowed_ips(values: Sequence[str]) -> tuple[str, ...]:
    validated: list[str] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise DriverConfigurationError("Invalid AllowedIPs value") from exc
        validated.append(str(network))
    return tuple(validated)


class ShellWireGuardDriver(WireGuardDriver):
    """Production adapter. Every command is an argv list with a hard timeout."""

    def __init__(
        self,
        config_root: str | Path,
        *,
        wg_binary: str = "wg",
        wg_quick_binary: str = "wg-quick",
        ip_binary: str = "ip",
        timeout_seconds: int = 15,
    ) -> None:
        self.config_root = Path(config_root).resolve()
        self.wg_binary = wg_binary
        self.wg_quick_binary = wg_quick_binary
        self.ip_binary = ip_binary
        self.timeout_seconds = timeout_seconds

    def _interface(self, interface: str) -> str:
        try:
            return validate_interface(interface)
        except ValidationError as exc:
            raise DriverConfigurationError(str(exc)) from exc

    def _safe_config_path(self, path: Path) -> Path:
        resolved = Path(path).resolve()
        if resolved != self.config_root and self.config_root not in resolved.parents:
            raise DriverConfigurationError("Configuration path escapes the allowed state directory")
        if resolved.suffix != ".conf":
            raise DriverConfigurationError("Configuration path must end in .conf")
        if not resolved.is_file():
            raise DriverConfigurationError("Configuration file does not exist")
        return resolved

    async def _run(self, argv: Sequence[str]) -> str:
        if not argv or any(not isinstance(part, str) or "\x00" in part for part in argv):
            raise DriverConfigurationError("Subprocess arguments must be plain strings")
        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise DriverConfigurationError(f"Required executable is unavailable: {argv[0]}") from exc
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=self.timeout_seconds
            )
        except TimeoutError as exc:
            process.kill()
            await process.wait()
            raise DriverTimeoutError(f"{argv[0]} timed out after {self.timeout_seconds}s") from exc
        text = stdout.decode("utf-8", errors="replace")
        error_text = stderr.decode("utf-8", errors="replace")
        if process.returncode != 0:
            logger.warning(
                "wireguard command failed",
                extra={"command": argv[0], "returncode": process.returncode},
            )
            raise DriverCommandError(argv, int(process.returncode), error_text)
        return text

    async def show_dump(self, interface: str) -> str:
        return await self._run((self.wg_binary, "show", self._interface(interface), "dump"))

    async def sync_conf(self, interface: str, path: Path) -> str:
        safe_path = self._safe_config_path(path)
        target_interface = self._interface(interface)
        stripped = await self._run(
            (self.wg_quick_binary, "strip", str(safe_path))
        )
        if not stripped.strip():
            raise DriverConfigurationError("wg-quick strip returned an empty configuration")
        descriptor, temporary = tempfile.mkstemp(
            prefix=".wg-syncconf-", suffix=".conf", dir=self.config_root
        )
        temporary_path = Path(temporary)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                descriptor = -1
                handle.write(stripped)
                handle.flush()
                os.fsync(handle.fileno())
            return await self._run(
                (self.wg_binary, "syncconf", target_interface, str(temporary_path))
            )
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary_path.exists():
                temporary_path.unlink()

    async def set_peer(
        self,
        interface: str,
        public_key: str,
        allowed_ips: Sequence[str] = (),
        *,
        preshared_key_path: Path | None = None,
        remove: bool = False,
    ) -> str:
        try:
            decode_key(public_key)
        except KeyFormatError as exc:
            raise DriverConfigurationError("Peer public key is invalid") from exc
        argv = [self.wg_binary, "set", self._interface(interface), "peer", public_key]
        if remove:
            if allowed_ips or preshared_key_path:
                raise DriverConfigurationError("A peer removal cannot carry update options")
            argv.append("remove")
        else:
            networks = _validate_allowed_ips(allowed_ips)
            if networks:
                argv.extend(["allowed-ips", ",".join(networks)])
            if preshared_key_path is not None:
                argv.extend(["preshared-key", str(self._safe_config_path(preshared_key_path))])
        return await self._run(argv)

    async def ipv4_routes(self) -> str:
        return await self._run((self.ip_binary, "-4", "route"))

    async def strip_config(self, path: Path) -> str:
        safe_path = self._safe_config_path(path)
        return await self._run((self.wg_quick_binary, "strip", str(safe_path)))


class DryRunDriver(WireGuardDriver):
    """Explicit development adapter that records commands without touching the host.

    It never returns peer statistics and never marks peers as installed; callers must surface
    the dry-run state in reports.
    """

    dry_run = True

    def __init__(self, config_root: str | Path | None = None) -> None:
        self.config_root = Path(config_root).resolve() if config_root else None
        self.actions: list[tuple[str, ...]] = []

    def _safe_path(self, path: Path) -> Path:
        resolved = Path(path).resolve()
        if self.config_root is not None and self.config_root not in resolved.parents:
            raise DriverConfigurationError("Configuration path escapes the allowed state directory")
        if resolved.suffix != ".conf":
            raise DriverConfigurationError("Configuration path must end in .conf")
        return resolved

    async def show_dump(self, interface: str) -> str:
        validate_interface(interface)
        self.actions.append(("show", interface))
        return ""

    async def sync_conf(self, interface: str, path: Path) -> str:
        safe_path = self._safe_path(path)
        validate_interface(interface)
        self.actions.append(("syncconf", interface, str(safe_path)))
        logger.warning(
            "WireGuard dry-run: configuration was rendered but not applied",
            extra={"interface": interface},
        )
        return ""

    async def set_peer(
        self,
        interface: str,
        public_key: str,
        allowed_ips: Sequence[str] = (),
        *,
        preshared_key_path: Path | None = None,
        remove: bool = False,
    ) -> str:
        validate_interface(interface)
        self.actions.append(("set", interface, public_key, str(remove)))
        return ""

    async def ipv4_routes(self) -> str:
        self.actions.append(("ip", "-4", "route"))
        return ""

    async def strip_config(self, path: Path) -> str:
        self.actions.append(("strip", str(self._safe_path(path))))
        return ""

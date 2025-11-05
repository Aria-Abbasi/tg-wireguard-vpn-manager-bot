"""WireGuard subprocess adapter safety and failure tests."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from wg.driver import (
    DriverCommandError,
    DriverConfigurationError,
    DriverTimeoutError,
    DryRunDriver,
    ShellWireGuardDriver,
)
from wg.key_and_ipam import generate_keypair


class FakeProcess:
    def __init__(self, *, out: bytes = b"", err: bytes = b"", code: int = 0, delay: float = 0.0):
        self.out = out
        self.err = err
        self.returncode = code
        self.delay = delay
        self.killed = False

    async def communicate(self):
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.out, self.err

    def kill(self):
        self.killed = True

    async def wait(self):
        return self.returncode


def patch_exec(monkeypatch, *processes: FakeProcess):
    calls: list[tuple[tuple[str, ...], dict]] = []
    queue = list(processes)

    async def fake_exec(*argv, **kwargs):
        calls.append((argv, kwargs))
        if queue:
            return queue.pop(0)
        return FakeProcess()

    monkeypatch.setattr("wg.driver.asyncio.create_subprocess_exec", fake_exec)
    return calls


def config_file(tmp_path, name: str = "wg0.conf"):
    path = tmp_path / name
    path.write_text("[Interface]\nPrivateKey = test\n", encoding="utf-8")
    return path


async def test_sync_conf_strips_wg_quick_config_and_uses_argv(monkeypatch, tmp_path):
    calls = patch_exec(
        monkeypatch,
        FakeProcess(out=b"[Interface]\nPrivateKey = test\n"),
        FakeProcess(out=b"applied"),
    )
    driver = ShellWireGuardDriver(tmp_path, timeout_seconds=5)
    path = config_file(tmp_path)
    result = await driver.sync_conf("wg0", path)
    assert result == "applied"
    strip_argv, strip_kwargs = calls[0]
    assert strip_argv == ("wg-quick", "strip", str(path.resolve()))
    assert "shell" not in strip_kwargs
    sync_argv, sync_kwargs = calls[1]
    assert sync_argv[:3] == ("wg", "syncconf", "wg0")
    assert sync_argv[3].startswith(str(tmp_path.resolve()))
    assert sync_argv[3].endswith(".conf")
    assert not Path(sync_argv[3]).exists()
    assert "shell" not in sync_kwargs


async def test_command_failure_is_typed(monkeypatch, tmp_path):
    patch_exec(monkeypatch, FakeProcess(err=b"Operation not permitted", code=1))
    driver = ShellWireGuardDriver(tmp_path)
    with pytest.raises(DriverCommandError) as error:
        await driver.show_dump("wg0")
    assert error.value.returncode == 1
    assert "Operation not permitted" in str(error.value)


async def test_command_timeout_kills_process(monkeypatch, tmp_path):
    process = FakeProcess(delay=0.2)
    patch_exec(monkeypatch, process)
    driver = ShellWireGuardDriver(tmp_path, timeout_seconds=0.01)
    with pytest.raises(DriverTimeoutError):
        await driver.show_dump("wg0")
    assert process.killed is True


async def test_route_and_strip_helpers_use_argv(monkeypatch, tmp_path):
    calls = patch_exec(monkeypatch, FakeProcess(out=b"default via 10.0.0.1"), FakeProcess(out=b"stripped"))
    driver = ShellWireGuardDriver(tmp_path)
    assert "default via" in await driver.ipv4_routes()
    assert await driver.strip_config(config_file(tmp_path)) == "stripped"
    assert calls[0][0] == ("ip", "-4", "route")
    assert calls[1][0][0:2] == ("wg-quick", "strip")


async def test_unsafe_interface_and_path_are_rejected(monkeypatch, tmp_path):
    patch_exec(monkeypatch, FakeProcess())
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    driver = ShellWireGuardDriver(allowed)
    outside = config_file(tmp_path, "outside.conf")
    with pytest.raises(DriverConfigurationError):
        await driver.sync_conf("wg0; rm -rf /", outside)
    with pytest.raises(DriverConfigurationError):
        await driver.sync_conf("wg0", outside)
    inside = config_file(allowed, "inside.conf")
    with pytest.raises(DriverConfigurationError):
        await driver.sync_conf("wg0", inside.with_suffix(".txt"))


async def test_set_peer_builds_expected_argv(monkeypatch, tmp_path):
    calls = patch_exec(monkeypatch, FakeProcess())
    driver = ShellWireGuardDriver(tmp_path)
    keys = generate_keypair()
    await driver.set_peer(
        "wg0",
        keys.public_key,
        ("10.8.0.2/32", "fd00:8::2/128"),
    )
    assert calls[0][0] == (
        "wg",
        "set",
        "wg0",
        "peer",
        keys.public_key,
        "allowed-ips",
        "10.8.0.2/32,fd00:8::2/128",
    )
    with pytest.raises(DriverConfigurationError):
        await driver.set_peer("wg0", "not-a-key", ("10.8.0.2/32",))
    with pytest.raises(DriverConfigurationError):
        await driver.set_peer("bad interface", keys.public_key, ("10.8.0.2/32",))


async def test_dry_run_driver_records_without_claiming_stats(tmp_path):
    driver = DryRunDriver(tmp_path)
    assert driver.dry_run is True
    assert await driver.show_dump("wg0") == ""
    assert await driver.sync_conf("wg0", config_file(tmp_path)) == ""
    assert await driver.ipv4_routes() == ""
    assert driver.actions[0] == ("show", "wg0")
    assert driver.actions[1][0] == "syncconf"
    await driver.set_peer("wg0", generate_keypair().public_key, ("10.8.0.2/32",))
    await driver.strip_config(config_file(tmp_path))
    assert driver.actions[-2][0] == "set"
    assert driver.actions[-1][0] == "strip"

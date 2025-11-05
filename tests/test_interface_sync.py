"""Interface synchronization, reconciliation, and failure-atomicity tests."""

from __future__ import annotations

import asyncio
import stat

import pytest

from db.models import Peer
from tests.conftest import ADMIN_ID, RecordingDriver, build_context
from wg.driver import DryRunDriver
from wg.interface_sync import (
    SyncConfigurationError,
    SyncError,
    SyncParseError,
    parse_wg_dump,
)
from wg.key_and_ipam import derive_public_key, generate_keypair


def make_dump(settings, peers: list[tuple[Peer, int, int, int]], extra: str = "") -> str:
    server_public = derive_public_key(settings.wg_server_private_key)
    lines = [f"(none)\t{server_public}\t51820\toff"]
    for peer, handshake, rx, tx in peers:
        lines.append(
            f"{peer.public_key}\t(none)\t(none)\t{peer.address_v4}/32\t"
            f"{handshake}\t{rx}\t{tx}\t25"
        )
    if extra:
        lines.append(extra)
    return "\n".join(lines) + "\n"


async def test_successful_sync_updates_stats_and_clears_pending(context, driver):
    peer = await context.admin.create_peer(ADMIN_ID, "Synced peer")
    driver.dump = make_dump(context.settings, [(peer, 1700000000, 1024, 2048)])
    result = await context.sync.sync()
    assert result.dry_run is False
    assert result.config_peers == 1
    assert result.installed_peers == 1
    assert result.stats_updated == 1
    updated = await context.store.require_peer(peer.id)
    assert updated.last_handshake == 1700000000
    assert updated.rx_bytes == 1024
    assert updated.tx_bytes == 2048
    assert await context.store.pending_sync() is False
    config_path = context.settings.server_config_path
    assert config_path.exists()
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o600
    server_config = config_path.read_text()
    assert "[Interface]" in server_config
    assert "ListenPort = 51820" in server_config
    assert peer.public_key in server_config
    assert driver.synced_paths == [str(config_path)]


async def test_dump_parser_reports_unknown_and_malformed(context, driver):
    peer = await context.admin.create_peer(ADMIN_ID, "Dump peer")
    unknown = generate_keypair().public_key
    extra = f"{unknown}\t(none)\t(none)\t10.8.0.99/32\t1\t2\t3\t25"
    driver.dump = make_dump(context.settings, [(peer, 5, 6, 7)], extra=extra) + "malformed\n"
    result = await context.sync.sync()
    assert result.unknown_public_keys == (unknown,)
    assert result.malformed_lines == 1


async def test_wrong_server_key_does_not_touch_peer_statistics(context, driver):
    peer = await context.admin.create_peer(ADMIN_ID, "Guarded peer")
    other = generate_keypair().public_key
    driver.dump = (
        f"(none)\t{other}\t51820\toff\n"
        f"{peer.public_key}\t(none)\t(none)\t10.8.0.2/32\t1\t2\t3\t25\n"
    )
    with pytest.raises(SyncParseError):
        await context.sync.sync()
    unchanged = await context.store.require_peer(peer.id)
    assert unchanged.last_handshake is None
    assert await context.store.pending_sync() is True


async def test_driver_failure_raises_typed_error_without_database_mutation(context, driver):
    peer = await context.admin.create_peer(ADMIN_ID, "Failing peer")
    driver.fail_sync = True
    with pytest.raises(SyncError):
        await context.sync.sync()
    unchanged = await context.store.require_peer(peer.id)
    assert unchanged.last_handshake is None
    assert unchanged.revoked_at is None
    assert await context.store.pending_sync() is True


async def test_dry_run_reports_no_installed_peers(settings, store):
    driver = DryRunDriver(settings.wg_state_dir)
    context = build_context(settings, store, driver)
    peer = await context.admin.create_peer(ADMIN_ID, "Dry peer")
    result = await context.sync.sync()
    assert result.dry_run is True
    assert result.installed_peers == 0
    assert result.stats_updated == 0
    updated = await context.store.require_peer(peer.id)
    assert updated.last_handshake is None
    assert await context.store.pending_sync() is True
    assert driver.actions[0][0] == "syncconf"


async def test_undecryptable_key_material_blocks_sync_before_commands(context, driver):
    peer = await context.admin.create_peer(ADMIN_ID, "Broken peer")
    await context.store.connection.execute(
        "UPDATE peers SET preshared_key_enc = 'not-a-token' WHERE id = ?", (peer.id,)
    )
    await context.store.connection.commit()
    with pytest.raises(SyncConfigurationError):
        await context.sync.sync()
    assert driver.synced_paths == []


class GatedDriver(RecordingDriver):
    def __init__(self) -> None:
        super().__init__()
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.calls = 0

    async def sync_conf(self, interface: str, path) -> str:
        self.calls += 1
        if self.calls == 1:
            self.entered.set()
            await self.release.wait()
        return await super().sync_conf(interface, path)


async def test_concurrent_syncs_are_serialised(settings, store):
    driver = GatedDriver()
    context = build_context(settings, store, driver)
    peer = await context.admin.create_peer(ADMIN_ID, "Serialised peer")
    driver.dump = make_dump(settings, [(peer, 1, 2, 3)])
    first = asyncio.create_task(context.sync.sync())
    await asyncio.wait_for(driver.entered.wait(), timeout=2)
    second = asyncio.create_task(context.sync.sync())
    await asyncio.sleep(0.01)
    assert second.done() is False
    driver.release.set()
    await asyncio.gather(first, second)
    assert driver.calls == 2
    updated = await store.require_peer(peer.id)
    assert updated.last_handshake == 1


def test_parse_dump_requires_interface_line():
    with pytest.raises(SyncParseError):
        parse_wg_dump("   ")

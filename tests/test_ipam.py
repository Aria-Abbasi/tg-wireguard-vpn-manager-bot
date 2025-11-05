"""Address allocation and pool exhaustion tests."""

from __future__ import annotations

import asyncio

import pytest

from tests.conftest import ADMIN_ID
from wg.key_and_ipam import IPAM, IPAMError, IPPoolExhausted


def test_first_peer_starts_after_server_and_network():
    ipam = IPAM("10.8.0.0/24")
    allocation = ipam.allocate()
    assert allocation.ipv4 == "10.8.0.2"
    assert allocation.ipv6 is None
    assert str(ipam.ipv4_server) == "10.8.0.1"
    assert ipam.capacity_ipv4 == 253


def test_collision_avoidance_chooses_next_free():
    ipam = IPAM("10.8.0.0/24")
    allocation = ipam.allocate(["10.8.0.2", "10.8.0.3"])
    assert allocation.ipv4 == "10.8.0.4"


def test_freed_address_is_reused_before_higher_addresses():
    ipam = IPAM("10.8.0.0/24")
    allocation = ipam.allocate(["10.8.0.2", "10.8.0.4"])
    assert allocation.ipv4 == "10.8.0.3"


def test_network_broadcast_and_server_addresses_are_never_allocated():
    ipam = IPAM("10.8.0.0/29")
    allocated = {ipam.allocate().ipv4}
    for _ in range(4):
        allocated.add(ipam.allocate(allocated).ipv4)
    assert "10.8.0.0" not in allocated
    assert "10.8.0.1" not in allocated
    assert "10.8.0.7" not in allocated
    assert len(allocated) == 5
    with pytest.raises(IPPoolExhausted):
        ipam.allocate(allocated)


def test_ipv4_exhaustion_is_typed():
    ipam = IPAM("10.8.0.0/30")
    assert ipam.allocate().ipv4 == "10.8.0.2"
    with pytest.raises(IPPoolExhausted):
        ipam.allocate(["10.8.0.2"])


def test_ipv6_ula_allocation_and_validation():
    ipam = IPAM("10.8.0.0/24", "fd00:8::/126")
    first = ipam.allocate()
    assert first.ipv6 == "fd00:8::2"
    second = ipam.allocate(used_ipv6=[first.ipv6])
    assert second.ipv6 == "fd00:8::3"
    with pytest.raises(IPPoolExhausted):
        ipam.allocate(used_ipv6=[first.ipv6, second.ipv6])
    with pytest.raises(IPAMError):
        IPAM("10.8.0.0/24", "2001:db8::/64")


def test_usage_counts_and_invalid_records():
    ipam = IPAM("10.8.0.0/24")
    usage = ipam.usage(["10.8.0.2", "10.8.0.3"], [])
    assert usage.used_ipv4 == 2
    assert usage.capacity_ipv4 == 253
    assert usage.capacity_ipv6 == 0
    with pytest.raises(IPAMError):
        ipam.allocate(["192.0.2.1"])


async def test_concurrent_allocations_are_unique(context):
    peers = await asyncio.gather(
        *[context.admin.create_peer(ADMIN_ID, f"concurrent {index}") for index in range(6)]
    )
    addresses = [peer.address_v4 for peer in peers]
    assert len(addresses) == len(set(addresses)) == 6
    allocations = await context.store.list_allocations()
    assert len(allocations) == 12

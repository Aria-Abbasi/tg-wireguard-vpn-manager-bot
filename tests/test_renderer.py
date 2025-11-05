"""Client and server configuration rendering tests."""

from __future__ import annotations

from dataclasses import replace

import pytest

from tests.conftest import settings_for
from wg.config_renderer import (
    ClientProfile,
    ServerPeerConfig,
    config_filename,
    parse_client_config,
    render_client_config,
    render_server_config,
)
from wg.key_and_ipam import generate_keypair, generate_preshared_key
from wg.validation import ValidationError


def profile(name: str = "Aria laptop") -> ClientProfile:
    keys = generate_keypair()
    server = generate_keypair()
    return ClientProfile(
        name=name,
        private_key=keys.private_key,
        address_v4="10.8.0.2",
        address_v6="fd00:8::2",
        dns=("1.1.1.1", "1.0.0.1"),
        server_public_key=server.public_key,
        preshared_key=generate_preshared_key(),
        endpoint="vpn.example.com:51820",
        allowed_ips=("0.0.0.0/0", "::/0"),
        persistent_keepalive=25,
    )


def test_render_contains_required_fields_and_parses():
    text = render_client_config(profile())
    assert "[Interface]" in text
    assert "[Peer]" in text
    assert "Address = 10.8.0.2/32, fd00:8::2/128" in text
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in text
    parsed = parse_client_config(text)
    assert parsed.required_present()
    assert set(parsed.interface) == {"PrivateKey", "Address", "DNS"}
    assert set(parsed.peer) == {
        "PublicKey",
        "PresharedKey",
        "Endpoint",
        "AllowedIPs",
        "PersistentKeepalive",
    }


@pytest.mark.parametrize("name", ["bad\n[Peer]", "bad\r\nkey", "x" * 40, ""])
def test_renderer_rejects_unsafe_names(name):
    with pytest.raises(ValidationError):
        render_client_config(profile(name))


def test_parser_rejects_duplicate_and_unknown_keys():
    text = render_client_config(profile())
    with pytest.raises(ValidationError):
        parse_client_config(text.replace("[Peer]", "[Peer]\nUnknownKey = value"))
    duplicate = text.replace("PrivateKey = ", "PrivateKey = x\nPrivateKey = ", 1)
    with pytest.raises(ValidationError):
        parse_client_config(duplicate)


def test_renderer_rejects_bad_keys_and_endpoint():
    with pytest.raises(ValidationError):
        bad = ClientProfile(
            name="Aria",
            private_key="not-a-key",
            address_v4="10.8.0.2",
            address_v6=None,
            dns=("1.1.1.1",),
            server_public_key=generate_keypair().public_key,
            preshared_key=generate_preshared_key(),
            endpoint="vpn.example.com:51820",
            allowed_ips=("0.0.0.0/0",),
            persistent_keepalive=25,
        )
        render_client_config(bad)
    with pytest.raises(ValidationError):
        render_client_config(replace(profile(), endpoint="no-port"))


def test_filename_is_sanitised_and_bounded():
    assert config_filename("../Aria Laptop / team", 7) == "aria-laptop-team-7.conf"
    assert config_filename("***", 3) == "peer-3.conf"
    assert "/" not in config_filename("../../etc/passwd", 1)


def test_server_configuration_renders_peers_and_rejects_duplicates(tmp_path):
    settings = settings_for(tmp_path)
    keys = generate_keypair()
    peer = ServerPeerConfig(
        public_key=keys.public_key,
        preshared_key=keys.preshared_key,
        allowed_ips=("10.8.0.2/32", "fd00:8::2/128"),
    )
    config = render_server_config(
        private_key=settings.wg_server_private_key,
        address_v4="10.8.0.1/24",
        address_v6="fd00:8::1/64",
        listen_port=51820,
        peers=(peer,),
    )
    assert "ListenPort = 51820" in config
    assert config.count("[Peer]") == 1
    assert keys.public_key in config
    with pytest.raises(ValidationError):
        render_server_config(
            private_key=settings.wg_server_private_key,
            address_v4="10.8.0.1/24",
            address_v6=None,
            listen_port=51820,
            peers=(peer, peer),
        )

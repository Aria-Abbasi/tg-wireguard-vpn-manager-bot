"""End-to-end aiogram update dispatch tests with a mocked Bot API session."""

from __future__ import annotations

import asyncio

from bot.keyboards import ListCB, NavCB, PeerCB
from bot.states import GuestFlow, NewPeerFlow
from tests.conftest import ADMIN_ID, MEMBER_ID, STRANGER_ID, make_dump
from tests.helpers import last_text, texts


async def test_start_renders_menu_and_persists_user(scenario):
    await scenario.send("/start")
    assert "WireGuard Manager" in last_text(scenario)
    markup = scenario.session.named("SendMessage")[-1].reply_markup
    labels = [button.text for row in markup.inline_keyboard for button in row]
    assert "New peer" in labels
    assert "All peers" in labels
    user = await scenario.context.store.get_user(ADMIN_ID)
    assert user is not None and user.is_admin is True


async def test_unauthorised_message_is_rejected_before_handlers(scenario):
    await scenario.send("/start", user_id=STRANGER_ID)
    assert "Access denied" in last_text(scenario)
    assert await scenario.context.store.get_user(STRANGER_ID) is None
    assert all("WireGuard Manager" not in text for text in texts(scenario))


async def test_unauthorised_callback_is_rejected(scenario):
    await scenario.click(NavCB(view="stats"), user_id=STRANGER_ID)
    answers = scenario.session.named("AnswerCallbackQuery")
    assert answers and answers[-1].show_alert is True
    assert "Access denied" in answers[-1].text


async def test_newpeer_fsm_creates_peer_and_sends_document_and_qr(scenario):
    await scenario.send("/newpeer")
    assert await scenario.state() == NewPeerFlow.name.state
    await scenario.send("Office laptop")
    assert await scenario.state() == NewPeerFlow.confirm.state
    assert "Confirm new peer" in last_text(scenario)
    assert "10.8.0.2" in last_text(scenario)
    await scenario.click(PeerCB(action="create", peer_id=0, page=1, scope="mine"))
    assert await scenario.state() is None
    documents = scenario.session.named("SendDocument")
    photos = scenario.session.named("SendPhoto")
    assert len(documents) == 1 and len(photos) == 1
    assert documents[0].document.filename.endswith(".conf")
    page = await scenario.context.store.list_peers()
    assert page.total == 1
    assert page.peers[0].name == "Office laptop"
    assert documents[0].protect_content is True


async def test_newpeer_command_argument_skips_name_state(scenario):
    await scenario.send("/newpeer Rooftop router")
    assert await scenario.state() == NewPeerFlow.confirm.state
    assert "Rooftop router" in last_text(scenario)


async def test_invalid_peer_name_keeps_name_state(scenario):
    await scenario.send("/newpeer")
    await scenario.send("bad\nname")
    assert await scenario.state() == NewPeerFlow.name.state
    assert "not valid" in last_text(scenario)
    page = await scenario.context.store.list_peers()
    assert page.total == 0


async def test_pagination_moves_between_pages_and_stops_at_bounds(scenario):
    for index in range(7):
        await scenario.context.admin.create_peer(ADMIN_ID, f"Peer {index}")
    await scenario.send("/mypeers")
    assert "page 1/2" in last_text(scenario)
    markup = scenario.session.named("SendMessage")[-1].reply_markup
    labels = [button.text for row in markup.inline_keyboard for button in row]
    assert "Next" in labels and "Previous" not in labels
    await scenario.click(ListCB(page=2, scope="mine"))
    assert "page 2/2" in last_text(scenario)
    markup = scenario.session.named("EditMessageText")[-1].reply_markup
    labels = [button.text for row in markup.inline_keyboard for button in row]
    assert "Previous" in labels and "Next" not in labels
    await scenario.click(ListCB(page=99, scope="mine"))
    assert "page 2/2" in last_text(scenario)


async def test_all_peers_requires_admin(scenario):
    await scenario.send("/peers", user_id=MEMBER_ID)
    assert "Only administrators" in last_text(scenario)
    await scenario.click(NavCB(view="peers"), user_id=MEMBER_ID)
    answers = scenario.session.named("AnswerCallbackQuery")
    assert answers and answers[-1].show_alert is True


async def test_peer_detail_enforces_owner_or_admin(scenario):
    peer = await scenario.context.admin.create_peer(ADMIN_ID, "Private peer")
    await scenario.click(
        PeerCB(action="view", peer_id=peer.id, page=1, scope="mine"),
        user_id=MEMBER_ID,
    )
    answers = scenario.session.named("AnswerCallbackQuery")
    assert answers and answers[-1].show_alert is True
    assert "Only the owner" in answers[-1].text
    await scenario.click(PeerCB(action="view", peer_id=peer.id, page=1, scope="all"))
    assert "Private peer" in last_text(scenario)


async def test_revoke_requires_confirmation_and_releases_address(scenario):
    peer = await scenario.context.admin.create_peer(ADMIN_ID, "Doomed peer")
    await scenario.click(PeerCB(action="revoke", peer_id=peer.id, page=1, scope="mine"))
    assert "Revoke" in last_text(scenario)
    markup = scenario.session.named("EditMessageText")[-1].reply_markup
    labels = [button.text for row in markup.inline_keyboard for button in row]
    assert "Yes, revoke" in labels and "Keep peer" in labels
    await scenario.click(
        PeerCB(action="revoke_yes", peer_id=peer.id, page=1, scope="mine")
    )
    stored = await scenario.context.store.require_peer(peer.id)
    assert stored.revoked_at is not None
    assert await scenario.context.store.list_allocations() == []
    assert "revoked" in last_text(scenario).lower()


async def test_rotate_keys_changes_material_and_sends_new_profile(scenario):
    peer = await scenario.context.admin.create_peer(ADMIN_ID, "Rotating peer")
    await scenario.click(
        PeerCB(action="rotate", peer_id=peer.id, page=1, scope="mine")
    )
    rotated = await scenario.context.store.require_peer(peer.id)
    assert rotated.public_key != peer.public_key
    assert scenario.session.named("SendDocument")
    assert scenario.session.named("SendPhoto")
    assert "Keys rotated" in last_text(scenario)


async def test_toggle_disables_and_enables_peer(scenario):
    peer = await scenario.context.admin.create_peer(ADMIN_ID, "Toggle peer")
    await scenario.click(
        PeerCB(action="toggle", peer_id=peer.id, page=1, scope="mine")
    )
    assert (await scenario.context.store.require_peer(peer.id)).enabled is False
    await scenario.click(
        PeerCB(action="toggle", peer_id=peer.id, page=1, scope="mine")
    )
    assert (await scenario.context.store.require_peer(peer.id)).enabled is True


async def test_qr_and_config_callbacks_return_secret_artifacts(scenario):
    peer = await scenario.context.admin.create_peer(ADMIN_ID, "Artifact peer")
    await scenario.click(PeerCB(action="qr", peer_id=peer.id, page=1, scope="mine"))
    photo = scenario.session.named("SendPhoto")[-1]
    assert photo.protect_content is True
    await scenario.click(PeerCB(action="config", peer_id=peer.id, page=1, scope="mine"))
    document = scenario.session.named("SendDocument")[-1]
    assert document.document.filename.startswith("artifact-peer-")
    assert document.document.filename.endswith(".conf")


async def test_guest_command_creates_time_limited_pass(scenario):
    await scenario.send("/guest 2 Visitor")
    page = await scenario.context.store.list_peers()
    assert page.total == 1
    assert page.peers[0].is_guest is True
    assert page.peers[0].expires_at is not None
    assert scenario.session.named("SendDocument")
    assert "Guest pass created" in last_text(scenario)


async def test_guest_flow_without_arguments_asks_for_hours_and_label(scenario):
    await scenario.send("/guest")
    assert await scenario.state() == GuestFlow.hours.state
    await scenario.send("3")
    assert await scenario.state() == GuestFlow.label.state
    await scenario.send("/skip")
    assert await scenario.state() is None
    page = await scenario.context.store.list_peers()
    assert page.total == 1 and page.peers[0].is_guest


async def test_guest_hour_validation_and_cancel(scenario):
    await scenario.send("/guest 0")
    assert "Usage" in last_text(scenario)
    await scenario.send("/guest 500")
    assert "Usage" in last_text(scenario)
    page = await scenario.context.store.list_peers()
    assert page.total == 0


async def test_stats_shows_live_interface_information(scenario):
    peer = await scenario.context.admin.create_peer(ADMIN_ID, "Stats peer")
    scenario.context.driver.dump = make_dump(
        scenario.context.settings, [(peer, 0, 1024, 2048)]
    )
    await scenario.send("/stats")
    text = last_text(scenario)
    assert "WireGuard statistics" in text
    assert "IPv4 pool: 1/253" in text
    assert "1 active" in text
    assert "online" in text or "offline" in text


async def test_cancel_clears_newpeer_state(scenario):
    await scenario.send("/newpeer")
    assert await scenario.state() == NewPeerFlow.name.state
    await scenario.send("/cancel")
    assert await scenario.state() is None
    assert "Cancelled" in last_text(scenario)


async def test_unknown_callback_is_answered_gracefully(scenario):
    await scenario.click("pr:view:not-an-integer")
    answers = scenario.session.named("AnswerCallbackQuery")
    assert answers and "no longer available" in answers[-1].text


async def test_guest_profile_in_a_group_is_sent_privately(scenario):
    await scenario.send("/guest 2 Group visitor", chat_id=-100123)
    document = scenario.session.named("SendDocument")[-1]
    photo = scenario.session.named("SendPhoto")[-1]
    assert document.chat_id == ADMIN_ID
    assert photo.chat_id == ADMIN_ID
    group_messages = [
        call
        for call in scenario.session.named("SendMessage")
        if call.chat_id == -100123 and "Guest pass created" in (call.text or "")
    ]
    assert group_messages
    assert all(call.chat_id != -100123 for call in scenario.session.named("SendDocument"))


async def test_duplicate_create_callback_creates_only_one_peer(scenario):
    await scenario.send("/newpeer Duplicate guard")
    payload = PeerCB(action="create", peer_id=0, page=1, scope="mine")
    await asyncio.gather(
        scenario.click(payload, message_id=77),
        scenario.click(payload, message_id=77),
    )
    page = await scenario.context.store.list_peers()
    assert page.total == 1
    assert len(scenario.session.named("SendDocument")) == 1


async def test_duplicate_guest_update_creates_only_one_guest(scenario):
    await scenario.send("/guest 2 Duplicate visitor", message_id=88)
    await scenario.send("/guest 2 Duplicate visitor", message_id=88)
    page = await scenario.context.store.list_peers()
    assert page.total == 1
    assert len(scenario.session.named("SendDocument")) == 1


async def test_global_error_handler_returns_generic_message(scenario, monkeypatch):
    async def broken_usage():
        raise RuntimeError("internal diagnostic that must not reach Telegram")

    monkeypatch.setattr(scenario.context.admin, "usage", broken_usage)
    await scenario.send("/stats")
    assert "Something went wrong" in last_text(scenario)
    assert "internal diagnostic" not in last_text(scenario)

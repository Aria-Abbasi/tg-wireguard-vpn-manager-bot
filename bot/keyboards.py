"""Inline keyboards and compact callback-data contracts."""

from __future__ import annotations

from typing import Literal

from aiogram.filters.callback_data import CallbackData
from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from db.models import Peer, PeerPage

Scope = Literal["all", "mine"]


class NavCB(CallbackData, prefix="nav"):
    view: Literal[
        "menu",
        "help",
        "newpeer",
        "guest",
        "peers",
        "mypeers",
        "stats",
        "cancel",
    ]


class ListCB(CallbackData, prefix="lst"):
    page: int
    scope: Scope


class PeerCB(CallbackData, prefix="pr"):
    action: Literal[
        "view",
        "qr",
        "config",
        "rotate",
        "toggle",
        "revoke",
        "revoke_yes",
        "revoke_no",
        "create",
    ]
    peer_id: int = 0
    page: int = 1
    scope: Scope = "mine"


def _button(text: str, data: CallbackData | str) -> InlineKeyboardButton:
    payload = data.pack() if isinstance(data, CallbackData) else data
    return InlineKeyboardButton(text=text, callback_data=payload)


def main_menu(*, is_admin: bool, guest_enabled: bool) -> InlineKeyboardMarkup:
    rows = [
        [
            _button("New peer", NavCB(view="newpeer")),
            _button("Guest pass", NavCB(view="guest")),
        ],
        [_button("My peers", NavCB(view="mypeers"))],
    ]
    if is_admin:
        rows[1].append(_button("All peers", NavCB(view="peers")))
    rows.append([_button("Stats", NavCB(view="stats")), _button("Help", NavCB(view="help"))])
    if not guest_enabled:
        rows[0] = [_button("New peer", NavCB(view="newpeer"))]
    return InlineKeyboardMarkup(inline_keyboard=rows)


def confirmation_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                _button(
                    "Create peer",
                    PeerCB(action="create", peer_id=0, page=1, scope="mine"),
                ),
                _button("Cancel", NavCB(view="cancel")),
            ]
        ]
    )


def peer_keyboard(peer: Peer, page: int = 1, scope: Scope = "mine") -> InlineKeyboardMarkup:
    if peer.revoked_at:
        return InlineKeyboardMarkup(
            inline_keyboard=[
                [_button("Back to list", ListCB(page=page, scope=scope))],
                [_button("Menu", NavCB(view="menu"))],
            ]
        )
    toggle_label = "Disable" if peer.enabled else "Enable"
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                _button("QR code", PeerCB(action="qr", peer_id=peer.id, page=page, scope=scope)),
                _button(
                    "Show config",
                    PeerCB(action="config", peer_id=peer.id, page=page, scope=scope),
                ),
            ],
            [
                _button(
                    "Rotate keys",
                    PeerCB(action="rotate", peer_id=peer.id, page=page, scope=scope),
                ),
                _button(
                    toggle_label,
                    PeerCB(action="toggle", peer_id=peer.id, page=page, scope=scope),
                ),
            ],
            [
                _button(
                    "Revoke",
                    PeerCB(action="revoke", peer_id=peer.id, page=page, scope=scope),
                )
            ],
            [
                _button("Back to list", ListCB(page=page, scope=scope)),
                _button(
                    "Refresh",
                    PeerCB(action="view", peer_id=peer.id, page=page, scope=scope),
                ),
            ],
        ]
    )


def revoke_keyboard(peer: Peer, page: int = 1, scope: Scope = "mine") -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                _button(
                    "Yes, revoke",
                    PeerCB(action="revoke_yes", peer_id=peer.id, page=page, scope=scope),
                ),
                _button(
                    "Keep peer",
                    PeerCB(action="revoke_no", peer_id=peer.id, page=page, scope=scope),
                ),
            ]
        ]
    )


def peer_list_keyboard(page: PeerPage, scope: Scope) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    for peer in page.peers:
        label = f"{peer.name[:18]} | {peer.address_v4}"
        rows.append(
            [
                _button(
                    label,
                    PeerCB(
                        action="view",
                        peer_id=peer.id,
                        page=page.page,
                        scope=scope,
                    ),
                )
            ]
        )
    navigation: list[InlineKeyboardButton] = []
    if page.has_previous:
        navigation.append(_button("Previous", ListCB(page=page.page - 1, scope=scope)))
    navigation.append(_button("Refresh", ListCB(page=page.page, scope=scope)))
    if page.has_next:
        navigation.append(_button("Next", ListCB(page=page.page + 1, scope=scope)))
    if navigation:
        rows.append(navigation)
    rows.append([_button("Main menu", NavCB(view="menu"))])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def help_keyboard(*, is_admin: bool, guest_enabled: bool) -> InlineKeyboardMarkup:
    rows = [
        [_button("New peer", NavCB(view="newpeer"))],
        [_button("My peers", NavCB(view="mypeers")), _button("Stats", NavCB(view="stats"))],
    ]
    if is_admin:
        rows.append([_button("All peers", NavCB(view="peers"))])
    if guest_enabled:
        rows.append([_button("Guest pass", NavCB(view="guest"))])
    rows.append([_button("Menu", NavCB(view="menu"))])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def back_to_list_keyboard(page: int, scope: Scope) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [_button("Back to list", ListCB(page=max(1, page), scope=scope))],
            [_button("Menu", NavCB(view="menu"))],
        ]
    )

"""Finite-state machine states for peer and guest creation."""

from __future__ import annotations

from aiogram.fsm.state import State, StatesGroup


class NewPeerFlow(StatesGroup):
    name = State()
    confirm = State()


class GuestFlow(StatesGroup):
    hours = State()
    label = State()

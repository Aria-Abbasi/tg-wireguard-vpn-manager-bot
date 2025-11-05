"""Assertion helpers for Bot API method captures."""

from __future__ import annotations


def texts(scenario) -> list[str]:
    values: list[str] = []
    for method in scenario.session.calls:
        text = getattr(method, "text", None)
        if isinstance(text, str):
            values.append(text)
    return values


def last_text(scenario) -> str:
    values = texts(scenario)
    return values[-1] if values else ""

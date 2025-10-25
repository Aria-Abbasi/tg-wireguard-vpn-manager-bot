"""Human-friendly, HTML-safe text formatting for bot responses."""

from __future__ import annotations

from datetime import UTC, datetime
from html import escape

from db.models import Peer, parse_iso

MESSAGE_LIMIT = 4096


def html(value: object) -> str:
    return escape(str(value), quote=True)


def human_bytes(value: int | None) -> str:
    amount = max(0, int(value or 0))
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    size = float(amount)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{amount} B"


def format_duration(seconds: int) -> str:
    seconds = max(0, int(seconds))
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def format_timestamp(value: str | None) -> str:
    if not value:
        return "never"
    try:
        parsed = parse_iso(value)
    except ValueError:
        return "unknown"
    return parsed.strftime("%Y-%m-%d %H:%M UTC")


def handshake_age(peer: Peer, now: datetime) -> str:
    if not peer.last_handshake:
        return "never"
    seconds = int(now.timestamp()) - int(peer.last_handshake)
    if seconds <= 0:
        return "just now"
    return f"{format_duration(seconds)} ago"


def peer_status(peer: Peer, now: datetime) -> str:
    if peer.revoked_at:
        return "revoked"
    if not peer.enabled:
        return "disabled"
    if not peer.last_handshake:
        return "offline"
    age = int(now.timestamp()) - int(peer.last_handshake)
    if age <= 180:
        return "online"
    if age <= 7 * 86400:
        return "idle"
    return "offline"


def expires_in(peer: Peer, now: datetime) -> str:
    if not peer.expires_at:
        return ""
    try:
        parsed = parse_iso(peer.expires_at)
    except ValueError:
        return "expiry unknown"
    seconds = int((parsed - now).total_seconds())
    if seconds <= 0:
        return "expired"
    return f"expires in {format_duration(seconds)}"


def peer_line(peer: Peer, now: datetime) -> str:
    status = peer_status(peer, now)
    traffic = f"{human_bytes(peer.rx_bytes)} down / {human_bytes(peer.tx_bytes)} up"
    expiry = expires_in(peer, now)
    suffix = f" | {html(expiry)}" if expiry else ""
    return (
        f"<b>{html(peer.name)}</b> | <code>{html(peer.address_v4)}</code> | "
        f"{html(status)} | {html(traffic)}{suffix}"
    )


def peer_detail(peer: Peer, now: datetime, owner_label: str | None = None) -> str:
    lines = [
        f"<b>{html(peer.name)}</b>",
        f"Status: <b>{html(peer_status(peer, now))}</b>",
        f"IPv4: <code>{html(peer.address_v4)}</code>",
    ]
    if peer.address_v6:
        lines.append(f"IPv6: <code>{html(peer.address_v6)}</code>")
    owner = html(owner_label) if owner_label else "unknown"
    lines.extend(
        [
            f"Owner: {owner} (<code>{peer.owner_id}</code>)",
            f"Last handshake: {html(handshake_age(peer, now))}",
            f"Transfer: {html(human_bytes(peer.rx_bytes))} received, "
            f"{html(human_bytes(peer.tx_bytes))} sent",
            f"Created: {html(format_timestamp(peer.created_at))}",
        ]
    )
    if peer.is_guest:
        lines.append(f"Guest pass: {html(expires_in(peer, now) or 'no expiry')}")
    if peer.revoked_at:
        lines.append(f"Revoked: {html(format_timestamp(peer.revoked_at))}")
    return "\n".join(lines)


def peer_list_text(peers_page, scope: str, now: datetime) -> str:
    title = "All peers" if scope == "all" else "My peers"
    header = (
        f"<b>{title}</b> | page {peers_page.page}/{peers_page.pages} | "
        f"{peers_page.total} total"
    )
    if not peers_page.peers:
        return header + "\n\nNo peers yet. Use /newpeer to create one."
    lines = [header, ""]
    for peer in peers_page.peers:
        lines.append(f"<code>{peer.id:>4}</code> {peer_line(peer, now)}")
    return "\n".join(lines)


def clip(text: str, limit: int = MESSAGE_LIMIT) -> str:
    """Keep a response within Telegram's message limit without cutting mid-tag."""
    if len(text) <= limit:
        return text
    marker = "\n[truncated]"
    return text[: limit - len(marker)] + marker


def escaped_config_block(config: str) -> str:
    return f"<pre>{escape(config, quote=False)}</pre>"


def utcnow() -> datetime:
    return datetime.now(UTC)

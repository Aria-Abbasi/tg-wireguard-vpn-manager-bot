"""High-contrast QR rendering for WireGuard profiles."""

from __future__ import annotations

import io

import qrcode
from PIL import Image
from qrcode.constants import ERROR_CORRECT_M

from wg.validation import ValidationError

MAX_PAYLOAD_BYTES = 4096


def render_qr_png(payload: str, *, box_size: int = 10, border: int = 4) -> bytes:
    """Render a black-and-white PNG with error correction M and a quiet zone."""
    if not isinstance(payload, str) or not payload:
        raise ValidationError("QR payload is empty")
    if len(payload.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise ValidationError("QR payload is too large")
    if not 4 <= box_size <= 32:
        raise ValidationError("QR box size is out of range")
    if not 4 <= border <= 16:
        raise ValidationError("QR quiet zone is out of range")
    code = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=box_size,
        border=border,
    )
    code.add_data(payload)
    code.make(fit=True)
    rendered = code.make_image(fill_color="black", back_color="white")
    image = rendered.get_image() if hasattr(rendered, "get_image") else rendered
    if not isinstance(image, Image.Image):
        raise ValidationError("QR renderer returned an unexpected image type")
    grayscale = image.convert("L").point(lambda pixel: 255 if pixel > 127 else 0)
    buffer = io.BytesIO()
    grayscale.save(buffer, format="PNG", optimize=True)
    return buffer.getvalue()

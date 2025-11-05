"""QR rendering and machine decoding tests."""

from __future__ import annotations

import io

import cv2
import numpy as np
import pytest
from PIL import Image

from wg.qr import render_qr_png
from wg.validation import ValidationError


def decode(png: bytes) -> str:
    image = cv2.imdecode(np.frombuffer(png, dtype=np.uint8), cv2.IMREAD_GRAYSCALE)
    assert image is not None
    decoded, _points, _straight = cv2.QRCodeDetector().detectAndDecode(image)
    return decoded


def test_qr_decodes_exact_payload_with_quiet_zone_and_contrast():
    payload = "[Interface]\nPrivateKey = fake-key-material\nAddress = 10.8.0.2/32\n" * 4
    png = render_qr_png(payload, box_size=10, border=4)
    assert decode(png) == payload
    image = Image.open(io.BytesIO(png)).convert("L")
    colors = {value for _count, value in image.getcolors(maxcolors=256)}
    assert colors <= {0, 255}
    array = np.array(image)
    assert array[0, 0] == 255
    assert (array[0, :] == 255).all()


def test_qr_rejects_empty_and_oversized_payloads():
    with pytest.raises(ValidationError):
        render_qr_png("")
    with pytest.raises(ValidationError):
        render_qr_png("x" * 5000)
    with pytest.raises(ValidationError):
        render_qr_png("valid", box_size=2)

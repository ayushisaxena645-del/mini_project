"""Tests for image validation, OCR error handling, and screenshot pipeline."""

import io
import os
from unittest.mock import patch

import pytest
from PIL import Image, ImageDraw
from werkzeug.datastructures import FileStorage

from modules import image_analysis


def _make_png_bytes(text: str = "Verify SBI account at http://sbi-kyc.xyz/login", large: bool = False) -> bytes:
    from PIL import ImageFont

    img = Image.new("RGB", (1100, 220) if large else (600, 140), color="white")
    draw = ImageDraw.Draw(img)
    if large:
        try:
            font = ImageFont.truetype("arial.ttf", 24)
        except OSError:
            font = ImageFont.load_default()
        draw.text((40, 75), text, fill="black", font=font)
    else:
        draw.text((20, 50), text, fill="black")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_validate_uploaded_image_accepts_valid_png():
    raw = _make_png_bytes()
    fs = FileStorage(stream=io.BytesIO(raw), filename="screenshot.png", content_type="image/png")
    ok, safe_name, err = image_analysis.validate_uploaded_image(fs)
    assert ok is True
    assert safe_name == "screenshot.png"
    assert err == ""


def test_validate_uploaded_image_rejects_fake_renamed_file():
    fs = FileStorage(stream=io.BytesIO(b"not an actual png file"), filename="fake.png", content_type="image/png")
    ok, _, err = image_analysis.validate_uploaded_image(fs)
    assert ok is False
    assert "Invalid or corrupted" in err


def test_validate_uploaded_image_rejects_disallowed_extension():
    fs = FileStorage(stream=io.BytesIO(b"hello"), filename="malware.exe")
    ok, _, err = image_analysis.validate_uploaded_image(fs)
    assert ok is False
    assert "Unsupported file type" in err


def test_validate_uploaded_image_rejects_oversized_file():
    big_data = b"0" * (image_analysis.MAX_IMAGE_BYTES + 10)
    fs = FileStorage(stream=io.BytesIO(big_data), filename="big.png")
    ok, _, err = image_analysis.validate_uploaded_image(fs)
    assert ok is False
    assert "maximum upload size" in err


def test_analyze_image_missing_file():
    res = image_analysis.analyze_image("non_existent_path_12345.png")
    assert res["success"] is False
    assert res["error_code"] == "FILE_NOT_FOUND"


def test_analyze_image_handles_missing_tesseract_gracefully(tmp_path):
    img_path = tmp_path / "sample.png"
    img_path.write_bytes(_make_png_bytes())

    with patch("modules.image_analysis.find_tesseract_executable", return_value=None), patch(
        "modules.image_analysis._RapidOCRClass", None
    ):
        res = image_analysis.analyze_image(str(img_path))

    assert res["success"] is False
    assert res["ocr_available"] is False
    assert res["error_code"] == "TESSERACT_MISSING"
    assert "OCR" in res["message"]


def test_analyze_screenshot_real_ocr(tmp_path):
    if not image_analysis.get_ocr_capabilities()["ocr_available"]:
        pytest.skip("No OCR engine (Tesseract or RapidOCR) installed on this host")

    img_path = tmp_path / "real_phish_shot.png"
    img_path.write_bytes(
        _make_png_bytes("URGENT: SBI account suspended.\nUpdate at http://sbi-kyc.xyz/login", large=True)
    )

    res = image_analysis.analyze_screenshot(str(img_path), original_filename="real_phish_shot.png")
    assert res["valid"] is True
    assert res["ocr_available"] is True
    assert "sbi" in res["extracted_text"].lower()
    assert "http://sbi-kyc.xyz/login" in res["extracted_urls"]
    assert res["risk_score"] >= 70
    assert res["risk_category"] == "HIGH RISK"


def test_analyze_screenshot_with_mocked_ocr(tmp_path):
    img_path = tmp_path / "phish_shot.png"
    img_path.write_bytes(_make_png_bytes())

    fake_ocr = {
        "success": True,
        "ocr_available": True,
        "message": "Image analysis completed.",
        "extracted_text": (
            "URGENT: Your PayPal account is suspended! "
            "Verify immediately at http://paypal.com.security-check.xyz/login and enter password."
        ),
    }
    with patch("modules.image_analysis.analyze_image", return_value=fake_ocr):
        res = image_analysis.analyze_screenshot(str(img_path), original_filename="phish_shot.png")

    assert res["valid"] is True
    assert res["scan_type"] == "image"
    assert res["risk_category"] == "HIGH RISK"
    assert res["risk_score"] >= 70
    assert "http://paypal.com.security-check.xyz/login" in res["extracted_urls"]
    assert "Visual logo detection" in res["limitations"]


def test_preprocess_for_ocr_downscales_oversized_images():
    import numpy as np

    huge = np.full((2400, 3200, 3), 255, dtype=np.uint8)
    scaled, gray, thresh = image_analysis.preprocess_for_ocr(huge, include_threshold=False)
    assert max(scaled.shape[:2]) <= image_analysis.MAX_OCR_DIMENSION
    assert gray is None
    assert thresh is None


def test_analyze_image_tiny_image_returns_empty_cleanly(tmp_path):
    tiny_img = Image.new("RGB", (1, 1), color="white")
    img_path = tmp_path / "tiny.png"
    tiny_img.save(img_path, format="PNG")

    res = image_analysis.analyze_image(str(img_path))
    assert res["success"] is True
    assert res["extracted_text"] == ""

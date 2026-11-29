"""
Image Analysis & OCR Module — Team 21
Integrated and upgraded from Priyal's OpenCV + Tesseract OCR module.

Capabilities:
- Secure upload validation (extension, size limit, Pillow image verification)
- OpenCV preprocessing (rescaling, grayscale conversion, thresholding)
- Tesseract OCR text extraction (with graceful handling if Tesseract is missing)
- URL extraction & URL phishing analysis from OCR text
- Message phishing analysis & brand keyword detection on extracted text
- Combined deduplicated risk assessment

Honest Limitations:
- Performs OCR text extraction and text/URL heuristics ONLY.
- Visual logo detection / image similarity comparison is NOT implemented.
"""

import os
import shutil
from typing import Optional, Tuple

import cv2
import numpy as np
import pytesseract
from PIL import Image, UnidentifiedImageError
from werkzeug.utils import secure_filename

from modules.brand_detection import detect_brands_in_text
from modules.message_analysis import analyze_message, extract_urls_from_text
from modules.risk_scoring import assess_risk
from modules.url_analysis import analyze_url

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "bmp"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB

IMAGE_LIMITATION_NOTE = (
    "OCR Limitation: This module uses OpenCV preprocessing and Tesseract OCR to inspect visible text "
    "and URLs inside screenshots. Visual logo detection and brand-graphic comparison are NOT implemented, "
    "so OCR alone cannot detect fake brand logos or prove a website is fraudulent."
)


def find_tesseract_executable() -> Optional[str]:
    """Locate the Tesseract OCR binary on Windows/Linux/macOS."""
    env_cmd = os.environ.get("TESSERACT_CMD", "").strip()
    if env_cmd and os.path.isfile(env_cmd):
        return env_cmd

    in_path = shutil.which("tesseract")
    if in_path:
        return in_path

    candidates = [
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Tesseract-OCR\tesseract.exe"),
        os.path.expandvars(r"%LOCALAPPDATA%\Tesseract-OCR\tesseract.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def configure_tesseract() -> Tuple[bool, Optional[str]]:
    """Configure pytesseract command path if available; return (is_available, path)."""
    cmd = find_tesseract_executable()
    if cmd:
        pytesseract.pytesseract.tesseract_cmd = cmd
        return True, cmd
    return False, None


def is_allowed_extension(filename: str) -> bool:
    if not filename or "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS


def validate_uploaded_image(file_storage, max_bytes: int = MAX_IMAGE_BYTES) -> Tuple[bool, str, str]:
    """
    Validate an uploaded Werkzeug FileStorage before processing:
    - Non-empty filename & allowed extension
    - Size <= max_bytes
    - Actual valid image header/structure verified by Pillow
    Returns (is_valid, safe_filename, error_message).
    """
    if file_storage is None or not getattr(file_storage, "filename", ""):
        return False, "", "Please select an image file to upload."

    safe_name = secure_filename(file_storage.filename)
    if not safe_name or not is_allowed_extension(safe_name):
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS)).upper()
        return False, "", f"Unsupported file type. Allowed image formats: {allowed}."

    # Check actual stream size safely
    stream = file_storage.stream
    stream.seek(0, os.SEEK_END)
    size_bytes = stream.tell()
    stream.seek(0)

    if size_bytes == 0:
        return False, safe_name, "The uploaded image file is empty."
    if size_bytes > max_bytes:
        mb = round(max_bytes / (1024 * 1024), 1)
        return False, safe_name, f"Image exceeds maximum upload size of {mb} MB."

    # Verify image bytes using Pillow so renamed non-image files are rejected
    try:
        img = Image.open(stream)
        img.verify()
        stream.seek(0)
    except (UnidentifiedImageError, OSError, ValueError):
        stream.seek(0)
        return False, safe_name, "Invalid or corrupted image file. Please upload a valid PNG, JPG, JPEG, WEBP, or BMP screenshot."

    return True, safe_name, ""


def _load_image_cv2(image_path: str):
    """Load an image into OpenCV BGR array with Pillow fallback for special paths/formats."""
    image = cv2.imread(image_path)
    if image is not None:
        return image
    try:
        with Image.open(image_path) as pil_img:
            rgb = pil_img.convert("RGB")
            arr = np.array(rgb)
            return cv2.cvtColor(arr, cv2.COLOR_RGB2BGR)
    except Exception:
        return None


def preprocess_for_ocr(image) -> Tuple[np.ndarray, np.ndarray]:
    """
    Preprocess screenshot for OCR:
    1. Upscale smaller images for crisper character recognition.
    2. Convert to grayscale.
    3. Produce an Otsu-thresholded version for high-contrast text extraction.
    """
    height, width = image.shape[:2]
    if width < 900:
        scale = min(2.0, 900.0 / max(1, width))
        image = cv2.resize(image, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)

    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    denoised = cv2.medianBlur(gray, 3)
    _, thresh = cv2.threshold(denoised, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    return gray, thresh


def analyze_image(image_path: str) -> dict:
    """
    Core OCR extraction function (preserves Priyal's module interface).
    Reads an image file, converts to grayscale + preprocessed variant, and
    runs Tesseract OCR with graceful error handling if Tesseract is missing.
    """
    if not image_path or not os.path.exists(image_path):
        return {
            "success": False,
            "ocr_available": False,
            "error_code": "FILE_NOT_FOUND",
            "message": "Image file not found.",
            "extracted_text": "",
        }

    available, _ = configure_tesseract()
    if not available:
        return {
            "success": False,
            "ocr_available": False,
            "error_code": "TESSERACT_MISSING",
            "message": (
                "Tesseract OCR executable was not found on this system. "
                "Please install Tesseract OCR (Windows default: C:\\Program Files\\Tesseract-OCR\\tesseract.exe) "
                "or set the TESSERACT_CMD environment variable."
            ),
            "extracted_text": "",
        }

    image = _load_image_cv2(image_path)
    if image is None:
        return {
            "success": False,
            "ocr_available": True,
            "error_code": "UNREADABLE_IMAGE",
            "message": "Unable to decode the uploaded image file.",
            "extracted_text": "",
        }

    try:
        gray, thresh = preprocess_for_ocr(image)
        text_gray = pytesseract.image_to_string(gray).strip()
        text_thresh = pytesseract.image_to_string(thresh).strip()
        # Pick whichever preprocessing pass yielded cleaner/more alphanumeric content
        score_gray = sum(ch.isalnum() for ch in text_gray)
        score_thresh = sum(ch.isalnum() for ch in text_thresh)
        extracted_text = text_gray if score_gray >= score_thresh else text_thresh
    except pytesseract.TesseractNotFoundError:
        return {
            "success": False,
            "ocr_available": False,
            "error_code": "TESSERACT_MISSING",
            "message": (
                "Tesseract OCR executable was not found. Install Tesseract OCR and ensure it is on PATH "
                "or located at C:\\Program Files\\Tesseract-OCR\\tesseract.exe."
            ),
            "extracted_text": "",
        }
    except Exception as exc:
        return {
            "success": False,
            "ocr_available": True,
            "error_code": "OCR_FAILED",
            "message": f"OCR processing failed: {str(exc)}",
            "extracted_text": "",
        }

    return {
        "success": True,
        "ocr_available": True,
        "message": "Image analysis completed.",
        "extracted_text": extracted_text,
        "preprocessing_applied": ["resize_if_small", "grayscale", "median_blur", "otsu_threshold"],
    }


def analyze_screenshot(image_path: str, original_filename: str = "screenshot") -> dict:
    """
    Full multimodal screenshot pipeline:
    1. OpenCV preprocessing + Tesseract OCR text extraction
    2. URL extraction from OCR text & static URL analysis
    3. Phishing message pattern analysis on OCR text
    4. Brand keyword identification via brands.json
    5. Combined deduplicated risk assessment
    """
    ocr_result = analyze_image(image_path)
    if not ocr_result.get("success"):
        return {
            "valid": False,
            "scan_type": "image",
            "ocr_available": ocr_result.get("ocr_available", False),
            "error_code": ocr_result.get("error_code", "OCR_FAILED"),
            "message": ocr_result.get("message", "Unable to analyze image."),
            "filename": original_filename,
            "limitations": IMAGE_LIMITATION_NOTE,
        }

    extracted_text = ocr_result.get("extracted_text", "").strip()

    if not extracted_text:
        risk = assess_risk([], scan_type="image", extra_context="No readable text was detected in the screenshot.")
        return {
            "valid": True,
            "scan_type": "image",
            "ocr_available": True,
            "message": "Image scanned, but no readable text was detected by OCR.",
            "filename": original_filename,
            "extracted_text": "",
            "extracted_urls": [],
            "url_results": [],
            "mentioned_brands": [],
            "risk_score": risk["risk_score"],
            "risk_category": risk["risk_category"],
            "summary": "No readable text was extracted from the image; no text-based phishing indicators could be evaluated.",
            "explanation": "No readable text was extracted from the image; no text-based phishing indicators could be evaluated.",
            "recommendations": risk["recommendations"],
            "indicators_count": 0,
            "indicators": [],
            "scoring_method": risk["scoring_method"],
            "limitations": IMAGE_LIMITATION_NOTE,
            "disclaimer": IMAGE_LIMITATION_NOTE,
        }

    # Run message + URL analysis on the OCR-extracted text
    msg_result = analyze_message(extracted_text)
    extracted_urls = msg_result.get("extracted_urls", []) if msg_result.get("valid") else extract_urls_from_text(extracted_text)
    url_results = msg_result.get("url_results", []) if msg_result.get("valid") else []
    if not url_results and extracted_urls:
        url_results = [r for r in (analyze_url(u) for u in extracted_urls) if r.get("valid")]

    indicators = []
    if msg_result.get("valid"):
        for ind in msg_result.get("indicators", []):
            copied = dict(ind)
            if copied.get("source") == "message":
                copied["source"] = "ocr_text"
            indicators.append(copied)

    # Also detect brand mentions directly with context
    has_ctx = len(indicators) > 0
    brand_info = detect_brands_in_text(
        extracted_text,
        url_results=url_results,
        has_suspicious_context=has_ctx,
    )
    indicators.extend(brand_info.get("indicators", []))

    risk = assess_risk(
        indicators,
        scan_type="image",
        extra_context="Assessment is based on OCR-extracted text and embedded URLs only.",
    )

    return {
        "valid": True,
        "scan_type": "image",
        "ocr_available": True,
        "message": "Image OCR and phishing analysis completed successfully.",
        "filename": original_filename,
        "extracted_text": extracted_text,
        "extracted_urls": extracted_urls,
        "url_results": url_results,
        "mentioned_brands": brand_info.get("mentioned_brands", []),
        "risk_score": risk["risk_score"],
        "risk_category": risk["risk_category"],
        "summary": risk["explanation"],
        "explanation": risk["explanation"],
        "recommendations": risk["recommendations"],
        "indicators_count": risk["indicators_count"],
        "indicators": risk["indicators"],
        "scoring_method": risk["scoring_method"],
        "limitations": IMAGE_LIMITATION_NOTE,
        "disclaimer": IMAGE_LIMITATION_NOTE,
    }

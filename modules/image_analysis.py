"""
Image Analysis & OCR Module — Team 21
Integrated and upgraded from Priyal's OpenCV + Tesseract OCR module.

Capabilities:
- Secure upload validation (extension, size limit, Pillow image verification)
- OpenCV preprocessing (rescaling, grayscale conversion, thresholding)
- Tesseract OCR text extraction (primary) with automatic RapidOCR
  (rapidocr-onnxruntime) fallback when the system Tesseract binary is absent
- URL extraction & URL phishing analysis from OCR text
- Message phishing analysis & brand keyword detection on extracted text
- Combined deduplicated risk assessment

Honest Limitations:
- Performs OCR text extraction and text/URL heuristics ONLY.
- Visual logo detection / image similarity comparison is NOT implemented.
"""

import gc
import os
import shutil
import threading
from typing import Optional, Tuple

import cv2
import numpy as np
import pytesseract
from PIL import Image, UnidentifiedImageError
from werkzeug.utils import secure_filename

try:
    cv2.setNumThreads(1)
except Exception:
    pass

from modules.brand_detection import detect_brands_in_text
from modules.message_analysis import analyze_message, extract_urls_from_text
from modules.risk_scoring import assess_risk
from modules.url_analysis import analyze_url

try:
    from rapidocr_onnxruntime import RapidOCR as _RapidOCRClass
except ImportError:
    _RapidOCRClass = None

_RAPID_OCR_INSTANCE = None
_RAPID_OCR_LOCK = threading.Lock()

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "bmp"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_OCR_DIMENSION = 1280
MIN_OCR_DIMENSION = 8

IMAGE_LIMITATION_NOTE = (
    "OCR Limitation: This module uses OpenCV preprocessing and OCR to inspect visible text "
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


def _build_rapid_ocr():
    """Instantiate RapidOCR with single-threaded, low-memory ONNX Runtime options."""
    try:
        import onnxruntime as ort
        orig_ort_so = ort.SessionOptions
    except ImportError:
        ort = None
        orig_ort_so = None

    try:
        import rapidocr_onnxruntime.utils as rapid_utils
        has_utils_so = hasattr(rapid_utils, "SessionOptions")
        orig_utils_so = getattr(rapid_utils, "SessionOptions", None)
    except ImportError:
        rapid_utils = None
        has_utils_so = False
        orig_utils_so = None

    if orig_ort_so is not None:
        def _low_mem_session_options():
            opts = orig_ort_so()
            opts.intra_op_num_threads = 1
            opts.inter_op_num_threads = 1
            opts.enable_mem_pattern = False
            opts.enable_cpu_mem_arena = False
            return opts

        ort.SessionOptions = _low_mem_session_options
        if rapid_utils is not None and has_utils_so:
            rapid_utils.SessionOptions = _low_mem_session_options

    try:
        try:
            return _RapidOCRClass(
                use_angle_cls=False,
                det_model_path=None,
                det_limit_type="max",
                det_limit_side_len=736,
                rec_model_path=None,
                rec_batch_num=1,
            )
        except (TypeError, KeyError):
            try:
                return _RapidOCRClass(use_angle_cls=False)
            except (TypeError, KeyError):
                return _RapidOCRClass()
    finally:
        if ort is not None and orig_ort_so is not None:
            ort.SessionOptions = orig_ort_so
        if rapid_utils is not None and has_utils_so and orig_utils_so is not None:
            rapid_utils.SessionOptions = orig_utils_so


def _get_rapid_ocr():
    """Lazily initialize and reuse RapidOCR engine if installed."""
    global _RAPID_OCR_INSTANCE
    if _RapidOCRClass is None:
        return None
    if _RAPID_OCR_INSTANCE is None:
        with _RAPID_OCR_LOCK:
            if _RAPID_OCR_INSTANCE is None:
                _RAPID_OCR_INSTANCE = _build_rapid_ocr()
    return _RAPID_OCR_INSTANCE


def get_ocr_capabilities() -> dict:
    """Report real OCR availability (Tesseract primary, RapidOCR fallback)."""
    tess_ok, tess_path = configure_tesseract()
    rapid_ok = _RapidOCRClass is not None
    if tess_ok:
        engine = "Tesseract OCR"
    elif rapid_ok:
        engine = "RapidOCR (OpenCV + ONNX)"
    else:
        engine = "Unavailable"
    return {
        "ocr_available": tess_ok or rapid_ok,
        "tesseract_installed": tess_ok,
        "tesseract_path": tess_path,
        "rapidocr_installed": rapid_ok,
        "ocr_engine": engine,
    }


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

    stream = file_storage.stream
    stream.seek(0, os.SEEK_END)
    size_bytes = stream.tell()
    stream.seek(0)

    if size_bytes == 0:
        return False, safe_name, "The uploaded image file is empty."
    if size_bytes > max_bytes:
        mb = round(max_bytes / (1024 * 1024), 1)
        return False, safe_name, f"Image exceeds maximum upload size of {mb} MB."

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


def preprocess_for_ocr(
    image, include_threshold: bool = True
) -> Tuple[np.ndarray, Optional[np.ndarray], Optional[np.ndarray]]:
    """
    Preprocess screenshot for OCR:
    1. Downscale oversized screenshots to cap ONNX/OpenCV peak memory.
    2. Upscale smaller images for crisper character recognition.
    3. Optionally convert to grayscale and Otsu-thresholded image (for Tesseract).
    """
    height, width = image.shape[:2]
    max_dim = max(height, width)
    if max_dim > MAX_OCR_DIMENSION:
        down_scale = MAX_OCR_DIMENSION / float(max_dim)
        image = cv2.resize(image, None, fx=down_scale, fy=down_scale, interpolation=cv2.INTER_AREA)
    elif width < 900 and height >= MIN_OCR_DIMENSION and width >= MIN_OCR_DIMENSION:
        max_upscale = MAX_OCR_DIMENSION / float(max(1, max_dim))
        scale = min(2.0, 900.0 / max(1, width), max_upscale)
        if scale > 1.05:
            image = cv2.resize(image, None, fx=scale, fy=scale, interpolation=cv2.INTER_CUBIC)

    if not include_threshold:
        return image, None, None

    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    denoised = cv2.medianBlur(gray, 3)
    _, thresh = cv2.threshold(denoised, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    return image, gray, thresh


def _extract_rapidocr_lines(result) -> list:
    if not result:
        return []
    return [str(item[1]).strip() for item in result if len(item) >= 2 and str(item[1]).strip()]


def _run_rapidocr(image_bgr: np.ndarray, gray: Optional[np.ndarray] = None) -> str:
    """Extract text lines using RapidOCR fallback with bounded memory and passes."""
    engine = _get_rapid_ocr()
    if engine is None:
        raise RuntimeError("RapidOCR engine is not installed.")

    h, w = image_bgr.shape[:2]
    if h < MIN_OCR_DIMENSION or w < MIN_OCR_DIMENSION:
        return ""

    try:
        result, _ = engine(image_bgr)
        lines = _extract_rapidocr_lines(result)

        if not lines and max(h, w) <= 1024:
            padded = cv2.copyMakeBorder(image_bgr, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=(255, 255, 255))
            result_p, _ = engine(padded)
            lines = _extract_rapidocr_lines(result_p)
            del padded

        return "\n".join(lines).strip()
    finally:
        gc.collect()


def analyze_image(image_path: str) -> dict:
    """
    Core OCR extraction function (preserves Priyal's module interface).
    Uses Tesseract OCR when installed, or RapidOCR fallback when Tesseract binary is missing.
    """
    if not image_path or not os.path.exists(image_path):
        return {
            "success": False,
            "ocr_available": False,
            "error_code": "FILE_NOT_FOUND",
            "message": "Image file not found.",
            "extracted_text": "",
        }

    caps = get_ocr_capabilities()
    if not caps["ocr_available"]:
        return {
            "success": False,
            "ocr_available": False,
            "error_code": "TESSERACT_MISSING",
            "message": (
                "No OCR engine is available on this system. Install Tesseract OCR "
                "(C:\\Program Files\\Tesseract-OCR\\tesseract.exe) or rapidocr-onnxruntime."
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

    orig_h, orig_w = image.shape[:2]
    if orig_h < MIN_OCR_DIMENSION or orig_w < MIN_OCR_DIMENSION:
        return {
            "success": True,
            "ocr_available": True,
            "ocr_engine": caps["ocr_engine"],
            "message": "Image is too small to contain readable text.",
            "extracted_text": "",
            "preprocessing_applied": ["size_guard"],
        }

    scaled_bgr, gray, thresh = preprocess_for_ocr(image, include_threshold=caps["tesseract_installed"])

    if caps["tesseract_installed"]:
        try:
            text_gray = pytesseract.image_to_string(gray).strip()
            text_thresh = pytesseract.image_to_string(thresh).strip()
            score_gray = sum(ch.isalnum() for ch in text_gray)
            score_thresh = sum(ch.isalnum() for ch in text_thresh)
            extracted_text = text_gray if score_gray >= score_thresh else text_thresh
            return {
                "success": True,
                "ocr_available": True,
                "ocr_engine": "Tesseract OCR",
                "message": "Image analysis completed.",
                "extracted_text": extracted_text,
                "preprocessing_applied": ["resize_if_small", "grayscale", "median_blur", "otsu_threshold"],
            }
        except pytesseract.TesseractNotFoundError:
            if not caps["rapidocr_installed"]:
                return {
                    "success": False,
                    "ocr_available": False,
                    "error_code": "TESSERACT_MISSING",
                    "message": (
                        "Tesseract OCR executable was not found. Install Tesseract OCR or rapidocr-onnxruntime."
                    ),
                    "extracted_text": "",
                }
        except Exception as exc:
            if not caps["rapidocr_installed"]:
                return {
                    "success": False,
                    "ocr_available": True,
                    "error_code": "OCR_FAILED",
                    "message": f"OCR processing failed: {str(exc)}",
                    "extracted_text": "",
                }

    # RapidOCR user-space fallback
    try:
        extracted_text = _run_rapidocr(scaled_bgr, gray)
        return {
            "success": True,
            "ocr_available": True,
            "ocr_engine": "RapidOCR (OpenCV + ONNX)",
            "message": "Image analysis completed.",
            "extracted_text": extracted_text,
            "preprocessing_applied": ["resize_if_small", "grayscale", "rapidocr_onnx"],
        }
    except Exception as exc:
        return {
            "success": False,
            "ocr_available": True,
            "error_code": "OCR_FAILED",
            "message": f"OCR processing failed: {str(exc)}",
            "extracted_text": "",
        }


def analyze_screenshot(image_path: str, original_filename: str = "screenshot") -> dict:
    """
    Full multimodal screenshot pipeline:
    1. OpenCV preprocessing + OCR text extraction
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

    ocr_engine = ocr_result.get("ocr_engine", "OCR")
    extracted_text = ocr_result.get("extracted_text", "").strip()

    if not extracted_text:
        risk = assess_risk([], scan_type="image", extra_context="No readable text was detected in the screenshot.")
        return {
            "valid": True,
            "scan_type": "image",
            "ocr_available": True,
            "ocr_engine": ocr_engine,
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
        extra_context=f"Assessment is based on text and embedded URLs extracted via {ocr_engine}.",
    )

    return {
        "valid": True,
        "scan_type": "image",
        "ocr_available": True,
        "ocr_engine": ocr_engine,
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

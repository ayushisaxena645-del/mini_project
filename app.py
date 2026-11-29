"""
Team 21 — Multimodal AI Brand Spoofing & Credential Harvesting Phishing Detection Engine
Main Flask Backend Application

Integrates:
- URL Phishing Analysis (Ayushi module, upgraded)
- Message Phishing Analysis (SMS / WhatsApp / Email / Text)
- Image & OCR Analysis (Priyal module, OpenCV + Tesseract OCR)
- Brand Impersonation Detection (configurable via brands.json)
- Transparent Heuristic Risk Scoring Engine
- SQLite Scan History & Statistics (instance/history.db)
"""

import os
import time
import uuid
from datetime import datetime, timezone

from flask import Flask, jsonify, render_template, request

from modules import PROJECT_ROOT, UPLOADS_DIR, brand_detection, database
from modules.image_analysis import (
    MAX_IMAGE_BYTES,
    analyze_screenshot,
    configure_tesseract,
    validate_uploaded_image,
)
from modules.message_analysis import analyze_message
from modules.url_analysis import analyze_url

app = Flask(
    __name__,
    template_folder=os.path.join(PROJECT_ROOT, "frontend"),
    static_folder=os.path.join(PROJECT_ROOT, "frontend"),
    static_url_path="/static",
)
app.config["MAX_CONTENT_LENGTH"] = MAX_IMAGE_BYTES
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

# Ensure required runtime directories and SQLite schema exist
os.makedirs(UPLOADS_DIR, exist_ok=True)
database.init_db()


@app.after_request
def add_security_headers(response):
    """Apply basic defensive HTTP headers and prevent stale local caching."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.path == "/" or request.path.startswith(("/api/", "/static/")):
        response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------------------
# Web Dashboard Route
# ---------------------------------------------------------------------------

@app.get("/")
def home():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# Health, Stats & Metadata APIs
# ---------------------------------------------------------------------------

@app.get("/api/health")
def api_health():
    ocr_available, _ = configure_tesseract()
    return jsonify({
        "status": "ok",
        "app": "PHISHGUARD",
        "project": "PHISHGUARD - Multimodal Phishing & Brand Spoofing Analysis (Team 21)",
        "ocr_available": ocr_available,
        "database_ready": True,
        "max_image_mb": round(MAX_IMAGE_BYTES / (1024 * 1024), 1),
    })


@app.get("/api/stats")
def api_stats():
    try:
        stats = database.get_stats()
        return jsonify(stats), 200
    except Exception:
        return jsonify({"error": "Unable to read scan statistics from database."}), 500


@app.get("/api/brands")
def api_brands():
    brands = brand_detection.load_brands()
    summary = [
        {
            "key": key,
            "display_name": info.get("display_name", key.title()),
            "official_domains": info.get("official_domains", []),
            "category": info.get("category", "General"),
        }
        for key, info in brands.items()
    ]
    return jsonify({"brands": summary, "count": len(summary)}), 200


# ---------------------------------------------------------------------------
# Analysis APIs (URL, Message, Image/OCR)
# ---------------------------------------------------------------------------

@app.post("/api/analyze-url")
def api_analyze_url():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"valid": False, "error": "Invalid JSON payload. Expected {\"url\": \"...\"}."}), 400

    raw_url = data.get("url", "")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return jsonify({"valid": False, "error": "Please enter a URL to analyze."}), 400

    started = time.perf_counter()
    result = analyze_url(raw_url)
    elapsed = round(time.perf_counter() - started, 3)

    if not result.get("valid", False):
        return jsonify({"valid": False, "error": result.get("message", "Invalid URL.")}), 400

    result["seconds"] = elapsed
    result["scanned_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    try:
        scan_id = database.save_scan(
            scan_type="url",
            target_preview=result["url"],
            score=result["risk_score"],
            risk_category=result["risk_category"],
            indicators_count=result["indicators_count"],
            summary=result["explanation"],
            result_dict=result,
        )
        result["scan_id"] = scan_id
    except Exception:
        result["scan_id"] = None

    return jsonify(result), 200


@app.post("/api/analyze-message")
def api_analyze_message():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"valid": False, "error": "Invalid JSON payload. Expected {\"message\": \"...\"}."}), 400

    raw_msg = data.get("message", "")
    if not isinstance(raw_msg, str) or not raw_msg.strip():
        return jsonify({"valid": False, "error": "Please paste a message or text snippet to analyze."}), 400

    started = time.perf_counter()
    result = analyze_message(raw_msg)
    elapsed = round(time.perf_counter() - started, 3)

    if not result.get("valid", False):
        return jsonify({"valid": False, "error": result.get("message", "Invalid message input.")}), 400

    result["seconds"] = elapsed
    result["scanned_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    try:
        scan_id = database.save_scan(
            scan_type="message",
            target_preview=result["message_preview"],
            score=result["risk_score"],
            risk_category=result["risk_category"],
            indicators_count=result["indicators_count"],
            summary=result["explanation"],
            result_dict=result,
        )
        result["scan_id"] = scan_id
    except Exception:
        result["scan_id"] = None

    return jsonify(result), 200


@app.post("/api/analyze-image")
def api_analyze_image():
    uploaded = request.files.get("image") or request.files.get("screenshot")
    is_valid, safe_name, err_msg = validate_uploaded_image(uploaded)
    if not is_valid:
        return jsonify({"valid": False, "error": err_msg}), 400

    os.makedirs(UPLOADS_DIR, exist_ok=True)
    ext = os.path.splitext(safe_name)[1].lower() or ".png"
    temp_name = f"scan_{uuid.uuid4().hex}{ext}"
    temp_path = os.path.join(UPLOADS_DIR, temp_name)

    started = time.perf_counter()
    try:
        uploaded.save(temp_path)
        result = analyze_screenshot(temp_path, original_filename=safe_name)
    finally:
        # Always remove temporary uploaded files after analysis
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass

    elapsed = round(time.perf_counter() - started, 3)

    if not result.get("valid", False):
        status_code = 503 if result.get("error_code") == "TESSERACT_MISSING" else 422
        return jsonify({
            "valid": False,
            "ocr_available": result.get("ocr_available", False),
            "error_code": result.get("error_code", "OCR_FAILED"),
            "error": result.get("message", "Image OCR failed."),
            "limitations": result.get("limitations", ""),
        }), status_code

    result["seconds"] = elapsed
    result["scanned_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    ocr_snippet = (result.get("extracted_text") or "").strip()
    preview_label = f"[Image: {safe_name}]" + (f" {ocr_snippet[:100]}" if ocr_snippet else " (No text detected)")

    try:
        scan_id = database.save_scan(
            scan_type="image",
            target_preview=preview_label,
            score=result["risk_score"],
            risk_category=result["risk_category"],
            indicators_count=result["indicators_count"],
            summary=result["explanation"],
            result_dict=result,
        )
        result["scan_id"] = scan_id
    except Exception:
        result["scan_id"] = None

    return jsonify(result), 200


# ---------------------------------------------------------------------------
# Scan History APIs
# ---------------------------------------------------------------------------

@app.get("/api/history")
def api_history():
    try:
        limit = request.args.get("limit", default=50, type=int)
        items = database.get_recent_scans(limit=limit)
        stats = database.get_stats()
        return jsonify({"items": items, "stats": stats}), 200
    except Exception:
        return jsonify({"error": "Failed to retrieve scan history."}), 500


@app.get("/api/history/<int:scan_id>")
def api_history_item(scan_id: int):
    try:
        item = database.get_scan_by_id(scan_id)
    except Exception:
        return jsonify({"error": "Failed to read scan record."}), 500

    if item is None:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify(item), 200


@app.delete("/api/history/<int:scan_id>")
def api_delete_history_item(scan_id: int):
    try:
        deleted = database.delete_scan_by_id(scan_id)
    except Exception:
        return jsonify({"error": "Failed to delete scan record."}), 500

    if not deleted:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify({"ok": True, "deleted_id": scan_id}), 200


@app.delete("/api/history")
def api_clear_history():
    try:
        deleted = database.clear_history()
        return jsonify({"ok": True, "deleted": deleted}), 200
    except Exception:
        return jsonify({"error": "Failed to clear scan history."}), 500


# ---------------------------------------------------------------------------
# JSON Error Handlers
# ---------------------------------------------------------------------------

@app.errorhandler(413)
def handle_file_too_large(_err):
    mb = round(MAX_IMAGE_BYTES / (1024 * 1024), 1)
    return jsonify({"valid": False, "error": f"Uploaded file exceeds the {mb} MB limit."}), 413


@app.errorhandler(404)
def handle_not_found(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "API endpoint not found."}), 404
    return render_template("index.html"), 404


@app.errorhandler(405)
def handle_method_not_allowed(_err):
    if request.path.startswith("/api/"):
        return jsonify({"error": "HTTP method not allowed for this endpoint."}), 405
    return jsonify({"error": "Method not allowed."}), 405


@app.errorhandler(500)
def handle_internal_error(_err):
    return jsonify({"error": "An unexpected internal server error occurred."}), 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print("\n========================================================")
    print(" PHISHGUARD — Team 21")
    print(" Multimodal Phishing & Brand Spoofing Analysis")
    print(f" Console URL: http://127.0.0.1:{port}")
    print("========================================================\n")
    try:
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)
    except OSError as exc:
        print(f"ERROR: Could not bind to 127.0.0.1:{port} ({exc}).")
        print("Another application may already be using port 5000.")
        print("Stop the other server or run with: set PORT=5050 && python app.py")

"""Integration tests for Flask API endpoints and SQLite scan history."""

import io
import os
from unittest.mock import patch

import pytest
from PIL import Image

from modules import UPLOADS_DIR, database


@pytest.fixture()
def client(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_history.db")
    monkeypatch.setenv("TEAM21_DB_PATH", test_db)
    database.init_db(test_db)

    import app as flask_module

    flask_module.app.config["TESTING"] = True
    with flask_module.app.test_client() as test_client:
        yield test_client


def _sample_png_stream():
    img = Image.new("RGB", (200, 80), color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return buf


def test_home_and_health_routes(client):
    res_home = client.get("/")
    assert res_home.status_code == 200
    assert b"PhishGuard" in res_home.data
    assert b"Team 21" in res_home.data
    assert b"data-theme" in res_home.data

    res_health = client.get("/api/health")
    assert res_health.status_code == 200
    assert res_health.get_json()["status"] == "ok"
    assert res_health.get_json()["app"] == "PHISHGUARD"

    res_brands = client.get("/api/brands")
    assert res_brands.status_code == 200
    assert res_brands.get_json()["count"] >= 8


def test_analyze_url_and_history_lifecycle(client):
    # Empty URL rejected
    bad = client.post("/api/analyze-url", json={"url": ""})
    assert bad.status_code == 400

    # Valid suspicious URL saved to DB
    ok = client.post("/api/analyze-url", json={"url": "http://paypal.com.account-verify.net/login"})
    assert ok.status_code == 200
    payload = ok.get_json()
    assert payload["valid"] is True
    assert payload["risk_category"] == "HIGH RISK"
    scan_id = payload["scan_id"]
    assert scan_id is not None

    # Second URL saved to test individual deletion
    ok2 = client.post("/api/analyze-url", json={"url": "https://www.google.com"})
    assert ok2.status_code == 200
    scan_id_2 = ok2.get_json()["scan_id"]

    # History list & detail
    hist = client.get("/api/history").get_json()
    assert hist["stats"]["total_scans"] == 2
    assert hist["items"][0]["id"] == scan_id_2

    detail = client.get(f"/api/history/{scan_id}")
    assert detail.status_code == 200
    assert detail.get_json()["url"] == "http://paypal.com.account-verify.net/login"

    # Delete individual record
    del_one = client.delete(f"/api/history/{scan_id_2}")
    assert del_one.status_code == 200
    assert del_one.get_json()["ok"] is True
    assert client.get("/api/stats").get_json()["total_scans"] == 1
    assert client.delete("/api/history/999999").status_code == 404

    # Missing history ID -> 404
    assert client.get("/api/history/999999").status_code == 404

    # Clear history
    cleared = client.delete("/api/history")
    assert cleared.status_code == 200
    assert cleared.get_json()["ok"] is True
    assert client.get("/api/stats").get_json()["total_scans"] == 0


def test_analyze_message_endpoint(client):
    bad = client.post("/api/analyze-message", json={"message": "   "})
    assert bad.status_code == 400

    msg = "URGENT: Your HDFC Bank account is blocked! Update KYC immediately at http://hdfc-kyc.xyz/login"
    res = client.post("/api/analyze-message", json={"message": msg})
    assert res.status_code == 200
    data = res.get_json()
    assert data["valid"] is True
    assert data["risk_category"] == "HIGH RISK"
    assert len(data["extracted_urls"]) == 1


def test_analyze_image_endpoint_cleans_temp_files(client):
    before_files = set(os.listdir(UPLOADS_DIR)) if os.path.isdir(UPLOADS_DIR) else set()

    # Invalid file upload -> 400
    bad_res = client.post(
        "/api/analyze-image",
        data={"image": (io.BytesIO(b"bad"), "evil.png")},
        content_type="multipart/form-data",
    )
    assert bad_res.status_code == 400

    # Valid upload with mocked OCR result
    mocked = {
        "valid": True,
        "scan_type": "image",
        "ocr_available": True,
        "message": "Image OCR and phishing analysis completed successfully.",
        "filename": "shot.png",
        "extracted_text": "Verify Microsoft account at http://micr0soft-login.xyz/auth",
        "extracted_urls": ["http://micr0soft-login.xyz/auth"],
        "url_results": [],
        "mentioned_brands": [],
        "risk_score": 75,
        "risk_category": "HIGH RISK",
        "summary": "High risk OCR text",
        "explanation": "High risk OCR text",
        "recommendations": ["Do not click."],
        "indicators_count": 2,
        "indicators": [],
        "scoring_method": "Rule-based",
        "limitations": "OCR only.",
        "disclaimer": "OCR only.",
    }
    with patch("app.analyze_screenshot", return_value=mocked):
        ok_res = client.post(
            "/api/analyze-image",
            data={"image": (_sample_png_stream(), "shot.png")},
            content_type="multipart/form-data",
        )
    assert ok_res.status_code == 200
    assert ok_res.get_json()["risk_category"] == "HIGH RISK"

    # Verify temporary file was deleted
    after_files = set(os.listdir(UPLOADS_DIR)) if os.path.isdir(UPLOADS_DIR) else set()
    assert after_files == before_files

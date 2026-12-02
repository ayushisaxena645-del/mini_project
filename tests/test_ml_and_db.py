"""Tests for ML models (URL & Message >= 60% unseen accuracy), enhanced SQLite DB, and new API endpoints."""

from modules import database, ml_model


def test_url_ml_model_unseen_accuracy_at_least_60_percent():
    assert ml_model.ensure_model_trained() is True

    # Genuinely unseen URLs not in _build_training_data()
    unseen_cases = [
        ("https://www.wikipedia.org/wiki/Cybersecurity", 0),
        ("https://docs.python.org/3/library/urllib.html", 0),
        ("https://www.bbc.com/news/technology", 0),
        ("https://www.nytimes.com/section/world", 0),
        ("https://login.salesforce.com/", 0),
        ("https://www.coursera.org/learn/machine-learning", 0),
        ("https://www.sbi.co.in/web/personal-banking", 0),
        ("https://www.axisbank.com/retail/cards", 0),
        ("https://www.mozilla.org/en-US/firefox/", 0),
        ("https://developer.mozilla.org/en-US/docs/Web", 0),
        ("http://secure-paypal-login-update.xyz/verify/account", 1),
        ("http://192.168.45.12/signin/bank/verify.php", 1),
        ("https://netflix-billing-failed.top/update-card", 1),
        ("http://chase-bank-security.tk/login.html", 1),
        ("https://account-verify-appleid.ml/signin", 1),
        ("http://dhl-parcel-customs-fee.icu/pay-now", 1),
        ("https://wellsfargo.com.verify-user.cf/auth", 1),
        ("http://paypa1-support-ticket.gq/resolve", 1),
        ("http://axis-kyc-portal-update.xyz/otp", 1),
        ("http://10.20.30.40/sbi/netbanking/login", 1),
    ]

    correct = 0
    for url, expected in unseen_cases:
        res = ml_model.get_ml_score(url)
        assert res["ml_available"] is True
        pred = 1 if res["ml_label"] == "phishing" else 0
        if pred == expected:
            correct += 1

    accuracy = correct / len(unseen_cases)
    assert accuracy >= 0.60, f"URL ML unseen accuracy {accuracy:.1%} is below 60%"


def test_message_ml_model_unseen_accuracy_at_least_60_percent():
    assert ml_model.ensure_model_trained() is True

    # Genuinely unseen SMS/email messages
    unseen_msgs = [
        ("Hey, can you review the pull request before 5 PM today?", 0),
        ("Your train ticket PNR 4829103847 is confirmed for Coach B2 Seat 14.", 0),
        ("Reminder: Dentist appointment tomorrow at 11 AM.", 0),
        ("Bank Alert: Rs. 250 spent at Cafe. We never ask for your OTP or PIN.", 0),
        ("Your library book is due back on Friday.", 0),
        ("URGENT: Your bank account is frozen due to pending KYC! Click http://bank-kyc-fix.xyz/login and submit OTP immediately.", 1),
        ("Congratulations! You won a Rs. 25,000 lottery prize! Claim now at http://win-cash-now.top/prize", 1),
        ("FINAL NOTICE: Electricity connection will be cut tonight. Pay overdue bill at http://power-pay.tk/bill", 1),
        ("Your courier parcel is held at customs. Pay Rs. 50 clearance fee at http://parcel-fee.icu/pay", 1),
        ("Work from home! Earn Rs. 8000 per day with zero investment. Apply at http://fast-earn.buzz/join", 1),
    ]

    correct = 0
    for text, expected in unseen_msgs:
        res = ml_model.get_message_ml_score(text)
        assert res["ml_available"] is True
        pred = 1 if res["ml_label"] == "phishing" else 0
        if pred == expected:
            correct += 1

    accuracy = correct / len(unseen_msgs)
    assert accuracy >= 0.60, f"Message ML unseen accuracy {accuracy:.1%} is below 60%"


def test_database_search_and_ml_fields(tmp_path):
    db_path = str(tmp_path / "test_v2.db")
    database.init_db(db_path)

    id1 = database.save_scan(
        scan_type="url",
        target_preview="http://paypal-verify.xyz/login",
        score=85,
        risk_category="HIGH RISK",
        indicators_count=3,
        summary="High phishing risk",
        result_dict={"url": "http://paypal-verify.xyz/login", "risk_score": 85},
        ml_score=96,
        scan_duration_ms=12,
        db_path=db_path,
    )
    database.save_scan(
        scan_type="message",
        target_preview="Hi team, meeting at 3 PM",
        score=0,
        risk_category="LOW RISK",
        indicators_count=0,
        summary="Low risk",
        result_dict={"risk_score": 0},
        ml_score=4,
        scan_duration_ms=8,
        db_path=db_path,
    )

    detail = database.get_scan_by_id(id1, db_path=db_path)
    assert detail is not None
    assert detail["ml_score"] == 96
    assert detail["scan_duration_ms"] == 12

    stats = database.get_stats(db_path=db_path)
    assert stats["total_scans"] == 2
    assert stats["average_score"] == 42.5
    assert stats["last_scan_at"] is not None

    found = database.search_scans(query="paypal", scan_type="url", risk_category="HIGH RISK", db_path=db_path)
    assert len(found) == 1
    assert found[0]["id"] == id1


def test_new_api_endpoints(tmp_path, monkeypatch):
    test_db = str(tmp_path / "api_v2.db")
    monkeypatch.setenv("TEAM21_DB_PATH", test_db)
    database.init_db(test_db)

    import app as flask_module
    flask_module.app.config["TESTING"] = True
    with flask_module.app.test_client() as client:
        # /api/model-info
        info_res = client.get("/api/model-info")
        assert info_res.status_code == 200
        info = info_res.get_json()
        assert info["ml_available"] is True
        assert "url_model" in info
        assert "message_model" in info

        # /api/analyze-batch
        batch_res = client.post(
            "/api/analyze-batch",
            json={"urls": ["https://www.google.com", "http://paypal.com.verify-login.xyz/auth"]},
        )
        assert batch_res.status_code == 200
        batch_data = batch_res.get_json()
        assert batch_data["valid"] is True
        assert batch_data["count"] == 2
        assert batch_data["results"][0]["risk_category"] == "LOW RISK"
        assert batch_data["results"][1]["risk_category"] == "HIGH RISK"

        # /api/history?q=paypal&type=url
        hist_res = client.get("/api/history?q=paypal&type=url")
        assert hist_res.status_code == 200
        items = hist_res.get_json()["items"]
        assert len(items) == 1
        assert "paypal" in items[0]["target_preview"].lower()

"""Tests for central risk scoring and cross-module deduplication."""

from modules.risk_scoring import HIGH_RISK, LOW_RISK, MEDIUM_RISK, assess_risk, score_to_category


def test_score_category_thresholds():
    assert score_to_category(0) == LOW_RISK
    assert score_to_category(29) == LOW_RISK
    assert score_to_category(30) == MEDIUM_RISK
    assert score_to_category(69) == MEDIUM_RISK
    assert score_to_category(70) == HIGH_RISK
    assert score_to_category(100) == HIGH_RISK


def test_deduplication_prevents_double_counting():
    indicators = [
        {"id": "url_ip_hostname", "name": "IP Hostname", "source": "url", "severity": "high", "weight": 35, "reason": "IP"},
        {"id": "url_ip_hostname", "name": "IP Hostname", "source": "url_in_message", "severity": "high", "weight": 35, "reason": "IP"},
        {"id": "brand_subdomain:paypal", "name": "Brand Subdomain", "source": "brand", "severity": "high", "weight": 35, "reason": "Brand"},
        {"id": "brand_text_url_mismatch:paypal", "name": "Brand Text Mismatch", "source": "brand", "severity": "high", "weight": 30, "reason": "Text"},
    ]
    res = assess_risk(indicators, scan_type="message")
    # Only one url_ip_hostname (35) + brand_subdomain:paypal (35) = 70 (brand_text_url_mismatch suppressed)
    assert res["risk_score"] == 70
    assert res["indicators_count"] == 2
    assert res["risk_category"] == HIGH_RISK


def test_score_capped_at_100():
    indicators = [
        {"id": f"ind_{i}", "name": f"Ind {i}", "source": "url", "severity": "high", "weight": 40, "reason": "test"}
        for i in range(5)
    ]
    res = assess_risk(indicators)
    assert res["risk_score"] == 100
    assert len(res["recommendations"]) >= 1

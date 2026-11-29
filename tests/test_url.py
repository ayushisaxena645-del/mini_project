"""Tests for URL phishing & brand spoofing analysis."""

from modules.url_analysis import analyze_url


def test_empty_and_invalid_urls():
    assert analyze_url("")["valid"] is False
    assert analyze_url("   ")["valid"] is False
    assert analyze_url("not_a_valid_url")["valid"] is False
    assert analyze_url("javascript:alert(1)")["valid"] is False
    assert analyze_url("https://example .com")["valid"] is False


def test_legitimate_https_url_is_low_risk():
    res = analyze_url("https://www.google.com/search?q=cybersecurity")
    assert res["valid"] is True
    assert res["risk_category"] == "LOW RISK"
    assert res["risk_score"] == 0
    assert res["official_brand"] == "Google"


def test_official_indian_bank_domain_not_falsely_flagged():
    res = analyze_url("https://www.hdfcbank.com")
    assert res["valid"] is True
    assert res["risk_category"] == "LOW RISK"
    assert res["risk_score"] == 0


def test_https_alone_does_not_mark_phishing_safe():
    res = analyze_url("https://paypal.com.account-verification-service.net/login")
    assert res["valid"] is True
    assert res["risk_category"] == "HIGH RISK"
    assert res["risk_score"] >= 70


def test_ip_address_and_http():
    res = analyze_url("http://192.168.1.1/login")
    assert res["valid"] is True
    assert res["is_ip"] is True
    assert res["risk_score"] >= 50
    assert res["risk_category"] in ("MEDIUM RISK", "HIGH RISK")


def test_at_symbol_spoofing_trick():
    res = analyze_url("http://google.com@malicious-phish.net/login")
    assert res["valid"] is True
    assert res["risk_score"] >= 70
    assert res["risk_category"] == "HIGH RISK"
    names = " ".join(i["name"] for i in res["indicators"])
    assert "'@'" in names


def test_url_shortener_detected():
    res = analyze_url("https://bit.ly/3xVerifyAccount")
    assert res["valid"] is True
    ids = {i["id"] for i in res["indicators"]}
    assert "url_shortener" in ids


def test_typosquatting_brand_detected():
    res = analyze_url("https://paypa1-secure.xyz/login")
    assert res["valid"] is True
    assert res["risk_score"] >= 30
    assert res["risk_category"] in ("MEDIUM RISK", "HIGH RISK")


def test_excessive_url_length():
    long_url = (
        "https://legitimate-service.com/auth/portal/session/verify?"
        "token=ab82374928374923847293847293847293847293847293847293847&client_id=987234&redirect=portal"
    )
    res = analyze_url(long_url)
    assert res["valid"] is True
    assert res["risk_category"] in ("MEDIUM RISK", "HIGH RISK")
    ids = {i["id"] for i in res["indicators"]}
    assert "url_length_excessive" in ids

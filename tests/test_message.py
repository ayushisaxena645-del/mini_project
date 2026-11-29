"""Tests for message phishing analysis and URL extraction."""

from modules.message_analysis import analyze_message, extract_urls_from_text


def test_empty_message_rejected():
    assert analyze_message("")["valid"] is False
    assert analyze_message("   \n  ")["valid"] is False


def test_benign_message_is_low_risk():
    res = analyze_message("Hi Ayushi, please meet at the lab at 3 PM for the Team 21 review.")
    assert res["valid"] is True
    assert res["risk_category"] == "LOW RISK"
    assert res["risk_score"] < 30


def test_single_mild_keyword_does_not_overclassify():
    res = analyze_message("Your Amazon order #402-1928374 has shipped. Track at https://www.amazon.in")
    assert res["valid"] is True
    assert res["risk_category"] == "LOW RISK"


def test_defensive_bank_otp_warning_not_flagged_as_otp_theft():
    res = analyze_message(
        "SBI Alert: Rs. 500 spent at store. SBI never asks for your OTP, PIN or CVV. "
        "Do not share your OTP with anyone."
    )
    assert res["valid"] is True
    ids = {i["id"] for i in res["indicators"]}
    assert "msg_otp_request" not in ids
    assert res["risk_category"] == "LOW RISK"


def test_urgent_kyc_otp_phishing_message_is_high_risk():
    msg = (
        "URGENT: Your SBI account will be suspended within 24 hours due to incomplete KYC. "
        "Update immediately at http://sbi-kyc-update.xyz/login and share your OTP to verify."
    )
    res = analyze_message(msg)
    assert res["valid"] is True
    assert res["risk_category"] == "HIGH RISK"
    assert res["risk_score"] >= 70
    assert "http://sbi-kyc-update.xyz/login" in res["extracted_urls"]
    assert len(res["url_results"]) == 1


def test_extract_urls_handles_defanged_and_skips_emails():
    text = "Contact support@paypal.com or visit hxxps://paypal.evil.xyz/verify and https://bit.ly/test123."
    urls = extract_urls_from_text(text)
    assert "https://paypal.evil.xyz/verify" in urls
    assert "https://bit.ly/test123" in urls
    assert all("support@paypal.com" not in u for u in urls)

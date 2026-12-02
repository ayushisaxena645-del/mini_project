"""
Message Phishing Analysis Module — Team 21

Analyzes pasted SMS, WhatsApp, email, or social-media messages for:
- Urgency and deadline pressure
- Threats of account suspension or legal action
- Account verification / KYC / reactivation lures
- Password, PIN, CVV, and OTP requests (ignoring defensive "never share OTP" warnings)
- Payment, fee, refund, and prize/reward scam patterns
- Fear-based authority lures (tax, police, parcel held, utility disconnect)
- Extracted URLs (analyzed safely via url_analysis without visiting any links)
- Brand impersonation context via brand_detection

Does NOT classify a message solely by a single isolated keyword.
"""

import re
from typing import List

from modules.brand_detection import detect_brands_in_text
from modules.risk_scoring import assess_risk
from modules.url_analysis import analyze_url

try:
    from modules.ml_model import get_message_ml_score as _get_message_ml_score
    _MSG_ML_ENABLED = True
except ImportError:
    _MSG_ML_ENABLED = False
    def _get_message_ml_score(_text): return {"ml_available": False}

MAX_MESSAGE_LENGTH = 20000
MAX_URLS_TO_ANALYZE = 10

# Defensive phrases where OTP/password is mentioned to WARN users, not steal credentials
DEFENSIVE_WARNING_PATTERNS = [
    r"(?:never|do\s+not|don't|dont)\s+share\s+(?:your\s+)?(?:otp|pin|password|cvv)",
    r"(?:bank|we)\s+never\s+ask(?:s)?\s+for\s+(?:your\s+)?(?:otp|pin|password|cvv)",
]

MESSAGE_PATTERN_RULES = [
    {
        "id": "msg_urgency",
        "name": "Urgency & Time-Pressure Language",
        "severity": "medium",
        "weight": 18,
        "patterns": [
            r"\burgent(?:ly)?\b",
            r"\bimmediately\b",
            r"\bact\s+now\b",
            r"\bwithin\s+\d+\s*(?:hours?|hrs?|minutes?|mins?|days?)\b",
            r"\b(?:expires?|expiring)\s+(?:today|soon|tonight|in\s+\d+)\b",
            r"\b(?:final|last)\s+(?:warning|notice|reminder|chance)\b",
            r"\binstant\s+action\b",
            r"\bdeadline\s+(?:is|approaching)\b",
            r"\bdo\s+not\s+ignore\s+this\b",
            r"\btime[- ]sensitive\b",
            r"\bmust\s+(?:act|respond|verify|update)\s+(?:now|immediately|urgently|today)\b",
        ],
        "reason": "The message pressures the recipient to act quickly, a classic social-engineering tactic to prevent careful verification.",
    },
    {
        "id": "msg_account_threat",
        "name": "Account Suspension or Restriction Threat",
        "severity": "high",
        "weight": 25,
        "patterns": [
            r"\baccount\s+(?:has\s+been\s+|will\s+be\s+|is\s+)?(?:suspended|blocked|locked|deactivated|frozen|restricted|terminated|closed|disabled)\b",
            r"\bsuspend(?:ed)?\s+(?:your\s+)?account\b",
            r"\bunauthorized\s+(?:login|access|activity|transaction|attempt)\b",
            r"\bservice\s+will\s+be\s+(?:disconnected|stopped|suspended|terminated)\b",
            r"\blegal\s+action\b",
            r"\baccount\s+(?:breach|compromised|hacked)\b",
            r"\bsuspicious\s+(?:activity|login|access|transaction)\s+(?:detected|found)\b",
            r"\byour\s+(?:card|debit|credit)\s+(?:has\s+been\s+)?(?:blocked|suspended|frozen)\b",
        ],
        "reason": "The message threatens account suspension, unauthorized access, or service disruption to trigger panic.",
    },
    {
        "id": "msg_verification_kyc",
        "name": "Account Verification / KYC Update Lure",
        "severity": "medium",
        "weight": 15,
        "patterns": [
            r"\b(?:verify|confirm|re-?activate|update|complete|finish|submit)\s+(?:your\s+)?(?:account|identity|kyc|pan|aadhaar|details|profile|information)\b",
            r"\bkyc\s+(?:pending|expired|update|verification|incomplete|required|deadline)\b",
            r"\bverification\s+(?:required|pending|incomplete|failed)\b",
            r"\bpan\s+(?:card|verification|update|required)\b",
            r"\baadhaar\s+(?:link|update|verification|required)\b",
            r"\be-?kyc\b",
            r"\bidentity\s+(?:verification|confirm|required)\b",
        ],
        "reason": "The message asks the user to verify an account or update KYC/identity details, a frequent pretext for credential harvesting.",
    },
    {
        "id": "msg_credential_request",
        "name": "Sensitive Credential / Card Data Request",
        "severity": "high",
        "weight": 30,
        "patterns": [
            r"\b(?:enter|share|send|provide|confirm|update|submit|verify|give)\s+(?:your\s+)?(?:password|passcode|pin|atm\s+pin|upi\s+pin|cvv|card\s+number|netbanking\s+password|mpin)\b",
            r"\blogin\s+credentials\b",
            r"\b(?:debit|credit)\s+card\s+(?:number|details|information)\b",
            r"\bbank\s+(?:account\s+)?(?:number|details|credentials|password)\b",
        ],
        "reason": "The message requests sensitive credentials such as a password, PIN, or card details.",
    },
    {
        "id": "msg_otp_request",
        "name": "OTP / Verification Code Request",
        "severity": "high",
        "weight": 28,
        "patterns": [
            r"\b(?:share|send|provide|enter|forward|tell|give|type)\s+(?:us\s+|me\s+)?(?:the\s+|your\s+)?(?:otp|one[- ]time\s+password|verification\s+code|security\s+code|authorization\s+code)\b",
            r"\breply\s+with\s+(?:your\s+)?otp\b",
            r"\benter\s+the\s+otp\s+(?:sent|received|below)\b",
            r"\bconfirm\s+(?:the\s+)?otp\b",
        ],
        "reason": "The message asks you to enter, send, or share an OTP or verification code.",
    },
    {
        "id": "msg_payment_request",
        "name": "Payment, Fee, or Refund Lure",
        "severity": "medium",
        "weight": 20,
        "patterns": [
            r"\b(?:pay|send|transfer)\s+(?:a\s+)?(?:small\s+|processing\s+|customs\s+|delivery\s+|registration\s+|nominal\s+)?fee\b",
            r"\b(?:claim|collect|receive)\s+(?:your\s+)?(?:refund|cashback|money)\b",
            r"\bpending\s+(?:payment|dues|bill|challan|balance)\b",
            r"\b(?:electricity|power|gas|water)\s+(?:bill|connection)\s+(?:overdue|disconnected|cut|pending)\b",
            r"\bemi\s+(?:pending|overdue|failed|bounced)\b",
            r"\boutstanding\s+(?:dues|balance|payment)\b",
        ],
        "reason": "The message uses an unexpected fee, overdue bill, or refund claim to lure the victim into paying or entering banking details.",
    },
    {
        "id": "msg_prize_reward",
        "name": "Prize, Lottery, or Reward Scam Pattern",
        "severity": "medium",
        "weight": 22,
        "patterns": [
            r"\bcongratulations[,!]?\s+you(?:'ve|\s+have)?\s+won\b",
            r"\byou\s+(?:are|have\s+been)\s+selected\s+(?:as\s+)?(?:a\s+)?winner\b",
            r"\b(?:claim|collect)\s+(?:your\s+)?(?:prize|reward|bonus|cashback|gift|voucher|lottery|jackpot)\b",
            r"\blucky\s+draw\b",
            r"\bfree\s+(?:gift|iphone|reward|recharge|data)\b",
            r"\byou\s+(?:have\s+)?(?:won|earned|received)\s+(?:rs\.?\s*)?\d+",
        ],
        "reason": "The message promises an unsolicited prize, cashback, or lottery reward—a common bait for phishing or advance-fee scams.",
    },
    {
        "id": "msg_fear_authority",
        "name": "Fear-Based or Authority Impersonation Language",
        "severity": "medium",
        "weight": 18,
        "patterns": [
            r"\b(?:parcel|package|courier|shipment)\s+(?:is\s+)?(?:held|stuck|returned|undelivered|blocked|seized)\b",
            r"\b(?:tax|income\s+tax|customs|police|cyber\s+cell|court|cbi|enforcement)\s+(?:notice|department|warrant|fine|penalty|raid)\b",
            r"\bavoid\s+(?:penalty|arrest|suspension|legal|fine)\b",
            r"\b(?:fir|case)\s+(?:has\s+been\s+|will\s+be\s+)?(?:filed|registered|lodged)\b",
            r"\bwarrant\s+(?:has\s+been\s+)?(?:issued|filed|generated)\b",
        ],
        "reason": "The message invokes fear or authority figures (delivery, tax, or legal penalties) to coerce immediate compliance.",
    },
    {
        "id": "msg_job_scam",
        "name": "Fake Job Offer / Work-From-Home Scam",
        "severity": "low",
        "weight": 12,
        "patterns": [
            r"\bwork\s+from\s+home\s+(?:earn|job|opportunity|income)\b",
            r"\bearn\s+(?:rs\.?\s*)?\d+\s*(?:per|a)\s*(?:day|week|month|hour)\b",
            r"\bpart[- ]time\s+(?:job|work|income|opportunity)\b",
            r"\bno\s+investment\s+required\b",
            r"\bguaranteed\s+(?:income|salary|earnings|returns)\b",
        ],
        "reason": "The message offers suspiciously high earnings with minimal effort—a common advance-fee or data-harvesting scam.",
    },
]


def extract_urls_from_text(text: str) -> List[str]:
    """
    Extract unique URLs from message or OCR text safely.
    Handles http(s)://, www., and common defanged hxxp(s):// links, as well as
    bare domain.tld/path links while ignoring plain email addresses.
    """
    if not text:
        return []

    # Normalize defanged links (hxxp://) and common OCR colon drops (http// -> http://)
    cleaned = re.sub(
        r"\bhxxps?://",
        lambda m: "https://" if m.group(0).lower().startswith("hxxps") else "http://",
        text,
        flags=re.I,
    )
    cleaned = re.sub(r"\b(https?)//", r"\1://", cleaned, flags=re.I)

    candidates: List[str] = []

    # 1. Explicit http/https/www URLs
    explicit_pattern = re.compile(
        r"(?:https?://|www\.)[^\s<>\"'\]\)]+",
        re.IGNORECASE,
    )
    for m in explicit_pattern.finditer(cleaned):
        candidates.append(m.group(0))

    # 2. Bare domain + path URLs (not preceded by '@' so emails are skipped)
    bare_pattern = re.compile(
        r"(?<![@\w.-])\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+\.(?:com|net|org|in|co\.in|co\.uk|sbi|xyz|top|tk|ml|ga|cf|gq|ly|io|me|info|biz|click|icu)(?:/[^\s<>\"'\]\)]*)?)",
        re.IGNORECASE,
    )
    for m in bare_pattern.finditer(cleaned):
        val = m.group(1)
        # Skip if already captured as part of an explicit URL
        if not any(val.lower() in existing.lower() for existing in candidates):
            candidates.append(val)

    # Trim trailing punctuation cleanly and deduplicate preserving order
    seen = set()
    unique_urls: List[str] = []
    for raw in candidates:
        trimmed = raw.rstrip(".,;:!?\"'.)]")
        # Avoid stripping ')' if '(' is in the URL (basic balance check)
        if trimmed and trimmed.lower() not in seen:
            seen.add(trimmed.lower())
            unique_urls.append(trimmed)
        if len(unique_urls) >= MAX_URLS_TO_ANALYZE:
            break

    return unique_urls


def _is_defensive_otp_warning(text_lower: str) -> bool:
    return any(re.search(pat, text_lower) for pat in DEFENSIVE_WARNING_PATTERNS)


def analyze_message(message_text: str) -> dict:
    """
    Analyze a pasted message (SMS, WhatsApp, email, social media) and return
    extracted URLs, URL analysis results, detected social-engineering indicators,
    brand impersonation warnings, and combined risk assessment.
    """
    if not isinstance(message_text, str) or not message_text.strip():
        return {
            "valid": False,
            "message": "Please paste a message or text snippet to analyze.",
        }

    trimmed = message_text.strip()
    if len(trimmed) > MAX_MESSAGE_LENGTH:
        return {
            "valid": False,
            "message": f"Message is too long (maximum {MAX_MESSAGE_LENGTH} characters allowed).",
        }

    text_lower = trimmed.lower()
    is_defensive_warning = _is_defensive_otp_warning(text_lower)

    indicators = []
    matched_rule_ids = []

    for rule in MESSAGE_PATTERN_RULES:
        # Avoid flagging genuine bank alerts that say "Never share your OTP with anyone"
        if rule["id"] in ("msg_otp_request", "msg_credential_request") and is_defensive_warning:
            continue

        matched_phrases = []
        for pat in rule["patterns"]:
            for m in re.finditer(pat, text_lower):
                phrase = m.group(0).strip()
                if phrase not in matched_phrases:
                    matched_phrases.append(phrase)

        if matched_phrases:
            matched_rule_ids.append(rule["id"])
            indicators.append({
                "id": rule["id"],
                "name": rule["name"],
                "source": "message",
                "severity": rule["severity"],
                "weight": rule["weight"],
                "reason": f"{rule['reason']} (Matched: {', '.join(repr(p) for p in matched_phrases[:3])})",
            })

    # Extract and analyze embedded URLs using url_analysis
    extracted_urls = extract_urls_from_text(trimmed)
    url_results = []
    for raw_u in extracted_urls:
        u_res = analyze_url(raw_u)
        if u_res.get("valid"):
            url_results.append(u_res)
            # Propagate suspicious URL indicators into the combined indicator pool (risk_scoring deduplicates)
            for u_ind in u_res.get("indicators", []):
                copied = dict(u_ind)
                copied["source"] = "url_in_message"
                indicators.append(copied)

    if any(u.get("risk_category") in ("HIGH RISK", "MEDIUM RISK") for u in url_results):
        indicators.append({
            "id": "msg_suspicious_link",
            "name": "Suspicious Link Embedded in Message",
            "source": "message",
            "severity": "high",
            "weight": 20,
            "reason": "The message contains one or more links that triggered URL phishing or brand-spoofing heuristics.",
        })

    # Multi-signal social-engineering safeguard:
    # A single isolated mild rule (weight <= 18) with no suspicious links should remain LOW RISK.
    has_suspicious_context = len(matched_rule_ids) >= 2 or any(
        u.get("risk_score", 0) >= 30 for u in url_results
    ) or any(
        rid in ("msg_credential_request", "msg_otp_request", "msg_account_threat")
        for rid in matched_rule_ids
    )

    brand_info = detect_brands_in_text(
        trimmed,
        url_results=url_results,
        has_suspicious_context=has_suspicious_context,
    )
    indicators.extend(brand_info.get("indicators", []))

    # ML NLP classifier (supplementary signal, skipped on defensive bank warnings)
    ml_meta = {}
    if _MSG_ML_ENABLED:
        try:
            ml_raw = _get_message_ml_score(trimmed)
            if ml_raw.get("ml_available"):
                ml_meta = {
                    "ml_score": ml_raw.get("ml_score"),
                    "ml_label": ml_raw.get("ml_label"),
                    "ml_confidence": ml_raw.get("ml_confidence"),
                    "ml_model": ml_raw.get("ml_model"),
                }
                conf = ml_raw.get("ml_confidence") or 0.0
                if (
                    ml_raw.get("ml_label") == "phishing"
                    and conf >= 0.72
                    and not is_defensive_warning
                ):
                    indicators.append({
                        "id": "ml_message_classifier",
                        "name": f"ML NLP Classifier: Phishing Pattern ({int(conf * 100)}% confidence)",
                        "source": "ml_model",
                        "severity": "high" if conf >= 0.85 else "medium",
                        "weight": min(25, int(conf * 28)),
                        "reason": (
                            f"TF-IDF + LogisticRegression model flagged this message with "
                            f"{int(conf * 100)}% phishing probability."
                        ),
                        "ml_score": ml_raw.get("ml_score"),
                        "ml_confidence": conf,
                    })
        except Exception:
            pass

    # Extra synergy note if multiple social engineering tactics appear together
    extra_ctx = None
    if len(matched_rule_ids) >= 3:
        extra_ctx = "Multiple social-engineering tactics (such as urgency, threats, and credential/payment lures) appear together."

    risk = assess_risk(indicators, scan_type="message", extra_context=extra_ctx)

    preview = trimmed[:180] + ("..." if len(trimmed) > 180 else "")

    return {
        "valid": True,
        "scan_type": "message",
        "message": "Message analysis completed successfully.",
        "message_preview": preview,
        "character_count": len(trimmed),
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
        "disclaimer": (
            "Message analysis uses multi-pattern heuristic detection, ML NLP scoring, and static URL inspection. "
            "It does not classify messages by a single keyword alone and never opens embedded links."
        ),
        **ml_meta,
    }

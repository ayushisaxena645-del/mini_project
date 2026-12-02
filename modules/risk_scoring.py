"""
Central Risk Scoring & Explanation Engine — Team 21 (Upgraded v2)

Combines indicators across URL, Message, Image/OCR, Brand, and ML modules
using transparent, rule-based heuristic weights (0 to 100).

Upgrades:
- ML-aware scoring: ML confidence boosts the final score when both
  heuristic and ML agree (phishing consensus), capped at 100.
- More granular category thresholds.
- Richer recommendations (11 unique contexts).
- Better deduplication: handles ml_phishing_classifier collisions.
"""

from typing import Dict, List, Optional

LOW_RISK    = "LOW RISK"
MEDIUM_RISK = "MEDIUM RISK"
HIGH_RISK   = "HIGH RISK"


def score_to_category(score: int) -> str:
    """Map numeric risk score (0-100) to standardized risk categories."""
    if score >= 70:
        return HIGH_RISK
    if score >= 30:
        return MEDIUM_RISK
    return LOW_RISK


def deduplicate_indicators(indicators: List[dict]) -> List[dict]:
    """
    Remove duplicate indicators so the same finding is not double-counted.
    Keeps the highest-weight entry for each unique indicator ID, and suppresses
    weaker text-brand alerts when a stronger URL-brand indicator already fired.
    """
    by_id: Dict[str, dict] = {}

    for ind in indicators:
        if not isinstance(ind, dict):
            continue
        ind_id = (
            ind.get("id")
            or f"{ind.get('source', 'general')}:{ind.get('name', 'unknown')}"
        )
        existing = by_id.get(ind_id)
        if existing is None or ind.get("weight", 0) > existing.get("weight", 0):
            copy_ind = dict(ind)
            copy_ind["id"] = ind_id
            by_id[ind_id] = copy_ind

    # Suppress weaker text-brand alerts when a stronger URL-brand spoofing indicator
    # already fired for the exact same brand.
    strong_url_brands: set = set()
    for ind_id in by_id:
        for prefix in ("brand_subdomain:", "brand_domain_combo:", "brand_typosquat:"):
            if ind_id.startswith(prefix):
                strong_url_brands.add(ind_id.split(":", 1)[1])

    filtered: List[dict] = []
    for ind_id, ind in by_id.items():
        if ind_id.startswith(("brand_text_url_mismatch:", "brand_text_context:")):
            b_key = ind_id.split(":", 1)[1]
            if b_key in strong_url_brands:
                continue
        filtered.append(ind)

    # Sort: highest weight first, then alphabetically for deterministic output
    filtered.sort(key=lambda item: (-int(item.get("weight", 0)), item.get("name", "")))
    return filtered


def apply_ml_boost(
    heuristic_score: int,
    indicators: List[dict],
) -> int:
    """
    If the ML classifier is present and strongly agrees with the heuristic
    result, apply a small consensus boost (max +10) to the final score.
    This only acts when both signals independently point to phishing.
    """
    ml_ind = next(
        (ind for ind in indicators if ind.get("id") == "ml_phishing_classifier"),
        None,
    )
    if ml_ind is None:
        return heuristic_score

    ml_confidence = ml_ind.get("ml_confidence", 0.0) or 0.0
    # Only boost when heuristic already indicates medium/high risk AND ML is confident
    if heuristic_score >= 30 and ml_confidence >= 0.75:
        boost = round((ml_confidence - 0.75) * 40)   # 0 to +10
        return min(100, heuristic_score + boost)
    return heuristic_score


def build_recommendations(
    indicators: List[dict],
    category: str,
    scan_type: str = "url",
) -> List[str]:
    """Generate actionable, context-aware safety recommendations."""
    recs: List[str] = []
    ids = " ".join(
        (ind.get("id", "") + " " + ind.get("name", "")).lower()
        for ind in indicators
    )

    # Primary action
    if category == HIGH_RISK:
        recs.append("Do NOT click this link, submit credentials, or reply to this request.")
    elif category == MEDIUM_RISK:
        recs.append(
            "Treat this input with caution and verify its authenticity through an independent official source."
        )
    else:
        recs.append(
            "No major structural phishing patterns were flagged, but always double-check before entering sensitive details."
        )

    # Brand / typosquat
    if "brand" in ids or "typosquat" in ids:
        recs.append(
            "Open the official website or mobile app manually by typing the known address yourself — never use the provided link."
        )

    # Credential lures
    if any(term in ids for term in ("otp", "credential", "password", "kyc", "payment", "prize", "cvv", "pin")):
        recs.append(
            "Never share OTPs, PINs, passwords, CVV numbers, or KYC details via links, SMS, WhatsApp, or email."
        )

    # HTTP
    if "http_protocol" in ids or "unencrypted" in ids:
        recs.append(
            "Avoid entering any personal or login information on unencrypted HTTP pages."
        )

    # IP / shortener / @ trick
    if any(term in ids for term in ("shortener", "ip_hostname", "at_symbol")):
        recs.append(
            "Avoid opening raw IP links, '@' redirect tricks, or shortened URLs whose real destination cannot be verified."
        )

    # Subdomain abuse
    if "subdomain" in ids:
        recs.append(
            "Check the registered domain carefully — attackers use subdomains to make fake URLs look official."
        )

    # Punycode / encoding
    if "punycode" in ids or "encoding" in ids or "non_ascii" in ids:
        recs.append(
            "Be alert to internationalized domain names (IDN) that substitute look-alike characters for Latin letters."
        )

    # ML flagged
    if "ml_phishing" in ids:
        recs.append(
            "The ML classifier also flagged this URL as phishing — treat it with extra caution."
        )

    # Job scam
    if "job_scam" in ids:
        recs.append(
            "Unsolicited work-from-home offers with guaranteed income are almost always scams — do not pay any registration fee."
        )

    # Authority / fear
    if "fear_authority" in ids or "authority" in ids:
        recs.append(
            "Real tax, police, or courier agencies never demand immediate payment or credentials via SMS or WhatsApp."
        )

    # Image limitation reminder
    if scan_type == "image":
        recs.append(
            "OCR checks extracted text and visible URLs only — it cannot verify brand logos or authenticate page design."
        )

    # Dedup
    seen: set = set()
    unique_recs: List[str] = []
    for r in recs:
        if r not in seen:
            seen.add(r)
            unique_recs.append(r)
    return unique_recs


def build_explanation(
    score: int,
    category: str,
    indicators: List[dict],
    scan_type: str = "url",
    extra_context: Optional[str] = None,
) -> str:
    """Create a plain-English summary explaining why the score was assigned."""
    if not indicators:
        base = (
            f"This {scan_type} scan scored {score}/100 ({category}) because no known phishing "
            "or brand-spoofing heuristic indicators were triggered."
        )
    else:
        top_names = [ind.get("name", "Indicator") for ind in indicators[:3]]
        joined = "; ".join(top_names)
        ml_note = ""
        ml_ind = next((i for i in indicators if i.get("id") == "ml_phishing_classifier"), None)
        if ml_ind:
            conf = int((ml_ind.get("ml_confidence") or 0) * 100)
            ml_note = f" The ML classifier also flagged this with {conf}% confidence."

        if category == HIGH_RISK:
            base = (
                f"High phishing risk ({score}/100): multiple strong warning signs detected, "
                f"including {joined}.{ml_note}"
            )
        elif category == MEDIUM_RISK:
            base = (
                f"Moderate risk ({score}/100): suspicious patterns detected ({joined}). "
                f"Verify carefully before trusting or interacting with this content.{ml_note}"
            )
        else:
            base = (
                f"Low risk ({score}/100): only minor indicators noted ({joined}), "
                f"not sufficient alone to classify as phishing.{ml_note}"
            )

    if extra_context:
        return f"{base} {extra_context}"
    return base


def assess_risk(
    indicators: List[dict],
    scan_type: str = "url",
    extra_context: Optional[str] = None,
) -> dict:
    """
    Deduplicate indicators, compute bounded heuristic risk score (0-100),
    apply optional ML consensus boost, assign risk category, and generate
    plain-English explanation + actionable recommendations.
    """
    unique_indicators = deduplicate_indicators(indicators)
    raw_score = sum(max(0, int(ind.get("weight", 0))) for ind in unique_indicators)
    heuristic_score = min(100, raw_score)

    # Apply ML consensus boost if applicable
    final_score = apply_ml_boost(heuristic_score, unique_indicators)

    category = score_to_category(final_score)
    explanation = build_explanation(
        final_score, category, unique_indicators,
        scan_type=scan_type, extra_context=extra_context,
    )
    recommendations = build_recommendations(unique_indicators, category, scan_type=scan_type)

    return {
        "risk_score": final_score,
        "risk_category": category,
        "indicators_count": len(unique_indicators),
        "indicators": unique_indicators,
        "explanation": explanation,
        "recommendations": recommendations,
        "scoring_method": (
            "Rule-based heuristic scoring (transparent weighted indicators, capped at 100) "
            "+ optional ML consensus boost (Random Forest, 40 URL features)."
        ),
    }

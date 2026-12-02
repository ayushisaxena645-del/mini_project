"""
URL Phishing & Indicator Analysis Module — Team 21
Integrated & upgraded from Ayushi's URL analysis engine.

Performs static, rule-based structural and heuristic analysis of URLs WITHOUT
ever opening, fetching, or visiting user-submitted links.

Upgrade: Integrates ML model score (Random Forest) as a secondary indicator
alongside the transparent heuristic rule engine.
"""

import ipaddress
import re
from typing import Optional, Tuple
from urllib.parse import parse_qs, urlparse

from modules.brand_detection import detect_brands_in_url
from modules.risk_scoring import assess_risk

# ML model — imported lazily so the app still works without scikit-learn
try:
    from modules.ml_model import get_ml_score as _get_ml_score
    _ML_ENABLED = True
except ImportError:
    _ML_ENABLED = False
    def _get_ml_score(_url): return {"ml_available": False}

# Sensitive keywords frequently found in credential-harvesting and scam URLs
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "log-in", "verify", "verification",
    "account", "update", "banking", "bank", "secure", "security", "wallet",
    "confirm", "credential", "password", "authenticate", "auth",
    "billing", "re-activate", "reactivate", "suspended", "recover",
    "support", "validation", "checkpoint", "identity", "portal",
    "reward", "prize", "claim", "kyc", "otp", "refund", "bonus",
]

# Known URL shortener domains that mask the final destination
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly",
    "tiny.cc", "v.gd", "clck.ru", "s.id", "t.ly", "short.io",
}

# TLDs frequently abused in low-cost phishing campaigns (low-weight heuristic only)
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work",
    "click", "loan", "zip", "mov", "cam", "icu", "buzz",
}

# Common multi-part country-code / special TLDs for registered-domain splitting
COMMON_DOUBLE_TLDS = {
    "co.uk", "gov.uk", "ac.uk", "org.uk",
    "co.in", "gov.in", "ac.in", "org.in", "res.in", "bank.in", "net.in",
    "com.au", "net.au", "org.au", "edu.au",
    "co.nz", "co.jp", "com.br", "com.sg", "com.mx",
}


def normalize_and_parse_url(raw_url: str) -> Tuple[Optional[str], Optional[object]]:
    """
    Clean input URL and ensure a scheme is present for urllib.parse.urlparse.
    Never makes any network request.
    """
    if not isinstance(raw_url, str):
        return None, None
    trimmed = raw_url.strip()
    if not trimmed or any(ch.isspace() for ch in trimmed):
        return None, None

    # Reject dangerous non-web schemes immediately
    lowered = trimmed.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:", "file:")):
        return trimmed, None

    has_protocol = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", trimmed))
    url_to_parse = trimmed if has_protocol else f"http://{trimmed}"

    try:
        parsed = urlparse(url_to_parse)
        # Validate port access explicitly (urlparse raises ValueError on bad ports)
        _ = parsed.port
    except ValueError:
        return trimmed, None

    return trimmed, parsed


def extract_domain_components(hostname: str) -> Tuple[bool, str, str]:
    """
    Split a hostname into:
    - is_ip: True if raw IPv4 or IPv6 address
    - registered_domain: e.g. 'paypal.com' or 'sbi.co.in'
    - subdomain: e.g. 'secure.login' or ''
    """
    if not hostname:
        return False, "", ""

    clean_host = hostname.strip().lower()
    # Strip userinfo if present (e.g., user@host:port)
    if "@" in clean_host:
        clean_host = clean_host.split("@")[-1]

    # Handle bracketed IPv6 like [::1]:8080
    if clean_host.startswith("["):
        end_bracket = clean_host.find("]")
        if end_bracket != -1:
            clean_host = clean_host[1:end_bracket]
    elif ":" in clean_host:
        clean_host = clean_host.split(":")[0]

    clean_host = clean_host.strip(".")
    if not clean_host:
        return False, "", ""

    try:
        ipaddress.ip_address(clean_host)
        return True, clean_host, ""
    except ValueError:
        pass

    parts = clean_host.split(".")
    if len(parts) <= 1:
        return False, clean_host, ""

    last_two = ".".join(parts[-2:])
    if last_two in COMMON_DOUBLE_TLDS and len(parts) >= 3:
        registered_domain = ".".join(parts[-3:])
        subdomain = ".".join(parts[:-3])
    else:
        registered_domain = ".".join(parts[-2:])
        subdomain = ".".join(parts[:-2])

    return False, registered_domain, subdomain


# ---------------------------------------------------------------------------
# Individual Heuristic Indicator Checkers
# ---------------------------------------------------------------------------

def check_ip_as_hostname(hostname_only: str) -> Optional[dict]:
    """Indicator: Raw IP address used instead of a registered domain name."""
    try:
        ipaddress.ip_address(hostname_only)
        return {
            "id": "url_ip_hostname",
            "name": "IP Address Used as Hostname",
            "source": "url",
            "severity": "high",
            "weight": 35,
            "reason": (
                f"The URL uses a raw IP address ({hostname_only}) instead of a registered domain name. "
                "Legitimate organizations rarely ask users to log in via raw IP addresses."
            ),
        }
    except ValueError:
        return None


def check_url_length(raw_url: str) -> Optional[dict]:
    """Indicator: Unusually long URL often used to obscure destination or parameters."""
    url_len = len(raw_url)
    if url_len > 100:
        return {
            "id": "url_length_excessive",
            "name": "Excessive URL Length (>100 characters)",
            "source": "url",
            "severity": "medium",
            "weight": 20,
            "reason": (
                f"The URL is unusually long ({url_len} characters). Long URLs are often used "
                "to hide deceptive subdomains or fake redirect tokens in address bars."
            ),
        }
    if url_len > 75:
        return {
            "id": "url_length_suspicious",
            "name": "Long URL Structure (>75 characters)",
            "source": "url",
            "severity": "low",
            "weight": 10,
            "reason": (
                f"The URL is relatively long ({url_len} characters). While some legitimate links "
                "contain tracking parameters, excessive length is common in phishing links."
            ),
        }
    return None


def check_at_symbol(raw_url: str, parsed_url=None) -> Optional[dict]:
    """Indicator: '@' symbol in URL authority section (credential/redirect spoofing trick)."""
    if "@" in raw_url:
        username = (parsed_url.username or "").lower() if parsed_url else ""
        actual_host = (parsed_url.hostname or "").lower() if parsed_url else ""
        if username and actual_host:
            return {
                "id": "url_at_symbol",
                "name": "'@' Character in URL (Destination Spoofing Trick)",
                "source": "url",
                "severity": "high",
                "weight": 45,
                "reason": (
                    f"The URL contains '@' with '{username}' before '@' and '{actual_host}' after '@'. "
                    "Browsers ignore the text before '@' and navigate to the host after '@', a classic "
                    "brand/domain spoofing trick."
                ),
            }
        return {
            "id": "url_at_symbol",
            "name": "'@' Character in URL (Destination Spoofing Trick)",
            "source": "url",
            "severity": "high",
            "weight": 35,
            "reason": (
                "The URL contains an '@' symbol. Browsers treat text before '@' as userinfo and "
                "navigate to the host after '@', a classic trick to disguise the true destination."
            ),
        }
    return None


def check_subdomain_depth(subdomain: str) -> Optional[dict]:
    """Indicator: Multiple or deeply nested subdomains."""
    if not subdomain:
        return None
    sub_parts = [p for p in subdomain.split(".") if p]
    sub_count = len(sub_parts)
    if sub_count >= 3:
        return {
            "id": "url_subdomain_excessive",
            "name": "Excessive Subdomain Levels",
            "source": "url",
            "severity": "medium",
            "weight": 20,
            "reason": (
                f"The hostname contains {sub_count} subdomain levels ('{subdomain}'). "
                "Deeply nested subdomains are frequently used to mimic trusted brand hierarchies."
            ),
        }
    if sub_count == 2:
        return {
            "id": "url_subdomain_multiple",
            "name": "Multiple Subdomain Levels",
            "source": "url",
            "severity": "low",
            "weight": 10,
            "reason": (
                f"The hostname uses multiple subdomains ('{subdomain}'). "
                "While valid for some enterprise portals, multiple subdomains warrant closer inspection."
            ),
        }
    return None


def check_hyphens_and_tld(hostname_only: str, registered_domain: str, is_ip: bool) -> list:
    """Indicators: Multiple hyphens in domain and high-risk/abused TLDs."""
    findings = []
    hyphen_count = hostname_only.count("-")
    if hyphen_count >= 3:
        findings.append({
            "id": "url_hyphens_excessive",
            "name": "Excessive Hyphens in Domain Name",
            "source": "url",
            "severity": "medium",
            "weight": 20,
            "reason": (
                f"The hostname contains {hyphen_count} hyphens ('{hostname_only}'). "
                "Chaining words with hyphens is common in spoofed lookalike domains."
            ),
        })
    elif hyphen_count in (1, 2):
        findings.append({
            "id": "url_hyphens_present",
            "name": "Hyphenated Domain Pattern",
            "source": "url",
            "severity": "low",
            "weight": 5,
            "reason": (
                f"The hostname contains hyphens ('{hostname_only}'). "
                "Hyphens can be legitimate, though they are also common in lookalike domains."
            ),
        })

    if not is_ip and "." in registered_domain:
        tld = registered_domain.rsplit(".", 1)[-1].lower()
        if tld in SUSPICIOUS_TLDS:
            findings.append({
                "id": "url_suspicious_tld",
                "name": f"Frequently Abused Top-Level Domain (.{tld})",
                "source": "url",
                "severity": "low",
                "weight": 10,
                "reason": (
                    f"The domain uses the '.{tld}' extension, which is frequently seen in disposable "
                    "phishing domains due to low registration barriers (not proof of phishing by itself)."
                ),
            })
    return findings


def check_protocol_security(parsed_url) -> Optional[dict]:
    """
    Indicator: HTTP vs HTTPS.
    Note: HTTPS is NOT treated as proof of safety; HTTP is flagged as unencrypted.
    """
    scheme = (parsed_url.scheme or "").lower()
    if scheme == "http":
        return {
            "id": "url_http_protocol",
            "name": "Unencrypted HTTP Protocol",
            "source": "url",
            "severity": "medium",
            "weight": 15,
            "reason": (
                "The URL uses unencrypted HTTP instead of HTTPS. Sensitive data such as passwords "
                "or OTPs sent over HTTP can be intercepted. Note: HTTPS alone also does not guarantee safety."
            ),
        }
    if scheme not in ("http", "https"):
        return {
            "id": "url_nonstandard_scheme",
            "name": "Non-Standard URL Protocol",
            "source": "url",
            "severity": "low",
            "weight": 10,
            "reason": f"The URL scheme '{scheme}' is non-standard for web login or service pages.",
        }
    return None


def check_url_shortener(registered_domain: str, hostname_only: str) -> Optional[dict]:
    """Indicator: Known URL shortening service hiding the true destination."""
    if registered_domain in URL_SHORTENERS or hostname_only in URL_SHORTENERS:
        return {
            "id": "url_shortener",
            "name": f"URL Shortener Detected ({registered_domain})",
            "source": "url",
            "severity": "medium",
            "weight": 20,
            "reason": (
                f"The link uses the URL shortener '{registered_domain}', which conceals the final "
                "destination domain. Because this tool does not visit links automatically, verify before clicking."
            ),
        }
    return None


def check_phishing_keywords(parsed_url, official_brand: Optional[str]) -> Optional[dict]:
    """
    Indicator: Suspicious credential/lure keywords in domain/path/query.
    Uses token boundaries so legitimate domains like 'hdfcbank.com' are not falsely tripped on 'bank'.
    """
    search_surface = f"{parsed_url.netloc} {parsed_url.path} {parsed_url.query}".lower()
    detected_words = [
        kw for kw in SUSPICIOUS_KEYWORDS
        if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", search_surface)
    ]

    if not detected_words:
        return None

    # Legitimate official sites can have /login; keep weight conservative and never label single keywords as phishing
    if len(detected_words) >= 3 and not official_brand:
        return {
            "id": "url_keywords_multiple",
            "name": "Multiple Phishing & Credential Keywords",
            "source": "url",
            "severity": "high",
            "weight": 25,
            "reason": (
                f"Found {len(detected_words)} sensitive keywords ({', '.join(detected_words[:6])}) in the URL. "
                "Multiple authentication and urgency terms together strongly correlate with credential harvesting."
            ),
        }
    if len(detected_words) >= 1:
        sample = ", ".join(detected_words[:4])
        return {
            "id": "url_keywords_present",
            "name": "Sensitive Action Keywords in URL",
            "source": "url",
            "severity": "low",
            "weight": 10 if not official_brand else 5,
            "reason": (
                f"The URL contains action/authentication keywords ({sample}). "
                "Legitimate portals also use login keywords, so this is evaluated alongside domain trust."
            ),
        }
    return None


def check_encoding_and_structure(raw_url: str, parsed_url, hostname_only: str) -> list:
    """Indicators: Encoding tricks, punycode, non-ASCII homographs, non-standard ports, deceptive paths."""
    findings = []

    if "//" in (parsed_url.path or ""):
        findings.append({
            "id": "url_double_slash_path",
            "name": "Abnormal Double Slashes in URL Path",
            "source": "url",
            "severity": "low",
            "weight": 10,
            "reason": (
                "The URL path contains '//' after the domain, a pattern sometimes used to confuse "
                "URL parsers or hide open-redirect destinations."
            ),
        })

    percent_count = raw_url.count("%")
    if percent_count >= 3:
        findings.append({
            "id": "url_percent_encoding",
            "name": "Heavy Percent-Encoding in URL",
            "source": "url",
            "severity": "low",
            "weight": 10,
            "reason": (
                f"The URL contains {percent_count} percent-encoded ('%') sequences, which can be "
                "used to obfuscate deceptive strings or redirect parameters."
            ),
        })

    if "xn--" in hostname_only:
        findings.append({
            "id": "url_punycode",
            "name": "Punycode / Internationalized Domain (xn--)",
            "source": "url",
            "severity": "medium",
            "weight": 20,
            "reason": (
                "The hostname uses Punycode ('xn--'), which can represent non-ASCII characters that "
                "visually resemble standard Latin letters (IDN homograph technique)."
            ),
        })
    elif any(ord(ch) > 127 for ch in hostname_only):
        findings.append({
            "id": "url_non_ascii_host",
            "name": "Non-ASCII Characters in Hostname",
            "source": "url",
            "severity": "high",
            "weight": 25,
            "reason": (
                "The hostname contains non-ASCII characters, which may indicate a visual homograph "
                "spoofing attempt."
            ),
        })

    if parsed_url.port and parsed_url.port not in (80, 443):
        findings.append({
            "id": "url_unusual_port",
            "name": f"Non-Standard Port Number (:{parsed_url.port})",
            "source": "url",
            "severity": "medium",
            "weight": 15,
            "reason": (
                f"The URL specifies port {parsed_url.port} instead of standard web ports (80/443), "
                "which is uncommon for trusted banking or brand login pages."
            ),
        })

    # Deceptive domain-like string or executable lure inside URL path
    path_lower = (parsed_url.path or "").lower()
    if re.search(r"/[a-z0-9.-]+\.(com|net|org|co\.in|in)/", path_lower):
        findings.append({
            "id": "url_nested_domain_path",
            "name": "Domain-Like Structure Inside URL Path",
            "source": "url",
            "severity": "medium",
            "weight": 15,
            "reason": (
                "The URL path itself contains what looks like another domain name, often used to "
                "make a malicious link look related to a trusted site."
            ),
        })

    query_params = parse_qs(parsed_url.query or "", keep_blank_values=True)
    if len(query_params) >= 5:
        findings.append({
            "id": "url_excessive_params",
            "name": "High Number of Query Parameters",
            "source": "url",
            "severity": "low",
            "weight": 10,
            "reason": (
                f"The URL includes {len(query_params)} query parameters, which can hide redirect "
                "targets or pre-filled tracking tokens."
            ),
        })

    return findings


# ---------------------------------------------------------------------------
# Main Public Entry Point
# ---------------------------------------------------------------------------

def _check_ml_model(url: str, official_brand: Optional[str]) -> Optional[dict]:
    """
    Run the ML phishing classifier as a supplementary indicator.
    Only added when ML is confident (≥70% probability) AND it's not an official brand domain.
    """
    if not _ML_ENABLED:
        return None
    try:
        ml = _get_ml_score(url)
        if not ml.get("ml_available"):
            return None
        confidence = ml.get("ml_confidence", 0.0) or 0.0
        # Only inject as indicator if ML is strongly confident and no official brand
        if ml.get("ml_label") == "phishing" and confidence >= 0.70 and not official_brand:
            weight = min(30, int(confidence * 35))
            severity = "high" if confidence >= 0.85 else "medium"
            return {
                "id": "ml_phishing_classifier",
                "name": f"ML Classifier: Phishing Pattern ({int(confidence*100)}% confidence)",
                "source": "ml_model",
                "severity": severity,
                "weight": weight,
                "reason": (
                    f"Random Forest model flagged this URL with {int(confidence*100)}% phishing probability "
                    f"based on 40 structural/lexical features (trained on ~3,000 URLs)."
                ),
                "ml_score": ml.get("ml_score"),
                "ml_confidence": confidence,
            }
    except Exception:
        pass
    return None


def analyze_url(url: str) -> dict:
    """
    Validate and analyze a URL using static structural heuristics + ML model.
    Does NOT visit or connect to the URL.
    """
    if not url or not isinstance(url, str) or not url.strip():
        return {
            "valid": False,
            "message": "Please enter a valid, non-empty URL.",
        }

    normalized_url, parsed = normalize_and_parse_url(url)
    if not parsed or not parsed.netloc:
        return {
            "valid": False,
            "message": "Malformed URL: Could not parse a valid web address or hostname.",
        }

    raw_netloc = parsed.netloc
    clean_host_only = (parsed.hostname or "").strip().lower()
    if not clean_host_only:
        return {
            "valid": False,
            "message": "Malformed URL: Missing hostname.",
        }

    is_ip, registered_domain, subdomain = extract_domain_components(raw_netloc)

    if not is_ip and "." not in clean_host_only:
        return {
            "valid": False,
            "message": "Invalid domain name: Missing a top-level domain (e.g., .com, .org, .in).",
        }

    # Check brand impersonation first so keyword checks know if domain is official
    path_and_query = f"{parsed.path or ''} {parsed.query or ''}"
    brand_info = detect_brands_in_url(
        hostname=raw_netloc,
        registered_domain=registered_domain,
        subdomain=subdomain,
        path_and_query=path_and_query,
    )
    official_brand = brand_info.get("official_brand")

    indicators = []
    for candidate in (
        check_ip_as_hostname(clean_host_only),
        check_url_length(normalized_url),
        check_at_symbol(normalized_url, parsed),
        check_subdomain_depth(subdomain),
        check_protocol_security(parsed),
        check_url_shortener(registered_domain, clean_host_only),
        check_phishing_keywords(parsed, official_brand),
    ):
        if candidate:
            indicators.append(candidate)

    indicators.extend(check_hyphens_and_tld(clean_host_only, registered_domain, is_ip))
    indicators.extend(check_encoding_and_structure(normalized_url, parsed, clean_host_only))
    indicators.extend(brand_info.get("indicators", []))

    # ML supplementary indicator
    ml_indicator = _check_ml_model(normalized_url, official_brand)
    if ml_indicator:
        indicators.append(ml_indicator)

    # Gather ML metadata for response (regardless of indicator threshold)
    ml_meta = {}
    if _ML_ENABLED:
        try:
            ml_raw = _get_ml_score(normalized_url)
            if ml_raw.get("ml_available"):
                ml_meta = {
                    "ml_score": ml_raw.get("ml_score"),
                    "ml_label": ml_raw.get("ml_label"),
                    "ml_confidence": ml_raw.get("ml_confidence"),
                    "ml_model": ml_raw.get("ml_model"),
                }
        except Exception:
            pass

    scheme = (parsed.scheme or "http").lower()
    extra_note = (
        "HTTPS encrypts traffic in transit, but phishing sites can also obtain HTTPS certificates."
        if scheme == "https"
        else None
    )
    risk = assess_risk(indicators, scan_type="url", extra_context=extra_note)

    disclaimer = (
        "Heuristic + ML URL screening: Team 21 does not open, crawl, or query live websites or "
        "threat-intelligence feeds. A LOW RISK score does not guarantee a website is legitimate."
    )

    return {
        "valid": True,
        "scan_type": "url",
        "message": "URL analysis completed successfully.",
        "url": normalized_url,
        "protocol": scheme,
        "https_present": scheme == "https",
        "domain": raw_netloc,
        "hostname": clean_host_only,
        "registered_domain": registered_domain,
        "subdomain": subdomain if subdomain else "(None)",
        "path": parsed.path if parsed.path else "/",
        "is_ip": is_ip,
        "official_brand": official_brand,
        "brand_matches": brand_info.get("matched_brands", []),
        "risk_score": risk["risk_score"],
        "risk_category": risk["risk_category"],
        "summary": risk["explanation"],
        "explanation": risk["explanation"],
        "recommendations": risk["recommendations"],
        "indicators_count": risk["indicators_count"],
        "indicators": risk["indicators"],
        "scoring_method": risk["scoring_method"],
        "disclaimer": disclaimer,
        **ml_meta,
    }


def analyze(url: str) -> dict:
    """Compatibility alias for legacy callers."""
    return analyze_url(url)

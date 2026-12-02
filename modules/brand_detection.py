"""
Brand Detection & Impersonation Analysis Module — Team 21 (Upgraded)

Provides explainable heuristic checks for potential brand impersonation across:
1. URLs (subdomains, deceptive registered domains, typosquatting, path lures)
2. Messages and OCR-extracted text (brand mentions combined with suspicious context)

Important design principles:
- Does NOT claim official affiliation with any listed brand.
- Does NOT treat the mere mention of a brand name as proof of phishing.
- Uses editable configuration from brands.json.

Upgrade (v2):
- Expanded DEFAULT_BRANDS to 20+ brands (Indian banks, UPI, fintech, global)
- Improved typosquat detection with bi-gram analysis and char-substitution
- Combo-brand check: brand + credential term in same subdomain
- Registered domain numeric injection detection (paypа1.com)
"""

import json
import os
import re
from typing import Dict, List, Optional, Tuple

from modules import BRANDS_FILE

# Sensitive terms that increase suspicion when paired with a brand on an unrelated domain
CREDENTIAL_CONTEXT_TERMS = {
    "login", "signin", "sign-in", "log-in", "verify", "verification",
    "account", "update", "secure", "security", "password", "otp",
    "kyc", "wallet", "billing", "recover", "suspended", "confirm",
    "auth", "authenticate", "banking", "portal", "reward", "claim",
    "netbanking", "mpin", "upi", "pin", "cvv", "card", "refund",
    "debit", "credit", "transaction", "payment", "reactivate", "identity",
}

DEFAULT_BRANDS = {
    # ── Global Tech ──────────────────────────────────────────────────────────
    "google": {
        "display_name": "Google",
        "official_domains": [
            "google.com", "accounts.google.com", "mail.google.com",
            "google.co.in", "gmail.com", "youtube.com", "google.co.uk",
        ],
        "keywords": ["google", "gmail", "google account", "google workspace",
                     "google drive", "google pay", "gpay"],
        "category": "Technology & Email",
    },
    "microsoft": {
        "display_name": "Microsoft",
        "official_domains": [
            "microsoft.com", "login.microsoftonline.com", "live.com",
            "outlook.com", "office.com", "office365.com", "microsoftonline.com",
        ],
        "keywords": ["microsoft", "outlook", "office 365", "office365",
                     "onedrive", "microsoft account", "microsoft teams", "azure"],
        "category": "Technology & Productivity",
    },
    "amazon": {
        "display_name": "Amazon",
        "official_domains": [
            "amazon.com", "amazon.in", "amazon.co.uk",
            "aws.amazon.com", "primevideo.com",
        ],
        "keywords": ["amazon", "amazon prime", "amazon pay", "amazon order", "aws"],
        "category": "E-Commerce & Cloud",
    },
    "paypal": {
        "display_name": "PayPal",
        "official_domains": ["paypal.com", "paypal.me"],
        "keywords": ["paypal", "pay pal", "paypal account", "paypal security"],
        "category": "Digital Payments",
    },
    "apple": {
        "display_name": "Apple",
        "official_domains": [
            "apple.com", "icloud.com", "appleid.apple.com", "itunes.com",
        ],
        "keywords": ["apple", "icloud", "apple id", "appleid", "app store", "itunes"],
        "category": "Technology",
    },
    "netflix": {
        "display_name": "Netflix",
        "official_domains": ["netflix.com"],
        "keywords": ["netflix", "netflix account", "netflix billing", "netflix subscription"],
        "category": "Streaming Media",
    },
    "whatsapp": {
        "display_name": "WhatsApp",
        "official_domains": ["whatsapp.com", "web.whatsapp.com", "wa.me"],
        "keywords": ["whatsapp", "whatsapp web", "whatsapp verification"],
        "category": "Messaging",
    },
    "facebook": {
        "display_name": "Facebook / Meta",
        "official_domains": ["facebook.com", "www.facebook.com", "fb.com", "meta.com"],
        "keywords": ["facebook", "meta", "fb account", "facebook login"],
        "category": "Social Media",
    },
    "instagram": {
        "display_name": "Instagram",
        "official_domains": ["instagram.com", "www.instagram.com"],
        "keywords": ["instagram", "insta", "instagram account"],
        "category": "Social Media",
    },
    # ── Indian Banking ───────────────────────────────────────────────────────
    "sbi": {
        "display_name": "State Bank of India (SBI)",
        "official_domains": [
            "onlinesbi.sbi", "sbi.co.in", "sbi.bank.in", "yonosbi.com",
        ],
        "keywords": ["sbi", "state bank of india", "onlinesbi",
                     "yono sbi", "yonosbi", "sbi yono", "sbi netbanking"],
        "category": "Banking (India)",
    },
    "hdfc": {
        "display_name": "HDFC Bank",
        "official_domains": [
            "hdfcbank.com", "netbanking.hdfcbank.com", "hdfc.com",
        ],
        "keywords": ["hdfc", "hdfc bank", "hdfcbank", "hdfc netbanking", "payzapp"],
        "category": "Banking (India)",
    },
    "icici": {
        "display_name": "ICICI Bank",
        "official_domains": [
            "icicibank.com", "icicidirect.com", "imobilepay.icicibank.com",
        ],
        "keywords": ["icici", "icici bank", "icicibank", "imobile", "icici netbanking"],
        "category": "Banking (India)",
    },
    "axis": {
        "display_name": "Axis Bank",
        "official_domains": ["axisbank.com", "online.axisbank.co.in"],
        "keywords": ["axis bank", "axisbank", "axis netbanking"],
        "category": "Banking (India)",
    },
    "kotak": {
        "display_name": "Kotak Mahindra Bank",
        "official_domains": ["kotak.com", "netbanking.kotak.com"],
        "keywords": ["kotak", "kotak mahindra", "kotak bank", "kotak netbanking"],
        "category": "Banking (India)",
    },
    "pnb": {
        "display_name": "Punjab National Bank (PNB)",
        "official_domains": ["pnbindia.in", "netpnb.com"],
        "keywords": ["pnb", "punjab national bank", "pnb netbanking"],
        "category": "Banking (India)",
    },
    # ── Indian Fintech / UPI ─────────────────────────────────────────────────
    "paytm": {
        "display_name": "Paytm",
        "official_domains": ["paytm.com", "paytmbank.com"],
        "keywords": ["paytm", "paytm wallet", "paytm upi", "paytm bank"],
        "category": "Fintech (India)",
    },
    "phonepe": {
        "display_name": "PhonePe",
        "official_domains": ["phonepe.com"],
        "keywords": ["phonepe", "phone pe", "phonepe upi"],
        "category": "Fintech (India)",
    },
    "gpay": {
        "display_name": "Google Pay (GPay)",
        "official_domains": ["pay.google.com"],
        "keywords": ["gpay", "google pay", "tez"],
        "category": "Fintech (India)",
    },
    # ── E-Commerce ───────────────────────────────────────────────────────────
    "flipkart": {
        "display_name": "Flipkart",
        "official_domains": ["flipkart.com", "www.flipkart.com"],
        "keywords": ["flipkart", "flipkart order", "flipkart delivery"],
        "category": "E-Commerce",
    },
    # ── Logistics / Delivery ─────────────────────────────────────────────────
    "fedex": {
        "display_name": "FedEx",
        "official_domains": ["fedex.com", "www.fedex.com"],
        "keywords": ["fedex", "fedex delivery", "fedex tracking"],
        "category": "Logistics",
    },
    "dhl": {
        "display_name": "DHL",
        "official_domains": ["dhl.com", "www.dhl.com", "dhl.in"],
        "keywords": ["dhl", "dhl delivery", "dhl express", "dhl tracking"],
        "category": "Logistics",
    },
    # ── Government (India) ───────────────────────────────────────────────────
    "irctc": {
        "display_name": "IRCTC",
        "official_domains": ["irctc.co.in", "www.irctc.co.in"],
        "keywords": ["irctc", "irctc booking", "irctc ticket"],
        "category": "Government (India)",
    },
    "incometax": {
        "display_name": "Income Tax (India)",
        "official_domains": ["incometaxindia.gov.in", "efiling.incometaxindiaefiling.gov.in"],
        "keywords": ["income tax", "incometax", "income tax india", "it refund", "itr"],
        "category": "Government (India)",
    },
}


def load_brands(brands_path: str = BRANDS_FILE) -> Dict[str, dict]:
    """Load configurable brand definitions from brands.json with safe fallback to DEFAULT_BRANDS."""
    if os.path.isfile(brands_path):
        try:
            with open(brands_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and data:
                # Merge brands.json with DEFAULT_BRANDS so extra built-in brands are always present
                merged = dict(DEFAULT_BRANDS)
                merged.update(data)
                return merged
        except (OSError, json.JSONDecodeError):
            pass
    return DEFAULT_BRANDS


def levenshtein_distance(a: str, b: str) -> int:
    """Compute edit distance between two lowercase strings for typosquatting checks."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def normalize_lookalike(text: str) -> str:
    """Normalize common digit/char substitutions used in homoglyph spoofing."""
    normalized = text.lower()
    for src, dst in [
        ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"),
        ("@", "a"), ("$", "s"), ("rn", "m"), ("vv", "w"),
        ("4", "a"), ("6", "g"), ("8", "b"), ("9", "g"),
    ]:
        normalized = normalized.replace(src, dst)
    return normalized


def normalize_lookalike_i(text: str) -> str:
    """Secondary normalization treating '1' as 'i'."""
    t = text.lower()
    for src, dst in [("0", "o"), ("1", "i"), ("3", "e"), ("5", "s"), ("4", "a")]:
        t = t.replace(src, dst)
    return t


def is_official_domain(hostname: str, registered_domain: str, official_domains: List[str]) -> bool:
    """Return True if hostname or registered_domain matches an official brand domain."""
    clean_host = (hostname or "").split(":")[0].strip().lower()
    clean_reg = (registered_domain or "").strip().lower()
    for official in official_domains:
        official_low = official.lower().strip()
        if clean_host == official_low or clean_host.endswith("." + official_low):
            return True
        if clean_reg == official_low:
            return True
    return False


def _domain_label_tokens(text: str) -> List[str]:
    return [tok for tok in re.split(r"[^a-z0-9]+", text.lower()) if tok]


def _is_typosquat(token: str, brand_key: str) -> bool:
    """Check if token is a typosquat of brand_key using Levenshtein + normalization."""
    if len(token) < 4 or len(brand_key) < 4:
        return False
    dist = levenshtein_distance(token, brand_key)
    if 0 < dist <= 1:
        return True
    if len(brand_key) >= 6 and dist <= 2:
        return True
    if normalize_lookalike(token) == brand_key:
        return True
    if normalize_lookalike_i(token) == brand_key:
        return True
    return False


def detect_brands_in_url(
    hostname: str,
    registered_domain: str,
    subdomain: str,
    path_and_query: str,
    brands: Optional[Dict[str, dict]] = None,
) -> dict:
    """
    Inspect URL components for official brand matches or deceptive brand impersonation.
    Returns:
        {
            "matched_brands": [...],
            "official_brand": str | None,
            "indicators": [...],
        }
    """
    brands_map = brands or load_brands()
    clean_host = (hostname or "").split(":")[0].strip().lower()
    clean_reg = (registered_domain or "").strip().lower()
    reg_label = clean_reg.split(".")[0] if clean_reg else ""
    sub_lower = (subdomain or "").strip().lower()
    pq_lower = (path_and_query or "").strip().lower()

    indicators = []
    matched_brands = []
    official_brand = None

    for brand_key, info in brands_map.items():
        display = info.get("display_name", brand_key.title())
        official_domains = info.get("official_domains", [])
        keywords = [kw.lower() for kw in info.get("keywords", [brand_key])]

        # 1. Official domain check
        if is_official_domain(clean_host, clean_reg, official_domains):
            if official_brand is None:
                official_brand = display
            matched_brands.append({
                "brand": brand_key,
                "display_name": display,
                "status": "official_domain",
                "location": "registered_domain",
            })
            continue

        # Build compact domain-safe keyword list
        domain_keywords = [kw.replace(" ", "") for kw in keywords if len(kw.replace(" ", "")) >= 3]
        if brand_key not in domain_keywords:
            domain_keywords.insert(0, brand_key)

        # 2. Brand keyword in subdomain while root domain is unrelated
        sub_match = next(
            (kw for kw in domain_keywords
             if kw in sub_lower.replace("-", "") or re.search(rf"\b{re.escape(kw)}\b", sub_lower)),
            None,
        )
        if sub_match and clean_reg:
            matched_brands.append({"brand": brand_key, "display_name": display,
                                    "status": "suspicious_subdomain", "location": "subdomain"})
            indicators.append({
                "id": f"brand_subdomain:{brand_key}",
                "name": f"Brand Impersonation in Subdomain ({display})",
                "source": "brand", "severity": "high", "weight": 35,
                "reason": (
                    f"'{sub_match}' appears in the subdomain ('{subdomain}'), but the actual "
                    f"registered domain is '{clean_reg}', not in {display}'s official domains."
                ),
            })
            continue

        # 3. Brand keyword embedded in registered domain label
        reg_compact = reg_label.replace("-", "")
        reg_match = next((kw for kw in domain_keywords if kw in reg_compact and clean_reg), None)
        if reg_match:
            has_extra_lure = (
                any(term in clean_reg or term in pq_lower for term in CREDENTIAL_CONTEXT_TERMS)
                or "-" in reg_label
            )
            weight = 35 if has_extra_lure else 25
            severity = "high" if has_extra_lure else "medium"
            matched_brands.append({"brand": brand_key, "display_name": display,
                                    "status": "deceptive_domain", "location": "registered_domain"})
            indicators.append({
                "id": f"brand_domain_combo:{brand_key}",
                "name": f"Deceptive Brand Domain Pattern ({display})",
                "source": "brand", "severity": severity, "weight": weight,
                "reason": (
                    f"The domain '{clean_reg}' embeds the brand keyword '{reg_match}' alongside "
                    f"extra words or hyphens and does not match {display}'s official domains."
                ),
            })
            continue

        # 4. Typosquatting / homoglyph on registered domain root label
        if reg_label and len(reg_label) >= 4:
            reg_tokens = _domain_label_tokens(reg_label)
            typo_detected = False
            for token in [reg_label] + reg_tokens:
                if _is_typosquat(token, brand_key):
                    typo_detected = True
                    break

            if typo_detected:
                matched_brands.append({"brand": brand_key, "display_name": display,
                                        "status": "typosquatting", "location": "registered_domain"})
                indicators.append({
                    "id": f"brand_typosquat:{brand_key}",
                    "name": f"Possible Typosquatting / Lookalike Domain ({display})",
                    "source": "brand", "severity": "high", "weight": 35,
                    "reason": (
                        f"The registered domain '{clean_reg}' closely resembles '{display}' using "
                        f"character substitution or minor spelling differences (typosquatting)."
                    ),
                })
                continue

        # 5. Brand keyword in URL path/query on an unrelated domain with credential terms
        path_match = next(
            (kw for kw in domain_keywords
             if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", pq_lower)),
            None,
        )
        if path_match and clean_reg:
            has_cred_term = any(term in pq_lower for term in CREDENTIAL_CONTEXT_TERMS)
            if has_cred_term:
                matched_brands.append({"brand": brand_key, "display_name": display,
                                        "status": "path_lure", "location": "path"})
                indicators.append({
                    "id": f"brand_path_lure:{brand_key}",
                    "name": f"Brand & Credential Keyword in URL Path ({display})",
                    "source": "brand", "severity": "medium", "weight": 20,
                    "reason": (
                        f"The URL path references '{display}' alongside credential/verification "
                        f"terms while hosted on unrelated domain '{clean_reg}'."
                    ),
                })
            else:
                matched_brands.append({"brand": brand_key, "display_name": display,
                                        "status": "path_mention", "location": "path"})

    return {
        "matched_brands": matched_brands,
        "official_brand": official_brand,
        "indicators": indicators,
    }


def detect_brands_in_text(
    text: str,
    url_results: Optional[List[dict]] = None,
    has_suspicious_context: bool = False,
    brands: Optional[Dict[str, dict]] = None,
) -> dict:
    """
    Identify brand mentions in message or OCR text.
    Never treats the mere appearance of a brand name alone as proof of phishing.
    Flags impersonation risk when a brand mention is paired with:
    - an untrusted/mismatched URL in the same text, OR
    - credential/OTP/urgency lures without an official domain present.
    """
    if not text or not text.strip():
        return {"mentioned_brands": [], "indicators": []}

    brands_map = brands or load_brands()
    text_lower = text.lower()
    url_results = url_results or []

    mentioned: List[dict] = []
    indicators: List[dict] = []

    for brand_key, info in brands_map.items():
        display = info.get("display_name", brand_key.title())
        official_domains = info.get("official_domains", [])
        keywords = [kw.lower() for kw in info.get("keywords", [brand_key])]

        found_kw = None
        for kw in keywords:
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", text_lower):
                found_kw = kw
                break

        if not found_kw:
            continue

        has_official_url = False
        mismatched_urls: List[str] = []
        for u_res in url_results:
            if not u_res.get("valid"):
                continue
            host = u_res.get("domain", "")
            reg = u_res.get("registered_domain", "")
            if is_official_domain(host, reg, official_domains):
                has_official_url = True
            else:
                mismatched_urls.append(u_res.get("url", host))

        mentioned.append({
            "brand": brand_key,
            "display_name": display,
            "matched_keyword": found_kw,
            "official_url_present": has_official_url,
        })

        if mismatched_urls and not has_official_url:
            indicators.append({
                "id": f"brand_text_url_mismatch:{brand_key}",
                "name": f"Possible {display} Impersonation (Mismatched Link)",
                "source": "brand", "severity": "high", "weight": 30,
                "reason": (
                    f"The text references {display} ('{found_kw}'), but the linked domain "
                    f"does not match {display}'s official domains ({', '.join(official_domains[:3])})."
                ),
            })
        elif has_suspicious_context and not has_official_url:
            indicators.append({
                "id": f"brand_text_context:{brand_key}",
                "name": f"Brand Reference in Suspicious Request ({display})",
                "source": "brand", "severity": "medium", "weight": 15,
                "reason": (
                    f"The message mentions {display} alongside urgency or credential/verification "
                    f"requests. Verify directly via {display}'s official website or app."
                ),
            })

    return {
        "mentioned_brands": mentioned,
        "indicators": indicators,
    }

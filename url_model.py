"""Reusable feature extraction and ML inference module for URL Phishing Detector.

Combines:
1. All lexical & structural URL features from the Project Report (Chapter 6).
2. The 10 directly URL-extractable features matching the uploaded PhishingData.csv (UCI) schema.
3. Full 30-feature UCI Random Forest model support for the Dataset Model Lab.
"""
from __future__ import annotations

import ipaddress
import math
import pickle
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from config import UCI_FULL_MODEL_PATH, UCI_URL_MODEL_PATH

# Exact 10 UCI features that can be extracted directly from a raw URL string
UCI_URL_FEATURES: List[str] = [
    "having_IPhaving_IP_Address",
    "URLURL_Length",
    "Shortining_Service",
    "having_At_Symbol",
    "double_slash_redirecting",
    "Prefix_Suffix",
    "having_Sub_Domain",
    "SSLfinal_State",
    "port",
    "HTTPS_token",
]

# Suspicious keywords (Chapter 6 baseline + common phishing terms)
SUSPICIOUS_KEYWORDS: List[str] = [
    "login",
    "verify",
    "update",
    "secure",
    "bank",
    "confirm",
    "account",
    "webscr",
    "signin",
    "password",
    "paypal",
    "billing",
    "wallet",
    "suspend",
    "locked",
    "authenticate",
    "payment",
    "support",
    "recover",
    "free",
    "bonus",
    "urgent",
    "alert",
    "ebayisapi",
]

# Rare / frequently abused TLDs (Chapter 6 baseline + extended list)
RARE_TLDS: List[str] = [
    ".xyz",
    ".top",
    ".ru",
    ".info",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".pw",
    ".cc",
    ".click",
    ".zip",
    ".mov",
    ".rest",
    ".buzz",
    ".work",
    ".loan",
]

SHORTENING_DOMAINS = {
    "bit.ly",
    "goo.gl",
    "shorte.st",
    "go2l.ink",
    "x.co",
    "ow.ly",
    "t.co",
    "tinyurl.com",
    "tr.im",
    "is.gd",
    "cli.gs",
    "yfrog.com",
    "migre.me",
    "ff.im",
    "tiny.cc",
    "url4.eu",
    "twit.ac",
    "su.pr",
    "twurl.nl",
    "snipurl.com",
    "short.to",
    "budurl.com",
    "ping.fm",
    "post.ly",
    "just.as",
    "bkite.com",
    "snipr.com",
    "fic.kr",
    "loopt.us",
    "doiop.com",
    "short.ie",
    "kl.am",
    "wp.me",
    "rubyurl.com",
    "om.ly",
    "to.ly",
    "bit.do",
    "lnkd.in",
    "db.tt",
    "qr.ae",
    "adf.ly",
    "bitly.com",
    "cur.lv",
    "ity.im",
    "q.gs",
    "po.st",
    "bc.vc",
    "twitthis.com",
    "u.to",
    "j.mp",
    "buzurl.com",
    "cutt.us",
    "u.bb",
    "yourls.org",
    "prettylinkpro.com",
    "scrnch.me",
    "filoops.info",
    "vzturl.com",
    "qr.net",
    "1url.com",
    "tweez.me",
    "v.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
}

# Popular brands used ONLY for typosquatting / impersonation detection
TARGET_BRANDS: Dict[str, str] = {
    "google": "google.com",
    "youtube": "youtube.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "linkedin": "linkedin.com",
    "github": "github.com",
    "twitter": "twitter.com",
    "dropbox": "dropbox.com",
    "adobe": "adobe.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "citibank": "citibank.com",
    "icicibank": "icicibank.com",
    "hdfcbank": "hdfcbank.com",
    "sbi": "sbi.co.in",
}

# Well-known exact root domains (reduces false positives when they have /login paths)
TRUSTED_ROOT_DOMAINS = {
    "google.com",
    "youtube.com",
    "wikipedia.org",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "example.com",
    "example.org",
    "mozilla.org",
    "python.org",
    "scikit-learn.org",
    "stackoverflow.com",
    "linkedin.com",
    "facebook.com",
    "instagram.com",
    "netflix.com",
    "paypal.com",
    "kaggle.com",
    "flask.palletsprojects.com",
    "dev.mysql.com",
}

IP_PATTERN = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
HEX_IP_PATTERN = re.compile(r"0x[0-9a-fA-F]{2}(?:\.0x[0-9a-fA-F]{2}){3}")


def normalize_url(raw_url: str) -> Tuple[str, bool]:
    """Return (normalized_url, had_explicit_scheme)."""
    url = (raw_url or "").strip()
    if not url:
        return "", False
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url))
    if not has_scheme:
        return f"http://{url}", False
    return url, True


def is_valid_url_input(raw_url: str) -> Tuple[bool, str]:
    """Validate basic URL input before prediction."""
    url = (raw_url or "").strip()
    if not url:
        return False, "Invalid URL: Please enter a URL to analyze."
    if len(url) > 4096:
        return False, "Invalid URL: URL exceeds maximum supported length (4096 characters)."
    if any(ch.isspace() for ch in url):
        return False, "Invalid URL: URLs cannot contain spaces."
    normalized, has_scheme = normalize_url(url)
    parsed = urlparse(normalized)
    host = parsed.netloc.split("@")[-1].split(":")[0]
    if not host:
        return False, "Invalid URL: Missing domain or host name."
    if has_scheme and parsed.scheme.lower() not in ("http", "https", "ftp"):
        return False, f"Invalid URL: Unsupported protocol '{parsed.scheme}'."
    return True, ""


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def _extract_host_parts(hostname: str) -> Tuple[str, str, str]:
    """Return (hostname_no_www, sld_label, root_domain)."""
    host = hostname.lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "gov", "ac", "edu", "net") and len(parts[-1]) == 2:
        root = ".".join(parts[-3:])
        sld = parts[-3]
    elif len(parts) >= 2:
        root = ".".join(parts[-2:])
        sld = parts[-2]
    else:
        root = host
        sld = host
    return host, sld, root


def _is_ip_address(hostname: str) -> bool:
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    return bool(IP_PATTERN.search(hostname) or HEX_IP_PATTERN.search(hostname))


def _collapse_repeats(text: str) -> str:
    return re.sub(r"(.)\1{2,}", r"\1\1", text)


def _detect_typosquat(hostname: str) -> Tuple[bool, Optional[str]]:
    """Detect lookalike or character-swapped domains targeting major brands."""
    host_no_www, sld, root = _extract_host_parts(hostname)
    if root in TRUSTED_ROOT_DOMAINS:
        return False, None

    # Common homoglyph normalization (e.g., paypa1 -> paypal, g00gle -> google)
    trans = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s"})
    norm_sld = _collapse_repeats(sld.translate(trans))

    for brand, official_domain in TARGET_BRANDS.items():
        if root == official_domain:
            continue
        # Repeated character typosquat like gooogle.com / gooooogle.com
        if re.sub(r"(.)\1+", r"\1", sld) == re.sub(r"(.)\1+", r"\1", brand) and sld != brand:
            return True, official_domain
        # Exact homoglyph match like paypa1.com, g00gle.com
        if norm_sld == brand and sld != brand:
            return True, official_domain
        # Single-character edit distance for brands >= 5 chars (e.g. amazn, facbook, paypol)
        if len(brand) >= 5 and len(sld) >= 4 and _levenshtein(norm_sld, brand) == 1:
            return True, official_domain
        # Brand embedded in hyphenated/deceptive domain like paypal-verify-secure.com
        if brand in host_no_www and root != official_domain and len(brand) >= 5:
            return True, official_domain

    return False, None


def extract_features(url: str) -> Dict[str, Any]:
    """Extract all lexical & structural URL features (matches PDF Chapter 6 + extended security signals)."""
    raw = (url or "").strip()
    normalized, had_scheme = normalize_url(raw)
    parsed = urlparse(normalized)

    domain_full = parsed.netloc
    hostname = (parsed.hostname or "").lower()
    port = parsed.port
    path = parsed.path or ""
    query = parsed.query or ""
    host_no_www, sld, root_domain = _extract_host_parts(hostname)

    features: Dict[str, Any] = {}

    # ---- LENGTH FEATURES (Chapter 6) ----
    features["url_length"] = len(raw)
    features["domain_length"] = len(domain_full)
    features["path_length"] = len(path)
    features["query_length"] = len(query)

    # ---- CHARACTER COUNT FEATURES (Chapter 6) ----
    features["num_dots"] = raw.count(".")
    features["num_slashes"] = raw.count("/")
    features["num_hyphens"] = raw.count("-")
    features["num_underscores"] = raw.count("_")
    features["num_questionmarks"] = raw.count("?")
    features["num_equals"] = raw.count("=")
    features["num_at"] = raw.count("@")
    features["num_ampersand"] = raw.count("&")
    features["num_digits"] = sum(c.isdigit() for c in raw)
    features["num_special_chars"] = sum(c in "@!#$%^&*()?><[]{}" for c in raw)

    # ---- PROTOCOL & IP ADDRESS (Chapter 6) ----
    features["is_https"] = 1 if (had_scheme and parsed.scheme.lower() == "https") else 0
    features["contains_ip"] = 1 if (_is_ip_address(hostname) or bool(IP_PATTERN.search(raw))) else 0

    # ---- SUSPICIOUS WORDS (Chapter 6) ----
    url_lower = raw.lower()
    matched_kw = [k for k in SUSPICIOUS_KEYWORDS if k in url_lower]
    features["num_suspicious_words"] = len(matched_kw)

    # ---- RARE TLD CHECK (Chapter 6) ----
    features["rare_tld"] = 1 if any(hostname.endswith(t) for t in RARE_TLDS) else 0

    # ---- SUBDOMAIN / PARAMETER / PATH FLAGS (Chapter 6) ----
    features["num_subdomains"] = max(0, host_no_www.count(".") - 1) if host_no_www.count(".") > 1 else 0
    features["num_params"] = len(query.split("&")) if query else 0
    features["deep_path"] = 1 if path.count("/") > 3 else 0
    features["https_in_domain"] = 1 if "https" in domain_full.lower() else 0
    features["dash_in_domain"] = 1 if "-" in hostname else 0

    # ---- EXTENDED SECURITY FEATURES ----
    features["is_shortener"] = 1 if (root_domain in SHORTENING_DOMAINS or host_no_www in SHORTENING_DOMAINS) else 0
    features["has_nonstandard_port"] = 1 if (port is not None and port not in (80, 443)) else 0
    # Double slash after protocol (position > 7)
    features["double_slash_redirect"] = 1 if normalized.rfind("//") > 7 else 0
    features["domain_entropy"] = _shannon_entropy(sld)
    is_typo, _ = _detect_typosquat(hostname)
    features["brand_typosquat"] = 1 if is_typo else 0
    features["missing_tld"] = 1 if ("." not in hostname and not features["contains_ip"]) else 0

    return features


def extract_uci_url_features(url: str) -> Dict[str, int]:
    """Map a raw URL into the exact 10 URL-observable features of PhishingData.csv.

    Convention in PhishingData.csv:
        1  = Legitimate signal
        0  = Suspicious / neutral signal
       -1  = Phishing signal
    """
    raw = (url or "").strip()
    normalized, had_scheme = normalize_url(raw)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    port = parsed.port
    host_no_www, _, root_domain = _extract_host_parts(hostname)

    # 1. having_IPhaving_IP_Address
    has_ip = _is_ip_address(hostname) or bool(IP_PATTERN.search(raw))
    ip_feat = -1 if has_ip else 1

    # 2. URLURL_Length (UCI thresholds: <54 safe, 54-75 suspicious, >75 phishing)
    length = len(raw)
    if length < 54:
        len_feat = 1
    elif length <= 75:
        len_feat = 0
    else:
        len_feat = -1

    # 3. Shortining_Service
    short_feat = -1 if (root_domain in SHORTENING_DOMAINS or host_no_www in SHORTENING_DOMAINS) else 1

    # 4. having_At_Symbol
    at_feat = -1 if "@" in raw else 1

    # 5. double_slash_redirecting
    ds_feat = -1 if normalized.rfind("//") > 7 else 1

    # 6. Prefix_Suffix ('-' in domain name)
    ps_feat = -1 if "-" in hostname else 1

    # 7. having_Sub_Domain (dots in host_no_www: 1 -> safe, 2 -> suspicious, >=3 -> phishing)
    dot_count = host_no_www.count(".")
    if dot_count <= 1:
        sub_feat = 1
    elif dot_count == 2:
        sub_feat = 0
    else:
        sub_feat = -1

    # 8. SSLfinal_State (scheme proxy: https -> 1, http without scheme -> 0, explicit http -> -1)
    if had_scheme and parsed.scheme.lower() == "https":
        ssl_feat = 1
    elif not had_scheme:
        ssl_feat = 0
    else:
        ssl_feat = -1

    # 9. port
    port_feat = -1 if (port is not None and port not in (80, 443)) else 1

    # 10. HTTPS_token ('https' appears inside the domain itself)
    https_tok_feat = -1 if "https" in hostname else 1

    return {
        "having_IPhaving_IP_Address": ip_feat,
        "URLURL_Length": len_feat,
        "Shortining_Service": short_feat,
        "having_At_Symbol": at_feat,
        "double_slash_redirecting": ds_feat,
        "Prefix_Suffix": ps_feat,
        "having_Sub_Domain": sub_feat,
        "SSLfinal_State": ssl_feat,
        "port": port_feat,
        "HTTPS_token": https_tok_feat,
    }


def _compute_lexical_signals(url: str, feats: Dict[str, Any]) -> Tuple[float, List[Dict[str, str]]]:
    """Compute a transparent lexical risk adjustment (0-100) and human-readable reasons."""
    raw = (url or "").strip()
    normalized, had_scheme = normalize_url(raw)
    parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    _, _, root_domain = _extract_host_parts(hostname)
    is_trusted = root_domain in TRUSTED_ROOT_DOMAINS and feats["is_https"] == 1
    is_trusted_http_missing = root_domain in TRUSTED_ROOT_DOMAINS and not had_scheme

    score = 18.0  # neutral starting prior
    reasons: List[Dict[str, str]] = []

    if is_trusted:
        score -= 22.0
        reasons.append({"type": "safe", "text": f"Recognized trusted domain ({root_domain}) with HTTPS"})
    elif is_trusted_http_missing:
        score -= 14.0
        reasons.append({"type": "safe", "text": f"Recognized domain ({root_domain}), though no HTTPS prefix was provided"})

    if feats["is_https"] == 1:
        score -= 14.0
        if not is_trusted:
            reasons.append({"type": "safe", "text": "Uses encrypted HTTPS protocol"})
    elif had_scheme and parsed.scheme.lower() == "http":
        score += 18.0
        reasons.append({"type": "warning", "text": "Uses unencrypted HTTP instead of HTTPS"})
    else:
        score += 4.0
        reasons.append({"type": "info", "text": "No protocol specified (defaults to HTTP during analysis)"})

    if feats["contains_ip"] == 1:
        score += 36.0
        reasons.append({"type": "danger", "text": "Uses a raw IP address instead of a domain name"})

    is_typo, official_brand = _detect_typosquat(hostname)
    if is_typo:
        score += 48.0
        reasons.append({
            "type": "danger",
            "text": f"Possible brand impersonation / typosquatting resembling {official_brand}",
        })

    if feats["missing_tld"] == 1:
        score += 42.0
        reasons.append({"type": "danger", "text": "Missing a valid top-level domain (looks malformed or obfuscated)"})

    matched_kw = [k for k in SUSPICIOUS_KEYWORDS if k in raw.lower()]
    if matched_kw and not is_trusted:
        kw_penalty = min(38.0, len(matched_kw) * 14.0)
        score += kw_penalty
        reasons.append({
            "type": "danger" if len(matched_kw) >= 2 else "warning",
            "text": f"Contains suspicious keyword(s): {', '.join(matched_kw[:6])}",
        })
    elif matched_kw and is_trusted:
        reasons.append({
            "type": "info",
            "text": f"Path includes auth keyword(s) ({', '.join(matched_kw[:3])}), common on verified domain {root_domain}",
        })

    if feats["rare_tld"] == 1:
        score += 24.0
        reasons.append({"type": "danger", "text": "Uses a rare or high-risk top-level domain (.xyz, .top, .ru, .info, etc.)"})

    if feats["https_in_domain"] == 1:
        score += 32.0
        reasons.append({"type": "danger", "text": "Misleading 'https' token appears inside the domain name"})

    if feats["dash_in_domain"] == 1 and not is_trusted:
        score += 14.0
        reasons.append({"type": "warning", "text": "Domain contains hyphens (commonly used in spoofed sites)"})

    if feats["num_at"] > 0:
        score += 34.0
        reasons.append({"type": "danger", "text": "Contains '@' symbol which can hide the true destination URL"})

    if feats["double_slash_redirect"] == 1:
        score += 24.0
        reasons.append({"type": "danger", "text": "Contains extra '//' redirect pattern inside URL path"})

    if feats["is_shortener"] == 1:
        score += 20.0
        reasons.append({"type": "warning", "text": "Uses a URL shortening service that masks the real destination"})

    if feats["has_nonstandard_port"] == 1:
        score += 22.0
        reasons.append({"type": "warning", "text": "Specifies a non-standard network port"})

    if feats["num_subdomains"] >= 2:
        score += 18.0
        reasons.append({"type": "warning", "text": f"Excessive subdomains ({feats['num_subdomains']}) detected"})
    elif feats["num_subdomains"] == 1 and not is_trusted:
        score += 6.0

    if feats["url_length"] > 75:
        score += 16.0
        reasons.append({"type": "warning", "text": f"Long URL ({feats['url_length']} characters) may hide malicious parameters"})
    elif feats["url_length"] >= 54:
        score += 7.0
        reasons.append({"type": "info", "text": f"Moderately long URL ({feats['url_length']} characters)"})

    if feats["deep_path"] == 1 and not is_trusted:
        score += 10.0
        reasons.append({"type": "warning", "text": "Deep directory nesting detected in URL path"})

    if feats["num_params"] >= 3:
        score += 10.0
        reasons.append({"type": "warning", "text": f"Multiple query parameters ({feats['num_params']}) detected"})

    if feats["domain_entropy"] >= 3.6 and not is_trusted:
        score += 16.0
        reasons.append({"type": "warning", "text": f"High domain randomness (entropy {feats['domain_entropy']}), typical of generated domains"})

    if feats["num_digits"] >= 6 and not is_trusted:
        score += 10.0
        reasons.append({"type": "info", "text": f"High digit count ({feats['num_digits']}) in URL"})

    if not any(r["type"] in ("danger", "warning") for r in reasons):
        reasons.append({"type": "safe", "text": "No phishing keywords, IP hosts, or deceptive symbols detected"})

    score = max(2.0, min(98.0, score))
    return round(score, 2), reasons


class URLPhishingModel:
    """Loads Random Forest models trained on PhishingData.csv and runs real-time URL analysis."""

    def __init__(
        self,
        uci_url_model_path: str = str(UCI_URL_MODEL_PATH),
        uci_full_model_path: str = str(UCI_FULL_MODEL_PATH),
    ) -> None:
        self.url_model = None
        self.url_feature_names: List[str] = UCI_URL_FEATURES
        self.full_model = None
        self.full_feature_names: List[str] = []

        with open(uci_url_model_path, "rb") as f:
            bundle = pickle.load(f)
            self.url_model = bundle["model"]
            self.url_feature_names = bundle["feature_names"]

        with open(uci_full_model_path, "rb") as f:
            bundle = pickle.load(f)
            self.full_model = bundle["model"]
            self.full_feature_names = bundle["feature_names"]

    def _phishing_probability(self, model, feature_vector: List[List[int]]) -> float:
        """Return P(Result == -1 | phishing) from a fitted sklearn classifier."""
        probs = model.predict_proba(feature_vector)[0]
        classes = list(model.classes_)
        phish_idx = classes.index(-1)
        return float(probs[phish_idx]) * 100.0

    def predict_url_detailed(self, url: str) -> Dict[str, Any]:
        """Full structured prediction for a raw user-entered URL."""
        raw = url.strip()
        features = extract_features(raw)
        uci_feats = extract_uci_url_features(raw)
        vector = [[uci_feats[name] for name in self.url_feature_names]]

        ml_phishing_prob = self._phishing_probability(self.url_model, vector)
        lexical_score, reasons = _compute_lexical_signals(raw, features)

        # Blend the PhishingData.csv Random Forest probability with Chapter 6 lexical signals
        # (keywords, rare TLDs, typosquatting, entropy are not present in the 10-feature UCI subset).
        risk_score = round((0.40 * ml_phishing_prob) + (0.60 * lexical_score), 2)

        # Strong guardrails for high-confidence phishing or trusted HTTPS domains
        if features["brand_typosquat"] == 1 or features["missing_tld"] == 1 or features["contains_ip"] == 1:
            risk_score = max(risk_score, 78.0)

        risk_score = round(max(1.0, min(99.0, risk_score)), 2)

        if risk_score >= 50.0:
            prediction = "Phishing"
            confidence = round(max(50.0, risk_score), 1)
            risk_level = "High Risk" if risk_score >= 70.0 else "Medium Risk"
        else:
            prediction = "Safe"
            confidence = round(max(50.0, 100.0 - risk_score), 1)
            risk_level = "Low Risk" if risk_score < 30.0 else "Caution"

        # Prepend concise ML model summary reason
        ml_note_type = "danger" if ml_phishing_prob >= 60 else ("warning" if ml_phishing_prob >= 40 else "safe")
        reasons.insert(
            0,
            {
                "type": ml_note_type,
                "text": f"Random Forest (PhishingData.csv) phishing probability: {ml_phishing_prob:.1f}%",
            },
        )

        return {
            "url": raw,
            "prediction": prediction,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "confidence": confidence,
            "ml_probability": round(ml_phishing_prob, 2),
            "lexical_score": lexical_score,
            "reasons": reasons,
            "features": features,
            "uci_features": uci_feats,
            "model": "Random Forest (PhishingData.csv) + Lexical Analysis",
        }

    def predict_url(self, url: str) -> str:
        """Simple string prediction matching Chapter 6 interface."""
        return self.predict_url_detailed(url)["prediction"]

    def predict_uci_features(self, feature_values: Dict[str, Any]) -> Dict[str, Any]:
        """Run the FULL 30-feature Random Forest trained on PhishingData.csv."""
        vector_row: List[int] = []
        clean_map: Dict[str, int] = {}
        for name in self.full_feature_names:
            val = int(feature_values.get(name, 1))
            if val not in (-1, 0, 1):
                val = 1 if val > 0 else (-1 if val < 0 else 0)
            vector_row.append(val)
            clean_map[name] = val

        phishing_prob = self._phishing_probability(self.full_model, [vector_row])
        prediction = "Phishing" if phishing_prob >= 50.0 else "Safe"
        confidence = round(phishing_prob if prediction == "Phishing" else (100.0 - phishing_prob), 2)
        risk_level = (
            "High Risk" if phishing_prob >= 70.0
            else ("Medium Risk" if phishing_prob >= 50.0 else "Low Risk")
        )
        return {
            "prediction": prediction,
            "risk_level": risk_level,
            "risk_score": round(phishing_prob, 2),
            "confidence": confidence,
            "ml_probability": round(phishing_prob, 2),
            "feature_count": len(self.full_feature_names),
            "features_used": clean_map,
            "model": "Full 30-Feature Random Forest (PhishingData.csv)",
        }

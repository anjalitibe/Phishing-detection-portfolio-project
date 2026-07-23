"""
feature_extractor.py
---------------------
Extracts lexical / structural features from a raw URL string.

These are the features fed into the trained Machine Learning model
(model/phishing_model.pkl). All of them are computed purely from the
URL string itself (no network calls), which keeps training and
inference perfectly consistent and fast.

Network-dependent context (WHOIS domain age, SSL certificate check)
is handled separately in utils/domain_checker.py and is shown to the
user as *supporting evidence*, but is NOT part of the ML feature
vector, since that data is not reliably available for a synthetic
training set and can time out / be rate limited in production.
"""

import re
import math
from urllib.parse import urlparse
from collections import Counter

try:
    import tldextract
    TLDEXTRACT_AVAILABLE = True
except ImportError:  # pragma: no cover
    TLDEXTRACT_AVAILABLE = False


# Ordered list of feature names -> keeps train/inference in sync.
FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_slashes",
    "num_at",
    "num_question_marks",
    "num_equals",
    "num_ampersands",
    "num_percent",
    "num_digits",
    "digit_ratio",
    "num_special_chars",
    "num_subdomains",
    "has_ip_address",
    "has_https",
    "has_port",
    "has_suspicious_keyword",
    "has_login_keyword",
    "has_shortener",
    "entropy",
]


# A small, illustrative list of terms commonly seen in phishing URLs.
SUSPICIOUS_KEYWORDS = [
    "secure", "account", "update", "verify", "confirm", "banking",
    "signin", "login", "webscr", "ebayisapi", "suspend", "alert",
    "limited", "recover", "unlock", "billing", "invoice", "wallet",
    "support", "security", "authenticate",
]

LOGIN_KEYWORDS = ["login", "signin", "log-in", "sign-in", "account", "password"]

# Common URL shortening services.
SHORTENER_DOMAINS = [
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "shorte.st", "cutt.ly", "rebrand.ly",
]

IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)


def _shannon_entropy(s: str) -> float:
    """Calculate the Shannon entropy of a string (higher = more random-looking)."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _normalize_url(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def extract_features(raw_url: str) -> dict:
    """
    Extract a dictionary of numeric features from a URL.

    Returns a dict keyed by FEATURE_NAMES, in a stable order, suitable
    for feeding directly into the trained model (after converting to
    a list/array in FEATURE_NAMES order).
    """
    url = _normalize_url(raw_url)
    parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""

    if TLDEXTRACT_AVAILABLE:
        ext = tldextract.extract(url)
        subdomain = ext.subdomain
        registered_domain = ".".join(part for part in [ext.domain, ext.suffix] if part)
    else:
        subdomain = ""
        registered_domain = hostname

    num_subdomains = len([s for s in subdomain.split(".") if s]) if subdomain else 0

    digits = sum(c.isdigit() for c in url)
    special_chars = len(re.findall(r"[^\w\s.:/?=&%-]", url))

    has_ip = bool(IP_PATTERN.match(hostname))

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_slashes": url.count("/"),
        "num_at": url.count("@"),
        "num_question_marks": url.count("?"),
        "num_equals": url.count("="),
        "num_ampersands": url.count("&"),
        "num_percent": url.count("%"),
        "num_digits": digits,
        "digit_ratio": digits / len(url) if url else 0.0,
        "num_special_chars": special_chars,
        "num_subdomains": num_subdomains,
        "has_ip_address": int(has_ip),
        "has_https": int(parsed.scheme == "https"),
        "has_port": int(parsed.port is not None),
        "has_suspicious_keyword": int(
            any(kw in url.lower() for kw in SUSPICIOUS_KEYWORDS)
        ),
        "has_login_keyword": int(
            any(kw in url.lower() for kw in LOGIN_KEYWORDS)
        ),
        "has_shortener": int(
            any(short in hostname.lower() for short in SHORTENER_DOMAINS)
        ),
        "entropy": round(_shannon_entropy(hostname), 4),
    }

    return features


def features_to_vector(features: dict) -> list:
    """Convert a features dict into an ordered list matching FEATURE_NAMES."""
    return [features[name] for name in FEATURE_NAMES]


def get_safety_indicators(features: dict) -> list:
    """
    Produce a list of short human-readable reasons a URL looks
    trustworthy, based on the same lexical features used to flag risk.
    This is the positive-evidence counterpart to get_reasons(), shown
    on the result page when a URL comes back Safe, so a good verdict
    is explained rather than just asserted.
    """
    indicators = []

    if features["has_https"]:
        indicators.append("Connection is secured with HTTPS.")
    if not features["has_ip_address"]:
        indicators.append("Uses a proper domain name rather than a raw IP address.")
    if features["num_subdomains"] <= 1:
        indicators.append("Simple, shallow domain structure (few or no subdomains).")
    if features["num_hyphens"] == 0:
        indicators.append("Domain contains no hyphens, unlike many lookalike phishing domains.")
    if not features["has_suspicious_keyword"]:
        indicators.append("No common phishing lure keywords found in the URL.")
    if not features["has_shortener"]:
        indicators.append("Not hidden behind a link-shortening service.")
    if features["url_length"] <= 60:
        indicators.append("URL is short and readable, not obfuscated.")
    if features["entropy"] <= 3.5:
        indicators.append("Domain name has low randomness, consistent with a human-chosen name.")
    if features["digit_ratio"] <= 0.05:
        indicators.append("Very few digits in the URL, unlike many auto-generated phishing links.")

    if not indicators:
        indicators.append("No specific positive signals stood out, but no major red flags were found either.")

    return indicators


def get_reasons(features: dict) -> list:
    """
    Produce a list of short human-readable reasons a URL looks suspicious,
    based purely on the extracted lexical features. Used on the result page.
    """
    reasons = []

    if features["has_ip_address"]:
        reasons.append("URL uses a raw IP address instead of a domain name.")
    if not features["has_https"]:
        reasons.append("Connection is not secured with HTTPS.")
    if features["num_subdomains"] >= 3:
        reasons.append("URL contains an unusually high number of subdomains.")
    if features["num_hyphens"] >= 4:
        reasons.append("URL contains an excessive number of hyphens.")
    if features["has_suspicious_keyword"]:
        reasons.append("URL contains keywords commonly used in phishing (e.g. 'secure', 'verify', 'update').")
    if features["has_login_keyword"]:
        reasons.append("URL references login/account pages, a common phishing lure.")
    if features["has_shortener"]:
        reasons.append("URL uses a link-shortening service, which can hide the real destination.")
    if features["num_at"] > 0:
        reasons.append("URL contains '@', which can be used to obscure the real destination.")
    if features["url_length"] > 75:
        reasons.append("URL is unusually long, a common phishing obfuscation technique.")
    if features["entropy"] > 4.0:
        reasons.append("Domain name has high randomness (entropy), typical of algorithmically generated domains.")
    if features["digit_ratio"] > 0.2:
        reasons.append("URL contains an unusually high ratio of digits.")

    if not reasons:
        reasons.append("No strong lexical red flags detected in the URL structure.")

    return reasons

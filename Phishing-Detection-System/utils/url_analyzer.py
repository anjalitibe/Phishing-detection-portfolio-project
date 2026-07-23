"""
url_analyzer.py
----------------
Top-level orchestrator: takes a raw URL, runs feature extraction,
loads the trained model, produces a prediction + risk score (0-100),
human-readable reasons, and suggested precautions.
"""

import os
import re
import joblib
import pandas as pd

from utils.feature_extractor import (
    extract_features, features_to_vector, get_reasons, FEATURE_NAMES,
)
from utils.domain_checker import get_whois_info, check_ssl
from utils.vulnerability_scanner import assess_vulnerabilities
from utils.threat_intel import get_threat_intel

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "model", "phishing_model.pkl")

# Accepts either a normal domain (example.com, sub.example.co.uk) OR a raw
# IPv4 address as the host (e.g. http://192.168.1.1/login.php) -- IP-based
# hosts are a real, common phishing pattern and must not be rejected before
# they even reach the feature extractor / has_ip_address check.
_DOMAIN_HOST = r"([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}"
_IPV4_HOST = r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"

URL_REGEX = re.compile(
    r"^(https?://)?"
    r"(" + _DOMAIN_HOST + r"|" + _IPV4_HOST + r")"
    r"(:\d+)?"
    r"(/[^\s]*)?$"
)

_model_cache = None


class InvalidURLError(ValueError):
    """Raised when the input does not look like a valid URL."""


def is_valid_url(url: str) -> bool:
    """Basic structural validation - not a security boundary by itself,
    but prevents obviously malformed input from reaching the model."""
    if not url or len(url) > 2048:
        return False
    return bool(URL_REGEX.match(url.strip()))


def load_model():
    global _model_cache
    if _model_cache is None:
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(
                "Model file not found. Run model/train_model.py first to generate phishing_model.pkl"
            )
        _model_cache = joblib.load(MODEL_PATH)
    return _model_cache


def risk_bucket(score: int) -> str:
    if score <= 30:
        return "Safe"
    elif score <= 60:
        return "Suspicious"
    return "High Risk"


def get_precautions(bucket: str) -> list:
    common = [
        "Never enter passwords or card details unless you verified the domain yourself.",
        "Check the address bar carefully for misspellings of trusted brand names.",
    ]
    if bucket == "Safe":
        return common + ["Still avoid entering sensitive data on unfamiliar sites."]
    if bucket == "Suspicious":
        return common + [
            "Avoid clicking links from unsolicited emails/SMS pointing to this URL.",
            "Verify the site through an official app or by typing the domain manually.",
            "Look for a valid SSL certificate and matching domain name.",
        ]
    return common + [
        "Do NOT enter any credentials or personal information on this site.",
        "Report the URL to your organization's security team or to Google Safe Browsing.",
        "Close the tab and run an antivirus/anti-malware scan if you already interacted with it.",
    ]


def analyze_url(raw_url: str) -> dict:
    """
    Full analysis pipeline. Returns a dict with everything the result
    page / API needs: prediction, risk score, features, reasons,
    precautions, and WHOIS/SSL context.
    """
    raw_url = raw_url.strip()
    if not is_valid_url(raw_url):
        raise InvalidURLError(f"'{raw_url}' does not look like a valid URL.")

    features = extract_features(raw_url)
    vector_df = pd.DataFrame([features_to_vector(features)], columns=FEATURE_NAMES)

    model = load_model()
    proba = model.predict_proba(vector_df)[0]
    # class 1 = phishing, class 0 = legitimate (see train_model.py)
    phishing_probability = float(proba[1])

    risk_score = int(round(phishing_probability * 100))
    prediction = "Phishing" if risk_score > 50 else "Legitimate"
    bucket = risk_bucket(risk_score)

    reasons = get_reasons(features)
    precautions = get_precautions(bucket)

    whois_info = get_whois_info(raw_url)
    ssl_info = check_ssl(raw_url)

    # Live vulnerability/hardening assessment - independent of the ML
    # prediction. Applies whether the URL is Safe or High Risk: explains
    # concretely *why* the live site is well- or poorly-configured.
    vulnerability_report = assess_vulnerabilities(raw_url)

    # Real threat-intelligence lookups (VirusTotal / Google Safe Browsing).
    # Only returns data that was genuinely reported by those services;
    # returns "not_configured" if no API key is set, never a guess.
    threat_intel = get_threat_intel(raw_url)

    return {
        "url": raw_url,
        "prediction": prediction,
        "risk_score": risk_score,
        "risk_bucket": bucket,
        "features": features,
        "reasons": reasons,
        "precautions": precautions,
        "whois": whois_info,
        "ssl": ssl_info,
        "vulnerability": vulnerability_report,
        "threat_intel": threat_intel,
    }

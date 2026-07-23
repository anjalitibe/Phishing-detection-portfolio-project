"""
threat_intel.py
----------------
OPTIONAL, live threat-intelligence lookups against real third-party
security databases.

WHAT THIS CAN AND CANNOT TELL YOU
-----------------------------------
A URL cannot be inspected for "which virus is inside it" using only its
text (length, hyphens, keywords, etc.). Naming an actual malware family
requires one of:

  1. A database that has already scanned this *exact* URL/file with
     dozens of real antivirus engines (VirusTotal).
  2. A safe-browsing reputation list that flags known-bad URLs by
     category - malware / social engineering / unwanted software
     (Google Safe Browsing).
  3. Actually downloading and executing the page/file in an isolated
     sandbox and matching its behavior against malware signatures.
     This project intentionally does NOT attempt option 3: running
     untrusted remote code to "see what it does" is unsafe to do
     generically and is a different class of tool entirely (a malware
     sandbox, not a phishing-URL classifier).

This module implements options 1 and 2. Both require the user to supply
their own free API key as an environment variable. If no key is set,
every function returns a clear "not_configured" status instead of
guessing - it NEVER invents a vendor name, malware family, or verdict.

Getting free API keys:
  - VirusTotal:          https://www.virustotal.com/gui/join-us  (Public API, free tier)
  - Google Safe Browsing: https://developers.google.com/safe-browsing/v4/get-started

Set them as environment variables (or in a local .env file, see .env.example):
  VT_API_KEY=...
  GSB_API_KEY=...
"""

import os
import base64
import requests

VT_API_KEY = os.environ.get("VT_API_KEY", "").strip()
GSB_API_KEY = os.environ.get("GSB_API_KEY", "").strip()

VT_BASE = "https://www.virustotal.com/api/v3"
GSB_BASE = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

REQUEST_TIMEOUT = 10


def check_virustotal(url: str) -> dict:
    """
    Look up a URL in VirusTotal's existing scan database.

    Returns real per-vendor detections when VirusTotal already has an
    analysis on file (does NOT invent detections, and does NOT submit
    unknown URLs for active scanning against the target - it only
    reads cached results, which is safer and much faster).
    """
    result = {
        "configured": bool(VT_API_KEY),
        "status": "not_configured",
        "malicious_count": 0,
        "suspicious_count": 0,
        "total_engines": 0,
        "detections": [],  # list of {"vendor": ..., "result": ...} - real vendor output only
    }
    if not VT_API_KEY:
        return result

    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VT_API_KEY}
        resp = requests.get(f"{VT_BASE}/urls/{url_id}", headers=headers, timeout=REQUEST_TIMEOUT)

        if resp.status_code == 404:
            result["status"] = "unknown_to_virustotal"
            return result

        resp.raise_for_status()
        data = resp.json()
        attrs = data["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
        analysis = attrs.get("last_analysis_results", {})

        detections = []
        for vendor, info in analysis.items():
            if info.get("category") in ("malicious", "suspicious") and info.get("result"):
                detections.append({"vendor": vendor, "result": info["result"]})

        result.update({
            "status": "ok",
            "malicious_count": stats.get("malicious", 0),
            "suspicious_count": stats.get("suspicious", 0),
            "total_engines": sum(stats.values()) if stats else 0,
            "detections": detections,
        })
    except Exception as exc:
        result["status"] = "error"
        result["error"] = str(exc)

    return result


def check_google_safe_browsing(url: str) -> dict:
    """
    Check a URL against Google's Safe Browsing threat lists.
    Returns real threat category labels (e.g. MALWARE, SOCIAL_ENGINEERING)
    only if Google's own database flags the URL - never guessed.
    """
    result = {"configured": bool(GSB_API_KEY), "status": "not_configured", "threats": []}
    if not GSB_API_KEY:
        return result

    payload = {
        "client": {"clientId": "phishguard-portfolio-project", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE", "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        resp = requests.post(f"{GSB_BASE}?key={GSB_API_KEY}", json=payload, timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
        matches = resp.json().get("matches", [])
        result["status"] = "ok"
        result["threats"] = sorted({m.get("threatType") for m in matches if m.get("threatType")})
    except Exception as exc:
        result["status"] = "error"
        result["error"] = str(exc)

    return result


def get_threat_intel(url: str) -> dict:
    """Combine both lookups into a single dict for the analyzer/template."""
    return {
        "virustotal": check_virustotal(url),
        "safe_browsing": check_google_safe_browsing(url),
    }

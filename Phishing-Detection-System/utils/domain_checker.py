"""
domain_checker.py
------------------
Live, network-dependent checks that provide *supporting context* on the
result page: domain age (via WHOIS), domain expiration, and SSL
certificate validity.

These are best-effort checks. Any of them can legitimately fail (WHOIS
server unreachable, rate limited, no HTTPS, self-signed cert, etc.),
so every function degrades gracefully and returns a clear status
instead of raising, so the rest of the scan is never blocked by a
network hiccup.
"""

import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

try:
    import whois  # python-whois
    WHOIS_AVAILABLE = True
except ImportError:  # pragma: no cover
    WHOIS_AVAILABLE = False


def _get_hostname(url: str) -> str:
    if "://" not in url:
        url = "http://" + url
    return urlparse(url).hostname or ""


def get_whois_info(url: str) -> dict:
    """
    Look up WHOIS registration info for the domain.
    Returns a dict with domain_age_days, creation_date, expiration_date,
    registrar, and a 'status' field ('ok' | 'unavailable' | 'error').
    """
    hostname = _get_hostname(url)
    result = {
        "status": "unavailable",
        "registrar": None,
        "creation_date": None,
        "expiration_date": None,
        "domain_age_days": None,
        "days_until_expiration": None,
    }

    if not hostname or not WHOIS_AVAILABLE:
        return result

    try:
        w = whois.whois(hostname)

        creation_date = w.creation_date
        expiration_date = w.expiration_date

        # python-whois sometimes returns a list of dates
        if isinstance(creation_date, list):
            creation_date = creation_date[0] if creation_date else None
        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0] if expiration_date else None

        now = datetime.now()

        if creation_date:
            result["creation_date"] = creation_date.strftime("%Y-%m-%d")
            result["domain_age_days"] = (now - creation_date).days

        if expiration_date:
            result["expiration_date"] = expiration_date.strftime("%Y-%m-%d")
            result["days_until_expiration"] = (expiration_date - now).days

        result["registrar"] = w.registrar
        result["status"] = "ok"

    except Exception as exc:  # WHOIS lookups fail often & for many reasons
        result["status"] = "error"
        result["error"] = str(exc)

    return result


def check_ssl(url: str, timeout: int = 5) -> dict:
    """
    Attempt a TLS handshake against the host on port 443 and report
    whether a valid certificate was presented.
    """
    hostname = _get_hostname(url)
    result = {"has_ssl": False, "status": "unavailable", "issuer": None}

    if not hostname:
        return result

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                result["has_ssl"] = True
                result["status"] = "ok"
                result["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
    except Exception as exc:
        result["status"] = "error"
        result["error"] = str(exc)

    return result

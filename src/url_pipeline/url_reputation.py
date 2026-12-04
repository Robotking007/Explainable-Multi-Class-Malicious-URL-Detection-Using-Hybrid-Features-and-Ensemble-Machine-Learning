"""Read-only exact URL reputation for classification verdicts."""

import ipaddress
import os
from urllib.parse import urlsplit

import requests

from .abuse_features import exact_indicator_url, get_abuse_index

LOOKUP_URL = "https://urlhaus-api.abuse.ch/v1/url/"

FEATURE_LABELS = {
    "abuse_threatfox_match": "Threat indicator match",
    "abuse_urlhaus_match": "Malware URL intelligence match",
    "abuse_confidence_score": "Threat intelligence confidence",
    "abuse_payload_delivery_flag": "Payload delivery signal",
    "abuse_c2_flag": "Command and control signal",
    "abuse_online_flag": "Active malware URL signal",
    "abuse_tld_risk_score": "Top-level domain threat frequency",
    "abuse_ioc_match_any": "Known indicator signal",
}


def url_reputation(url: str) -> str:
    indicator = exact_indicator_url(url)
    if not indicator:
        return "unavailable"

    if indicator in get_abuse_index().exact_urls:
        return "matched"

    parsed = urlsplit(indicator)
    key = os.getenv("ABUSE_CH_AUTH_KEY")
    # Keep query parameters and local-network URLs out of external lookups.
    if not key or parsed.query or not is_public_reputation_host(parsed.hostname):
        return "unavailable"

    try:
        response = requests.post(
            LOOKUP_URL, data={"url": indicator}, headers={"Auth-Key": key},
            timeout=(2, 3), allow_redirects=False,
        )
        response.raise_for_status()
        if response.status_code != 200:
            return "unavailable"
        report = response.json()
    except (requests.RequestException, ValueError):
        return "unavailable"

    if isinstance(report, dict):
        if report.get("query_status") == "no_results":
            return "no_match"
        if report.get("query_status") == "ok" and report.get("threat") == "malware_download" and exact_indicator_url(report.get("url")) == indicator:
            return "matched"
    return "unavailable"


def is_public_reputation_host(hostname: str) -> bool:
    hostname = hostname.rstrip(".")
    try:
        return ipaddress.ip_address(hostname).is_global
    except ValueError:
        return "." in hostname and not hostname.endswith(
            (".local", ".internal", ".localhost", ".test", ".invalid", ".example", ".onion", ".arpa")
        )

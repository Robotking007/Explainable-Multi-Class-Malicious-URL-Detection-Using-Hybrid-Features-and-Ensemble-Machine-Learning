"""
Module B - WHOIS feature extraction ([P1]'s WHOIS feature block).

[P1] (Khedekar & Pawar, Frontiers in Computer Science, 2026) found that
adding 5 WHOIS-derived features (domain age, registration length, recency,
privacy, availability) to a lexical+host+content+structural feature set
improved F1 by 0.2% on their 5,000-URL dataset, and called domain
registration details "highly significant" for distinguishing legitimate
from malicious sites.

This project's main training corpus (Dataset/combined_urls.csv) is
1,052,060 URLs -- WHOIS is a live network query per domain (this library
measures ~2-4s/query against a real registrar/registry server), so running
it for every row is not feasible: even deduplicated to unique registered
domains, bulk WHOIS querying at that volume would take many hours and
risks being rate-limited or blocked by registrars, whose WHOIS services are
not meant for bulk automated use.

What IS feasible, and provided here:
  1. `get_whois_features(domain)` -- real, live WHOIS lookup for ONE domain,
     cached in-process so repeated lookups of the same registered domain
     (e.g. two URLs on the same site) cost one network round-trip, not two.
     Used by the API for single-URL live predictions (src/api/main.py),
     where a 2-4s WHOIS lookup for one user-submitted URL is affordable.
  2. `run_whois_ablation.py` (sibling script) -- reproduces [P1]'s own
     ablation methodology (train with vs. without WHOIS features) at
     [P1]'s own scale: a 5,000-URL stratified sample, matching the size
     [P1] used specifically because it's the scale WHOIS is practical at.

WHOIS is NOT part of the main 1M+-row production training pipeline
(train.py) for the reason above; this is a deliberate, documented scope
decision, not an oversight.

Features returned (matching [P1] Table 2's WHOIS block):
  whois_available          - 1 if a WHOIS record was found at all
  domain_age_days          - days since creation_date (0 if unavailable)
  registration_length_days - days between creation_date and expiration_date
  recent_domain_flag       - 1 if registered within the last 90 days
  whois_private_flag       - 1 if registrant identity looks redacted/private
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from url_pipeline.features import normalize_url  # noqa: E402

WHOIS_DEFAULTS = {
    "whois_available": 0,
    "domain_age_days": 0,
    "registration_length_days": 0,
    "recent_domain_flag": 0,
    "whois_private_flag": 0,
}

PRIVACY_MARKERS = ["redacted", "privacy", "withheld", "protect", "whoisguard", "private"]
WHOISXML_ENDPOINT = "https://www.whoisxmlapi.com/whoisserver/WhoisService"


def _first_date(value):
    """python-whois sometimes returns a single datetime, sometimes a list of
    them (one per WHOIS server queried) -- normalize to the earliest one."""
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        dates = [v for v in value if isinstance(v, datetime)]
        return min(dates, key=_ensure_aware) if dates else None
    if isinstance(value, datetime):
        return value
    return None


def _ensure_aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _provider_date(records, field):
    for record in records:
        for key in (field + "Normalized", field):
            value = record.get(key)
            if isinstance(value, str):
                try:
                    return datetime.fromisoformat(value.strip().removesuffix(" UTC").replace("Z", "+00:00"))
                except ValueError:
                    continue
    return None


def _whoisxml_lookup(domain, api_key, timeout):
    try:
        with requests.post(
            WHOISXML_ENDPOINT,
            headers={"Authorization": f"Bearer {api_key}"},
            json={"domainName": domain, "outputFormat": "JSON", "ignoreRawTexts": 1},
            timeout=timeout,
            allow_redirects=False,
        ) as response:
            if response.status_code != 200:
                return None
            payload = response.json()
    except (requests.RequestException, ValueError):
        return None

    record = payload.get("WhoisRecord") if isinstance(payload, dict) else None
    if not isinstance(record, dict):
        return None
    registry = record.get("registryData")
    records = (record, registry) if isinstance(registry, dict) else (record,)
    creation = _provider_date(records, "createdDate")
    if creation is None:
        return None
    expiration = _provider_date(records, "expiresDate")
    registrar = next((entry["registrarName"] for entry in records
                      if isinstance(entry.get("registrarName"), str) and entry["registrarName"]), None)
    is_private = any(entry.get("privateWhoisProxy") or any(
        marker in str(entry.get("registrant", "")).lower() for marker in PRIVACY_MARKERS
    ) for entry in records)
    return creation, expiration, registrar, is_private


@lru_cache(maxsize=4096)
def _lookup_record(registered_domain: str, timeout: int, use_provider: bool) -> dict:
    if not registered_domain or "." not in registered_domain:
        return dict(WHOIS_DEFAULTS)

    api_key = os.getenv("WHOISXML_API_KEY", "").strip() if use_provider else ""
    registration = _whoisxml_lookup(registered_domain, api_key, timeout) if api_key else None
    if registration is None:
        try:
            import whois as whois_lib
            record = whois_lib.whois(registered_domain, timeout=timeout)
            creation = _first_date(getattr(record, "creation_date", None))
            expiration = _first_date(getattr(record, "expiration_date", None))
            registrar = getattr(record, "registrar", None)
            is_private = any(marker in str(dict(record)).lower() for marker in PRIVACY_MARKERS)
        except Exception:
            return dict(WHOIS_DEFAULTS)
        source = "WHOIS"
    else:
        creation, expiration, registrar, is_private = registration
        source = "WhoisXML API"

    if creation is None:
        return dict(WHOIS_DEFAULTS)
    creation = _ensure_aware(creation)
    expiration = _ensure_aware(expiration) if expiration else None
    age_days = max((datetime.now(timezone.utc) - creation).days, 0)
    return {
        "whois_available": 1,
        "domain_age_days": age_days,
        "registration_length_days": max((expiration - creation).days, 0) if expiration else 0,
        "recent_domain_flag": int(age_days < 90),
        "whois_private_flag": int(is_private),
        "registrar": registrar,
        "created_at": creation.date().isoformat(),
        "expires_at": expiration.date().isoformat() if expiration else None,
        "source": source,
    }


def get_whois_features(registered_domain: str, timeout: int = 4, *, use_provider: bool = False) -> dict:
    """Return the five WHOIS model features for a registered domain."""
    record = _lookup_record(registered_domain, timeout, use_provider)
    return {key: record[key] for key in WHOIS_DEFAULTS}


def _registered_domain(url):
    import tldextract

    ext = tldextract.extract(normalize_url(url))
    return f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else ""


def get_whois_features_for_url(url: str, timeout: int = 5, *, use_provider: bool = False) -> dict:
    return get_whois_features(_registered_domain(url), timeout, use_provider=use_provider)


def get_whois_details_for_url(url: str, timeout: int = 5) -> dict:
    """Return registration metadata and model features for an interactive lookup."""
    return _lookup_record(_registered_domain(url), timeout, True).copy()

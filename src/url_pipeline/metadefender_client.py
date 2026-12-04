"""Read URL reputation results from MetaDefender Cloud."""

from os import getenv
import re
from urllib.parse import quote

import requests

BASE_URL = "https://api.metadefender.com/v4"


def _headers() -> dict:
    key = getenv("METADEFENDER_API_KEY", "").strip()
    if not key:
        raise PermissionError
    return {"apikey": key, "Accept": "application/json"}


def _response_json(response, expected=(200,)) -> dict:
    response.raise_for_status()
    if response.status_code not in expected:
        raise ValueError("Unexpected MetaDefender response")
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("Unexpected MetaDefender payload")
    return payload


def lookup_url(url: str) -> dict:
    response = requests.get(
        BASE_URL + "/url/" + quote(url, safe=""),
        headers=_headers(),
        timeout=(4, 12),
        allow_redirects=False,
    )
    lookup = _response_json(response).get("lookup_results")
    detected = lookup.get("detected_by") if isinstance(lookup, dict) else None
    if type(detected) is not int or detected < 0 or not isinstance(lookup.get("sources"), list):
        raise ValueError("Unexpected reputation result")
    sources = [
        {"provider": provider.strip()[:100], "assessment": assessment.strip()[:100]}
        for row in lookup["sources"][:50] if isinstance(row, dict)
        if isinstance(provider := row.get("provider"), str) and provider.strip()
        if isinstance(assessment := row.get("assessment"), str) and assessment.strip()
    ]
    return {"detected_by": detected, "sources": sources}


def submit_file(file, filename: str) -> str:
    response = requests.post(
        BASE_URL + "/file", files={"file": (filename, file, "application/octet-stream")},
        headers=_headers(),
        timeout=(5, 40), allow_redirects=False,
    )
    data_id = _response_json(response, (200, 201, 202)).get("data_id")
    if not isinstance(data_id, str) or not re.fullmatch(r"[\w=-]{1,180}", data_id, re.ASCII):
        raise ValueError("Unexpected MetaDefender scan identifier")
    return data_id


def file_result(data_id: str) -> dict:
    response = requests.get(
        BASE_URL + "/file/" + quote(data_id, safe=""),
        headers=_headers(), timeout=(4, 12), allow_redirects=False,
    )
    payload = _response_json(response)
    process = payload.get("process_info") or {}
    scan = payload.get("scan_results") or {}
    progress = process.get("progress_percentage")
    if type(progress) is not int or not 0 <= progress <= 100:
        raise ValueError("Unexpected MetaDefender scan progress")
    if progress < 100:
        return {"status": "pending", "progress": progress}

    total, detected, code = (scan.get(key) for key in ("total_avs", "total_detected_avs", "scan_all_result_i"))
    counts_valid = type(total) is int and type(detected) is int and 0 <= detected <= total
    if not counts_valid or not total:
        return {"status": "no_result", "progress": 100}
    if code == 0 and detected == 0:
        verdict = "No threats detected"
    elif detected or code in {1, 2}:
        verdict = "Detections reported" if detected else "Suspicious result"
    else:
        return {"status": "no_result", "progress": 100}
    return {"status": "completed", "progress": 100, "verdict": verdict, "engines": total, "detections": detected}

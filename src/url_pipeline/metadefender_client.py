"""Read URL reputation and file scan results from MetaDefender Cloud."""

from os import getenv
import re
from urllib.parse import quote

import requests

BASE_URL = "https://api.metadefender.com/v4"
INCONCLUSIVE_REASONS = {
    3: "The file could not be scanned.",
    9: "The scan reached its archive depth limit.",
    10: "No scan results were available.",
    11: "The scan was stopped by the provider.",
    12: "The file is encrypted.",
    13: "The archive exceeded the scan size limit.",
    14: "The archive exceeded the scan file-count limit.",
    15: "The document is password protected.",
    16: "The archive scan timed out.",
    23: "The file type is unsupported.",
    253: "The provider's scan limit was reached.",
}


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
    return _file_scan_summary(_response_json(response))


def lookup_file_hash(sha256: str) -> dict | None:
    response = requests.get(
        BASE_URL + "/hash/" + quote(sha256, safe=""),
        headers=_headers(), timeout=(4, 12), allow_redirects=False,
    )
    if response.status_code == 404:
        return None
    payload = _response_json(response)
    file_info = payload.get("file_info") or {}
    if not isinstance(file_info, dict):
        raise ValueError("Unexpected MetaDefender file metadata")
    reported_hash = file_info.get("sha256")
    if reported_hash and (not isinstance(reported_hash, str) or reported_hash.lower() != sha256):
        raise ValueError("MetaDefender hash did not match the submitted file")
    summary = _file_scan_summary(payload, hash_lookup=True)
    return summary if summary["status"] == "completed" else None


def _file_scan_summary(payload: dict, *, hash_lookup: bool = False) -> dict:
    process = payload.get("process_info") or {}
    scan = payload.get("scan_results") or {}
    if not isinstance(process, dict) or not isinstance(scan, dict):
        raise ValueError("Unexpected MetaDefender file scan payload")
    progress = process.get("progress_percentage")
    if progress is None:
        progress = scan.get("progress_percentage", 100 if hash_lookup else None)
    if type(progress) is not int or not 0 <= progress <= 100:
        raise ValueError("Unexpected MetaDefender scan progress")

    total, detected, code = (scan.get(key) for key in ("total_avs", "total_detected_avs", "scan_all_result_i"))
    if progress < 100 or code in (254, 255):
        return {"status": "pending", "progress": min(progress, 99)}

    counts_valid = type(total) is int and type(detected) is int and 0 <= detected <= total
    if counts_valid and detected:
        verdict = "Detections reported"
    elif type(code) is int and code in (1, 2, 26, 27, 28, 38):
        verdict = {1: "Threat reported", 2: "Suspicious result", 26: "Suspicious result",
                   27: "Likely malicious", 28: "Malicious", 38: "Known threat"}.get(code)
    elif type(code) is int and code == 0 and counts_valid and total > 0:
        verdict = "No threats detected"
    else:
        reason = INCONCLUSIVE_REASONS.get(code) if type(code) is int else None
        return {"status": "no_result", "progress": 100,
                "reason": reason or "The provider returned no conclusive malware scan result."}
    summary = {"status": "completed", "progress": 100, "verdict": verdict}
    if counts_valid and total:
        summary.update(engines=total, detections=detected)
    if isinstance(scan.get("start_time"), str):
        summary["provider_scan_started_at"] = scan["start_time"][:60]
    return summary

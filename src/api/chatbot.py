"""Gemini REST client for the CyberXAI SOC Copilot."""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL = "gemini-3.5-flash"
DEFAULT_FALLBACK_MODEL = "gemini-3.1-flash-lite"
TRANSIENT_STATUSES = {500, 502, 503, 504}
logger = logging.getLogger(__name__)

SYSTEM_PREAMBLE = (
    "You are the CyberXAI Security Analyst Assistant powered by Google Gemini, "
    "embedded in an advanced Explainable AI (XAI) security dashboard for multi-class malicious URL "
    "and malware detection. You assist security operations center (SOC) analysts and researchers.\n\n"
    "Key capabilities:\n"
    "1. Explain real predictions from CyberXAI models (URLInfraGNN, HybridURLNet, classical Voting Ensemble, "
    "and CIC-MalMem-2022 malware classifiers) using quantitative SHAP and gradient attributions.\n"
    "2. If an active scan context is provided below, ground your response directly in its predicted class, "
    "confidence, feature values, and SHAP directions. Do not contradict the model's actual verdict.\n"
    "3. If no active scan context is provided, answer the user's cybersecurity, threat intelligence, "
    "machine learning, or SOC analysis query accurately, concisely, and authoritatively.\n"
    "4. Keep explanations clear, practical, and forensic (typically 2-5 concise sentences unless deeper analysis is requested)."
)


def _load_api_key() -> str | None:
    # Real env var first (how HF Spaces injects secrets at runtime -- no
    # .env file exists inside the container); falls back to .env locally.
    env_key = os.environ.get("GEMINI_API_KEY")
    if env_key:
        return env_key
    env_path = ROOT / ".env"
    if not env_path.exists():
        return None
    for line in env_path.read_text().splitlines():
        if line.startswith("GEMINI_API_KEY="):
            return line.split("=", 1)[1].strip()
    return None


def get_model_name() -> str:
    env_model = os.environ.get("GEMINI_MODEL")
    if env_model:
        return env_model
    env_path = ROOT / ".env"
    if env_path.exists():
        for line in env_path.read_text().splitlines():
            if line.startswith("GEMINI_MODEL="):
                return line.split("=", 1)[1].strip()
    return DEFAULT_MODEL


def _format_context(context: dict | None) -> str:
    if not context:
        return "No specific scan context provided for this prompt."
    lines = [
        f"Predicted class: {context.get('predicted_class') or context.get('classification') or 'Unknown'}",
        f"Confidence: {context.get('confidence')}",
    ]
    if context.get("url"):
        lines.append(f"URL scanned: {context['url']}")
    if context.get("probabilities"):
        lines.append(f"Class probabilities: {context['probabilities']}")
    top_features = context.get("top_features") or []
    if top_features:
        lines.append("Top SHAP-attributed features:")
        for f in top_features[:8]:
            lines.append(f"  - {f.get('feature')}: shap={f.get('shap_value')} "
                          f"(raw value={f.get('raw_value')}, pushes {f.get('direction')} the prediction)")
    return "\n".join(lines)


def ask_chatbot(
    message: str,
    context: dict | None,
    history: list[dict] | None = None,
    *,
    model_name: str | None = None,
) -> tuple[str, str]:
    """`history` is a list of {"role": "user"|"model", "text": str} from
    earlier turns in this chat session, so follow-up questions have
    continuity without the frontend needing its own session store."""
    api_key = _load_api_key()
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY not configured in .env")

    model_name = model_name or get_model_name()
    fallback = os.getenv("GEMINI_FALLBACK_MODEL", DEFAULT_FALLBACK_MODEL).strip()
    use_fallback = bool(fallback and fallback != model_name)

    contents = [
        {"role": "user", "parts": [{"text": SYSTEM_PREAMBLE + "\n\nActive Scan Context:\n" + _format_context(context)}]},
        {"role": "model", "parts": [{"text": "I will ground my responses in the available security telemetry."}]},
    ]
    for turn in (history or [])[-10:]:
        role = "model" if turn.get("role") in ("model", "assistant") else "user"
        turn_text = turn.get("text") or turn.get("content") or ""
        if turn_text:
            contents.append({"role": role, "parts": [{"text": turn_text}]})
    contents.append({"role": "user", "parts": [{"text": message}]})

    payload = json.dumps({"contents": contents}).encode()
    try:
        return _generate(model_name, api_key, payload, 10 if use_fallback else 25), model_name
    except urllib.error.HTTPError as error:
        if not use_fallback or error.code not in TRANSIENT_STATUSES:
            raise
        error.close()
    except urllib.error.URLError as error:
        if not use_fallback or not isinstance(error.reason, TimeoutError):
            raise
    except TimeoutError:
        if not use_fallback:
            raise
    logger.info("Gemini primary is temporarily unavailable. Trying the configured fallback.")
    return _generate(fallback, api_key, payload, 15), fallback


def _generate(model_name: str, api_key: str, payload: bytes, timeout: int) -> str:
    gemini_url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
    req = urllib.request.Request(
        gemini_url,
        data=payload,
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
    )
    with urllib.request.urlopen(req, timeout=timeout) as response:
        body = json.load(response)
    for candidate in body.get("candidates", []):
        parts = candidate.get("content", {}).get("parts", [])
        text = "".join(part.get("text", "") for part in parts if not part.get("thought")).strip()
        if text:
            return text
    raise RuntimeError("Gemini returned no response text")

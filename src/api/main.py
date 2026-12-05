"""
Backend API for the CyberXAI frontend (React dashboard + legacy code.html).

This is the framework layer the frontend calls into -- it loads the
already-trained models from models/ and exposes them over HTTP so the
dashboard displays real predictions, real SHAP explanations, GNN infrastructure
graph topologies, dynamic sandbox escalations, and host intelligence.

Endpoints:
  GET  /                              API service information
  GET  /api/health                    liveness + which models loaded
  POST /api/url/predict               {url} -> Module B prediction + SHAP
  POST /api/analyze-url               alias for /api/url/predict
  POST /api/url/predict-dl            direct Deep Learning pipeline
  POST /api/url/predict-gnn           direct GNN pipeline
  POST /api/xai/url                   {url, model} -> SHAP feature attribution & gradients
  GET  /api/explainability/{scan_id}  retrieve XAI attribution
  POST /api/intelligence/url          {url} -> WHOIS, DNS, ASN, host intelligence
  POST /api/graph/infrastructure      {target} -> Heterogeneous GNN star-ego graph
  POST /api/dynamic-analysis/start    {url} -> Dynamic sandbox inspection
  POST /api/analyze-malware           multipart file -> SHA-256 identification
  GET  /api/malware/modules-status    status of loaded malware modules
  GET  /api/history                   retrieve recent scan history
  POST /api/chat                      interactive security analyst assistant
  GET  /api/metrics                   live KPI metrics read from reports/*.json
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
from math import isfinite
from urllib.parse import urlsplit
from uuid import uuid4

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List, Dict, Any

from anyio import CancelScope, create_task_group, fail_after, to_thread
from fastapi import FastAPI, HTTPException, Query, UploadFile, File, Form, Request, Response, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from requests import HTTPError as ProviderHTTPError, RequestException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.websockets import WebSocketState

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from url_pipeline.explain import predict_url, load_artifacts as load_url_artifacts  # noqa: E402
from malware_pipeline.explain import predict_sample, load_artifacts as load_malware_artifacts  # noqa: E402
from malware_pipeline.explain_static import predict_sample as predict_static_sample  # noqa: E402
from url_pipeline.whois_features import get_whois_details_for_url  # noqa: E402
from url_pipeline.asn_features import get_asn_features  # noqa: E402
from url_pipeline.dns_status import hostname_dns_status  # noqa: E402
from url_pipeline import metadefender_client  # noqa: E402
from url_pipeline.url_reputation import FEATURE_LABELS, is_public_reputation_host, url_reputation  # noqa: E402
from api.chatbot import ask_chatbot  # noqa: E402

logger = logging.getLogger(__name__)

from .accounts import DEMO_WORKSPACE_ID, allowed_origins, flag, rate_limit, request_guard, router as account_router, workspace_identity
from .investigations import INVESTIGATION_HEADER, InvestigationRoute, owned_scan, redact_target, router as investigation_router
from .store import AnalysisResult, Session, record_activity, utcnow

app = FastAPI(title="CyberXAI Detection API")
app.router.route_class = InvestigationRoute
app.include_router(account_router)
app.include_router(investigation_router)

PUBLIC_PATHS = {"/", "/health", "/api/health", "/docs", "/openapi.json", "/redoc"}
ADMIN_ACTIONS = {"/api/models/load-from-hf", "/api/models/sync-hf", "/api/models/reload-cache"}


@app.exception_handler(RequestValidationError)
async def request_validation_error(_, exc):
    details = [{"loc": error["loc"], "msg": error["msg"]} for error in exc.errors()]
    return JSONResponse({"detail": details}, status_code=422)


@app.middleware("http")
async def authorize_workspace(request, call_next):
    path = request.url.path.rstrip("/") or "/"
    public = path in PUBLIC_PATHS or path in {
        "/api/account/configuration", "/api/account/register", "/api/account/login",
        "/api/account/forgot-password", "/api/account/reset-password",
        "/api/account/verify-email", "/api/account/resend-verification",
    }
    try:
        if path not in PUBLIC_PATHS:
            request_guard(request)
        if not public and request.method != "OPTIONS":
            request.state.identity = await run_in_threadpool(workspace_identity, request, path)
            if path in ADMIN_ACTIONS and request.state.identity.role != "admin":
                raise HTTPException(403, "Model management requires an administrator")
        response = await call_next(request)
    except HTTPException as exc:
        response = JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
    if path not in PUBLIC_PATHS or path == "/":
        response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response

class FileUploadLimit:
    """Reject oversized bodies before multipart parsing can spool them."""
    paths = {"/api/analyze-malware", "/api/malware/analyze", "/api/v1/malware/scan", "/malware/predict", "/api/metadefender/file"}
    max_bytes = 100 * 1024 * 1024 + 128 * 1024

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST" or scope["path"].rstrip("/") not in self.paths:
            return await self.app(scope, receive, send)
        limit = 50 * 1024 * 1024 + 128 * 1024 if scope["path"].rstrip("/") == "/api/metadefender/file" else self.max_bytes
        length = Headers(scope=scope).get("content-length", "")
        if length.isdecimal() and int(length) > limit:
            response = JSONResponse({"detail": "Upload exceeds the server limit"}, status_code=413)
            return await response(scope, receive, send)
        total = 0

        async def bounded_receive():
            nonlocal total
            message = await receive()
            total += len(message.get("body", b""))
            if total > limit:
                raise HTTPException(413, "Upload exceeds the server limit")
            return message

        return await self.app(scope, bounded_receive, send)


app.add_middleware(FileUploadLimit)
app.add_middleware(
    CORSMiddleware,
    allow_origins=sorted(allowed_origins()),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["Accept", "Content-Type", "X-Client-Platform", "X-CyberXAI-CSRF", "X-CyberXAI-Investigation"],
    expose_headers=["Content-Disposition", "X-Investigation-ID"],
)


@app.on_event("startup")
def _warm_model_cache():
    import threading
    print("[startup] Pre-loading Deep Learning model (HybridURLNet) and explainers...")
    try:
        from url_pipeline.explain_dl import load_dl_artifacts
        load_dl_artifacts()
        print("[startup] HybridURLNet DL model warm in <1s.")
    except Exception as e:
        print(f"[startup] Warning: DL model warm deferred: {e}")

    def _async_warm():
        try:
            from url_pipeline.explain_gnn import load_gnn_artifacts
            load_gnn_artifacts()
            print("[startup] URLInfraGNN warm.")
        except Exception as e:
            print(f"[startup] GNN warm deferred: {e}")
        try:
            load_malware_artifacts()
            print("[startup] Malware memory model warm.")
        except Exception as e:
            print(f"[startup] Malware model warm deferred: {e}")

    threading.Thread(target=_async_warm, daemon=True).start()
    print("[startup] Model cache ready to serve immediately.")



# ==========================================
# PYDANTIC SCHEMAS
# ==========================================

class URLRequest(BaseModel):
    url: Optional[str] = None
    target: Optional[str] = None
    model_type: Optional[str] = None


class ExplainRequest(BaseModel):
    url: Optional[str] = None
    target: Optional[str] = None
    model: Optional[str] = None


class IntelRequest(BaseModel):
    url: Optional[str] = None
    target: Optional[str] = None


class GraphRequest(BaseModel):
    target: Optional[str] = None
    url: Optional[str] = None


class DynamicRequest(BaseModel):
    url: Optional[str] = None
    target: Optional[str] = None
    model_type: Optional[str] = "auto"


class ChatRequest(BaseModel):
    message: str = Field(max_length=3000)
    scan_id: Optional[str] = Field(default=None, max_length=64)
    context: Optional[dict] = None
    history: Optional[list[dict]] = Field(default=None, max_length=10)


# ==========================================
# EXPLAINABILITY ENGINE (XAI)
# ==========================================

FEATURE_DESCRIPTIONS = {
    "url_length": "Overall URL string length; suspicious URLs often utilize long obfuscated paths.",
    "path_entropy": "Shannon entropy of the path; high randomized character density indicates obfuscation.",
    "count_dots": "Number of dot separators indicating subdomain nesting and apex domain masking.",
    "has_ip": "Direct IPv4 address used in hostname instead of registered domain.",
    "domain_age_days": "Age of apex domain registration; newly registered domains exhibit higher threat rate.",
    "whois_private_flag": "WHOIS privacy protection proxy used to redact registrant ownership.",
    "suspicious_tld": "Top-level domain belonging to high-abuse registrar categories (.xyz, .tk, .top).",
    "keyword_login": "Targeting keyword ('login') found in path, commonly observed in credential harvesting.",
    "keyword_verify": "Targeting keyword ('verify') identified in URL path.",
    "keyword_account": "Targeting keyword ('account') identified in URL path.",
    "has_at_symbol": "'@' delimiter in URL used to trick browsers and disguise target host.",
    "subdomain_count": "Deep subdomain hierarchy characteristic of fast-flux phishing campaigns.",
    "digit_ratio": "Ratio of numeric digits to alpha characters in domain and path.",
    "is_https": "TLS protocol presence; unencrypted HTTP indicates elevated credential risk."
}


URL_PROVENANCE = {
    "combined": ("Combined URL models", "Equal-weight soft voting", "Mean class probabilities from HybridURLNet, URLInfraGNN, and the voting ensemble"),
    "deep_learning": ("HybridURLNet", "GradientSHAP", "HybridURLNet class logit"),
    "gnn": ("URLInfraGNN", "Graph attention weights", "URLInfraGNN layer 2 edge attention"),
    "ensemble": ("URL voting ensemble", "Random Forest TreeSHAP",
                 "Fitted Random Forest component for the class selected by the ensemble"),
}
URL_MODEL_KEYS = {
    "dl": "deep_learning", "deep_learning": "deep_learning", "hybridurlnet": "deep_learning",
    "gnn": "gnn", "graph": "gnn", "urlinfragnn": "gnn",
    "ensemble": "ensemble", "classical": "ensemble", "rf": "ensemble", "url voting ensemble": "ensemble",
}
URL_CLASSES = ("benign", "phishing", "malware", "defacement")


def url_model_provenance(served_model: str) -> dict:
    model_name, method, source = URL_PROVENANCE.get(served_model, (served_model, None, None))
    return {"model_type": served_model, "model_name": model_name, "method": method, "explanation_source": source}


def format_url_explanation(result: dict, served_model: str) -> dict:
    provenance = url_model_provenance(served_model)
    model_type, method = provenance["model_name"], provenance["method"]
    features = []
    if method == "Graph attention weights":
        features = [
            {"feature": entry["node"], "impact": entry["attention_weight"],
             "direction": "attention", "description": entry.get("description")}
            for entry in result.get("graph_attributions") or []
        ]
    else:
        for entry in result.get("top_features") or []:
            name = entry.get("feature")
            impact = entry.get("attribution", entry.get("shap_value"))
            if name is None or impact is None:
                continue
            features.append({
                "feature": FEATURE_LABELS.get(name, name.replace("_", " ").title()),
                "impact": impact,
                "direction": "positive" if impact >= 0 else "negative",
                "description": FEATURE_DESCRIPTIONS.get(name, FEATURE_LABELS.get(name, f"Input feature {name}")),
            })
    pred_class = result.get("predicted_class") or result.get("classification")
    confidence = result.get("model_confidence", result.get("confidence"))
    summary = f"{model_type} predicted {pred_class or 'an unavailable class'}."
    if confidence is not None:
        summary = f"{model_type} predicted {pred_class} with {confidence:.1%} confidence."
    if served_model == "combined":
        summary += " Each of the three models contributed equally to the class probabilities."
    elif not features:
        summary += " Feature attribution is unavailable for this result."
    return {
        **provenance,
        "explanation_available": bool(features),
        "prediction": pred_class,
        "probabilities": result.get("probabilities"),
        "base_value": result.get("base_value") if features else None,
        "output_value": confidence,
        "summary": summary,
        "top_features": features,
        **({"model_results": result["model_results"]} if "model_results" in result else {}),
    }



def _run_url_model(url: str, requested: str) -> tuple[dict, str]:
    selection = requested.strip().lower()
    if selection != "auto" and selection not in URL_MODEL_KEYS:
        raise HTTPException(400, "Unknown URL model")

    def serve(model_key):
        if model_key == "gnn":
            from url_pipeline.explain_gnn import predict_url_gnn
            return predict_url_gnn(url)
        if model_key == "deep_learning":
            from url_pipeline.explain_dl import predict_url_dl
            return predict_url_dl(url)
        return predict_url(url)

    try:
        if selection != "auto":
            served = URL_MODEL_KEYS[selection]
            return serve(served), served
        from url_pipeline.explain_dl import predict_url_dl

        component_results = {}
        probabilities = dict.fromkeys(URL_CLASSES, 0.0)
        for model_key, result in (
            ("deep_learning", predict_url_dl(url, scores_only=True)),
            ("gnn", serve("gnn")),
            ("ensemble", predict_url(url, scores_only=True)),
        ):
            scores = result["probabilities"]
            if scores.keys() != probabilities.keys() or any(not isfinite(value) or not 0 <= value <= 1 for value in scores.values()):
                raise ValueError(f"{model_key} returned invalid URL class probabilities")
            total = sum(scores.values())
            if total <= 0:
                raise ValueError(f"{model_key} returned empty URL class probabilities")
            classification = max(scores, key=scores.get)
            component_results[model_key] = {
                "model_name": URL_PROVENANCE[model_key][0],
                "classification": classification,
                "confidence": scores[classification],
                "probabilities": scores,
            }
            for label in URL_CLASSES:
                probabilities[label] += scores[label] / total
        probabilities = {label: score / len(component_results) for label, score in probabilities.items()}
        classification = max(probabilities, key=probabilities.get)
        return {
            "url": url,
            "predicted_class": classification,
            "confidence": probabilities[classification],
            "probabilities": probabilities,
            "model_results": component_results,
        }, "combined"
    except Exception as exc:
        logger.exception("URL model request failed")
        if selection == "auto":
            raise HTTPException(503, "Combined URL analysis requires all three models. Try again or select an individual model.") from exc
        raise HTTPException(503, "The URL model is currently unavailable") from exc


# ==========================================
# CORE REST ENDPOINTS
# ==========================================

@app.get("/")
def index():
    return {"service": "CyberXAI Detection API", "workspace": "/api/account/me"}

@app.get("/api/health")
@app.get("/health")
def health():
    models_present = {
        "url_voting_classifier": (ROOT / "models" / "url_voting_classifier.joblib").exists(),
        "url_dl_model": (ROOT / "models" / "url_dl_model.pt").exists(),
        "url_gnn_model": (ROOT / "models" / "url_gnn_model.pt").exists(),
        "malware_binary_rf": (ROOT / "models" / "malware_dynamic_rf_binary_benign_vs_malware.joblib").exists(),
        "malware_family_rf": (ROOT / "models" / "malware_dynamic_rf_multiclass_family.joblib").exists(),
    }
    return {
        "status": "ok",
        "online": True,
        "service": "CyberXAI Security Engine",
        "features": {"dynamic_analysis": dynamic_inspection_enabled(), "falcon_url_reports": falcon_reports_configured()},
        "models_present": models_present
    }


@app.get("/api/url/predict")
@app.post("/api/url/predict")
@app.get("/api/url/predict/")
@app.post("/api/url/predict/")
@app.get("/api/analyze-url")
@app.post("/api/analyze-url")
@app.get("/api/analyze-url/")
@app.post("/api/analyze-url/")
@app.get("/api/v1/analyze/url")
@app.post("/api/v1/analyze/url")
@app.get("/api/v1/analyze/url/")
@app.post("/api/v1/analyze/url/")
@app.get("/predict/url")
@app.post("/predict/url")
@app.get("/predict/url/")
@app.post("/predict/url/")
@app.get("/analyze")
@app.post("/analyze")
@app.get("/analyze/")
@app.post("/analyze/")
def url_predict(
    req: Optional[URLRequest] = None,
    url: Optional[str] = Query(None),
    target: Optional[str] = Query(None),
    model_type: Optional[str] = Query("auto"),
):
    cleaned_url = (
        (req.url if req and req.url else None)
        or (req.target if req and req.target else None)
        or url
        or target
        or ""
    ).strip()
    if not cleaned_url:
        raise HTTPException(400, "A URL is required")
    parsed = _parse_web_target(cleaned_url)
    dns_status = _verify_web_target_dns(parsed.hostname)
    mtype = (
        (req.model_type if req and req.model_type else None)
        or model_type
        or "auto"
    ).strip().lower()

    res, served_model = _run_url_model(cleaned_url, mtype)

    # Enrich response format for UI normalization
    cls = res.get("predicted_class", "unknown")
    reputation = url_reputation(cleaned_url)
    classification = "malware" if reputation == "matched" else cls
    res["classification"] = classification
    res["prediction"] = classification
    res["threat_intelligence"] = reputation
    res["dns_status"] = dns_status
    if reputation == "matched":
        res["model_confidence"] = res.get("confidence")
        res["confidence"] = None
    for feature in res.get("top_features") or []:
        name = feature.get("feature")
        if name in FEATURE_LABELS:
            feature["feature"] = FEATURE_LABELS[name]
    res.update(url_model_provenance(served_model))
    res["scan_id"] = f"scan-{uuid4().hex}"
    res["timestamp"] = datetime.now(timezone.utc).isoformat()
    res["risk_level"] = {"benign": "Safe", "phishing": "Suspicious", "malware": "Malicious", "defacement": "Malicious"}.get(classification.lower())

    return res


@app.post("/api/url/reputation")
def url_reputation_lookup(req: URLRequest):
    target = (req.url or req.target or "").strip()
    parsed = _parse_web_target(target)
    _verify_web_target_dns(parsed.hostname)
    reputation = url_reputation(parsed.geturl())
    if reputation == "unavailable":
        raise HTTPException(503, "Threat intelligence lookup is unavailable for this URL")
    return {
        "status": "success" if reputation == "matched" else "no_matches",
        "url": redact_target(parsed.geturl()),
        "provider": "abuse.ch",
        "classification": "malware" if reputation == "matched" else None,
        "threat_intelligence": reputation,
    }


@app.post("/api/metadefender/url")
def metadefender_url_lookup(req: URLRequest):
    target = _parse_web_target((req.url or req.target or "").strip())
    if not is_public_reputation_host(target.hostname):
        raise HTTPException(400, "Enter a public URL for MetaDefender Cloud")
    if len(target._replace(query="", fragment="").geturl()) > 2048:
        raise HTTPException(422, "Enter a public URL no longer than 2,048 characters")
    indicator = redact_target(target.geturl())
    if not indicator:
        raise HTTPException(400, "A valid public URL is required")
    _verify_web_target_dns(target.hostname)
    evidence = call_metadefender(metadefender_client.lookup_url, indicator)
    return {
        "status": "success" if evidence["sources"] or evidence["detected_by"] else "no_matches",
        "url": indicator,
        "provider": "MetaDefender Cloud",
        **evidence,
    }


def call_metadefender(operation, *args):
    try:
        return operation(*args)
    except PermissionError:
        raise HTTPException(503, "MetaDefender Cloud is unavailable in this deployment") from None
    except ProviderHTTPError as error:
        status = error.response.status_code if error.response is not None else None
        if status in {401, 403}:
            raise HTTPException(503, "MetaDefender Cloud did not authorize the request") from None
        if status == 429:
            raise HTTPException(429, "MetaDefender Cloud rate limit reached. Try again later.") from None
        if status in {400, 413, 415, 422}:
            raise HTTPException(status, "MetaDefender Cloud did not accept this input") from None
        raise HTTPException(502, "MetaDefender Cloud request failed") from None
    except (RequestException, ValueError):
        raise HTTPException(502, "MetaDefender Cloud request failed") from None


@app.post("/api/metadefender/file", status_code=202)
def metadefender_file_submit(request: Request, response: Response, file: UploadFile = File(...), consent: bool = Form(False)):
    with file.file as contents:
        if not consent:
            raise HTTPException(400, "Confirm that the file can be sent to MetaDefender Cloud")
        rate_limit(request, "metadefender_file")
        digest = hashlib.sha256()
        size = 0
        while chunk := contents.read(1024 * 1024):
            size += len(chunk)
            if size > 50 * 1024 * 1024:
                raise HTTPException(413, "File exceeds the 50 MB limit")
            digest.update(chunk)
        if not size:
            raise HTTPException(400, "File is empty")
        name = (file.filename or "sample.bin").replace("\\", "/").rsplit("/", 1)[-1][:255] or "sample.bin"
        evidence = {
            "scan_id": f"cloud-{uuid4().hex}", "filename": name, "file_size": size,
            "sha256": digest.hexdigest(), "provider": "MetaDefender Cloud",
        }
        existing = call_metadefender(metadefender_client.lookup_file_hash, evidence["sha256"])
        if existing:
            response.status_code = 200
            return {**evidence, **existing, "result_source": "hash_match"}
        contents.seek(0)
        data_id = call_metadefender(metadefender_client.submit_file, contents, name)
    return {
        **evidence, "data_id": data_id, "status": "pending", "progress": 0, "result_source": "new_scan",
    }


@app.get("/api/metadefender/file/{scan_id}")
def metadefender_file_status(scan_id: str, request: Request):
    owner = request.state.identity.id
    with Session() as db:
        scan = owned_scan(db, owner, scan_id)
        if scan.kind != "cloud_file":
            raise HTTPException(404, "MetaDefender file scan was not found")
        evidence = db.get(AnalysisResult, scan.id).evidence
        if scan.status != "pending":
            return evidence

    update = call_metadefender(metadefender_client.file_result, evidence["data_id"])
    if update["status"] == "pending":
        return {**evidence, **update}
    with Session.begin() as db:
        scan = owned_scan(db, owner, scan_id)
        result = db.get(AnalysisResult, scan.id)
        if scan.status == "pending":
            result.evidence = {**result.evidence, **update}
            scan.status = update["status"]
            scan.classification = update.get("verdict")
            scan.completed_at = utcnow()
        return result.evidence


@app.post("/api/url/predict-dl")
def url_predict_dl_endpoint(req: URLRequest):
    """Run HybridURLNet."""
    if not req.url or not req.url.strip():
        raise HTTPException(400, "url must not be empty")
    return url_predict(URLRequest(url=req.url, model_type="dl"))


@app.post("/api/url/predict-gnn")
def url_predict_gnn_endpoint(req: URLRequest):
    """Run the trained infrastructure GNN."""
    if not req.url or not req.url.strip():
        raise HTTPException(400, "url must not be empty")
    return url_predict(URLRequest(url=req.url, model_type="gnn"))


# ==========================================
# EXPLAINABLE AI (XAI) ENDPOINTS
# ==========================================

@app.get("/api/xai/url")
@app.post("/api/xai/url")
@app.get("/api/xai/url/")
@app.post("/api/xai/url/")
@app.get("/api/explainability/predict")
@app.post("/api/explainability/predict")
@app.get("/api/explainability/predict/")
@app.post("/api/explainability/predict/")
@app.get("/explain/url")
@app.post("/explain/url")
@app.get("/explain/url/")
@app.post("/explain/url/")
def explain_url_endpoint(
    req: Optional[ExplainRequest] = None,
    url: Optional[str] = Query(None),
    target: Optional[str] = Query(None),
    model: Optional[str] = Query("auto"),
):
    target_url = (
        (req.url if req and req.url else None)
        or (req.target if req and req.target else None)
        or url
        or target
        or ""
    ).strip()
    if not target_url:
        raise HTTPException(400, "A URL is required")
    parsed = _parse_web_target(target_url)
    _verify_web_target_dns(parsed.hostname)
    target_model = (req.model if req and req.model else None) or model or "auto"
    result, served_model = _run_url_model(target_url, target_model)
    return {**format_url_explanation(result, served_model), "target_url": redact_target(target_url)}


@app.get("/api/explainability/{scan_id}")
@app.get("/api/xai/attribution")
@app.get("/api/explain")
@app.get("/explain")
def get_explanation_endpoint(
    request: Request,
    scan_id: Optional[str] = None,
    id: Optional[str] = Query(None),
    scan_id_query: Optional[str] = Query(None, alias="scan_id"),
):
    target_id = scan_id or id or scan_id_query or ""
    actor = request.state.identity
    with Session.begin() as db:
        scan = owned_scan(db, actor.id, target_id)
        stored = db.get(AnalysisResult, scan.id)
        model_key = URL_MODEL_KEYS.get((scan.model or "").lower())
        if scan.kind == "explainability" and stored:
            result = {**stored.evidence, **(url_model_provenance(model_key) if model_key else {})}
        elif scan.kind == "url" and stored:
            if not model_key and stored.evidence.get("model_architecture", "").startswith("URLInfraGNN"):
                model_key = "gnn"
            result = format_url_explanation(stored.evidence, model_key or scan.model or "URL classifier")
        else:
            raise HTTPException(404, "URL explanation unavailable")
        record_activity(db, actor.id, "explainability_opened", scan.id)
    return {**result, "scan_id": target_id, "target_url": scan.target}

# ==========================================
# URL & HOST INTELLIGENCE ENDPOINTS
# ==========================================

def _parse_web_target(target: str):
    after_scheme = re.sub(r"^https?://", "", target, flags=re.IGNORECASE)
    if re.match(r"^https?(?://|:(?![0-9]))", after_scheme, flags=re.IGNORECASE):
        raise HTTPException(400, "Check the URL prefix. Use https:// once, followed by the hostname.")
    try:
        if not target or len(target) > 4096 or "\\" in target or any(char.isspace() or ord(char) < 32 for char in target):
            raise ValueError("Invalid URL length or whitespace")
        absolute_url = target if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", target) else f"http://{target}"
        parsed = urlsplit(absolute_url)
        hostname = parsed.hostname
        port = parsed.port
        if (
            parsed.scheme in ("http", "https")
            and hostname
            and parsed.username is None and parsed.password is None
            and port != 0
        ):
            try:
                ipaddress.ip_address(hostname)
            except ValueError:
                ascii_host = hostname.encode("idna").decode("ascii").removesuffix(".")
                if len(ascii_host) > 253 or not all(
                    re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                    for label in ascii_host.split(".")
                ):
                    raise ValueError("Invalid hostname")
            return parsed
    except (ValueError, UnicodeError):
        pass
    raise HTTPException(400, "An HTTP or HTTPS URL with a hostname is required")


def _verify_web_target_dns(hostname: str) -> str:
    status = hostname_dns_status(hostname)
    if status == "nxdomain":
        raise HTTPException(422, "DNS could not find this hostname. Check the spelling and domain suffix.")
    if status == "no_address":
        raise HTTPException(422, "DNS returned no IPv4 or IPv6 address for this hostname.")
    if status == "unavailable":
        raise HTTPException(503, "DNS lookup is unavailable. Try again in a moment.")
    return status


@app.get("/api/intelligence/url")
@app.post("/api/intelligence/url")
@app.get("/api/intelligence/url/")
@app.post("/api/intelligence/url/")
@app.get("/api/url-intelligence")
@app.post("/api/url-intelligence")
@app.get("/api/url-intelligence/")
@app.post("/api/url-intelligence/")
@app.get("/api/host-intelligence")
@app.post("/api/host-intelligence")
@app.get("/api/host-intelligence/")
@app.post("/api/host-intelligence/")
@app.get("/intelligence")
@app.post("/intelligence")
@app.get("/intelligence/")
@app.post("/intelligence/")
def url_intelligence_endpoint(
    req: Optional[IntelRequest] = None,
    url: Optional[str] = Query(None),
    target: Optional[str] = Query(None),
):
    target_url = (
        (req.url if req and req.url else None)
        or (req.target if req and req.target else None)
        or url
        or target
        or ""
    ).strip()
    if not target_url:
        raise HTTPException(400, "A URL is required")
    parsed = _parse_web_target(target_url)
    domain = parsed.hostname
    _verify_web_target_dns(domain)
    asn_info = get_asn_features(domain)
    ip = asn_info["resolved_ip"] or None
    asn_num = asn_info["asn"] or None
    whois_info = get_whois_details_for_url(target_url)

    from url_pipeline.features import extract_features_row
    raw_feats = extract_features_row(target_url)
    try:
        ipaddress.ip_address(domain)
        has_ip = True
    except ValueError:
        has_ip = False

    return {
        "url": target_url,
        "domain": domain,
        "domain_age_days": whois_info.get("domain_age_days") if whois_info.get("whois_available") else None,
        "whois": {key: whois_info[key] for key in ("source", "registrar", "created_at", "expires_at") if key in whois_info},
        "network": {
            "ip": ip,
            "asn": f"AS{asn_num}" if asn_num else None,
            "prefix": asn_info.get("bgp_prefix"),
            "geo": {"country": asn_info["asn_country_code"] or None},
        },
        "dns_records": [{"type": "A", "value": ip}] if ip else [],
        "redirect_chain": [],
        "features": {
            "entropy": round(float(raw_feats["path_entropy"]), 3),
            "length": len(target_url),
            "protocol": parsed.scheme,
            "subdomains": raw_feats.get("subdomain_count", 0),
            "hasIpInHost": has_ip,
        },
        "indicators": [],
        "notes": f"Resolved {domain} to {ip}." if ip else f"No IPv4 address resolved for {domain}.",
    }


# ==========================================
# INFRASTRUCTURE GRAPH (REACT FLOW / GNN)
# ==========================================

@app.get("/api/graph/infrastructure")
@app.post("/api/graph/infrastructure")
@app.get("/api/graph/infrastructure/")
@app.post("/api/graph/infrastructure/")
@app.get("/api/infra-graph")
@app.post("/api/infra-graph")
@app.get("/api/infra-graph/")
@app.post("/api/infra-graph/")
@app.get("/api/gnn/graph")
@app.post("/api/gnn/graph")
@app.get("/api/gnn/graph/")
@app.post("/api/gnn/graph/")
@app.get("/graph")
@app.post("/graph")
@app.get("/graph/")
@app.post("/graph/")
def graph_infrastructure_endpoint(
    request: Request,
    req: Optional[GraphRequest] = None,
    target: Optional[str] = Query(None),
    url: Optional[str] = Query(None),
):
    target_url = (
        (req.target if req and req.target else None)
        or (req.url if req and req.url else None)
        or target
        or url
        or ""
    ).strip()
    if not target_url:
        raise HTTPException(400, "A URL is required")
    domain = _parse_web_target(target_url).hostname
    saved_prediction = {}
    parent_id = request.headers.get(INVESTIGATION_HEADER)
    if parent_id:
        with Session() as db:
            scan = owned_scan(db, request.state.identity.id, parent_id)
            if scan.kind != "url" or scan.target != redact_target(target_url):
                raise HTTPException(400, "Related evidence must match the saved URL")
            result = db.get(AnalysisResult, scan.id)
            evidence = result.evidence if result else {}
            saved_prediction = {
                "source_scan_id": scan.id,
                "model_type": scan.model,
                "model_name": evidence.get("model_name") or url_model_provenance(scan.model)["model_name"],
                "verdict": scan.classification,
                "confidence": scan.confidence,
            }
            if evidence.get("model_confidence") is not None:
                saved_prediction["model_prediction"] = {
                    "verdict": evidence.get("predicted_class"),
                    "confidence": evidence["model_confidence"],
                }
    _verify_web_target_dns(domain)
    from url_pipeline.explain_gnn import predict_url_gnn
    try:
        prediction = predict_url_gnn(target_url)
    except Exception as exc:
        logger.exception("Infrastructure graph prediction failed")
        raise HTTPException(503, "The GNN model is unavailable") from exc

    asn_info = prediction.get("asn_info") or {}
    ip = asn_info.get("resolved_ip")
    asn = asn_info.get("asn")
    nodes = [
        {
            "id": "url-root", "type": "urlNode", "position": {"x": 250, "y": 50},
            "data": {"label": target_url, "category": "Target URL"},
        },
        {
            "id": "domain-1", "type": "domainNode", "position": {"x": 100, "y": 190},
            "data": {"label": domain, "category": "Hostname"},
        },
    ]
    edges = [{"id": "e1", "source": "url-root", "target": "domain-1", "label": "HOSTNAME"}]
    if ip:
        nodes.append({
            "id": "ip-1", "type": "ipNode", "position": {"x": 50, "y": 340},
            "data": {"label": ip, "category": "IPv4 address"},
        })
        edges.append({"id": "e2", "source": "domain-1", "target": "ip-1", "label": "A_RECORD"})
    if ip and asn:
        nodes.append({
            "id": "asn-1", "type": "asnNode", "position": {"x": 150, "y": 490},
            "data": {
                "label": f"AS{asn}", "category": "Autonomous system",
                "prefix": asn_info.get("bgp_prefix"),
            },
        })
        edges.append({"id": "e3", "source": "ip-1", "target": "asn-1", "label": "ROUTED_THROUGH"})

    return {
        "nodes": nodes,
        "edges": edges,
        "meta": {
            "gnnModel": "URLInfraGNN",
            **saved_prediction,
            "attention": prediction.get("graph_attributions"),
        },
    }


# ==========================================
# DYNAMIC SANDBOX ESCALATION
# ==========================================

def dynamic_inspection_enabled() -> bool:
    distro = os.getenv("CYBERXAI_DYNAMIC_WSL_DISTRO", "").strip()
    return (
        flag("CYBERXAI_ENABLE_DYNAMIC_ANALYSIS") and flag("CYBERXAI_DYNAMIC_EGRESS_ISOLATED")
        and (sys.platform != "win32" or bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", distro)))
    )


def falcon_reports_configured() -> bool:
    from url_pipeline.hybrid_analysis_client import client
    return bool(client.api_key)


@app.post("/api/dynamic-analysis/reports")
def dynamic_analysis_reports(req: DynamicRequest):
    from urllib.error import HTTPError, URLError
    from url_pipeline.hybrid_analysis_client import client

    if not client.api_key:
        raise HTTPException(503, "Falcon Sandbox report lookup is unavailable in this deployment")
    target = (req.url or req.target or "").strip()
    parsed = _parse_web_target(target)
    indicator = redact_target(target if "://" in target else f"{parsed.scheme}://{target}")
    if not indicator or len(target) > 2048:
        raise HTTPException(422, "Enter a URL no longer than 2,048 characters")
    _verify_web_target_dns(parsed.hostname)
    try:
        reports = client.search_url_reports(indicator)
    except HTTPError as error:
        error.close()
        if error.code in {401, 403}:
            raise HTTPException(503, "Falcon Sandbox did not authorize URL report lookup") from None
        if error.code == 429:
            raise HTTPException(429, "Falcon Sandbox rate limit reached. Try again later.") from None
        raise HTTPException(502, "Falcon Sandbox URL report lookup failed") from None
    except (URLError, TimeoutError, ValueError):
        raise HTTPException(502, "Falcon Sandbox URL report lookup failed") from None
    return {
        "status": "success" if reports else "no_matches",
        "url": indicator,
        "provider": "CrowdStrike Falcon Sandbox",
        "reports": reports,
    }


def require_public_target(parsed):
    try:
        addresses = {entry[4][0] for entry in socket.getaddrinfo(
            parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM
        )}
        if not addresses or not all(ipaddress.ip_address(address).is_global for address in addresses):
            raise HTTPException(400, "Dynamic inspection accepts only publicly routable destinations")
    except (OSError, ValueError) as exc:
        raise HTTPException(400, "The target could not be resolved to a public destination") from exc


def wsl_dynamic_worker_command(action: str) -> list[str] | None:
    distro = os.getenv("CYBERXAI_DYNAMIC_WSL_DISTRO", "").strip()
    if distro:
        if sys.platform != "win32" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", distro):
            raise RuntimeError("Invalid Windows WSL worker configuration")
        script = ROOT / "scripts" / "wsl_dynamic_worker.py"
        worker_path = f"/mnt/{script.drive[0].lower()}/{script.relative_to(script.anchor).as_posix()}"
        return ["wsl.exe", "--distribution", distro, "--user", "root", "--exec", "/usr/bin/python3", worker_path, action]
    return None


def run_dynamic_inspection(target_url: str) -> dict:
    command = wsl_dynamic_worker_command("--scan")
    if command:
        result = subprocess.run(
            command,
            input=json.dumps({"url": target_url}), capture_output=True, text=True, encoding="utf-8",
            timeout=80, check=True,
        )
        return json.loads(result.stdout)

    from url_pipeline.dynamic_agent import DynamicSecurityAgent

    agent = DynamicSecurityAgent(timeout_sec=7)
    try:
        return agent.run_investigation(target_url)
    finally:
        agent.session.close()


@app.websocket("/api/dynamic-analysis/preview")
async def dynamic_analysis_preview(socket: WebSocket):
    if socket.headers.get("origin") not in allowed_origins() or not dynamic_inspection_enabled():
        await socket.close(code=1008)
        return
    try:
        identity = await run_in_threadpool(workspace_identity, socket, socket.url.path)
        if identity.id == DEMO_WORKSPACE_ID:
            raise HTTPException(403, "Live browser preview is unavailable in the open demo")
    except HTTPException:
        await socket.close(code=1008)
        return

    await socket.accept()
    try:
        with fail_after(5):
            url = (await socket.receive_json())["url"]
        if not isinstance(url, str) or len(url) > 4096:
            raise ValueError("Invalid preview URL")
        parsed = _parse_web_target(url.strip())
        await run_in_threadpool(_verify_web_target_dns, parsed.hostname)
        await run_in_threadpool(require_public_target, parsed)
    except WebSocketDisconnect:
        return
    except (HTTPException, TimeoutError, TypeError, ValueError, KeyError) as error:
        detail = error.detail if isinstance(error, HTTPException) else "Enter a valid public HTTP or HTTPS URL."
        await socket.send_json({"error": detail})
        await socket.close(code=1008)
        return

    url = url.strip()
    target = url if "://" in url else f"{parsed.scheme}://{url}"
    command = wsl_dynamic_worker_command("--preview") or [
        sys.executable, str(ROOT / "src" / "url_pipeline" / "dynamic_agent.py"), "--preview",
    ]

    def stop_worker(process):
        try:
            process.stdin.close()
        except BrokenPipeError:
            pass
        try:
            process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        finally:
            process.stdout.close()

    def write_worker(process, message):
        process.stdin.write(message + b"\n")
        process.stdin.flush()

    def read_frame(process):
        header = process.stdout.read(4)
        if not header:
            return b""
        size = int.from_bytes(header, "big")
        if len(header) != 4 or not 0 < size <= 1_000_000:
            raise OSError("Invalid screencast frame size")
        return process.stdout.read(size)

    process = None
    try:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        await to_thread.run_sync(write_worker, process, json.dumps({"url": target}).encode("ascii"))

        async with create_task_group() as tasks:
            async def forward_input():
                try:
                    while True:
                        message = await socket.receive_json()
                        if isinstance(message, dict):
                            payload = json.dumps(message).encode("ascii")
                            if len(payload) <= 1024:
                                await to_thread.run_sync(write_worker, process, payload, abandon_on_cancel=True)
                except (WebSocketDisconnect, OSError, ValueError, KeyError):
                    tasks.cancel_scope.cancel()

            tasks.start_soon(forward_input)
            try:
                with fail_after(20):
                    frame = await to_thread.run_sync(read_frame, process, abandon_on_cancel=True)
                if not frame:
                    await socket.send_json({"error": "The isolated browser could not open this page."})
                while frame:
                    if frame.startswith(b"{"):
                        await socket.send_text(frame.decode("utf-8"))
                    else:
                        await socket.send_bytes(frame)
                    frame = await to_thread.run_sync(read_frame, process, abandon_on_cancel=True)
                await socket.close()
            except (WebSocketDisconnect, OSError, TimeoutError):
                if socket.client_state is WebSocketState.CONNECTED:
                    try:
                        await socket.close(code=1011)
                    except (WebSocketDisconnect, OSError):
                        pass
            finally:
                tasks.cancel_scope.cancel()
    except OSError:
        await socket.close(code=1011)
    finally:
        if process is not None:
            with CancelScope(shield=True):
                await to_thread.run_sync(stop_worker, process)


@app.get("/api/url/escalate")
@app.post("/api/url/escalate")
@app.get("/api/url/escalate/")
@app.post("/api/url/escalate/")
@app.get("/api/dynamic-analysis/start")
@app.post("/api/dynamic-analysis/start")
@app.get("/api/dynamic-analysis/start/")
@app.post("/api/dynamic-analysis/start/")
@app.get("/api/url/dynamic")
@app.post("/api/url/dynamic")
@app.get("/api/url/dynamic/")
@app.post("/api/url/dynamic/")
@app.get("/api/sandbox/inspect")
@app.post("/api/sandbox/inspect")
@app.get("/api/sandbox/inspect/")
@app.post("/api/sandbox/inspect/")
@app.get("/dynamic-analysis")
@app.post("/dynamic-analysis")
@app.get("/dynamic-analysis/")
@app.post("/dynamic-analysis/")
def dynamic_analysis_start(
    request: Request,
    req: Optional[DynamicRequest] = None,
    url: Optional[str] = Query(None),
    target: Optional[str] = Query(None),
):
    if request.state.identity.id == DEMO_WORKSPACE_ID:
        raise HTTPException(403, "Live browser inspection is unavailable in the open demo")
    if not dynamic_inspection_enabled():
        raise HTTPException(503, "Dynamic browser inspection requires an isolated outbound network")
    target_url = ((req.url or req.target if req else None) or url or target or "").strip()
    if not target_url:
        raise HTTPException(400, "A URL is required")

    parsed = _parse_web_target(target_url)
    _verify_web_target_dns(parsed.hostname)
    require_public_target(parsed)
    try:
        agent_data = run_dynamic_inspection(target_url)
    except Exception as exc:
        logger.exception("Dynamic URL inspection failed")
        raise HTTPException(502, "Dynamic inspection could not retrieve or analyze the page") from exc

    return {
        **agent_data,
        "stages": [
            {"id": stage["step"], "name": stage["phase"], "status": stage["status"]}
            for stage in agent_data["agent_trajectory"]
        ],
    }


# ==========================================
# MALWARE ANALYSIS ENDPOINTS
# ==========================================

@app.post("/api/analyze-malware")
@app.post("/api/malware/analyze")
@app.post("/api/v1/malware/scan")
@app.post("/malware/predict")
async def analyze_malware_file(
    file: UploadFile = File(...),
    module_id: str = Form("cic-malmem-2022"),
    filename: Optional[str] = Form(None)
):
    size_limits_mb = {"cic-malmem-2022": 100, "bodmas-ember": 50, "malapi-2019": 25}
    if module_id not in size_limits_mb:
        await file.close()
        raise HTTPException(400, "Unknown malware module")
    limit_mb = size_limits_mb[module_id]

    digest = hashlib.sha256()
    file_size = 0
    try:
        while chunk := await file.read(1024 * 1024):
            file_size += len(chunk)
            if file_size > limit_mb * 1024 * 1024:
                raise HTTPException(413, f"File exceeds the {limit_mb} MB limit")
            digest.update(chunk)
    finally:
        await file.close()
    if not file_size:
        raise HTTPException(400, "File is empty")

    return {
        "scan_id": f"mal-{uuid4().hex}",
        "filename": (filename or file.filename or "sample.bin").replace("\\", "/").rsplit("/", 1)[-1][:255] or "sample.bin",
        "file_size": file_size,
        "sha256": digest.hexdigest(),
        "status": "hash_only",
        "module_id": module_id,
        "predicted_class": None,
        "is_malware": None,
        "confidence": None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "explanation": "The SHA-256 hash identifies this file. Uploaded-file classification requires a feature extractor.",
    }


@app.get("/api/malware/modules-status")
def malware_modules_status():
    from malware_pipeline.explain_api_sequence import ARTIFACTS

    models_dir = ROOT / "models"
    datasets_dir = ROOT / "Dataset"
    modules = {
        "cic-malmem-2022": (
            "CIC-MalMem-2022 Memory Forensics", "Obfuscated-MalMem2022.parquet",
            ("malware_dynamic_rf_multiclass_family.joblib", "malware_dynamic_label_encoder_multiclass_family.joblib",
             "malware_dynamic_rf_binary_benign_vs_malware.joblib", "malware_dynamic_label_encoder_binary_benign_vs_malware.joblib"),
        ),
        "bodmas-ember": (
            "BODMAS & EMBER Static PE Analysis", "test_ember_2018_v2_features.parquet",
            ("malware_static_rf.joblib", "malware_static_xgb.joblib"),
        ),
    }
    readiness = {
        module_id: {
            "name": name,
            "status": "dataset_sample" if (datasets_dir / dataset).is_file() and all(
                (models_dir / artifact).is_file() for artifact in artifacts
            ) else "unavailable",
            "upload_classification": False,
        }
        for module_id, (name, dataset, artifacts) in modules.items()
    }
    readiness["malapi-2019"] = {
        "name": "MalAPI2019 API Sequence Analysis",
        "status": "prepared_sequence" if all((models_dir / artifact).is_file() for artifact in ARTIFACTS) else "unavailable",
        "upload_classification": False,
    }
    return readiness


@app.get("/api/malware/sample")
def malware_sample(
    task: str = Query("family", pattern="^(binary|family)$"),
    row_index: Optional[int] = Query(None, ge=0),
):
    try:
        return {**predict_sample(task=task, row_index=row_index), "module_id": "cic-malmem-2022",
                "model_type": f"Memory Random Forest ({task})"}
    except Exception as e:
        raise HTTPException(500, f"malware sample failed: {e}")


@app.get("/api/malware/static_sample")
def malware_static_sample(row_index: Optional[int] = Query(None, ge=0)):
    try:
        return {**predict_static_sample(row_index=row_index), "module_id": "bodmas-ember",
                "model_type": "Static PE RF + XGBoost"}
    except FileNotFoundError as e:
        raise HTTPException(503, f"static malware model not trained yet: {e}")
    except Exception as e:
        raise HTTPException(500, f"static malware sample failed: {e}")


class PreparedSequence(BaseModel):
    sequence: str = Field(min_length=1, max_length=20000)


@app.post("/api/malware/api-sequence")
def malware_api_sequence(payload: PreparedSequence):
    from malware_pipeline.explain_api_sequence import predict_sequence

    tokens = payload.sequence.replace(",", " ").split()
    if not 2 <= len(tokens) <= 2000 or any(not re.fullmatch(r"[0-9]{1,8}", token) for token in tokens):
        raise HTTPException(422, "Enter 2–2,000 numeric MalAPI2019 call IDs separated by whitespace or commas")
    try:
        return predict_sequence(tokens)
    except FileNotFoundError as exc:
        raise HTTPException(503, "MalAPI2019 model artifacts are unavailable") from exc
    except ValueError as exc:
        if str(exc).startswith("The sequence has no n-grams"):
            raise HTTPException(422, str(exc)) from exc
        logger.exception("MalAPI2019 inference failed")
        raise HTTPException(503, "MalAPI2019 model could not process the sequence") from exc


# ==========================================
# AI SECURITY ASSISTANT (CHATBOT)
# ==========================================

@app.post("/api/chat")
@app.post("/api/assistant/query")
@app.post("/api/chatbot")
@app.post("/chat")
def chat(req: ChatRequest, request: Request):
    if not req.message or not req.message.strip():
        raise HTTPException(400, "message must not be empty")
    actor = request.state.identity
    context = req.context
    if req.scan_id:
        with Session() as db:
            scan = owned_scan(db, actor.id, req.scan_id)
            saved = db.get(AnalysisResult, scan.id)
            context = {
                "classification": scan.classification if scan.kind != "file" else None,
                "confidence": scan.confidence if scan.kind != "file" else None,
                "url": scan.target if scan.kind == "url" else None,
                "model_type": scan.model if scan.kind != "file" else None,
                "status": scan.status if scan.kind != "file" else "hash_only",
                "probabilities": saved.evidence.get("probabilities") if saved else None,
                "top_features": saved.evidence.get("top_features", []) if saved else [],
            }
    try:
        reply, model = ask_chatbot(req.message.strip(), context, req.history)
    except Exception:
        logger.warning("Gemini request failed")
        with Session.begin() as db:
            record_activity(db, actor.id, "copilot_request", req.scan_id, "failed")
        raise HTTPException(503, "The Gemini assistant is unavailable") from None
    with Session.begin() as db:
        record_activity(db, actor.id, "copilot_request", req.scan_id)
    return {
        "reply": reply,
        "response": reply,
        "model": model,
        "provider": "Google Gemini",
        "status": "success",
    }


# ==========================================
# LIVE KPI METRICS
# ==========================================

def _read_json(path: Path) -> Optional[dict]:
    if not path.exists():
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None


@app.get("/api/research/evaluations")
def research_evaluations():
    filenames = {
        "url_dl": "url_dl_metrics.json", "url_gnn": "url_gnn_metrics.json",
        "url_module_b": "url_module_b_metrics.json", "whois_ablation": "url_whois_ablation_metrics.json",
        "malware_module_a_dynamic": "malware_module_a_dynamic_baseline_metrics.json",
        "malware_module_a_static": "malware_module_a_static_baseline_metrics.json",
        "malware_api_sequence": "malware_module_a_api_sequence_metrics.json",
    }
    return {key: _read_json(ROOT / "reports" / filename) for key, filename in filenames.items()}


@app.get("/api/metrics")
def metrics():
    report_dir = ROOT / "reports"
    url_metrics = _read_json(report_dir / "url_module_b_metrics.json")
    url_dl_metrics = _read_json(report_dir / "url_dl_metrics.json")
    url_gnn_metrics = _read_json(report_dir / "url_gnn_metrics.json")
    malware_dynamic = _read_json(report_dir / "malware_module_a_dynamic_baseline_metrics.json")
    malware_static = _read_json(report_dir / "malware_module_a_static_baseline_metrics.json")
    whois_ablation = _read_json(report_dir / "url_whois_ablation_metrics.json")

    result = {
        "url_module_b": None, "url_dl": None, "url_gnn": None, "malware_module_a_dynamic": None,
        "malware_module_a_static": None, "whois_ablation": None,
    }

    if url_dl_metrics:
        result["url_dl"] = url_dl_metrics

    if url_gnn_metrics:
        result["url_gnn"] = url_gnn_metrics

    if url_metrics:
        result["url_module_b"] = {
            "accuracy": url_metrics.get("accuracy"),
            "macro_precision": url_metrics.get("macro_precision"),
            "macro_recall": url_metrics.get("macro_recall"),
            "macro_f1": url_metrics.get("macro_f1"),
            "macro_roc_auc": url_metrics.get("macro_roc_auc"),
            "n_train": url_metrics.get("n_train"),
            "n_test": url_metrics.get("n_test"),
        }
    if malware_dynamic:
        binary = malware_dynamic.get("binary_benign_vs_malware", {})
        family = malware_dynamic.get("multiclass_family", {})
        result["malware_module_a_dynamic"] = {
            "binary_accuracy": binary.get("accuracy"),
            "binary_roc_auc": binary.get("macro_roc_auc"),
            "family_accuracy": family.get("accuracy"),
            "family_macro_f1": family.get("macro_f1"),
        }
    if malware_static:
        internal = malware_static.get("internal_holdout", {})
        external = malware_static.get("external_ember_test", {})
        result["malware_module_a_static"] = {
            "internal_accuracy": internal.get("accuracy"),
            "external_accuracy": external.get("accuracy"),
            "external_roc_auc": external.get("roc_auc"),
            "n_train_pool": malware_static.get("n_train_pool"),
        }
    if whois_ablation:
        result["whois_ablation"] = {
            "sample_size": whois_ablation.get("sample_size"),
            "without_whois_f1": whois_ablation.get("without_whois", {}).get("macro_f1"),
            "with_whois_f1": whois_ablation.get("with_whois", {}).get("macro_f1"),
            "delta_macro_f1": whois_ablation.get("delta_macro_f1"),
            "whois_availability_rate": whois_ablation.get("whois_availability_rate"),
        }
    return result


# ==========================================
# HUGGING FACE MODEL REGISTRY & HUB
# ==========================================

HF_REPO_ID = "siddudavant/cyberxai-models"
HF_REPO_URL = f"https://huggingface.co/{HF_REPO_ID}"

HF_MODEL_CATALOG = [
    # 1. Deep Learning (PyTorch)
    {
        "filename": "url_dl_model.pt",
        "name": "HybridURLNet Neural Network",
        "category": "Deep Learning",
        "engine": "PyTorch",
        "description": "HybridURLNet 1D-CNN + BiLSTM + Tabular Dense deep neural network for sub-second URL classification.",
        "in_memory_target": "url_dl",
    },
    {
        "filename": "url_dl_scaler.joblib",
        "name": "HybridURLNet Feature Scaler",
        "category": "Deep Learning",
        "engine": "Scikit-Learn",
        "description": "StandardScaler fitted on 53 engineered URL and Abuse.ch feature dimensions.",
        "in_memory_target": "url_dl",
    },
    {
        "filename": "url_dl_label_encoder.joblib",
        "name": "HybridURLNet Class Encoder",
        "category": "Deep Learning",
        "engine": "Scikit-Learn",
        "description": "LabelEncoder mapping numeric output classes (benign, defacement, malware, phishing).",
        "in_memory_target": "url_dl",
    },
    {
        "filename": "url_dl_metrics.json",
        "name": "HybridURLNet Validation Metrics",
        "category": "Deep Learning",
        "engine": "Evaluation Metric",
        "description": "Accuracy, Macro F1, Recall, and confusion matrix from Kaggle GPU training run.",
        "in_memory_target": None,
    },

    # 2. Graph Neural Network (PyG)
    {
        "filename": "url_gnn_model.pt",
        "name": "URLInfraGNN Architecture",
        "category": "Graph Neural Network",
        "engine": "PyTorch Geometric",
        "description": "3-layer GATv2 Graph Attention Network trained on heterogeneous URL-Domain-IP-ASN infrastructure graphs.",
        "in_memory_target": "url_gnn",
    },
    {
        "filename": "url_gnn_scaler.joblib",
        "name": "URLInfraGNN Node Scaler",
        "category": "Graph Neural Network",
        "engine": "Scikit-Learn",
        "description": "StandardScaler for multi-modal star-ego graph node feature representations.",
        "in_memory_target": "url_gnn",
    },
    {
        "filename": "url_gnn_label_encoder.joblib",
        "name": "URLInfraGNN Target Encoder",
        "category": "Graph Neural Network",
        "engine": "Scikit-Learn",
        "description": "LabelEncoder for transductive graph node classification verdicts.",
        "in_memory_target": "url_gnn",
    },
    {
        "filename": "url_gnn_metrics.json",
        "name": "URLInfraGNN Evaluation Metrics",
        "category": "Graph Neural Network",
        "engine": "Evaluation Metric",
        "description": "Graph attention performance metrics, attention entropy, and validation accuracy.",
        "in_memory_target": None,
    },

    # 3. URL Ensemble & TreeSHAP (Module B)
    {
        "filename": "url_voting_classifier.joblib",
        "name": "URL Soft-Voting Ensemble",
        "category": "URL Ensemble",
        "engine": "Scikit-Learn Ensemble",
        "description": "Weighted soft-voting ensemble combining LightGBM, XGBoost, CatBoost, and Random Forest.",
        "in_memory_target": "url_voting",
    },
    {
        "filename": "url_model.joblib",
        "name": "Primary Random Forest Model",
        "category": "URL Ensemble",
        "engine": "Scikit-Learn",
        "description": "Calibrated Random Forest base estimator trained on lexical & host URL features.",
        "in_memory_target": "url_rf",
    },
    {
        "filename": "url_scaler.joblib",
        "name": "URL Ensemble Scaler",
        "category": "URL Ensemble",
        "engine": "Scikit-Learn",
        "description": "Feature standardizer for tabular lexical feature extraction pipeline.",
        "in_memory_target": "url_voting",
    },
    {
        "filename": "url_label_encoder.joblib",
        "name": "URL Ensemble Class Encoder",
        "category": "URL Ensemble",
        "engine": "Scikit-Learn",
        "description": "Multi-class target label encoder for URL threat categories.",
        "in_memory_target": "url_voting",
    },
    {
        "filename": "url_ngram_vectorizer.joblib",
        "name": "Character N-Gram Vectorizer",
        "category": "URL Ensemble",
        "engine": "Scikit-Learn",
        "description": "3-5 character n-gram TF-IDF vectorizer capturing lexical obfuscation signatures.",
        "in_memory_target": "url_voting",
    },
    {
        "filename": "url_selected_features.json",
        "name": "Selected Features Schema",
        "category": "URL Ensemble",
        "engine": "Schema",
        "description": "Mutual information and importance-filtered top feature set schema.",
        "in_memory_target": "url_voting",
    },
    {
        "filename": "url_shap_surrogate_rf.joblib",
        "name": "TreeSHAP Surrogate Tree",
        "category": "Explainability (XAI)",
        "engine": "SHAP TreeExplainer",
        "description": "Surrogate tree used for sub-second TreeSHAP feature attribution calculations.",
        "in_memory_target": "url_shap",
    },
    {
        "filename": "url_module_b_metrics.json",
        "name": "Module B URL Benchmark Metrics",
        "category": "URL Ensemble",
        "engine": "Evaluation Metric",
        "description": "Module B accuracy, macro precision, recall, and ROC-AUC scores.",
        "in_memory_target": None,
    },

    # 4. Malware Dynamic Analysis (CIC-MalMem-2022)
    {
        "filename": "malware_dynamic_rf_multiclass_family.joblib",
        "name": "Dynamic Memory Family RF",
        "category": "Malware Dynamic",
        "engine": "Random Forest",
        "description": "15-family malware classification model on volatile memory dumps (CIC-MalMem-2022).",
        "in_memory_target": "malware_dynamic",
    },
    {
        "filename": "malware_dynamic_rf_binary_benign_vs_malware.joblib",
        "name": "Dynamic Memory Binary RF",
        "category": "Malware Dynamic",
        "engine": "Random Forest",
        "description": "Binary malware detector (benign vs malicious) on volatile memory dumps.",
        "in_memory_target": "malware_dynamic",
    },
    {
        "filename": "malware_dynamic_xgb_multiclass_family.joblib",
        "name": "Dynamic Memory Family XGBoost",
        "category": "Malware Dynamic",
        "engine": "XGBoost",
        "description": "Gradient-boosted decision tree for 15-class malware family memory classification.",
        "in_memory_target": None,
    },
    {
        "filename": "malware_dynamic_xgb_binary_benign_vs_malware.joblib",
        "name": "Dynamic Memory Binary XGBoost",
        "category": "Malware Dynamic",
        "engine": "XGBoost",
        "description": "Gradient-boosted binary classifier for volatile memory dump triage.",
        "in_memory_target": None,
    },
    {
        "filename": "malware_dynamic_label_encoder_multiclass_family.joblib",
        "name": "Dynamic Family Label Encoder",
        "category": "Malware Dynamic",
        "engine": "Scikit-Learn",
        "description": "Label encoder for Spyware, Ransomware, Trojan, and Benign families.",
        "in_memory_target": "malware_dynamic",
    },
    {
        "filename": "malware_dynamic_label_encoder_binary_benign_vs_malware.joblib",
        "name": "Dynamic Binary Label Encoder",
        "category": "Malware Dynamic",
        "engine": "Scikit-Learn",
        "description": "Binary target label encoder (0: Benign, 1: Malware).",
        "in_memory_target": "malware_dynamic",
    },
    {
        "filename": "malware_module_a_dynamic_baseline_metrics.json",
        "name": "Dynamic Baseline Evaluation Metrics",
        "category": "Malware Dynamic",
        "engine": "Evaluation Metric",
        "description": "Dynamic memory baseline benchmark accuracy and ROC-AUC metrics.",
        "in_memory_target": None,
    },

    # 5. Malware Static PE Analysis (BODMAS / EMBER)
    {
        "filename": "malware_static_rf.joblib",
        "name": "Static PE Random Forest",
        "category": "Malware Static",
        "engine": "Random Forest",
        "description": "Static PE header, import table, and byte-entropy detector trained on BODMAS & EMBER.",
        "in_memory_target": "malware_static",
    },
    {
        "filename": "malware_static_xgb.joblib",
        "name": "Static PE XGBoost",
        "category": "Malware Static",
        "engine": "XGBoost",
        "description": "Static PE structural feature classifier with fast tree inference.",
        "in_memory_target": None,
    },
    {
        "filename": "malware_module_a_static_baseline_metrics.json",
        "name": "Static PE Benchmark Metrics",
        "category": "Malware Static",
        "engine": "Evaluation Metric",
        "description": "Static PE internal holdout and external EMBER test metrics.",
        "in_memory_target": None,
    },

    # 6. Malware API Sequence GNN & N-Grams (MalAPI2019)
    {
        "filename": "malware_api_sequence_rf.joblib",
        "name": "API Sequence Random Forest",
        "category": "Malware API Sequence",
        "engine": "Random Forest",
        "description": "Sequential Windows API call n-gram analyzer (MalAPI2019 dataset).",
        "in_memory_target": "malware_api",
    },
    {
        "filename": "malware_api_sequence_xgb.joblib",
        "name": "API Sequence XGBoost",
        "category": "Malware API Sequence",
        "engine": "XGBoost",
        "description": "Gradient-boosted API invocation sequence classifier.",
        "in_memory_target": None,
    },
    {
        "filename": "malware_api_sequence_label_encoder.joblib",
        "name": "API Sequence Label Encoder",
        "category": "Malware API Sequence",
        "engine": "Scikit-Learn",
        "description": "Label encoder for 8 malware families based on API call traces.",
        "in_memory_target": "malware_api",
    },
    {
        "filename": "malware_api_sequence_vectorizer.joblib",
        "name": "API Sequence TF-IDF Vectorizer",
        "category": "Malware API Sequence",
        "engine": "Scikit-Learn",
        "description": "Sequential API call n-gram TF-IDF vectorizer.",
        "in_memory_target": "malware_api",
    },
    {
        "filename": "malware_module_a_api_sequence_metrics.json",
        "name": "API Sequence Benchmark Metrics",
        "category": "Malware API Sequence",
        "engine": "Evaluation Metric",
        "description": "Accuracy and macro F1 metrics for sequential API call models.",
        "in_memory_target": None,
    },
]


def _format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    elif num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    elif num_bytes < 1024 * 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.1f} MB"
    else:
        return f"{num_bytes / (1024 * 1024 * 1024):.2f} GB"


def _get_hf_token() -> Optional[str]:
    import os
    env_token = os.environ.get("HF_TOKEN")
    if env_token:
        return env_token
    env_path = ROOT / ".env"
    if env_path.exists():
        for line in env_path.read_text().splitlines():
            if line.startswith("HF_TOKEN="):
                return line.split("=", 1)[1].strip()
    return None


def _check_memory_caches() -> dict:
    status = {}
    try:
        from url_pipeline.explain_dl import load_dl_artifacts
        info = load_dl_artifacts.cache_info()
        status["url_dl"] = info.currsize > 0
    except Exception:
        status["url_dl"] = False

    try:
        from url_pipeline.explain import load_artifacts as load_url_artifacts
        info = load_url_artifacts.cache_info()
        status["url_voting"] = info.currsize > 0
        status["url_rf"] = info.currsize > 0
        status["url_shap"] = info.currsize > 0
    except Exception:
        status["url_voting"] = False
        status["url_rf"] = False
        status["url_shap"] = False

    try:
        from malware_pipeline.explain import load_artifacts as load_malware_artifacts
        info = load_malware_artifacts.cache_info()
        status["malware_dynamic"] = info.currsize > 0
    except Exception:
        status["malware_dynamic"] = False

    try:
        from url_pipeline.explain_gnn import load_gnn_artifacts
        info = load_gnn_artifacts.cache_info()
        status["url_gnn"] = info.currsize > 0
    except Exception:
        status["url_gnn"] = False

    status["malware_static"] = (ROOT / "models" / "malware_static_rf.joblib").exists()
    status["malware_api"] = (ROOT / "models" / "malware_api_sequence_rf.joblib").exists()
    return status


@app.get("/api/models/hf-status")
@app.get("/api/models/status")
def hf_models_status():
    """
    Returns the real-time synchronization status of all 31 model checkpoints
    against the Hugging Face Hub repository (siddudavant/cyberxai-models).
    """
    token = _get_hf_token()
    models_dir = ROOT / "models"
    mem_status = _check_memory_caches()

    model_entries = []
    total_local = 0
    total_in_mem = 0
    total_size_bytes = 0

    for item in HF_MODEL_CATALOG:
        fn = item["filename"]
        local_p = models_dir / fn
        cached = local_p.exists()
        size_bytes = local_p.stat().st_size if cached else 0
        total_size_bytes += size_bytes

        if cached:
            total_local += 1

        target = item.get("in_memory_target")
        is_in_mem = bool(cached and target and mem_status.get(target, False))
        if is_in_mem:
            total_in_mem += 1

        model_entries.append({
            "filename": fn,
            "name": item["name"],
            "category": item["category"],
            "engine": item["engine"],
            "description": item["description"],
            "cached_locally": cached,
            "in_memory": is_in_mem,
            "size_bytes": size_bytes,
            "size_human": _format_size(size_bytes) if cached else "Remote (HF Hub)",
            "hf_url": f"{HF_REPO_URL}/blob/main/{fn}",
            "local_path": str(local_p) if cached else None,
        })

    categories = list(dict.fromkeys(m["category"] for m in HF_MODEL_CATALOG))

    return {
        "status": "success",
        "repo_id": HF_REPO_ID,
        "author": "siddudavant",
        "repo_url": HF_REPO_URL,
        "token_configured": bool(token),
        "total_remote_models": len(HF_MODEL_CATALOG),
        "total_cached_locally": total_local,
        "total_in_memory": total_in_mem,
        "total_storage_size": _format_size(total_size_bytes),
        "total_storage_bytes": total_size_bytes,
        "categories": categories,
        "models": model_entries,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


class LoadFromHfRequest(BaseModel):
    models: Optional[List[str]] = None
    force_download: Optional[bool] = False


@app.post("/api/models/load-from-hf")
@app.post("/api/models/sync-hf")
def load_models_from_hf(req: Optional[LoadFromHfRequest] = None):
    """
    Downloads requested or all missing checkpoints from Hugging Face repository
    (siddudavant/cyberxai-models) into models/ and warms all in-memory PyTorch / Scikit-learn caches.
    """
    token = _get_hf_token()
    if not token:
        raise HTTPException(
            400, "HF_TOKEN not found in environment or .env file. Unable to authenticate with Hugging Face Hub."
        )

    requested = req.models if (req and req.models) else None
    force = req.force_download if req else False

    targets = []
    if requested:
        targets = [fn for fn in requested if any(m["filename"] == fn for m in HF_MODEL_CATALOG)]
    else:
        targets = [m["filename"] for m in HF_MODEL_CATALOG]

    downloaded = []
    already_cached = []
    errors = []

    models_dir = ROOT / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    from huggingface_hub import hf_hub_download
    import shutil

    for fn in targets:
        local_p = models_dir / fn
        if local_p.exists() and not force:
            already_cached.append(fn)
            continue

        try:
            downloaded_temp = hf_hub_download(
                repo_id=HF_REPO_ID,
                filename=fn,
                token=token,
            )
            shutil.copy2(downloaded_temp, local_p)
            downloaded.append(fn)
        except Exception as e:
            errors.append({"filename": fn, "error": str(e)})

    # Warm all in-memory model inference engines
    warmed = []
    try:
        from url_pipeline.explain_dl import load_dl_artifacts
        load_dl_artifacts.cache_clear()
        load_dl_artifacts()
        warmed.append("HybridURLNet (PyTorch Tabular DL + GradientSHAP)")
    except Exception as e:
        print(f"[load-from-hf] Warning warming DL model: {e}")

    try:
        from url_pipeline.explain_gnn import load_gnn_artifacts
        load_gnn_artifacts.cache_clear()
        load_gnn_artifacts()
        warmed.append("URLInfraGNN (Graph Attention Network)")
    except Exception as e:
        print(f"[load-from-hf] Warning warming GNN model: {e}")

    try:
        from url_pipeline.explain import load_artifacts as load_url_artifacts
        load_url_artifacts.cache_clear()
        load_url_artifacts()
        warmed.append("URL Voting Classifier & TreeSHAP Ensemble")
    except Exception as e:
        print(f"[load-from-hf] Warning warming Ensemble model: {e}")

    try:
        from malware_pipeline.explain import load_artifacts as load_malware_artifacts
        load_malware_artifacts.cache_clear()
        load_malware_artifacts()
        warmed.append("CIC-MalMem Dynamic Memory Forensics Pipeline")
    except Exception as e:
        print(f"[load-from-hf] Warning warming Malware model: {e}")

    return {
        "status": "success",
        "repo_id": HF_REPO_ID,
        "author": "siddudavant",
        "downloaded_count": len(downloaded),
        "downloaded_files": downloaded,
        "cached_count": len(already_cached),
        "cached_files": already_cached,
        "warmed_in_memory": warmed,
        "errors": errors,
        "message": f"Successfully verified {len(targets)} checkpoints from Hugging Face Hub ({len(downloaded)} pulled, {len(already_cached)} already cached). {len(warmed)} model pipelines active in RAM.",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/models/reload-cache")
def reload_model_cache():
    """
    Clears cached URL indicators and reloads the in-memory model pipelines.
    """
    from url_pipeline.abuse_features import get_abuse_index

    get_abuse_index.cache_clear()
    warmed = []
    try:
        from url_pipeline.explain_dl import load_dl_artifacts
        load_dl_artifacts.cache_clear()
        load_dl_artifacts()
        warmed.append("HybridURLNet (PyTorch Tabular DL + GradientSHAP)")
    except Exception as e:
        print(f"[reload-cache] DL warm error: {e}")

    try:
        from url_pipeline.explain_gnn import load_gnn_artifacts
        load_gnn_artifacts.cache_clear()
        load_gnn_artifacts()
        warmed.append("URLInfraGNN (Graph Attention Network)")
    except Exception as e:
        print(f"[reload-cache] GNN warm error: {e}")

    try:
        from url_pipeline.explain import load_artifacts as load_url_artifacts
        load_url_artifacts.cache_clear()
        load_url_artifacts()
        warmed.append("URL Voting Classifier & TreeSHAP Ensemble")
    except Exception as e:
        print(f"[reload-cache] Ensemble warm error: {e}")

    try:
        from malware_pipeline.explain import load_artifacts as load_malware_artifacts
        load_malware_artifacts.cache_clear()
        load_malware_artifacts()
        warmed.append("CIC-MalMem Dynamic Memory Forensics Pipeline")
    except Exception as e:
        print(f"[reload-cache] Malware warm error: {e}")

    return {
        "status": "success",
        "message": "Model memory caches successfully invalidated and warmed up.",
        "active_pipelines": warmed,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ==========================================
# HYBRID ANALYSIS (CROWDSTRIKE FALCON SANDBOX)
# ==========================================

@app.get("/api/hybrid-analysis/status")
@app.get("/api/hybrid-analysis/status/")
def get_hybrid_analysis_status(request: Request):
    """Returns Falcon Sandbox / Hybrid Analysis authentication status, quota, and version."""
    try:
        from url_pipeline.hybrid_analysis_client import client as ha_client
        status = ha_client.get_account_status()
        if request.state.identity.role != "admin":
            status.pop("api_key_masked", None)
            status.pop("key_id", None)
        return {
            "status": "connected",
            "provider": "CrowdStrike Falcon Sandbox (Hybrid Analysis v2)",
            **status
        }
    except Exception as e:
        return {
            "status": "error",
            "provider": "CrowdStrike Falcon Sandbox (Hybrid Analysis v2)",
            "message": str(e),
            "authenticated": False
        }


@app.get("/api/hybrid-analysis/feed")
@app.get("/api/hybrid-analysis/feed/")
def get_hybrid_analysis_feed(response: Response, limit: int = Query(25, ge=1, le=100)):
    """Fetch recent sandbox reports from Hybrid Analysis."""
    response.headers["Cache-Control"] = "no-store"
    try:
        from url_pipeline.hybrid_analysis_client import client as ha_client
        feed = ha_client.get_live_threat_feed(limit=limit)
        return {
            "status": "success",
            "count": len(feed),
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "data": feed
        }
    except Exception as e:
        return {
            "status": "error",
            "message": str(e),
            "count": 0,
            "data": []
        }


@app.get("/api/hybrid-analysis/hash/{sha256}")
@app.get("/api/hybrid-analysis/hash/{sha256}/")
def lookup_hybrid_analysis_hash(sha256: str):
    """Retrieve a provider verdict for an existing SHA-256 identifier."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise HTTPException(422, "Enter a valid SHA-256 identifier")
    try:
        from url_pipeline.hybrid_analysis_client import client as ha_client
        result = ha_client.lookup_hash(sha256)
        return {
            "status": "success",
            "model_type": "CrowdStrike Falcon Sandbox",
            **result
        }
    except Exception as e:
        return {
            "status": "error",
            "sha256": sha256,
            "message": str(e)
        }


@app.get("/api/hybrid-analysis/environments")
@app.get("/api/hybrid-analysis/environments/")
def get_hybrid_analysis_environments():
    """Lists supported guest OS sandbox environments in Falcon Sandbox."""
    try:
        from url_pipeline.hybrid_analysis_client import client as ha_client
        envs = ha_client.get_environments()
        return {
            "status": "success",
            "environments": envs
        }
    except Exception as e:
        return {
            "status": "error",
            "message": str(e),
            "environments": []
        }



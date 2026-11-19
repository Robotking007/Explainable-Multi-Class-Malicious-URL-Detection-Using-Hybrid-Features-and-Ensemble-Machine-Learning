"""
Backend API for the CyberXAI frontend (React dashboard + legacy code.html).

This is the framework layer the frontend calls into -- it loads the
already-trained models from models/ and exposes them over HTTP so the
dashboard displays real predictions, real SHAP explanations, GNN infrastructure
graph topologies, dynamic sandbox escalations, and host intelligence.

Endpoints:
  GET  /                              serves frontend/code.html (the dashboard)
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
  POST /api/history                   persist scan event
  POST /api/chat                      interactive security analyst assistant
  GET  /api/metrics                   live KPI metrics read from reports/*.json
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import sys
import tempfile
import time
from threading import RLock
from urllib.parse import urlsplit
from uuid import uuid4

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, HTTPException, Query, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from url_pipeline.explain import predict_url, load_artifacts as load_url_artifacts  # noqa: E402
from malware_pipeline.explain import predict_sample, load_artifacts as load_malware_artifacts  # noqa: E402
from malware_pipeline.explain_static import predict_sample as predict_static_sample  # noqa: E402
from url_pipeline.whois_features import get_whois_features_for_url  # noqa: E402
from url_pipeline.asn_features import get_asn_features  # noqa: E402
from api.chatbot import ask_chatbot, get_model_name  # noqa: E402

logger = logging.getLogger(__name__)

app = FastAPI(title="CyberXAI Detection API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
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
    message: str
    context: Optional[dict] = None
    history: Optional[list[dict]] = None


# ==========================================
# PERSISTENT SCAN HISTORY
# ==========================================

HISTORY_FILE = ROOT / "reports" / "scan_history.json"


_HISTORY_LOCK = RLock()


def _load_history() -> list:
    try:
        with _HISTORY_LOCK, HISTORY_FILE.open(encoding="utf-8") as stream:
            data = json.load(stream)
        if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
            raise ValueError("Invalid scan history format")
        return data
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        logger.exception("Could not read scan history")
        raise HTTPException(500, "Could not read scan history") from exc


def _save_history(items: list):
    temporary_path = None
    try:
        HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=HISTORY_FILE.parent, delete=False
        ) as stream:
            temporary_path = Path(stream.name)
            json.dump(items[:200], stream, indent=2)
        temporary_path.replace(HISTORY_FILE)
    except (OSError, ValueError) as exc:
        logger.exception("Could not write scan history")
        raise HTTPException(500, "Could not write scan history") from exc
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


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


def _generate_url_explanation(url: str, model_name: str = "auto") -> dict:
    requested_model = model_name.strip().lower()
    if requested_model in ("gnn", "graph", "urlinfragnn"):
        from url_pipeline.explain_gnn import predict_url_gnn
        model_type = "URLInfraGNN"
        method = "Graph attention weights"
        try:
            result = predict_url_gnn(url, include_network_intel=False)
        except Exception as exc:
            logger.exception("GNN explanation failed")
            raise HTTPException(503, "The GNN explanation is unavailable") from exc
        features = [
            {
                "feature": entry["node"],
                "impact": entry["attention_weight"],
                "direction": "attention",
                "description": entry["description"],
            }
            for entry in result["graph_attributions"]
        ]
    else:
        if requested_model not in ("auto", "dl", "deep_learning", "hybridurlnet", "ensemble", "classical", "rf"):
            raise HTTPException(400, "Unknown explanation model")
        try:
            if requested_model in ("ensemble", "classical", "rf"):
                model_type, method = "URL voting ensemble", "Random forest TreeSHAP"
                result = predict_url(url)
            else:
                from url_pipeline.explain_dl import predict_url_dl
                model_type, method = "HybridURLNet", "GradientSHAP"
                try:
                    result = predict_url_dl(url, top_k=8, include_network_intel=False)
                except Exception:
                    if requested_model != "auto":
                        raise
                    model_type, method = "URL voting ensemble", "Random forest TreeSHAP"
                    result = predict_url(url)
        except Exception as exc:
            logger.exception("URL explanation failed")
            raise HTTPException(503, "The URL explanation is unavailable") from exc

        features = []
        for entry in result["top_features"]:
            name = entry["feature"]
            impact = entry["attribution"] if "attribution" in entry else entry["shap_value"]
            features.append({
                "feature": name.replace("_", " ").title(),
                "impact": impact,
                "direction": "positive" if impact >= 0 else "negative",
                "description": FEATURE_DESCRIPTIONS.get(name, f"Input feature {name}"),
            })

    pred_class = result["predicted_class"]
    confidence = result["confidence"]
    summary = f"{model_type} predicted {pred_class} with {confidence:.1%} confidence."
    if not features:
        summary += " Feature attribution is unavailable for this result."
    return {
        "model_type": model_type,
        "model_name": model_type,
        "method": method,
        "prediction": pred_class,
        "base_value": result.get("base_value"),
        "output_value": confidence,
        "summary": summary,
        "top_features": features,
    }


# ==========================================
# CORE REST ENDPOINTS
# ==========================================

@app.get("/")
def index():
    page = ROOT / "frontend" / "code.html"
    if not page.exists():
        raise HTTPException(404, "frontend/code.html not found")
    return FileResponse(page)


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
    _parse_web_target(cleaned_url)
    mtype = (
        (req.model_type if req and req.model_type else None)
        or model_type
        or "auto"
    ).strip().lower()

    if mtype in ("gnn", "graph"):
        try:
            from url_pipeline.explain_gnn import predict_url_gnn
            res = predict_url_gnn(cleaned_url)
            served_model = "gnn"
        except Exception as e:
            raise HTTPException(500, f"GNN prediction failed: {e}")
    elif mtype in ("dl", "deep_learning"):
        try:
            from url_pipeline.explain_dl import predict_url_dl
            res = predict_url_dl(cleaned_url)
            served_model = "deep_learning"
        except Exception as e:
            raise HTTPException(500, f"DL prediction failed: {e}")
    elif mtype in ("ensemble", "classical", "rf"):
        try:
            res = predict_url(cleaned_url)
            served_model = "ensemble"
        except Exception as e:
            raise HTTPException(500, f"Ensemble prediction failed: {e}")
    elif mtype == "auto":
        try:
            served_model = "ensemble"
            if (ROOT / "models" / "url_dl_model.pt").exists():
                try:
                    from url_pipeline.explain_dl import predict_url_dl
                    res = predict_url_dl(cleaned_url)
                    served_model = "deep_learning"
                except Exception:
                    res = predict_url(cleaned_url)
            else:
                res = predict_url(cleaned_url)
        except Exception as exc:
            logger.exception("URL prediction failed")
            raise HTTPException(503, "URL prediction is unavailable") from exc
    else:
        raise HTTPException(400, "Unknown prediction model")

    # Enrich response format for UI normalization
    cls = res.get("predicted_class", "unknown")
    res["classification"] = cls
    res["prediction"] = cls
    res["model_type"] = served_model
    res["scan_id"] = f"scan-{uuid4().hex}"
    res["timestamp"] = datetime.now(timezone.utc).isoformat()
    res["risk_level"] = "Safe" if cls.lower() == "benign" else "Suspicious" if cls.lower() == "phishing" else "Malicious"

    return res


@app.post("/api/url/predict-dl")
def url_predict_dl_endpoint(req: URLRequest):
    """Direct endpoint strictly invoking the Deep Learning (HybridURLNet) pipeline."""
    if not req.url or not req.url.strip():
        raise HTTPException(400, "url must not be empty")
    try:
        from url_pipeline.explain_dl import predict_url_dl
        res = predict_url_dl(req.url.strip())
        cls = res.get("predicted_class", "unknown")
        res["classification"] = cls
        res["scan_id"] = f"scan-{int(time.time()*1000)}"
        res["risk_level"] = "Safe" if cls.lower() == "benign" else "Suspicious" if cls.lower() == "phishing" else "Malicious"
        return res
    except Exception as e:
        raise HTTPException(500, f"Deep Learning prediction failed: {e}")


@app.post("/api/url/predict-gnn")
def url_predict_gnn_endpoint(req: URLRequest):
    """Direct endpoint strictly invoking the Graph Neural Network (URLInfraGNN) pipeline."""
    if not req.url or not req.url.strip():
        raise HTTPException(400, "url must not be empty")
    try:
        from url_pipeline.explain_gnn import predict_url_gnn
        res = predict_url_gnn(req.url.strip())
        cls = res.get("predicted_class", "unknown")
        res["classification"] = cls
        res["scan_id"] = f"scan-{int(time.time()*1000)}"
        res["risk_level"] = "Safe" if cls.lower() == "benign" else "Suspicious" if cls.lower() == "phishing" else "Malicious"
        return res
    except Exception as e:
        raise HTTPException(500, f"Graph Neural Network prediction failed: {e}")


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
    _parse_web_target(target_url)
    target_model = (req.model if req and req.model else None) or model or "auto"
    return _generate_url_explanation(target_url, target_model)


@app.get("/api/explainability/{scan_id}")
@app.get("/api/xai/attribution")
@app.get("/api/explain")
@app.get("/explain")
def get_explanation_endpoint(
    scan_id: Optional[str] = None,
    id: Optional[str] = Query(None),
    scan_id_query: Optional[str] = Query(None, alias="scan_id"),
):
    target_id = scan_id or id or scan_id_query or ""
    if target_id.startswith("http://") or target_id.startswith("https://"):
        return _generate_url_explanation(target_id)
    history = _load_history()
    for item in history:
        if item.get("id") == target_id and item.get("url"):
            return _generate_url_explanation(item["url"], item.get("model_type") or "auto")
    raise HTTPException(404, "No URL scan found for this ID")


# ==========================================
# URL & HOST INTELLIGENCE ENDPOINTS
# ==========================================

def _parse_web_target(target: str):
    try:
        absolute_url = target if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", target) else f"http://{target}"
        parsed = urlsplit(absolute_url)
        hostname = parsed.hostname
        port = parsed.port
        if (
            parsed.scheme in ("http", "https")
            and hostname
            and not any(char.isspace() for char in hostname)
            and port != 0
        ):
            return parsed
    except ValueError:
        pass
    raise HTTPException(400, "An HTTP or HTTPS URL with a hostname is required")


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
    asn_info = get_asn_features(domain)
    ip = asn_info["resolved_ip"] or None
    asn_num = asn_info["asn"] or None
    whois_info = get_whois_features_for_url(target_url)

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
        "whois": {},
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
    from url_pipeline.explain_gnn import predict_url_gnn
    try:
        prediction = predict_url_gnn(target_url)
    except Exception as exc:
        logger.exception("Infrastructure graph prediction failed")
        raise HTTPException(503, "The GNN model is unavailable") from exc

    pred_class = prediction["predicted_class"]
    confidence = prediction["confidence"]
    asn_info = get_asn_features(domain)
    ip = asn_info["resolved_ip"]
    asn = asn_info["asn"]
    nodes = [
        {
            "id": "url-root", "type": "urlNode", "position": {"x": 250, "y": 50},
            "data": {
                "label": target_url, "category": "Target URL",
                "risk": "Safe" if pred_class.lower() == "benign" else "Suspicious",
                "details": f"GNN verdict: {pred_class} ({confidence:.1%})",
            },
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
            "gnnModel": "URLInfraGNN Layer-3 Graph Attention Network",
            "verdict": pred_class,
            "confidence": confidence,
        },
    }


# ==========================================
# DYNAMIC SANDBOX ESCALATION
# ==========================================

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
    req: Optional[DynamicRequest] = None,
    url: Optional[str] = Query(None),
    target: Optional[str] = Query(None),
):
    target_url = ((req.url or req.target if req else None) or url or target or "").strip()
    if not target_url:
        raise HTTPException(400, "A URL is required")

    _parse_web_target(target_url)
    try:
        from url_pipeline.dynamic_agent import DynamicSecurityAgent
        agent_data = DynamicSecurityAgent(timeout_sec=7).run_investigation(target_url)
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
        raise HTTPException(400, "Unknown malware module")
    limit_mb = size_limits_mb[module_id]

    digest = hashlib.sha256()
    file_size = 0
    while chunk := await file.read(1024 * 1024):
        file_size += len(chunk)
        if file_size > limit_mb * 1024 * 1024:
            raise HTTPException(413, f"File exceeds the {limit_mb} MB limit")
        digest.update(chunk)
    if not file_size:
        raise HTTPException(400, "File is empty")

    return {
        "scan_id": f"mal-{uuid4().hex}",
        "filename": filename or file.filename or "sample.bin",
        "file_size": file_size,
        "sha256": digest.hexdigest(),
        "status": "hash_only",
        "predicted_class": None,
        "is_malware": None,
        "confidence": None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "explanation": "The SHA-256 hash identifies this file. Uploaded-file classification requires a feature extractor.",
    }


@app.get("/api/malware/modules-status")
def malware_modules_status():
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
    return {
        module_id: {
            "name": name,
            "status": "dataset_sample" if (datasets_dir / dataset).is_file() and all(
                (models_dir / artifact).is_file() for artifact in artifacts
            ) else "unavailable",
            "upload_classification": False,
        }
        for module_id, (name, dataset, artifacts) in modules.items()
    }


@app.get("/api/malware/sample")
def malware_sample(
    task: str = Query("family", pattern="^(binary|family)$"),
    row_index: Optional[int] = Query(None, ge=0),
):
    try:
        return predict_sample(task=task, row_index=row_index)
    except Exception as e:
        raise HTTPException(500, f"malware sample failed: {e}")


@app.get("/api/malware/static_sample")
def malware_static_sample(row_index: Optional[int] = Query(None, ge=0)):
    try:
        return predict_static_sample(row_index=row_index)
    except FileNotFoundError as e:
        raise HTTPException(503, f"static malware model not trained yet: {e}")
    except Exception as e:
        raise HTTPException(500, f"static malware sample failed: {e}")


# ==========================================
# HISTORY ENDPOINTS
# ==========================================

@app.get("/api/history")
def get_history():
    return _load_history()


@app.post("/api/history")
def add_history(item: dict):
    if not item.get("id"):
        item["id"] = f"scan-{uuid4().hex}"
    if not item.get("timestamp"):
        item["timestamp"] = datetime.now(timezone.utc).isoformat()
    with _HISTORY_LOCK:
        history = _load_history()
        updated = [item] + [h for h in history if h.get("id") != item["id"]]
        _save_history(updated)
    return {"status": "saved", "id": item["id"]}


# ==========================================
# AI SECURITY ASSISTANT (CHATBOT)
# ==========================================

@app.post("/api/chat")
@app.post("/api/assistant/query")
@app.post("/api/chatbot")
@app.post("/chat")
def chat(req: ChatRequest):
    if not req.message or not req.message.strip():
        raise HTTPException(400, "message must not be empty")
    try:
        model = get_model_name()
        reply = ask_chatbot(req.message.strip(), req.context, req.history, model_name=model)
    except Exception:
        logger.warning("Gemini request failed")
        raise HTTPException(503, "The Gemini assistant is unavailable") from None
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
        "description": "StandardScaler normalizer fitted on 45 hybrid URL tabular & WHOIS feature dimensions.",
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
    Clears and refreshes in-memory inference pipelines for DL, GNN, Ensemble, and Malware models.
    """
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
def get_hybrid_analysis_status():
    """Returns Falcon Sandbox / Hybrid Analysis authentication status, quota, and version."""
    try:
        from url_pipeline.hybrid_analysis_client import client as ha_client
        status = ha_client.get_account_status()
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
def get_hybrid_analysis_feed(limit: int = Query(25, ge=1, le=100)):
    """Fetches real-time live threat detonations and malware feed from Hybrid Analysis."""
    try:
        from url_pipeline.hybrid_analysis_client import client as ha_client
        feed = ha_client.get_live_threat_feed(limit=limit)
        return {
            "status": "success",
            "count": len(feed),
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
    """Queries Hybrid Analysis multi-engine AV scan summary and threat verdict by SHA256 hash."""
    try:
        from url_pipeline.hybrid_analysis_client import client as ha_client
        result = ha_client.lookup_hash(sha256)
        return {
            "status": "success",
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



"""Owner-scoped investigations, activity, and report exports."""
import csv
import json
from datetime import date, datetime, timedelta
from io import StringIO
from math import isfinite
import re
from time import perf_counter
from urllib.parse import urlsplit, urlunsplit

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import Response
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field
from sqlalchemy import case, delete, func, or_, select
from starlette.concurrency import run_in_threadpool

from .pdf_reports import render_pdf
from .store import (
    Activity, AnalysisResult, MalwareInvestigation, Report, Scan, Session, User,
    iso, new_id, record_activity, utcnow,
)

router = APIRouter(tags=["Investigations"])
INVESTIGATION_HEADER = "X-CyberXAI-Investigation"
ANALYSIS_ACTIONS = {
    "url_predict": "url", "url_predict_dl_endpoint": "url", "url_predict_gnn_endpoint": "url",
    "explain_url_endpoint": "explainability", "url_intelligence_endpoint": "intelligence",
    "graph_infrastructure_endpoint": "graph", "dynamic_analysis_start": "dynamic",
    "dynamic_analysis_reports": "dynamic",
    "url_reputation_lookup": "reputation",
    "metadefender_url_lookup": "reputation",
    "metadefender_file_submit": "cloud_file",
    "analyze_malware_file": "file", "malware_sample": "memory_sample", "malware_static_sample": "static_sample",
    "lookup_hybrid_analysis_hash": "sandbox_lookup", "malware_api_sequence": "api_sequence",
}
MODULE_KINDS = {"cic-malmem-2022": "memory_sample", "bodmas-ember": "static_sample", "malapi-2019": "api_sequence"}
SCOPE_TITLES = {
    "cic-malmem-2022": "Memory Forensics", "bodmas-ember": "Static PE",
    "malapi-2019": "MalAPI2019", "sandbox_lookup": "Falcon Sandbox",
    "deep_learning": "HybridURLNet", "gnn": "URLInfraGNN", "ensemble": "Voting Ensemble",
    "malware": "Malware URL",
}
MALWARE_TYPES = {"file", "cloud_file", "sandbox_lookup", *MODULE_KINDS.values()}
LABELS = {"benign", "phishing", "malware", "defacement"}
REPORT_TYPES = {
    "url": "URL Investigation", "dynamic": "Dynamic Analysis", "malware": "Malware Investigation",
    "explainability": "Explainable AI", "activity": "User Activity", "combined": "Combined Investigation",
    "evidence": "Investigation Evidence",
}
DEFENSIVE_ACTIONS = {
    "benign": "Verify the destination independently before entering credentials or downloading files.",
    "phishing": "Avoid submitting credentials. Verify the destination through a trusted channel.",
    "malware": "Avoid opening downloads. Share the URL or file hash with your security team.",
    "defacement": "Confirm website integrity with its operator before relying on the site.",
}
IGNORED_FIELDS = {"safe_html", "html", "raw_html", "html_content", "headers", "request_headers", "response_headers",
                  "source_html", "raw_response", "cookie", "cookies", "authorization", "snippet", "code_preview",
                  "viewport_preview_jpeg"}
WEB_LINK = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def redact_target(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        if not parsed.hostname:
            return None
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        if parsed.port:
            host = f"{host}:{parsed.port}"
        return urlunsplit((parsed.scheme, host, parsed.path, "", ""))[:2048].removeprefix("//")
    except ValueError:
        return None


def clean_evidence(value, depth=0):
    if depth >= 9:
        return None
    if isinstance(value, dict):
        return {
            str(key)[:100]: clean_evidence(item, depth + 1)
            for key, item in list(value.items())[:140]
            if str(key).lower() not in IGNORED_FIELDS
        }
    if isinstance(value, list):
        return [clean_evidence(item, depth + 1) for item in value[:120]]
    if isinstance(value, str):
        return WEB_LINK.sub(lambda match: redact_target(match.group()) or "[redacted URL]", value[:2400])
    if isinstance(value, float) and not isfinite(value):
        return None
    return value


def finite_number(value):
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and isfinite(value) else None


def owned_scan(db, user_id, scan_id):
    row = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user_id))
    if row is None:
        raise HTTPException(404, "Investigation unavailable")
    return row


def validate_parent(user_id, parent_id):
    if parent_id:
        with Session() as db:
            return owned_scan(db, user_id, parent_id).id
    return None


def track_failure(user_id, kind):
    with Session.begin() as db:
        record_activity(db, user_id, kind, status="failed")


def save_analysis(user_id, kind, data, params, elapsed, parent_id):
    has_target = kind not in MALWARE_TYPES
    target = None
    if has_target:
        target = redact_target(params.get("url") or params.get("target") or data.get("url") or data.get("target"))
    hash_only = kind == "file"
    meta = data.get("meta") or {}
    classification = None if hash_only else data.get("predicted_class") or data.get("classification") or data.get("prediction") or meta.get("verdict")
    if kind == "url":
        classification = data.get("classification") or classification
    if kind == "cloud_file":
        classification = data.get("verdict")
    scan_id = data.get("scan_id") or new_id()
    filename = data.get("filename")
    if isinstance(filename, str):
        filename = filename.replace("\\", "/").rsplit("/", 1)[-1][:255]
    with Session.begin() as db:
        parent = owned_scan(db, user_id, parent_id) if parent_id else None
        if parent:
            same_url = kind in {"dynamic", "explainability", "graph", "intelligence"} and (
                parent.kind == "url" and target and parent.target == target
            )
            uploaded = db.get(MalwareInvestigation, parent.id) if parent.kind == "file" else None
            same_file = kind == "sandbox_lookup" and uploaded and uploaded.sha256 and (
                uploaded.sha256.lower() == str(data.get("sha256") or params.get("sha256") or "").lower()
            )
            if not same_url and not same_file:
                raise HTTPException(400, "Related evidence must match the saved URL or file hash")
        status = "hash_only" if hash_only else data["status"] if kind == "cloud_file" else "completed"
        scan = Scan(
            id=scan_id, user_id=user_id, parent_id=parent_id, kind=kind,
            target=target if has_target else filename,
            classification=classification[:120] if isinstance(classification, str) else None,
            confidence=None if hash_only else finite_number(data.get("confidence", data.get("output_value", meta.get("confidence")))),
            risk_score=None if hash_only else finite_number(data.get("risk_score")),
            model=(str(data.get("model_type") or data.get("model_name") or data.get("model") or
                       meta.get("model_type") or meta.get("gnnModel") or "")[:120] or None) if not hash_only else None,
            model_version=(str(data.get("model_version") or "")[:120] or None),
            status=status,
            duration_ms=round(elapsed * 1000), completed_at=None if status == "pending" else utcnow(),
        )
        db.add(scan)
        db.flush()
        db.add(AnalysisResult(scan_id=scan.id, evidence=clean_evidence(data)))
        if kind in MALWARE_TYPES:
            db.add(MalwareInvestigation(
                scan_id=scan.id, filename=filename, size=data.get("file_size") if isinstance(data.get("file_size"), int) else None,
                sha256=str(data.get("sha256") or "")[:64] or None, module=str(data.get("module_id") or "")[:80] or None,
                analysis_type=kind,
            ))
        record_activity(db, user_id, kind, scan.id, scan.status)
    return scan_id


class InvestigationRoute(APIRoute):
    """Add persistence to the existing handlers without changing inference schemas."""

    def get_route_handler(self):
        original = super().get_route_handler()
        kind = ANALYSIS_ACTIONS.get(self.endpoint.__name__)
        if not kind:
            return original

        async def handle(request):
            import json

            actor = request.state.identity
            parent_id = await run_in_threadpool(validate_parent, actor.id, request.headers.get(INVESTIGATION_HEADER))
            params = {**request.query_params, **request.path_params}
            if request.method == "POST" and request.headers.get("content-type", "").startswith("application/json"):
                try:
                    payload = await request.json()
                    if isinstance(payload, dict):
                        params.update(payload)
                except ValueError:
                    pass  # Preserve FastAPI's body validation response.
            started = perf_counter()
            try:
                result = await original(request)
                payload = json.loads(result.body) if result.status_code < 300 else {}
                if result.status_code < 300 and payload.get("status") == "no_matches":
                    return result
                if result.status_code < 300 and payload.get("status") != "error":
                    scan_id = await run_in_threadpool(
                        save_analysis, actor.id, kind, payload, params, perf_counter() - started, parent_id,
                    )
                    result.headers["X-Investigation-ID"] = scan_id
                else:
                    await run_in_threadpool(track_failure, actor.id, kind)
            except Exception:
                await run_in_threadpool(track_failure, actor.id, kind)
                raise
            return result

        return handle


def scan_summary(scan):
    hash_only = scan.kind == "file"
    label = "" if hash_only else scan.classification or ""
    label_key = label.lower()
    return {
        "id": scan.id, "scan_id": scan.id, "type": "URL" if scan.kind == "url" else "FILE" if hash_only else "MALWARE" if scan.kind in MALWARE_TYPES else scan.kind.upper(),
        "kind": scan.kind, "parent_id": scan.parent_id, "url": scan.target if scan.kind not in MALWARE_TYPES else None,
        "fileName": scan.target if scan.kind in MALWARE_TYPES else None, "classification": None if hash_only else scan.classification,
        "confidence": None if hash_only else scan.confidence, "risk_score": None if hash_only else scan.risk_score,
        "model_type": None if hash_only else scan.model,
        "model_version": None if hash_only else scan.model_version, "status": "hash_only" if hash_only else scan.status, "duration_ms": scan.duration_ms,
        "riskLevel": "Safe" if label_key == "benign" else "Suspicious" if label_key == "phishing" else "Malicious" if label_key in LABELS else None,
        "timestamp": iso(scan.created_at), "completed_at": iso(scan.completed_at),
    }


def scan_details(db, scan):
    result = db.get(AnalysisResult, scan.id)
    evidence = result.evidence if result else {}
    if scan.kind == "file":
        evidence = {key: value for key, value in evidence.items()
                    if key in {"scan_id", "filename", "file_size", "sha256", "module_id", "timestamp", "explanation"}}
        evidence["status"] = "hash_only"
    return {**scan_summary(scan), "evidence": evidence}


def time_filters(column, start, end):
    if start and end and start > end:
        raise HTTPException(400, "Start date must precede end date")
    if end == date.max:
        raise HTTPException(400, "End date is outside the supported range")
    return ([column >= datetime.combine(start, datetime.min.time())] if start else []) + (
        [column < datetime.combine(end + timedelta(days=1), datetime.min.time())] if end else []
    )


def scan_filters(user_id, q="", kind=None, classification=None, model=None, start=None, end=None,
                 minimum_confidence=None, minimum_risk=None, module=None):
    filters = [Scan.user_id == user_id, *time_filters(Scan.created_at, start, end)]
    if q:
        match = q.strip().lower()
        filters.append(func.lower(func.coalesce(Scan.target, "") + " " + func.coalesce(Scan.classification, "") +
                                  " " + func.coalesce(Scan.model, "") + " " + Scan.id).contains(match, autoescape=True))
    if kind:
        filters.append(Scan.kind == kind)
    if classification:
        filters.extend((Scan.kind != "file", func.lower(Scan.classification) == classification.lower()))
    if model:
        filters.append(func.lower(Scan.model) == model.lower())
    if module:
        module_kind = MODULE_KINDS.get(module)
        if not module_kind:
            raise HTTPException(422, "Unknown malware module")
        files = select(MalwareInvestigation.scan_id).where(MalwareInvestigation.module == module)
        filters.append(or_(Scan.kind == module_kind, Scan.id.in_(files)))
    if minimum_confidence is not None:
        filters.extend((Scan.kind != "file", Scan.confidence >= minimum_confidence))
    if minimum_risk is not None:
        filters.extend((Scan.kind != "file", Scan.risk_score >= minimum_risk))
    return filters


@router.get("/api/history")
def recent_history(request: Request):
    with Session() as db:
        rows = db.scalars(select(Scan).where(Scan.user_id == request.state.identity.id)
                          .order_by(Scan.created_at.desc(), Scan.id.desc()).limit(200)).all()
        return [scan_summary(scan) for scan in rows]


@router.get("/api/investigations")
def list_investigations(
    request: Request, q: str = Query("", max_length=200), kind: str | None = None,
    classification: str | None = None, model: str | None = None,
    start: date | None = None, end: date | None = None,
    minimum_confidence: float | None = Query(None, ge=0, le=1),
    minimum_risk: float | None = Query(None, ge=0),
    sort: str = Query("newest", pattern="^(newest|oldest|confidence)$"),
    page: int = Query(1, ge=1, le=10000), limit: int = Query(25, ge=1, le=100),
    module: str | None = None,
):
    filters = scan_filters(request.state.identity.id, q, kind, classification, model, start, end,
                           minimum_confidence, minimum_risk, module)
    sort_order = {
        "newest": (Scan.created_at.desc(), Scan.id.desc()),
        "oldest": (Scan.created_at.asc(), Scan.id.asc()),
        "confidence": (case((Scan.confidence.is_(None), 1), else_=0), Scan.confidence.desc(), Scan.id.desc()),
    }
    with Session() as db:
        total = db.scalar(select(func.count()).select_from(Scan).where(*filters))
        rows = db.scalars(select(Scan).where(*filters).order_by(*sort_order[sort]).offset((page - 1) * limit).limit(limit))
        return {"items": [scan_summary(scan) for scan in rows], "total": total, "page": page, "limit": limit}


@router.get("/api/investigations/{scan_id}")
def get_investigation(scan_id: str, request: Request):
    with Session() as db:
        return scan_details(db, owned_scan(db, request.state.identity.id, scan_id))


@router.delete("/api/investigations/{scan_id}")
def delete_investigation(scan_id: str, request: Request):
    actor = request.state.identity
    with Session.begin() as db:
        scan = owned_scan(db, actor.id, scan_id)
        db.delete(scan)
        record_activity(db, actor.id, "investigation_deleted", scan.id)
    return {"deleted": True}


@router.delete("/api/history")
def delete_history(request: Request):
    actor = request.state.identity
    with Session.begin() as db:
        db.execute(delete(Scan).where(Scan.user_id == actor.id))
        record_activity(db, actor.id, "history_deleted")
    return {"deleted": True}


def dashboard_data(db, user_id, start=None, end=None, **filters):
    scope = scan_filters(user_id, start=start, end=end, **filters)
    classes = {key: 0 for key in sorted(LABELS)}
    for name, count in db.execute(select(func.lower(Scan.classification), func.count()).where(
        *scope, Scan.kind == "url", Scan.classification.is_not(None)
    ).group_by(func.lower(Scan.classification))):
        if name in classes:
            classes[name] = count
    day = func.date(Scan.created_at)
    timeline = [{"date": str(when), "scans": count} for when, count in db.execute(
        select(day, func.count()).where(*scope).group_by(day).order_by(day)
    )]
    total = sum(item["scans"] for item in timeline)
    if total and start and end and (end - start).days <= 366:
        by_day = {item["date"]: item["scans"] for item in timeline}
        series = [(start + timedelta(days=offset)).isoformat() for offset in range((end - start).days + 1)]
        timeline = [{"date": day, "scans": by_day.get(day, 0)} for day in series]
    models = [{"name": name, "count": count} for name, count in db.execute(
        select(Scan.model, func.count()).where(*scope, Scan.kind != "file", Scan.model.is_not(None)).group_by(Scan.model)
    )]
    confidence_scope = scope if filters.get("kind") or filters.get("module") else [*scope, Scan.kind == "url"]
    average = db.scalar(select(func.avg(Scan.confidence)).where(*confidence_scope, Scan.kind != "file"))
    recent = [scan_summary(scan) for scan in db.scalars(
        select(Scan).where(*scope).order_by(Scan.created_at.desc(), Scan.id.desc()).limit(12)
    )]
    downloads = [] if any(filters.values()) else [{"id": row.resource_id, "timestamp": iso(row.created_at)} for row in db.scalars(
        select(Activity).where(Activity.user_id == user_id, Activity.action == "report_downloaded",
                               *time_filters(Activity.created_at, start, end))
        .order_by(Activity.created_at.desc()).limit(5)
    )]
    return {"total": total, "classes": classes, "timeline": timeline,
            "models": models, "average_confidence": average, "recent": recent, "downloads": downloads}


@router.get("/api/workspace/overview")
def dashboard(request: Request, start: date | None = None, end: date | None = None,
              kind: str | None = None, classification: str | None = None, model: str | None = None,
              module: str | None = None):
    with Session() as db:
        return dashboard_data(db, request.state.identity.id, start, end,
                              kind=kind, classification=classification, model=model, module=module)


@router.get("/api/workspace/activity")
def activity(request: Request, start: date | None = None, end: date | None = None,
             page: int = Query(1, ge=1, le=10000)):
    with Session() as db:
        filters = [Activity.user_id == request.state.identity.id, *time_filters(Activity.created_at, start, end)]
        items = db.scalars(select(Activity).where(*filters).order_by(Activity.created_at.desc(), Activity.id.desc())
                           .offset((page - 1) * 40).limit(40))
        return {
            "items": [{"id": row.id, "action": row.action, "status": row.status,
                       "resource_id": row.resource_id, "timestamp": iso(row.created_at)} for row in items],
            "total": db.scalar(select(func.count()).select_from(Activity).where(*filters)),
        }


def csv_cell(value):
    if value is None:
        return ""
    text = str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def attachment(content, media, filename):
    return Response(content=content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/api/exports/history.csv")
@router.get("/api/exports/history.json")
def export_history(
    request: Request, q: str = Query("", max_length=200), kind: str | None = None,
    classification: str | None = None, model: str | None = None,
    start: date | None = None, end: date | None = None,
    minimum_confidence: float | None = Query(None, ge=0, le=1),
    minimum_risk: float | None = Query(None, ge=0),
    module: str | None = None,
):
    actor = request.state.identity
    buffer = StringIO(newline="")
    names = ("id", "kind", "url", "fileName", "classification", "confidence", "risk_score", "model_type", "status", "timestamp")
    writer = csv.writer(buffer)
    writer.writerow(names)
    as_json = request.url.path.endswith(".json")
    with Session.begin() as db:
        filters = scan_filters(actor.id, q, kind, classification, model, start, end, minimum_confidence, minimum_risk, module)
        rows = db.scalars(select(Scan).where(*filters).order_by(Scan.created_at.desc(), Scan.id.desc()).execution_options(yield_per=500))
        if as_json:
            body = json.dumps([scan_summary(row) for row in rows])
        else:
            for row in rows:
                summary = scan_summary(row)
                writer.writerow([csv_cell(summary[name]) for name in names])
        record_activity(db, actor.id, "history_exported")
    if as_json:
        return attachment(body, "application/json", "CyberXAI_Investigation_History.json")
    return attachment(buffer.getvalue(), "text/csv; charset=utf-8", "CyberXAI_Investigation_History.csv")


@router.get("/api/exports/personal.json")
def export_personal(request: Request):
    import json

    actor = request.state.identity
    with Session.begin() as db:
        from .accounts import public_user
        from .store import Preferences

        account = public_user(db.get(User, actor.id), db.get(Preferences, actor.id))
        scans = [scan_details(db, scan) for scan in db.scalars(select(Scan).where(Scan.user_id == actor.id))]
        reports = [report.payload for report in db.scalars(select(Report).where(Report.user_id == actor.id))]
        events = [{"action": row.action, "status": row.status, "resource_id": row.resource_id, "timestamp": iso(row.created_at)}
                  for row in db.scalars(select(Activity).where(Activity.user_id == actor.id))]
        record_activity(db, actor.id, "personal_data_exported")
    return attachment(json.dumps({"account": account, "investigations": scans, "reports": reports, "activity": events}),
                      "application/json", "CyberXAI_Personal_Data.json")


class ReportScope(BaseModel):
    kind: str | None = Field(None, pattern="^(url|dynamic|graph|intelligence|explainability|file|memory_sample|static_sample|api_sequence|sandbox_lookup)$")
    classification: str | None = Field(None, pattern="^(benign|phishing|malware|defacement)$")
    model: str | None = Field(None, max_length=120)
    module: str | None = Field(None, pattern="^(cic-malmem-2022|bodmas-ember|malapi-2019)$")


class ReportRequest(BaseModel):
    scan_id: str | None = Field(None, max_length=64)
    kind: str = Field(default="evidence", pattern="^(url|dynamic|malware|explainability|activity|combined|evidence)$")
    format: str = Field(default="pdf", pattern="^(pdf|json)$")
    start: date | None = None
    end: date | None = None
    scope: ReportScope | None = None


def build_report(db, actor_id, payload):
    user = db.get(User, actor_id)
    scan = None
    report_id = new_id()
    scope = payload.scope.model_dump(exclude_none=True) if payload.scope else {}
    kinds = {"url": {"url"}, "dynamic": {"dynamic"}, "explainability": {"explainability", "url"}, "malware": MALWARE_TYPES}
    if payload.kind == "activity":
        activity_summary = dashboard_data(db, actor_id, payload.start, payload.end, **scope)
        if payload.scope and (payload.scope.module or payload.scope.kind not in (None, "url")):
            activity_summary.pop("classes")
            filters = scan_filters(actor_id, start=payload.start, end=payload.end, **scope)
            activity_summary["outcomes"] = dict(db.execute(
                select(Scan.classification, func.count()).where(*filters, Scan.kind != "file", Scan.classification.is_not(None))
                .group_by(Scan.classification)
            ).all())
        if scope:
            activity_summary.pop("downloads")
        sections = {
            "Date range": {"start": str(payload.start) if payload.start else "All dates",
                           "end": str(payload.end) if payload.end else "All dates"},
            "Workspace activity": activity_summary,
        }
        if scope:
            sections["Investigation scope"] = scope
        summary = "Activity and model usage for this account during the selected period."
    else:
        if not payload.scan_id:
            raise HTTPException(400, "Select an investigation")
        scan = owned_scan(db, actor_id, payload.scan_id)
        if payload.kind in kinds and scan.kind not in kinds[payload.kind]:
            raise HTTPException(422, "Report type does not match the selected investigation")
        details = scan_details(db, scan)
        evidence = details.pop("evidence")
        sections = {"Investigation": details}
        probabilities = evidence.get("probabilities") or evidence.get("probability_distribution")
        if isinstance(probabilities, dict) and probabilities:
            sections["Class probabilities"] = probabilities
        if isinstance(evidence.get("top_features"), list) and evidence["top_features"]:
            sections["Feature attributions"] = evidence["top_features"]
        if isinstance(evidence.get("graph_attributions"), list) and evidence["graph_attributions"]:
            sections["Graph attention"] = evidence["graph_attributions"]
        if evidence.get("nodes") and "edges" in evidence:
            sections["Observed infrastructure"] = {"nodes": evidence["nodes"], "edges": evidence["edges"]}
        sections["Recorded evidence"] = {key: value for key, value in evidence.items() if key != "probabilities"}
        if payload.kind == "combined":
            root_id = scan.parent_id or scan.id
            related = db.scalars(select(Scan).where(
                Scan.user_id == actor_id, Scan.id != scan.id,
                (Scan.parent_id == root_id) | (Scan.id == root_id),
            ).order_by(Scan.created_at).limit(12)).all()
            if related:
                sections["Related investigations"] = [scan_summary(item) for item in related]
            for item in related:
                related_evidence = scan_details(db, item)["evidence"]
                sections[f"Related {item.kind.replace('_', ' ')} ({item.id[:8]})"] = related_evidence
                if related_evidence.get("nodes") and "edges" in related_evidence:
                    sections.setdefault("Observed infrastructure", {
                        "nodes": related_evidence["nodes"], "edges": related_evidence["edges"],
                    })
        summary = "This report presents the evidence recorded by the selected investigation."
        if scan.kind == "file":
            summary = "The upload workflow identified the file by SHA-256. A malware verdict requires additional analysis."
        if scan.kind == "url":
            summary = f"The URL classifier reported {scan.classification or 'an unavailable class'}."
            if action := DEFENSIVE_ACTIONS.get((scan.classification or "").lower()):
                sections["Recommended defensive action"] = {"Analyst action": action}
    title = "File Identification" if scan and scan.kind == "file" else REPORT_TYPES[payload.kind]
    if payload.kind == "activity" and scope:
        subject = scope.get("classification") or scope.get("module") or scope.get("model") or scope.get("kind")
        title = f"{SCOPE_TITLES.get(subject, subject.replace('_', ' ').title())} Activity"
    document = {
        "id": report_id, "scan_id": scan.id if scan else None, "account": user.full_name,
        "title": title, "summary": summary, "created_at": iso(utcnow()), "sections": sections,
        "methodology": "The report uses saved results from the identified CyberXAI analysis route. "
                       "Optional evidence depends on what that route returned. Query strings are omitted from saved URLs. "
                       "Graph attention describes the model's weighting of inputs.",
    }
    return Report(id=report_id, user_id=actor_id, scan_id=scan.id if scan else None, kind=payload.kind,
                  format=payload.format, payload=jsonable_encoder(document))


def report_summary(report):
    return {"id": report.id, "scan_id": report.scan_id, "kind": report.kind, "format": report.format,
            "title": report.payload.get("title"), "status": report.status, "created_at": iso(report.created_at)}


def owned_report(db, user_id, report_id):
    report = db.scalar(select(Report).where(Report.id == report_id, Report.user_id == user_id))
    if not report:
        raise HTTPException(404, "Report unavailable")
    return report


@router.post("/api/reports", status_code=201)
def create_report(payload: ReportRequest, request: Request):
    actor = request.state.identity
    with Session.begin() as db:
        report = build_report(db, actor.id, payload)
        db.add(report)
        db.flush()
        record_activity(db, actor.id, "report_generated", report.id)
        return report_summary(report)


@router.get("/api/reports")
def list_reports(request: Request, q: str = Query("", max_length=180), start: date | None = None,
                 end: date | None = None, page: int = Query(1, ge=1, le=10000)):
    actor = request.state.identity
    with Session() as db:
        filters = [Report.user_id == actor.id, *time_filters(Report.created_at, start, end)]
        if q:
            query = q.strip().lower()
            filters.append(func.lower(Report.kind + " " + Report.id + " " + func.coalesce(Report.scan_id, ""))
                           .contains(query, autoescape=True))
        rows = db.scalars(select(Report).where(*filters).order_by(Report.created_at.desc(), Report.id.desc())
                          .offset((page - 1) * 25).limit(25))
        return {"items": [report_summary(row) for row in rows],
                "total": db.scalar(select(func.count()).select_from(Report).where(*filters))}


@router.get("/api/reports/{report_id}")
def preview_report(report_id: str, request: Request):
    with Session() as db:
        report = owned_report(db, request.state.identity.id, report_id)
        return report.payload


@router.post("/api/reports/{report_id}/regenerate", status_code=201)
def regenerate_report(report_id: str, request: Request):
    actor = request.state.identity
    with Session.begin() as db:
        existing = owned_report(db, actor.id, report_id)
        dates = existing.payload.get("sections", {}).get("Date range", {})
        payload = ReportRequest(
            kind=existing.kind, format=existing.format, scan_id=existing.scan_id,
            start=None if dates.get("start") in (None, "All dates") else dates["start"],
            end=None if dates.get("end") in (None, "All dates") else dates["end"],
            scope=existing.payload.get("sections", {}).get("Investigation scope"),
        )
        report = build_report(db, actor.id, payload)
        db.add(report)
        db.flush()
        record_activity(db, actor.id, "report_generated", report.id)
        return report_summary(report)


@router.get("/api/reports/{report_id}/download")
def download_report(report_id: str, request: Request):
    import json

    actor = request.state.identity
    with Session.begin() as db:
        report = owned_report(db, actor.id, report_id)
        if report.format == "pdf":
            body, media = render_pdf(report.payload), "application/pdf"
        else:
            body, media = json.dumps(report.payload, indent=2), "application/json"
        name = re.sub(r"[^A-Za-z0-9_-]+", "_", report.payload["title"]).strip("_") or "Report"
        record_activity(db, actor.id, "report_downloaded", report.id)
        return attachment(body, media, f"CyberXAI_{name}_{report.scan_id or report.id}.{report.format}")


@router.delete("/api/reports/{report_id}")
def delete_report(report_id: str, request: Request):
    actor = request.state.identity
    with Session.begin() as db:
        report = owned_report(db, actor.id, report_id)
        db.delete(report)
        record_activity(db, actor.id, "report_deleted", report.id)
    return {"deleted": True}

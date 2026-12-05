"""Exercise the real API routes and migration without cloud or training dependencies."""
from datetime import timedelta

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

HEADERS = {"X-CyberXAI-CSRF": "1", "Origin": "http://localhost:5173"}
PASSWORD = "defensive-workspace-123"


@pytest.mark.parametrize("status,falls_back", [(503, True), (403, False)])
def test_gemini_fallback_reports_serving_model(monkeypatch, status, falls_back):
    from urllib.error import HTTPError

    from src.api import chatbot

    calls = []
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_FALLBACK_MODEL", "fallback-model")

    def generate(model, key, payload, timeout):
        calls.append((model, payload, timeout))
        if model == "primary-model":
            raise HTTPError("https://generativelanguage.googleapis.com", status, "test", None, None)
        return "READY"

    monkeypatch.setattr(chatbot, "_generate", generate)
    if falls_back:
        assert chatbot.ask_chatbot("Reply READY", None, model_name="primary-model") == ("READY", "fallback-model")
        assert [model for model, _, _ in calls] == ["primary-model", "fallback-model"]
        assert calls[0][1] == calls[1][1]
    else:
        with pytest.raises(HTTPError, match="403"):
            chatbot.ask_chatbot("Reply READY", None, model_name="primary-model")
        assert len(calls) == 1


def test_falcon_url_reports_are_saved_without_url_query(workspace, monkeypatch):
    from url_pipeline.hybrid_analysis_client import client as falcon

    app, _, _, outbox = workspace
    client = TestClient(app, headers=HEADERS)
    setup_account(client, "falcon@example.com", outbox)
    monkeypatch.setattr(falcon, "api_key", "test-key")
    queried = []

    def find(url):
        queried.append(url)
        return [{"sha256": "a" * 64, "verdict": "no specific threat"}] if url.endswith("/known") else []

    monkeypatch.setattr(falcon, "search_url_reports", find)
    response = client.post("/api/dynamic-analysis/reports", json={"url": "https://example.com/known?private=value#token"})
    assert response.status_code == 200
    assert queried == ["https://example.com/known"]
    saved = client.get("/api/investigations/" + response.headers["x-investigation-id"]).json()
    assert saved["kind"] == "dynamic" and saved["classification"] is None
    assert saved["evidence"]["provider"] == "CrowdStrike Falcon Sandbox"
    assert saved["evidence"]["reports"][0]["sha256"] == "a" * 64
    missing = client.post("/api/dynamic-analysis/reports", json={"url": "https://example.com/missing"})
    assert missing.json()["status"] == "no_matches"
    assert "x-investigation-id" not in missing.headers


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERXAI_DATABASE_URL", f"sqlite:///{(tmp_path / 'workspace.db').as_posix()}")
    monkeypatch.setenv("CYBERXAI_SECURE_COOKIES", "false")
    monkeypatch.setenv("CYBERXAI_REQUIRE_VERIFIED", "true")
    monkeypatch.setenv("CYBERXAI_SMTP_HOST", "test.invalid")
    monkeypatch.setenv("CYBERXAI_SMTP_FROM", "workspace@test.invalid")

    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker
    from src.api import accounts, investigations, main, store

    engine = create_engine(f"sqlite:///{(tmp_path / 'workspace.db').as_posix()}")

    @event.listens_for(engine, "connect")
    def foreign_keys(conn, _):
        conn.execute("PRAGMA foreign_keys=ON")

    session = sessionmaker(engine, expire_on_commit=False)
    for module in (accounts, investigations, main, store):
        monkeypatch.setattr(module, "Session", session)
        if hasattr(module, "engine"):
            monkeypatch.setattr(module, "engine", engine)

    command.upgrade(Config("alembic.ini"), "head")
    outbox = {}
    monkeypatch.setattr(accounts, "send_email", lambda email, token, purpose: outbox.__setitem__((email, purpose), token))

    def prediction(url):
        return {
            "url": url, "predicted_class": "phishing", "confidence": 0.82,
            "probabilities": {"benign": 0.18, "phishing": 0.82},
            "top_features": [{"feature": "url_length", "shap_value": 0.11}],
        }

    monkeypatch.setattr(main, "predict_url", prediction)
    monkeypatch.setattr(main, "url_reputation", lambda _: "no_match")
    monkeypatch.setattr(main, "hostname_dns_status", lambda _: "resolved")
    yield main.app, accounts, store, outbox
    engine.dispose()


def register(client, email):
    return client.post("/api/account/register", json={
        "email": email, "full_name": "Workspace Analyst", "password": PASSWORD,
        "confirm_password": PASSWORD, "accepted_terms": True,
    })


def login(client, email, password=PASSWORD, remember=False):
    return client.post("/api/account/login", json={"email": email, "password": password, "remember": remember})


def setup_account(client, email, outbox):
    assert register(client, email).status_code == 202
    verified = client.post("/api/account/verify-email", json={"token": outbox[(email, "verify")]})
    assert verified.status_code == 200
    assert login(client, email).status_code == 200


def test_local_workspace_opens_without_a_browser_session(workspace, monkeypatch):
    app, _, _, _ = workspace
    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    config = {"base_url": "http://127.0.0.1", "client": ("127.0.0.1", 50000), "headers": HEADERS}
    local = TestClient(app, **config)
    profile = local.get("/api/account/me")
    assert profile.status_code == 200 and profile.json()["name"] == "Local Workspace"
    assert "set-cookie" not in profile.headers
    scan = {"url": "https://example.com", "model_type": "ensemble"}
    assert local.post("/api/url/predict", json=scan).status_code == 200
    assert local.patch("/api/account/profile", json={"full_name": "Local Analyst"}).status_code == 200
    assert local.post("/api/account/logout").status_code == 401
    assert local.get("/api/history", headers={"Host": "other.example"}).status_code == 401
    assert local.post("/api/url/predict", headers={"X-CyberXAI-CSRF": "bad"}, json=scan).status_code == 403

    returning = TestClient(app, **config)
    assert returning.get("/api/account/me").json()["name"] == "Local Analyst"
    assert len(returning.get("/api/history").json()) == 1
    remote = TestClient(app, base_url=config["base_url"], client=("192.0.2.1", 50000), headers=HEADERS)
    assert remote.get("/api/history").status_code == 401


def test_malformed_url_prefix_is_rejected_before_creating_investigation(workspace, monkeypatch):
    app, _, _, _ = workspace
    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    client = TestClient(app, base_url="http://localhost:5173", client=("127.0.0.1", 50000), headers=HEADERS)
    for url in ("https//goggle.com", "https://https//goggle.com", "https://https://google.com", "https:/google.com"):
        response = client.post("/api/url/predict", json={"url": url})
        assert response.status_code == 400
        assert "URL prefix" in response.json()["detail"]
    assert client.get("/api/history").json() == []
    assert client.post("/api/url/predict", json={"url": "https://google.com/", "model_type": "ensemble"}).status_code == 200


def test_exact_url_reputation_updates_saved_verdict_and_preserves_model_scores(workspace, monkeypatch):
    app, _, _, _ = workspace
    from src.api import main

    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    monkeypatch.setattr(main, "url_reputation", lambda _: "matched")
    monkeypatch.setattr(main, "predict_url", lambda url: {
        "url": url, "predicted_class": "benign", "confidence": 0.808,
        "probabilities": {"benign": 0.808, "malware": 0.192},
        "top_features": [{"feature": "abuse_urlhaus_match", "shap_value": 0.2}],
    })
    client = TestClient(app, base_url="http://localhost:5173", client=("127.0.0.1", 50000), headers=HEADERS)
    response = client.post("/api/url/predict", json={"url": "https://example.com/", "model_type": "ensemble"})
    assert response.status_code == 200
    result = response.json()
    assert result["classification"] == "malware" and result["confidence"] is None
    assert result["predicted_class"] == "benign" and result["model_confidence"] == 0.808
    assert "abuse" not in response.text.lower() and "urlhaus" not in response.text.lower()
    saved = client.get("/api/investigations/" + result["scan_id"]).json()
    assert saved["classification"] == "malware" and saved["confidence"] is None
    assert saved["evidence"]["threat_intelligence"] == "matched"


@pytest.mark.parametrize("reputation", ["no_match", "matched"])
def test_graph_reuses_saved_url_verdict_and_score(workspace, monkeypatch, reputation):
    app, _, _, _ = workspace
    from src.api import main
    from url_pipeline import explain_gnn

    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    monkeypatch.setattr(main, "url_reputation", lambda _: reputation)
    monkeypatch.setattr(explain_gnn, "predict_url_gnn", lambda _: {
        "predicted_class": "benign", "confidence": 0.92,
        "graph_attributions": [{"node": "DNS", "attention_weight": 0.5}],
    })
    client = TestClient(app, base_url="http://localhost:5173", client=("127.0.0.1", 50000), headers=HEADERS)
    url = "https://example.com/"
    scan = client.post("/api/url/predict", json={"url": url, "model_type": "ensemble"}).json()
    headers = {"X-CyberXAI-Investigation": scan["scan_id"]}
    response = client.post("/api/graph/infrastructure", json={"target": url}, headers=headers)
    assert response.status_code == 200, response.text
    graph = response.json()
    assert graph["meta"]["source_scan_id"] == scan["scan_id"]
    assert graph["meta"]["verdict"] == scan["classification"]
    assert graph["meta"]["confidence"] == scan["confidence"]
    assert graph["meta"]["model_name"] == scan["model_name"]
    assert graph["meta"]["attention"] == [{"node": "DNS", "attention_weight": 0.5}]
    assert "0.92" not in response.text
    if reputation == "matched":
        assert graph["meta"]["model_prediction"] == {"verdict": "phishing", "confidence": 0.82}

    saved = client.get("/api/investigations/" + response.headers["x-investigation-id"]).json()
    assert saved["classification"] == scan["classification"]
    assert saved["confidence"] == scan["confidence"]
    assert client.post("/api/graph/infrastructure", json={"target": url + "other"}, headers=headers).status_code == 400

    standalone = client.post("/api/graph/infrastructure", json={"target": url}).json()
    assert "verdict" not in standalone["meta"] and "confidence" not in standalone["meta"]


def test_explicit_url_reputation_lookup_only_saves_matches(workspace, monkeypatch):
    app, _, _, _ = workspace
    from src.api import main

    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    client = TestClient(app, base_url="http://localhost:5173", client=("127.0.0.1", 50000), headers=HEADERS)
    payload = {"url": "https://example.com/?session=private-test#fragment"}
    no_match = client.post("/api/url/reputation", json=payload)
    assert no_match.status_code == 200 and no_match.json()["status"] == "no_matches"
    assert "x-investigation-id" not in no_match.headers
    monkeypatch.setattr(main, "url_reputation", lambda _: "unavailable")
    failure = client.post("/api/url/reputation", json=payload)
    assert failure.status_code == 503 and "x-investigation-id" not in failure.headers
    monkeypatch.setattr(main, "url_reputation", lambda _: "matched")
    match = client.post("/api/url/reputation", json=payload)
    assert match.status_code == 200 and match.json()["url"] == "https://example.com/"
    saved = client.get("/api/investigations/" + match.headers["x-investigation-id"]).json()
    assert saved["kind"] == "reputation" and saved["classification"] == "malware"
    assert "private-test" not in saved["url"] and "private-test" not in str(saved["evidence"])


def test_metadefender_lookup_saves_only_sanitized_reputation_fields(workspace, monkeypatch):
    import json
    from requests import Response
    from url_pipeline import metadefender_client

    app, _, _, _ = workspace
    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    monkeypatch.setenv("METADEFENDER_API_KEY", "fake-local-test-key")
    calls = []

    def provider_get(url, *, headers, timeout, allow_redirects):
        calls.append(url)
        assert headers["apikey"] == "fake-local-test-key" and not allow_redirects
        response = Response()
        response.status_code = 200
        response._content = json.dumps({
            "lookup_results": {"detected_by": 1, "sources": [
                {"provider": "Example reputation engine", "assessment": "malicious", "internal_id": "ignored"},
            ]},
            "whois": {"registrant_email": "ignored@example.com"},
        }).encode()
        return response

    monkeypatch.setattr(metadefender_client.requests, "get", provider_get)
    client = TestClient(app, base_url="http://localhost:5173", client=("127.0.0.1", 50000), headers=HEADERS)
    private_url = client.post("/api/metadefender/url", json={"url": "http://127.0.0.1/"})
    assert private_url.status_code == 400 and calls == []
    long_url = client.post("/api/metadefender/url", json={"url": "https://example.com/" + "a" * 2048})
    assert long_url.status_code == 422 and calls == []
    response = client.post("/api/metadefender/url", json={"url": "https://example.com/?session=private#fragment"})
    assert response.status_code == 200
    assert calls == ["https://api.metadefender.com/v4/url/https%3A%2F%2Fexample.com%2F"]
    result = response.json()
    assert result["detected_by"] == 1 and result["url"] == "https://example.com/"
    assert result["sources"] == [{"provider": "Example reputation engine", "assessment": "malicious"}]
    assert not {"whois", "classification", "confidence"}.intersection(result)
    saved = client.get("/api/investigations/" + response.headers["x-investigation-id"]).json()
    assert saved["kind"] == "reputation" and saved["evidence"] == result


def test_cloud_file_scan_requires_consent_and_persists_completed_result(workspace, monkeypatch):
    import hashlib
    import json
    from requests import Response
    from url_pipeline import metadefender_client

    app, _, _, _ = workspace
    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    monkeypatch.setenv("METADEFENDER_API_KEY", "fake-local-test-key")
    content = b"CyberXAI benign scan fixture"
    calls = []

    def response(payload):
        result = Response()
        result.status_code = 200
        result._content = json.dumps(payload).encode()
        return result

    def submit(url, *, files, headers, timeout, allow_redirects):
        calls.append(url)
        name, file, media_type = files["file"]
        assert name == "fixture.txt" and media_type == "application/octet-stream"
        assert file.read() == content
        assert headers["apikey"] == "fake-local-test-key" and not allow_redirects
        return response({"data_id": "cloud-test"})

    def status(url, **_):
        calls.append(url)
        if "/hash/" in url:
            missing = response({"error": {"code": 404}})
            missing.status_code = 404
            return missing
        if calls.count(url) == 1:
            return response({"process_info": {"progress_percentage": 30}})
        return response({"process_info": {"progress_percentage": 100}, "scan_results": {
            "total_avs": 6, "total_detected_avs": 0, "scan_all_result_i": 0,
        }})

    monkeypatch.setattr(metadefender_client.requests, "post", submit)
    monkeypatch.setattr(metadefender_client.requests, "get", status)
    client = TestClient(app, base_url="http://localhost:5173", client=("127.0.0.1", 50000), headers=HEADERS)
    files = {"file": ("fixture.txt", content, "text/plain")}
    assert client.post("/api/metadefender/file", files=files).status_code == 400
    assert not calls
    submitted = client.post("/api/metadefender/file", files=files, data={"consent": "true"})
    assert submitted.status_code == 202
    assert submitted.json()["result_source"] == "new_scan"
    scan_id = submitted.headers["x-investigation-id"]
    assert submitted.json()["sha256"] == hashlib.sha256(content).hexdigest()
    endpoint = "/api/metadefender/file/" + scan_id
    assert client.get(endpoint).json()["status"] == "pending"
    completed = client.get(endpoint).json()
    assert completed["status"] == "completed" and completed["engines"] == 6 and completed["detections"] == 0
    assert client.get(endpoint).json() == completed
    assert len(calls) == 4
    saved = client.get("/api/investigations/" + scan_id).json()
    assert saved["kind"] == "cloud_file" and saved["status"] == "completed"
    assert saved["classification"] == "No threats detected"
    other = TestClient(app, base_url="https://untrusted.example", headers=HEADERS)
    assert other.get(endpoint).status_code == 401


def test_cloud_file_hash_match_reuses_report_without_uploading(workspace, monkeypatch):
    import hashlib
    import json
    from requests import Response
    from url_pipeline import metadefender_client

    app, _, _, _ = workspace
    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    monkeypatch.setenv("METADEFENDER_API_KEY", "fake-local-test-key")
    content = b"CyberXAI hash match fixture"
    digest = hashlib.sha256(content).hexdigest()

    def lookup(url, **_):
        assert url.endswith("/hash/" + digest)
        response = Response()
        response.status_code = 200
        response._content = json.dumps({
            "file_info": {"sha256": digest.upper()},
            "scan_results": {"total_avs": 12, "total_detected_avs": 4, "scan_all_result_i": 1},
        }).encode()
        return response

    def unexpected_upload(*args, **kwargs):
        pytest.fail("A file with an existing report must not be uploaded")

    monkeypatch.setattr(metadefender_client.requests, "get", lookup)
    monkeypatch.setattr(metadefender_client.requests, "post", unexpected_upload)
    client = TestClient(app, base_url="http://localhost:5173", client=("127.0.0.1", 50000), headers=HEADERS)
    response = client.post("/api/metadefender/file", files={"file": ("fixture.txt", content)}, data={"consent": "true"})
    assert response.status_code == 200, response.text
    report = response.json()
    assert report["result_source"] == "hash_match" and report["status"] == "completed"
    assert report["detections"] == 4 and report["engines"] == 12
    assert "data_id" not in report
    assert client.get("/api/metadefender/file/" + report["scan_id"]).json() == report
    history = client.get("/api/investigations/" + report["scan_id"]).json()
    assert history["status"] == "completed" and history["classification"] == "Detections reported"


@pytest.mark.parametrize("code", [0, 12, 23, 253])
def test_cloud_file_unscanned_result_is_inconclusive(code):
    from url_pipeline.metadefender_client import _file_scan_summary

    report = _file_scan_summary({
        "process_info": {"progress_percentage": 100},
        "scan_results": {"total_avs": 0, "total_detected_avs": 0, "scan_all_result_i": code},
    })
    assert report["status"] == "no_result"
    assert "verdict" not in report and report["reason"]


def test_automatic_url_analysis_combines_and_saves_all_three_models(workspace, monkeypatch):
    app, _, _, _ = workspace
    from src.api import main
    from url_pipeline import explain_dl, explain_gnn

    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    dl_scores = {"benign": 0.2, "phishing": 0.6, "malware": 0.1, "defacement": 0.1}
    gnn_scores = {"phishing": 0.35, "benign": 0.55, "defacement": 0.05, "malware": 0.05}
    voting_scores = {"benign": 0.8, "phishing": 0.1, "malware": 0.05, "defacement": 0.05}
    monkeypatch.setattr(explain_dl, "predict_url_dl", lambda url, **kwargs: {
        "predicted_class": "phishing", "confidence": 0.6, "probabilities": dl_scores,
    })
    monkeypatch.setattr(explain_gnn, "predict_url_gnn", lambda url: {"probabilities": gnn_scores})
    monkeypatch.setattr(main, "predict_url", lambda url, *, scores_only: {"probabilities": voting_scores})
    client = TestClient(app, base_url="http://localhost:5173", client=("127.0.0.1", 50000), headers=HEADERS)
    response = client.post("/api/url/predict", json={"url": "https://example.com/", "model_type": "auto"})
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["classification"] == "benign" and result["model_type"] == "combined"
    expected = {label: (dl_scores[label] + gnn_scores[label] + voting_scores[label]) / 3 for label in dl_scores}
    assert result["confidence"] == pytest.approx(expected["benign"])
    assert result["probabilities"] == pytest.approx(expected)
    assert list(result["model_results"]) == ["deep_learning", "gnn", "ensemble"]
    assert result["model_results"]["deep_learning"]["classification"] == "phishing"
    saved = client.get("/api/investigations/" + result["scan_id"]).json()
    assert saved["evidence"]["model_results"] == result["model_results"]
    explanation = client.get("/api/explainability/" + result["scan_id"]).json()
    assert explanation["model_results"] == result["model_results"] and explanation["output_value"] == result["confidence"]
    manual = client.post("/api/url/predict", json={"url": "https://example.com/", "model_type": "dl"})
    assert manual.status_code == 200 and "model_results" not in manual.json()
    assert manual.json()["classification"] == "phishing"

    monkeypatch.setattr(explain_gnn, "predict_url_gnn", lambda url: {"probabilities": {}})
    failure = client.post("/api/url/predict", json={"url": "https://example.com/", "model_type": "auto"})
    assert failure.status_code == 503 and "x-investigation-id" not in failure.headers


@pytest.mark.parametrize(("dns_status", "status_code", "message"), [
    ("nxdomain", 422, "DNS could not find this hostname"),
    ("no_address", 422, "DNS returned no IPv4 or IPv6 address"),
    ("unavailable", 503, "DNS lookup is unavailable"),
])
def test_new_url_analyses_require_dns_before_running(workspace, monkeypatch, dns_status, status_code, message):
    app, _, _, _ = workspace
    from src.api import main

    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    monkeypatch.setattr(main, "hostname_dns_status", lambda _: dns_status)
    monkeypatch.setattr(main, "dynamic_inspection_enabled", lambda: True)
    monkeypatch.setattr(main, "falcon_reports_configured", lambda: True)
    from url_pipeline.hybrid_analysis_client import client as falcon
    monkeypatch.setattr(falcon, "api_key", "fake-local-test-key")

    def unexpected_analysis(*_):
        pytest.fail("URL analysis ran after DNS validation failed")

    for operation in ("_run_url_model", "url_reputation", "get_asn_features", "run_dynamic_inspection"):
        monkeypatch.setattr(main, operation, unexpected_analysis)
    monkeypatch.setattr(falcon, "search_url_reports", unexpected_analysis)
    monkeypatch.setattr(main.metadefender_client, "lookup_url", unexpected_analysis)
    client = TestClient(app, base_url="http://localhost:5173", client=("127.0.0.1", 50000), headers=HEADERS)
    for endpoint in (
        "/api/url/predict", "/api/url/predict-dl", "/api/url/predict-gnn", "/api/xai/url",
        "/api/intelligence/url", "/api/graph/infrastructure", "/api/dynamic-analysis/start",
        "/api/dynamic-analysis/reports", "/api/url/reputation", "/api/metadefender/url",
    ):
        response = client.post(endpoint, json={"url": "https://c.xom/"})
        assert response.status_code == status_code, endpoint
        assert message in response.json()["detail"] and "x-investigation-id" not in response.headers
    assert client.get("/api/history").json() == []


def test_tunnel_demo_is_separate_from_local_workspace(workspace, monkeypatch):
    app, _, _, _ = workspace
    origin = "https://team-demo.example.com"
    monkeypatch.setenv("CYBERXAI_LOCAL_WORKSPACE", "true")
    monkeypatch.setenv("CYBERXAI_DEMO_ORIGIN", origin)
    monkeypatch.setenv("CYBERXAI_ALLOWED_ORIGINS", origin)
    client = TestClient(app, base_url="http://localhost:5173", client=("127.0.0.1", 50000))
    headers = {"X-Forwarded-Host": "team-demo.example.com", "Origin": origin, "X-CyberXAI-CSRF": "1"}
    local = client.get("/api/account/me").json()
    response = client.get("/api/account/me", headers=headers)
    assert response.status_code == 200 and "set-cookie" not in response.headers
    demo = response.json()
    assert local["role"] == "admin" and demo["role"] == "user" and demo["id"] != local["id"]
    assert client.get("/api/account/me", headers={"X-Forwarded-Host": "other.example.com"}).status_code == 401
    assert client.post("/api/models/reload-cache", headers=headers).status_code == 403
    assert client.post("/api/dynamic-analysis/start", headers=headers).status_code == 403


def test_authentication_and_single_use_tokens(workspace):
    app, accounts, store, outbox = workspace
    email = "analyst@example.com"
    client = TestClient(app, headers=HEADERS)
    assert client.get("/api/history").status_code == 401
    assert client.get("/api/models/hf-status").status_code == 401
    assert client.post("/api/account/register", json={}, headers={"X-CyberXAI-CSRF": "bad"}).status_code == 403
    assert register(client, email).status_code == 202
    assert register(client, email).status_code == 202
    assert login(client, email).status_code == 403
    assert login(client, email, "bad-password").status_code == 401

    token = outbox[(email, "verify")]
    assert client.post("/api/account/verify-email", json={"token": token}).status_code == 200
    assert client.post("/api/account/verify-email", json={"token": token}).status_code == 400
    response = login(client, email, remember=True)
    assert response.status_code == 200
    assert "httponly" in response.headers["set-cookie"].lower()
    assert "samesite=lax" in response.headers["set-cookie"].lower()
    assert "max-age=" in response.headers["set-cookie"].lower()
    assert client.delete("/api/history", headers={"Origin": "https://foreign.example"}).status_code == 403
    assert client.post("/api/models/reload-cache").status_code == 403
    raw_session = client.cookies.get(accounts.SESSION_COOKIE)

    assert client.post("/api/account/forgot-password", json={"email": email}).status_code == 202
    password = "a-new-defensive-passphrase"
    reset = {"token": outbox[(email, "reset")], "password": password, "confirm_password": password}
    assert client.post("/api/account/reset-password", json=reset).status_code == 200
    assert client.post("/api/account/reset-password", json=reset).status_code == 400
    assert client.get("/api/history").status_code == 401
    assert login(client, email, password).status_code == 200

    with store.Session.begin() as db:
        session = db.query(store.BrowserSession).filter_by(digest=accounts.digest(client.cookies[accounts.SESSION_COOKIE])).one()
        assert session.digest != raw_session
        session.expires_at = store.utcnow() - timedelta(seconds=1)
    assert client.get("/api/account/me").status_code == 401
    assert login(client, email, password).status_code == 200
    assert client.post("/api/account/logout").status_code == 200
    assert client.get("/api/account/me").status_code == 401


def test_owner_isolation_persistence_and_export(workspace):
    app, accounts, store, outbox = workspace
    alice = TestClient(app, headers=HEADERS)
    bob = TestClient(app, headers=HEADERS)
    setup_account(alice, "alice@example.com", outbox)
    setup_account(bob, "bob@example.com", outbox)

    analysis = alice.post("/api/url/predict", json={"url": "https://example.com/login?secret=private#fragment", "model_type": "ensemble"})
    assert analysis.status_code == 200, analysis.text
    scan = analysis.json()["scan_id"]
    assert analysis.headers["x-investigation-id"] == scan
    upload = alice.post("/api/analyze-malware", files={"file": ("=test.txt", b"benign test data")})
    assert upload.status_code == 200 and upload.json()["status"] == "hash_only"
    file_scan = upload.json()["scan_id"]
    assert alice.get("/api/investigations/" + file_scan).json()["evidence"]["sha256"] == upload.json()["sha256"]
    assert bob.get("/api/history").json() == []
    assert bob.get("/api/investigations/" + scan).status_code == 404
    assert bob.get("/api/explainability/" + scan).status_code == 404
    assert bob.delete("/api/investigations/" + scan).status_code == 404
    assert bob.post("/api/reports", json={"scan_id": scan, "kind": "url"}).status_code == 404
    assert bob.post("/api/chat", json={"message": "Summarize this scan", "scan_id": scan}).status_code == 404
    assert bob.post("/api/xai/url", json={"url": "https://example.com"}, headers={
        "X-CyberXAI-Investigation": scan,
    }).status_code == 404

    overview = alice.get("/api/workspace/overview").json()
    assert overview["classes"]["phishing"] == 1 and overview["total"] == 2
    assert bob.get("/api/workspace/overview").json()["total"] == 0
    scope = {"kind": "url", "classification": "phishing", "model": "ensemble"}
    assert alice.get("/api/workspace/overview", params=scope).json()["total"] == 1
    assert bob.get("/api/exports/history.json", params=scope).json() == []
    assert [row["id"] for row in alice.get("/api/exports/history.json", params=scope).json()] == [scan]
    module_rows = alice.get("/api/investigations", params={"module": "cic-malmem-2022"}).json()
    assert [row["id"] for row in module_rows["items"]] == [file_scan]
    assert alice.get("/api/investigations", params={"module": "malapi-2019"}).json()["total"] == 0
    assert alice.post("/api/malware/api-sequence", json={"sequence": "invalid input"}).status_code == 422
    scoped_report = alice.post("/api/reports", json={"kind": "activity", "scope": scope})
    assert scoped_report.status_code == 201, scoped_report.text
    scoped_id = scoped_report.json()["id"]
    renewed = alice.post(f"/api/reports/{scoped_id}/regenerate").json()["id"]
    assert bob.get(f"/api/reports/{renewed}").status_code == 404
    sections = alice.get(f"/api/reports/{renewed}").json()["sections"]
    assert sections["Investigation scope"] == scope
    assert sections["Workspace activity"]["total"] == 1
    module_report = alice.post("/api/reports", json={
        "kind": "activity", "scope": {"module": "cic-malmem-2022"}
    }).json()
    module_doc = alice.get("/api/reports/" + module_report["id"]).json()
    assert module_doc["title"] == "Memory Forensics Activity"
    module_activity = module_doc["sections"]["Workspace activity"]
    assert module_activity["total"] == 1 and module_activity["outcomes"] == {}
    assert "classes" not in module_activity
    history = alice.get("/api/investigations", params={"q": "example.com", "classification": "phishing"}).json()
    assert history["total"] == 1 and history["items"][0]["url"] == "https://example.com/login"
    assert "secret=private" not in alice.get("/api/investigations/" + scan).text

    explanation = alice.post("/api/xai/url", json={"url": "https://example.com/login", "model": "ensemble"},
                             headers={"X-CyberXAI-Investigation": scan})
    assert explanation.status_code == 200, explanation.text
    combined = alice.post("/api/reports", json={"scan_id": scan, "kind": "combined", "format": "json"})
    assert combined.status_code == 201, combined.text
    preview = alice.get("/api/reports/" + combined.json()["id"]).json()
    related = preview["sections"]["Related investigations"]
    assert [item["id"] for item in related] == [explanation.headers["x-investigation-id"]]

    created = alice.post("/api/reports", json={"scan_id": scan, "kind": "url"})
    assert created.status_code == 201, created.text
    report = created.json()["id"]
    assert bob.get("/api/reports/" + report).status_code == 404
    assert bob.get(f"/api/reports/{report}/download").status_code == 404
    assert bob.post(f"/api/reports/{report}/regenerate").status_code == 404
    assert bob.delete(f"/api/reports/{report}").status_code == 404
    assert alice.get(f"/api/reports/{report}/download").content.startswith(b"%PDF-")
    assert alice.get(f"/api/reports/{report}/download").headers["cache-control"] == "no-store"
    assert alice.post(f"/api/reports/{report}/regenerate").status_code == 201
    json_report = alice.post("/api/reports", json={"scan_id": file_scan, "kind": "malware", "format": "json"}).json()
    assert alice.get(f"/api/reports/{json_report['id']}/download").json()["title"] == "File Identification"
    assert "'=test.txt" in alice.get("/api/exports/history.csv").text
    assert "password_hash" not in alice.get("/api/exports/personal.json").text

    with store.Session() as db:
        assert db.get(store.Scan, scan).classification == "phishing"
    store.engine.dispose()
    restarted_connection = TestClient(app, headers=HEADERS, cookies={accounts.SESSION_COOKIE: alice.cookies[accounts.SESSION_COOKIE]})
    assert restarted_connection.get("/api/investigations/" + scan).status_code == 200
    assert alice.request("DELETE", "/api/account/me", json={"password": PASSWORD}).status_code == 200
    assert alice.get("/api/history").status_code == 401
    with store.Session() as db:
        assert db.get(store.Scan, scan) is None
        assert db.get(store.Report, report) is None


def test_rate_limit_persists_across_clients(workspace):
    app, _, _, _ = workspace
    for attempt in range(8):
        client = TestClient(app, headers=HEADERS)
        assert login(client, "unknown@example.com", "wrong").status_code == 401, attempt
    response = login(TestClient(app, headers=HEADERS), "unknown@example.com", "wrong")
    assert response.status_code == 429
    assert response.headers["retry-after"] == "900"


def test_prediction_and_explanation_provenance(workspace, monkeypatch):
    app, _, _, outbox = workspace
    from url_pipeline import explain_dl, explain_gnn

    client = TestClient(app, headers=HEADERS)
    setup_account(client, "provenance@example.com", outbox)
    target = "https://example.com/"
    monkeypatch.setattr(explain_dl, "predict_url_dl", lambda url: {
        "url": url, "predicted_class": "benign", "confidence": 0.7,
        "top_features": [{"feature": "url_length", "attribution": -0.25}], "base_value": 0.4,
    })
    monkeypatch.setattr(explain_gnn, "predict_url_gnn", lambda url: {
        "url": url, "predicted_class": "defacement", "confidence": 0.6,
        "graph_attributions": [],
    })

    for path, model, method, available in [
        ("/api/url/predict-dl", "deep_learning", "GradientSHAP", True),
        ("/api/url/predict-gnn", "gnn", "Graph attention weights", False),
    ]:
        response = client.post(path, json={"url": target, "model_type": "ensemble"})
        assert response.status_code == 200, response.text
        prediction = response.json()
        assert prediction["model_type"] == model
        assert prediction["scan_id"] == response.headers["x-investigation-id"]
        item = client.get(f"/api/explainability/{prediction['scan_id']}").json()
        assert item["scan_id"] == prediction["scan_id"] and item["target_url"] == target
        assert item["model_type"] == model and item["method"] == method
        assert item["prediction"] == prediction["classification"]
        assert item["explanation_available"] is available

    ensemble = client.post("/api/xai/url", json={"url": target, "model": "ensemble"})
    assert ensemble.status_code == 200
    assert ensemble.json()["model_type"] == "ensemble"
    assert ensemble.json()["explanation_source"] == "Fitted Random Forest component for the class selected by the ensemble"
    assert client.get(f"/api/explainability/{ensemble.headers['x-investigation-id']}").json()["model_type"] == "ensemble"
    assert client.post("/api/url/predict", json={"url": target, "model_type": "unknown"}).status_code == 400


def test_identification_metadata_and_ingress_limits(workspace, monkeypatch):
    app, _, store, outbox = workspace
    from hashlib import sha256

    client = TestClient(app, headers=HEADERS)
    setup_account(client, "hash@example.com", outbox)
    sample = b"Example file for SHA-256 identification"
    result = client.post("/api/analyze-malware", files={"file": ("sample.txt", sample)})
    assert result.status_code == 200
    data = result.json()
    assert data["status"] == "hash_only" and data["sha256"] == sha256(sample).hexdigest()
    assert data["predicted_class"] is None and data["confidence"] is None
    with store.Session.begin() as db:
        row = db.get(store.Scan, data["scan_id"])
        row.classification, row.confidence, row.status = "benign", 1, "completed"
    saved = client.get(f"/api/investigations/{data['scan_id']}").json()
    assert saved["status"] == "hash_only" and saved["type"] == "FILE"
    assert saved["classification"] is None and saved["confidence"] is None
    assert "predicted_class" not in saved["evidence"]
    assert client.post("/api/analyze-malware", files={"file": ("empty.txt", b"")}).status_code == 400
    assert client.post("/api/analyze-malware", headers={"Content-Length": str(101 * 1024 * 1024)}).status_code == 413

    monkeypatch.setenv("CYBERXAI_ENABLE_DYNAMIC_ANALYSIS", "true")
    monkeypatch.setenv("CYBERXAI_DYNAMIC_EGRESS_ISOLATED", "false")
    assert client.get("/api/health").json()["features"]["dynamic_analysis"] is False
    assert client.post("/api/dynamic-analysis/start", json={"url": "https://example.com/"}).status_code == 503

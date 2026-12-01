"""Exercise the real API routes and migration without cloud or training dependencies."""
from datetime import timedelta

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

HEADERS = {"X-CyberXAI-CSRF": "1", "Origin": "http://localhost:5173"}
PASSWORD = "defensive-workspace-123"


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

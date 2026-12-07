import os
import sys
from pathlib import Path

# Configure isolated test environment BEFORE importing app modules
TEST_DB_PATH = Path(__file__).parent / "test_sentinelx.db"
os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH}"
os.environ["SECRET_KEY"] = "test-secret-key-for-pytest-only-32chars"
os.environ["ELASTICSEARCH_ENABLED"] = "false"
os.environ["WAZUH_ENABLED"] = "false"
os.environ["SPLUNK_ENABLED"] = "false"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.database import Base, SessionLocal, engine
from app.main import app, bootstrap_application_data


@pytest.fixture(scope="module")
def client():
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        bootstrap_application_data(db)
    finally:
        db.close()

    with TestClient(app) as test_client:
        yield test_client

    Base.metadata.drop_all(bind=engine)
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()


def _login(client: TestClient, email: str, password: str) -> str:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_health_and_security_headers(client: TestClient):
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["database"] == "connected"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"


def test_authentication_and_rbac(client: TestClient):
    cfg = get_settings()

    # Unauthorized request fails
    assert client.get("/api/events").status_code == 401

    # Invalid password fails
    bad = client.post("/api/auth/login", json={"email": cfg.DEMO_ADMIN_EMAIL, "password": "wrongpassword"})
    assert bad.status_code == 401

    admin_token = _login(client, cfg.DEMO_ADMIN_EMAIL, cfg.DEMO_ADMIN_PASSWORD)
    analyst_token = _login(client, cfg.DEMO_ANALYST_EMAIL, cfg.DEMO_ANALYST_PASSWORD)
    viewer_token = _login(client, cfg.DEMO_VIEWER_EMAIL, cfg.DEMO_VIEWER_PASSWORD)

    # Admin can list users
    assert client.get("/api/users", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 200
    # Analyst & Viewer cannot list/create users
    assert client.get("/api/users", headers={"Authorization": f"Bearer {analyst_token}"}).status_code == 403
    assert client.get("/api/users", headers={"Authorization": f"Bearer {viewer_token}"}).status_code == 403

    # Viewer cannot ingest events or modify rules
    ingest_res = client.post(
        "/api/events/ingest",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={"message": "Test event by viewer"},
    )
    assert ingest_res.status_code == 403


def test_event_ingestion_dedup_and_brute_force_rule(client: TestClient):
    cfg = get_settings()
    analyst_token = _login(client, cfg.DEMO_ANALYST_EMAIL, cfg.DEMO_ANALYST_PASSWORD)
    headers = {"Authorization": f"Bearer {analyst_token}"}

    # Send 5 failed logins from same IP within 5 minutes
    last_summary = None
    for i in range(5):
        resp = client.post(
            "/api/events/ingest",
            headers=headers,
            json={
                "source_type": "auth",
                "category": "authentication",
                "action": "login_failed",
                "outcome": "failure",
                "source_ip": "198.51.100.44",
                "username": "target_user",
                "message": f"Failed SSH login attempt #{i + 1} for target_user from 198.51.100.44",
            },
        )
        assert resp.status_code == 201, resp.text
        last_summary = resp.json()

    assert last_summary["alerts_generated"] >= 1
    assert last_summary["incidents_created"] >= 1

    # Duplicate event hash check
    dup_payload = {
        "timestamp": "2026-12-07T08:00:00Z",
        "source_type": "api",
        "message": "Unique deterministic event for dedup check",
    }
    first = client.post("/api/events/ingest", headers=headers, json=dup_payload)
    second = client.post("/api/events/ingest", headers=headers, json=dup_payload)
    assert first.json()["processed"] == 1
    assert second.json()["duplicates_skipped"] == 1


def test_sql_injection_exfiltration_and_privilege_escalation_rules(client: TestClient):
    cfg = get_settings()
    analyst_token = _login(client, cfg.DEMO_ANALYST_EMAIL, cfg.DEMO_ANALYST_PASSWORD)
    headers = {"Authorization": f"Bearer {analyst_token}"}

    # SQL Injection
    sqli = client.post(
        "/api/events/ingest",
        headers=headers,
        json={
            "source_type": "api",
            "category": "application",
            "source_ip": "203.0.113.19",
            "query_text": "SELECT * FROM users WHERE name = 'x' UNION SELECT username, password_hash FROM credentials--",
            "message": "Application SQL query anomaly",
        },
    )
    assert sqli.status_code == 201
    assert sqli.json()["alerts_generated"] >= 1

    # Data Exfiltration + Unauthorized DB Access
    exfil = client.post(
        "/api/events/ingest",
        headers=headers,
        json={
            "source_type": "database",
            "category": "database",
            "username": "temp_user",
            "table_name": "payroll",
            "bytes_transferred": 90000000,
            "rows_affected": 25000,
            "message": "Bulk COPY export from payroll table",
        },
    )
    assert exfil.status_code == 201
    assert exfil.json()["alerts_generated"] >= 2

    # Privilege Escalation
    priv = client.post(
        "/api/events/ingest",
        headers=headers,
        json={
            "source_type": "system",
            "category": "iam",
            "username": "svc_acct",
            "message": "ALTER ROLE svc_acct WITH SUPERUSER; GRANT ALL PRIVILEGES",
        },
    )
    assert priv.status_code == 201
    assert priv.json()["alerts_generated"] >= 1


def test_csv_upload_and_malformed_validation(client: TestClient):
    cfg = get_settings()
    analyst_token = _login(client, cfg.DEMO_ANALYST_EMAIL, cfg.DEMO_ANALYST_PASSWORD)
    headers = {"Authorization": f"Bearer {analyst_token}"}

    csv_content = (
        "timestamp,source_type,category,outcome,source_ip,username,message\n"
        "2026-12-07T07:15:00Z,auth,authentication,success,10.0.0.5,alice,User alice logged in via SSO\n"
        "2026-12-07T07:16:00Z,auth,authentication,failure,10.0.0.9,bob,\n"
    ).encode("utf-8")

    resp = client.post(
        "/api/events/upload-csv",
        headers=headers,
        files={"file": ("logs.csv", csv_content, "text/csv")},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["processed"] == 1
    assert body["invalid_records"] == 1

    # Reject non-CSV extension
    bad_ext = client.post(
        "/api/events/upload-csv",
        headers=headers,
        files={"file": ("malware.exe", b"hello", "application/octet-stream")},
    )
    assert bad_ext.status_code == 400


def test_incidents_alerts_dashboard_reports_and_websocket(client: TestClient):
    cfg = get_settings()
    admin_token = _login(client, cfg.DEMO_ADMIN_EMAIL, cfg.DEMO_ADMIN_PASSWORD)
    headers = {"Authorization": f"Bearer {admin_token}"}

    # WebSocket connection test
    with client.websocket_connect(f"/ws/alerts?token={admin_token}") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "connected"

    # Trigger simulator scenario
    sim_resp = client.post("/api/simulator/scenario/brute_force", headers=headers)
    assert sim_resp.status_code == 200
    assert sim_resp.json()["simulated"] is True
    assert sim_resp.json()["alerts_generated"] >= 1

    # Dashboard summary & analytics
    summary = client.get("/api/dashboard/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["total_security_events"] > 0

    analytics = client.get("/api/dashboard/analytics?hours=24", headers=headers)
    assert analytics.status_code == 200
    assert "event_timeline" in analytics.json()
    assert "top_suspicious_ips" in analytics.json()

    # Incident lifecycle: list -> detail -> note -> resolve
    incidents = client.get("/api/incidents", headers=headers).json()
    assert len(incidents) >= 1
    inc_id = incidents[0]["id"]

    detail = client.get(f"/api/incidents/{inc_id}", headers=headers)
    assert detail.status_code == 200
    assert len(detail.json()["alerts"]) >= 1

    status_upd = client.patch(
        f"/api/incidents/{inc_id}/status",
        headers=headers,
        json={
            "status": "Resolved",
            "remediation_actions": "Blocked offending IP on perimeter firewall and rotated credentials.",
            "note": "Verified no lateral movement.",
        },
    )
    assert status_upd.status_code == 200
    assert status_upd.json()["status"] == "Resolved"

    # Reports CSV & PDF
    csv_rep = client.get("/api/reports/export/csv", headers=headers)
    assert csv_rep.status_code == 200
    assert "SentinelX Security Audit Report" in csv_rep.text

    pdf_rep = client.get("/api/reports/export/pdf", headers=headers)
    assert pdf_rep.status_code == 200
    assert pdf_rep.content.startswith(b"%PDF")

    # Integration status reports Not Connected accurately when disabled
    int_status = client.get("/api/integrations/status", headers=headers).json()
    assert any(item["name"] == "Elasticsearch" and item["status"] == "Not Connected" for item in int_status)

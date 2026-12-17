"""Tests for Phase 3 JWT authentication, mobile APIs, and DB-first FCM push dispatch."""

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from app.config import get_settings
from app.database import get_db_connection
from app.fcm_service import dispatch_alert_notification
from app.main import create_app
from app.models import AlertResponse
from conftest import TEST_API_KEY, TEST_JWT_SECRET


def test_mobile_register_login_and_alert_workflow(api_client: TestClient, auth_headers: dict[str, str]) -> None:
    reg = api_client.post(
        "/api/v1/auth/register",
        json={"username": "analyst_1", "password": "StrongDemoPassword123"},
    )
    assert reg.status_code == 201
    assert reg.json()["username"] == "analyst_1"

    # Duplicate registration fails with 409
    dup = api_client.post(
        "/api/v1/auth/register",
        json={"username": "analyst_1", "password": "StrongDemoPassword123"},
    )
    assert dup.status_code == 409

    login = api_client.post(
        "/api/v1/auth/login",
        json={"username": "analyst_1", "password": "StrongDemoPassword123"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    jwt_headers = {"Authorization": f"Bearer {token}"}

    me = api_client.get("/api/v1/auth/me", headers=jwt_headers)
    assert me.status_code == 200
    assert me.json()["username"] == "analyst_1"

    # Register FCM token for mobile user
    dev = api_client.post(
        "/api/v1/mobile/devices/register",
        json={"fcm_token": "fcm-synthetic-device-token-12345", "platform": "android", "device_label": "Pixel Demo"},
        headers=jwt_headers,
    )
    assert dev.status_code == 201
    assert dev.json()["platform"] == "android"

    # Agent ingests a critical USB event
    ingest = api_client.post(
        "/api/v1/events",
        json={
            "event_uuid": str(uuid4()),
            "device_id": "WIN11-DEMO-01",
            "username": "student",
            "event_type": "usb_file_created",
            "source_channel": "usb_drive",
            "drive_letter": "E:",
            "file_name": "payroll_aadhaar.csv",
            "file_ext": ".csv",
            "file_size_bytes": 65000,
            "word_count": 400,
            "ml_findings": {
                "pii_entity_counts": {"IN_AADHAAR": 1},
                "pii_score": 85.0,
                "pii_findings": [{"entity_type": "IN_AADHAAR", "score": 0.9, "masked_value": "XXXX-XXXX-0123"}],
                "content_confidential_prob": 0.9,
                "content_top_terms": ["payroll", "aadhaar"],
            },
            "occurred_at": datetime(2026, 12, 16, 22, 30, tzinfo=timezone.utc).isoformat(),
        },
        headers=auth_headers,
    )
    assert ingest.status_code == 201
    alert_id = ingest.json()["alert"]["id"]

    # Mobile user lists alerts, reads detail, and acknowledges via JWT without passing explicit actor
    alerts = api_client.get("/api/v1/alerts", headers=jwt_headers).json()
    assert len(alerts) == 1
    assert alerts[0]["id"] == alert_id

    ack = api_client.post(
        f"/api/v1/alerts/{alert_id}/action",
        json={"action": "acknowledge", "note": "Verified on mobile"},
        headers=jwt_headers,
    )
    assert ack.status_code == 200
    assert ack.json()["alert"]["status"] == "acknowledged"

    audit = api_client.get("/api/v1/audit-logs", headers=jwt_headers).json()
    assert any(entry["action"] == "alert_acknowledge" and entry["actor"] == "analyst_1" for entry in audit)

    analytics = api_client.get("/api/v1/analytics/dashboard", headers=jwt_headers).json()
    assert analytics["total_events"] == 1
    assert analytics["total_alerts"] == 1
    assert len(analytics["risk_trend_7d"]) == 7
    assert analytics["top_risky_users"][0]["username"] == "student"
    assert analytics["devices"][0]["device_id"] == "WIN11-DEMO-01"


def test_fcm_push_runs_after_db_commit_with_real_alert_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "fcm_order.db"
    monkeypatch.setenv("DLP_DATABASE_PATH", str(db_file))
    monkeypatch.setenv("DLP_AGENT_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("DLP_JWT_SECRET", TEST_JWT_SECRET)
    get_settings.cache_clear()

    dispatched: list[tuple[int, list[str], dict[str, str], bool]] = []

    def spy_fcm_sender(alert: AlertResponse, tokens: list[str], data: dict[str, str]) -> int:
        # Query SQLite during FCM dispatch to prove the alert is already committed on disk.
        with get_db_connection(db_file) as conn:
            row = conn.execute("SELECT id, risk_score FROM alerts WHERE id = ?", (alert.id,)).fetchone()
        dispatched.append((alert.id, tokens, data, row is not None))
        return len(tokens)

    app = create_app(fcm_sender=spy_fcm_sender)
    try:
        with TestClient(app) as client:
            client.post(
                "/api/v1/auth/register",
                json={"username": "mobile_sec", "password": "StrongDemoPassword123"},
            )
            token = client.post(
                "/api/v1/auth/login",
                json={"username": "mobile_sec", "password": "StrongDemoPassword123"},
            ).json()["access_token"]
            client.post(
                "/api/v1/mobile/devices/register",
                json={"fcm_token": "fcm-token-real-order-check", "platform": "android"},
                headers={"Authorization": f"Bearer {token}"},
            )

            resp = client.post(
                "/api/v1/events",
                json={
                    "event_uuid": str(uuid4()),
                    "device_id": "WIN11-FCM",
                    "username": "student",
                    "event_type": "usb_file_created",
                    "source_channel": "usb_drive",
                    "drive_letter": "F:",
                    "file_name": "secret.pdf",
                    "file_ext": ".pdf",
                    "ml_findings": {
                        "pii_entity_counts": {"IN_PAN": 1},
                        "pii_score": 80.0,
                        "pii_findings": [],
                        "content_confidential_prob": 0.88,
                        "content_top_terms": ["secret"],
                    },
                    "occurred_at": datetime(2026, 12, 16, 23, 0, tzinfo=timezone.utc).isoformat(),
                },
                headers={"X-API-Key": TEST_API_KEY},
            )
            assert resp.status_code == 201
            alert_id = resp.json()["alert"]["id"]

            assert len(dispatched) == 1
            sent_alert_id, sent_tokens, sent_data, existed_in_db = dispatched[0]
            assert existed_in_db is True
            assert sent_alert_id == alert_id
            assert sent_tokens == ["fcm-token-real-order-check"]
            assert sent_data["alert_id"] == str(alert_id)
            assert sent_data["route"] == f"/alerts/{alert_id}"
    finally:
        get_settings.cache_clear()


def test_fcm_dry_run_when_credentials_unset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DLP_FIREBASE_CREDENTIALS_PATH", "")
    get_settings.cache_clear()
    cfg = get_settings()
    alert = AlertResponse(
        id=9,
        event_id=3,
        device_id="WIN11-01",
        severity="high",
        risk_score=78,
        status="open",
        title="Test alert",
        reason="Test reason",
        evidence={},
        created_at="2026-12-16T12:00:00Z",
        updated_at="2026-12-16T12:00:00Z",
    )
    res = dispatch_alert_notification(alert=alert, tokens=["token-abc-12345"], settings=cfg)
    assert res.mode == "dry_run"
    assert res.alert_id == 9
    get_settings.cache_clear()

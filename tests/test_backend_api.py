"""Unit and API tests for the FastAPI + SQLite Phase 1 backend."""

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from app.config import get_settings
from app.main import create_app


def _sample_event_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "event_uuid": str(uuid4()),
        "device_id": "WIN11-TEST-01",
        "username": "synthetic_student",
        "event_type": "file_created",
        "source_channel": "demo_folder",
        "file_path": r"E:\major project\demo_monitored\notes.txt",
        "file_name": "notes.txt",
        "file_ext": ".txt",
        "file_size_bytes": 128,
        "file_sha256": "a" * 64,
        "extraction_status": "extracted",
        "char_count": 42,
        "word_count": 7,
        "redacted_excerpt": "Meeting agenda for project review",
        "metadata": {"line_count": 3},
        "occurred_at": datetime(2026, 12, 16, 14, 0, tzinfo=timezone.utc).isoformat(),
    }
    payload.update(overrides)
    return payload


def test_health_endpoint(api_client: TestClient) -> None:
    resp = api_client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["phase"] == 3
    assert data["api_key_configured"] is True
    assert data["jwt_configured"] is True


def test_rejects_missing_or_invalid_api_key(api_client: TestClient) -> None:
    payload = _sample_event_payload()
    assert api_client.post("/api/v1/events", json=payload).status_code == 401
    assert (
        api_client.post(
            "/api/v1/events",
            json=payload,
            headers={"X-API-Key": "wrong-key"},
        ).status_code
        == 401
    )


def test_returns_503_when_server_api_key_unconfigured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DLP_DATABASE_PATH", str(tmp_path / "nokey.db"))
    monkeypatch.setenv("DLP_AGENT_API_KEY", "")
    get_settings.cache_clear()
    with TestClient(create_app()) as client:
        resp = client.post(
            "/api/v1/events",
            json=_sample_event_payload(),
            headers={"X-API-Key": "anything"},
        )
        assert resp.status_code == 503
    get_settings.cache_clear()


def test_ingest_normal_event_without_alert(
    api_client: TestClient, auth_headers: dict[str, str]
) -> None:
    resp = api_client.post("/api/v1/events", json=_sample_event_payload(), headers=auth_headers)
    assert resp.status_code == 201
    body = resp.json()
    assert body["event"]["id"] >= 1
    assert body["alert"] is None

    events = api_client.get("/api/v1/events", headers=auth_headers).json()
    assert len(events) == 1
    assert events[0]["file_name"] == "notes.txt"


def test_ingest_usb_file_event_creates_db_alert_with_real_id_and_is_idempotent(
    api_client: TestClient, auth_headers: dict[str, str]
) -> None:
    event_uuid = str(uuid4())
    payload = _sample_event_payload(
        event_uuid=event_uuid,
        event_type="usb_file_created",
        source_channel="usb_drive",
        drive_letter="E:",
        file_path=r"E:\synthetic_aadhaar_list.csv",
        file_name="synthetic_aadhaar_list.csv",
        file_ext=".csv",
    )
    first = api_client.post("/api/v1/events", json=payload, headers=auth_headers)
    assert first.status_code == 201
    first_data = first.json()
    assert first_data["alert"] is not None
    alert_id = first_data["alert"]["id"]
    assert isinstance(alert_id, int)
    assert first_data["alert"]["severity"] in ("high", "critical")
    assert first_data["alert"]["risk_score"] >= 60

    # Re-sending same event_uuid should not create duplicate records.
    retry = api_client.post("/api/v1/events", json=payload, headers=auth_headers)
    assert retry.status_code == 200
    assert retry.json()["event"]["id"] == first_data["event"]["id"]
    assert retry.json()["alert"]["id"] == alert_id


def test_ingest_phase2_ml_findings_critical_usb_exfiltration(
    api_client: TestClient, auth_headers: dict[str, str]
) -> None:
    payload = _sample_event_payload(
        event_type="usb_file_created",
        source_channel="usb_drive",
        drive_letter="E:",
        file_name="kyc_export.csv",
        file_ext=".csv",
        file_size_bytes=120_000,
        word_count=900,
        occurred_at=datetime(2026, 12, 16, 23, 15, tzinfo=timezone.utc).isoformat(),
        ml_findings={
            "pii_entity_counts": {"IN_AADHAAR": 2, "IN_PAN": 1},
            "pii_score": 95.0,
            "pii_findings": [
                {"entity_type": "IN_AADHAAR", "score": 0.95, "masked_value": "XXXX-XXXX-9012"}
            ],
            "content_confidential_prob": 0.94,
            "content_top_terms": ["aadhaar", "kyc", "pan"],
        },
    )
    resp = api_client.post("/api/v1/events", json=payload, headers=auth_headers)
    assert resp.status_code == 201
    alert = resp.json()["alert"]
    assert alert is not None
    assert alert["severity"] == "critical"
    assert alert["risk_score"] >= 85
    assert alert["evidence"]["phase"] == 2
    assert alert["evidence"]["pii_entity_counts"]["IN_AADHAAR"] == 2


def test_alert_detail_and_actions_including_simulated_block(
    api_client: TestClient, auth_headers: dict[str, str]
) -> None:
    payload = _sample_event_payload(
        event_type="file_modified",
        file_name="confidential_payroll_demo.docx",
        file_ext=".docx",
    )
    created = api_client.post("/api/v1/events", json=payload, headers=auth_headers).json()
    alert_id = created["alert"]["id"]

    detail = api_client.get(f"/api/v1/alerts/{alert_id}", headers=auth_headers)
    assert detail.status_code == 200
    assert detail.json()["event"]["file_name"] == "confidential_payroll_demo.docx"

    ack = api_client.post(
        f"/api/v1/alerts/{alert_id}/action",
        json={"action": "acknowledge", "actor": "analyst_demo", "note": "Reviewed"},
        headers=auth_headers,
    )
    assert ack.status_code == 200
    assert ack.json()["alert"]["status"] == "acknowledged"
    assert ack.json()["simulated_enforcement"] is False

    sim = api_client.post(
        f"/api/v1/alerts/{alert_id}/action",
        json={"action": "simulate_block", "actor": "analyst_demo"},
        headers=auth_headers,
    )
    assert sim.status_code == 200
    assert sim.json()["alert"]["status"] == "simulated_quarantine"
    assert sim.json()["simulated_enforcement"] is True
    assert "does not block OS file transfers" in sim.json()["message"]

    audit = api_client.get("/api/v1/audit-logs", headers=auth_headers).json()
    actions = [entry["action"] for entry in audit]
    assert "alert_simulate_block" in actions
    assert "alert_acknowledge" in actions
    assert "alert_created" in actions

    stats = api_client.get("/api/v1/stats", headers=auth_headers).json()
    assert stats["total_events"] == 1
    assert stats["total_alerts"] == 1
    assert stats["open_alerts"] == 0

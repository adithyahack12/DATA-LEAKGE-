"""Tests for authorized device management, multi-folder protection, and app monitoring."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient

from dlp_agent.app_monitor import ApplicationMonitor
from dlp_agent.config import AgentSettings


def test_agent_settings_resolves_multiple_protected_dirs(tmp_path: Path) -> None:
    d1 = tmp_path / "docs_vault"
    d2 = tmp_path / "finance_vault"
    settings = AgentSettings(
        agent_api_key="x",
        protected_dirs=f"{d1};{d2};{d1}",
    )
    resolved = settings.resolve_protected_dirs()
    assert len(resolved) == 2
    assert d1.resolve() in resolved
    assert d2.resolve() in resolved


def test_device_enrollment_revocation_and_reauthorization(
    api_client: TestClient, auth_headers: dict[str, str]
) -> None:
    api_client.post(
        "/api/v1/auth/register",
        json={"username": "sec_admin", "password": "StrongAdminPassword123"},
    )
    token = api_client.post(
        "/api/v1/auth/login",
        json={"username": "sec_admin", "password": "StrongAdminPassword123"},
    ).json()["access_token"]
    jwt_headers = {"Authorization": f"Bearer {token}"}

    enroll = api_client.post(
        "/api/v1/devices/enroll",
        json={
            "device_id": "LAPTOP-PROD-01",
            "device_name": "LAPTOP-PROD-01",
            "owner_username": "rsharma",
            "os_platform": "Windows 11",
            "protected_paths": [r"E:\major project\protected_files"],
            "monitored_apps": ["filezilla.exe", "7z.exe"],
        },
        headers=auth_headers,
    )
    assert enroll.status_code == 200
    assert enroll.json()["status"] == "authorized"
    assert "filezilla.exe" in enroll.json()["monitored_apps"]

    # Revoke the device from console
    rev = api_client.post(
        "/api/v1/devices/LAPTOP-PROD-01/status",
        json={"status": "revoked"},
        headers=jwt_headers,
    )
    assert rev.status_code == 200
    assert rev.json()["status"] == "revoked"

    # Activity from a revoked device triggers a critical unauthorized-device alert
    ev = api_client.post(
        "/api/v1/events",
        json={
            "event_uuid": str(uuid4()),
            "device_id": "LAPTOP-PROD-01",
            "username": "rsharma",
            "event_type": "file_created",
            "source_channel": "protected_folder",
            "file_name": "notes.txt",
            "file_ext": ".txt",
            "occurred_at": datetime(2026, 12, 17, 14, 0, tzinfo=timezone.utc).isoformat(),
        },
        headers=auth_headers,
    )
    assert ev.status_code == 201
    alert = ev.json()["alert"]
    assert alert is not None
    assert alert["severity"] == "critical"
    assert alert["risk_score"] >= 90
    assert alert["evidence"]["unauthorized_device"] is True

    # Re-authorize the device
    reauth = api_client.post(
        "/api/v1/devices/LAPTOP-PROD-01/status",
        json={"status": "authorized"},
        headers=jwt_headers,
    )
    assert reauth.status_code == 200
    assert reauth.json()["status"] == "authorized"


def test_application_monitor_flags_watched_transfer_apps(
    api_client: TestClient, auth_headers: dict[str, str]
) -> None:
    running: set[str] = {"explorer.exe", "chrome.exe"}

    def send_via_client(payload: dict[str, Any]) -> dict[str, Any]:
        resp = api_client.post("/api/v1/events", json=payload, headers=auth_headers)
        resp.raise_for_status()
        return dict(resp.json())

    monitor = ApplicationMonitor(
        device_id="LAPTOP-APP-01",
        username="rsharma",
        watched_apps=["filezilla.exe", "7z.exe"],
        send_fn=send_via_client,
        process_provider=lambda: set(running),
    )

    monitor.poll_once()
    assert monitor.active_flagged_apps == set()

    # Simulate user launching FileZilla
    running.add("FileZilla.exe")
    monitor.poll_once()
    assert "filezilla.exe" in monitor.active_flagged_apps

    alerts = api_client.get("/api/v1/alerts", headers=auth_headers).json()
    assert any("filezilla.exe" in a["title"].lower() and a["risk_score"] >= 70 for a in alerts)

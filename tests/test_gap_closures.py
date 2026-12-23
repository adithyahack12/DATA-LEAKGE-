"""Tests for TOTP MFA, Offline Agent Queue, Agent Health, False-Positive Suppression, Exposure & Browser Upload DLP."""

from datetime import datetime, timezone
from pathlib import Path
import httpx
from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import create_app
from app.mfa import compute_totp
from dlp_agent.client import BackendClient


def _setup_env(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DLP_DATABASE_PATH", str(tmp_path / "dlp_gaps.db"))
    monkeypatch.setenv("DLP_PROTECTED_VAULT_DIR", str(tmp_path / "protected_vault"))
    monkeypatch.setenv("DLP_PROTECTED_DIRS", str(tmp_path / "protected_files"))
    monkeypatch.setenv("DLP_QUARANTINE_DIR", str(tmp_path / "quarantine_demo"))
    monkeypatch.setenv("DLP_AGENT_API_KEY", "test-agent-key-123456")
    monkeypatch.setenv("DLP_JWT_SECRET", "super-strong-jwt-secret-key-at-least-32-chars")
    monkeypatch.setenv("DLP_BOOTSTRAP_FIRST_USER_ADMIN", "true")
    (tmp_path / "protected_files").mkdir(parents=True, exist_ok=True)
    get_settings.cache_clear()


def test_totp_mfa_suppression_exposure_shadow_health_and_browser_dlp(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    agent_hdr = {"X-API-Key": "test-agent-key-123456"}

    # Place unencrypted confidential file inside protected_files for Exposure Audit
    (tmp_path / "protected_files" / "exposed_kyc.txt").write_text(
        "CONFIDENTIAL\nCustomer Aadhaar: 799273987131\nPAN: ABCDE1234F\n",
        encoding="utf-8",
    )

    with TestClient(app) as client:
        reg = client.post("/api/v1/auth/register", json={"username": "admin_mfa", "password": "Password1!"})
        assert reg.status_code == 201
        tok0 = client.post("/api/v1/auth/login", json={"username": "admin_mfa", "password": "Password1!"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok0}"}

        # 1. TOTP MFA Setup, Enable, Required Login Check, Disable
        setup = client.post("/api/v1/auth/mfa/setup", headers=hdr)
        assert setup.status_code == 200
        secret = setup.json()["secret"]
        assert "<svg" in setup.json()["qr_svg"]

        otp = compute_totp(secret)
        en = client.post("/api/v1/auth/mfa/enable", headers=hdr, json={"code": otp})
        assert en.status_code == 200

        no_otp = client.post("/api/v1/auth/login", json={"username": "admin_mfa", "password": "Password1!"})
        assert no_otp.status_code == 401
        assert "MFA_REQUIRED" in no_otp.json()["detail"]

        ok_mfa = client.post(
            "/api/v1/auth/login",
            json={"username": "admin_mfa", "password": "Password1!", "totp_code": compute_totp(secret)},
        )
        assert ok_mfa.status_code == 200
        assert ok_mfa.json()["user"]["mfa_enabled"] is True

        dis = client.post("/api/v1/auth/mfa/disable", headers=hdr, json={"code": compute_totp(secret)})
        assert dis.status_code == 200

        # 2. Browser Upload Guard Blocks Shadow Cloud / Sensitive PII Upload
        brw = client.post(
            "/api/v1/browser/upload-check",
            headers=hdr,
            json={
                "destination_url": "https://mega.nz/upload",
                "file_name": "Customer_Aadhaar_List.txt",
                "content_text": "Customer Aadhaar 799273987131 PAN ABCDE1234F",
            },
        )
        assert brw.status_code == 200
        assert brw.json()["allowed"] is False
        assert brw.json()["action"] == "BLOCK"
        assert brw.json()["shadow_cloud_detected"] is True
        alert_id = brw.json()["alert_id"]
        assert alert_id is not None

        # 3. False-Positive Marking & Suppression Rules
        fp = client.post(
            f"/api/v1/alerts/{alert_id}/action",
            headers=hdr,
            json={"action": "mark_false_positive", "note": "Approved test upload"},
        )
        assert fp.status_code == 200
        assert fp.json()["alert"]["status"] == "false_positive"

        supp = client.post(
            "/api/v1/suppressions",
            headers=hdr,
            json={"rule_type": "file_name", "match_value": "safe_fixture.csv", "reason": "Synthetic test data"},
        )
        assert supp.status_code == 201
        suppressed_ev = client.post(
            "/api/v1/events",
            headers=agent_hdr,
            json={
                "event_uuid": "evt-suppressed-1",
                "device_id": "WIN-TEST-HEALTH",
                "username": "admin_mfa",
                "event_type": "usb_file_created",
                "source_channel": "usb_drive",
                "file_name": "safe_fixture.csv",
                "file_ext": ".csv",
                "file_size_bytes": 5000,
                "extraction_status": "extracted",
                "char_count": 100,
                "word_count": 20,
                "drive_letter": "E:",
                "redacted_excerpt": "Aadhaar ****1234",
                "occurred_at": datetime.now(timezone.utc).isoformat(),
                "ml_findings": {"pii_score": 95.0, "pii_entity_counts": {"IN_AADHAAR": 1}},
            },
        )
        assert suppressed_ev.status_code == 201
        assert suppressed_ev.json()["alert"] is None

        # 4. Data Exposure Scan, Shadow IT Inventory & Agent Health
        exp = client.get("/api/v1/exposure/scan", headers=hdr).json()
        assert exp["total_exposed"] >= 1
        assert any(i["file_name"] == "exposed_kyc.txt" and not i["vault_protected"] for i in exp["exposed_files"])

        sh = client.get("/api/v1/shadow-it/inventory", headers=hdr).json()
        assert "mega.nz" in sh["monitored_cloud_domains"]

        ah = client.get("/api/v1/agents/health", headers=hdr).json()
        assert any(a["device_id"] == "WIN-TEST-HEALTH" and a["agent_health"] == "online" for a in ah)

        # 5. Three-tier RBAC ('user' vs 'analyst' vs 'admin') + Retention Purge
        u_reg = client.post(
            "/api/v1/auth/users",
            headers=hdr,
            json={"username": "basic_user1", "password": "Password1!", "role": "user"},
        )
        assert u_reg.status_code == 201
        u_tok = client.post("/api/v1/auth/login", json={"username": "basic_user1", "password": "Password1!"}).json()["access_token"]
        u_hdr = {"Authorization": f"Bearer {u_tok}"}

        # Basic user can protect own file in vault, but CANNOT run analyst/admin SOC operations
        assert client.post(f"/api/v1/alerts/{alert_id}/action", headers=u_hdr, json={"action": "acknowledge"}).status_code == 403
        assert client.get("/api/v1/exposure/scan", headers=u_hdr).status_code == 403
        assert client.post("/api/v1/system/retention-purge", headers=u_hdr, json={"retention_days": 30}).status_code == 403

        purge = client.post("/api/v1/system/retention-purge", headers=hdr, json={"retention_days": 30})
        assert purge.status_code == 200
        assert "Retention policy (30d)" in purge.json()["message"]

        # 6. Signed expiring remote commands + Agent HMAC & Replay verification + WebSocket telemetry
        from dlp_agent.config import AgentSettings
        from dlp_agent.main import EndpointAgent

        client.post(
            "/api/v1/devices/enroll",
            headers=hdr,
            json={"device_id": "WIN-SIGNED-01", "device_name": "Signed Agent", "owner_username": "admin_mfa", "os_platform": "Windows 11"},
        )
        queued = client.post("/api/v1/scanner/system-scan", headers=hdr, json={"device_id": "WIN-SIGNED-01"})
        assert queued.status_code == 201
        cmd_id = queued.json()["pending_command_id"]
        cmds = client.get("/api/v1/agent/commands/WIN-SIGNED-01", headers=agent_hdr).json()
        target_cmd = next(c for c in cmds if c["command_id"] == cmd_id)
        assert target_cmd["signature"] and target_cmd["nonce"] and target_cmd["expires_at"]

        agent_cfg = AgentSettings(
            backend_url="http://127.0.0.1:8000",
            agent_api_key="test-agent-key-123456",
            device_id="WIN-SIGNED-01",
            monitored_dir=str(tmp_path / "protected_files"),
        )
        agent_inst = EndpointAgent(agent_cfg)
        try:
            ok_sig, reason_ok = agent_inst.verify_remote_command(target_cmd)
            assert ok_sig is True and reason_ok == "ok"
            # Replay same command nonce -> rejected
            ok_rep, reason_rep = agent_inst.verify_remote_command(target_cmd)
            assert ok_rep is False and "Replay" in reason_rep
            # Tampered signature -> rejected
            bad_cmd = dict(target_cmd, nonce="freshnonce123", signature="0" * 64)
            ok_tamper, _ = agent_inst.verify_remote_command(bad_cmd)
            assert ok_tamper is False
        finally:
            agent_inst.client.close()

        # Duplicate backend command completion replay rejected (409 Conflict)
        done1 = client.post(
            f"/api/v1/agent/commands/{cmd_id}/complete",
            headers=agent_hdr,
            json={"device_id": "WIN-SIGNED-01", "status": "completed", "result": {"ok": True}},
        )
        assert done1.status_code == 200
        done2 = client.post(
            f"/api/v1/agent/commands/{cmd_id}/complete",
            headers=agent_hdr,
            json={"device_id": "WIN-SIGNED-01", "status": "completed", "result": {"ok": True}},
        )
        assert done2.status_code == 409

        # Authenticated WebSocket telemetry check
        with client.websocket_connect(f"/ws/telemetry?token={tok0}") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "connected"
            ws.send_text("ping")
            pulse = ws.receive_json()
            assert pulse["type"] == "pulse"


def test_offline_agent_event_queue_and_flush(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    queue_file = tmp_path / "offline_queue.jsonl"

    def _failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Backend down", request=request)

    offline_client = BackendClient(
        backend_url="http://127.0.0.1:9999",
        api_key="test-agent-key-123456",
        transport=httpx.MockTransport(_failing_handler),
        offline_queue_path=queue_file,
    )
    sample_ev = {
        "event_uuid": "evt-offline-spool-1",
        "device_id": "WIN-OFFLINE-01",
        "username": "offline_user",
        "event_type": "file_created",
        "source_channel": "protected_folder",
        "file_name": "offline_secret.txt",
        "file_ext": ".txt",
        "file_size_bytes": 120,
        "extraction_status": "extracted",
        "char_count": 30,
        "word_count": 5,
        "redacted_excerpt": "Offline draft",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
    }
    res = offline_client.send_event(sample_ev)
    assert res["queued_offline"] is True
    assert offline_client.pending_offline_count() == 1
    offline_client.close()

    # Now replay queued event against real live FastAPI TestClient transport
    app = create_app()
    with TestClient(app) as tc:
        delivered = []

        def _ok_handler(request: httpx.Request) -> httpx.Response:
            r = tc.post("/api/v1/events", json=sample_ev, headers={"X-API-Key": "test-agent-key-123456"})
            delivered.append(r.status_code)
            return httpx.Response(r.status_code, json=r.json())

        online_client = BackendClient(
            backend_url="http://testserver",
            api_key="test-agent-key-123456",
            transport=httpx.MockTransport(_ok_handler),
            offline_queue_path=queue_file,
        )
        flushed = online_client.flush_offline_queue()
        assert flushed == 1
        assert delivered == [201]
        assert online_client.pending_offline_count() == 0
        online_client.close()

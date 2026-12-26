"""End-to-end tests for Remote Zero-Trust Network Architecture (Invites, Per-Device Certs, WSS, Encrypted Queue)."""

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from cryptography import x509
from fastapi.testclient import TestClient
import httpx

from app.config import get_settings
from app.main import create_app
from dlp_agent.client import BackendClient
from dlp_agent.enrollment import enroll_with_server, load_enrolled_identity


def _setup_env(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DLP_DATABASE_PATH", str(tmp_path / "remote_zt.db"))
    monkeypatch.setenv("DLP_PROTECTED_VAULT_DIR", str(tmp_path / "protected_vault"))
    monkeypatch.setenv("DLP_PROTECTED_DIRS", str(tmp_path / "protected_files"))
    monkeypatch.setenv("DLP_QUARANTINE_DIR", str(tmp_path / "quarantine_demo"))
    monkeypatch.setenv("DLP_TLS_CERT_DIR", str(tmp_path / "certs"))
    monkeypatch.setenv("DLP_AGENT_API_KEY", "master-key-not-shared-with-remote-pcs")
    monkeypatch.setenv("DLP_JWT_SECRET", "super-strong-jwt-secret-key-at-least-32-chars")
    monkeypatch.setenv("DLP_BOOTSTRAP_FIRST_USER_ADMIN", "true")
    (tmp_path / "protected_files").mkdir(parents=True, exist_ok=True)
    get_settings.cache_clear()


def test_multicity_remote_zero_trust_enrollment_certs_ws_commands_and_revocation(
    tmp_path: Path,
    monkeypatch,
) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        assert client.post("/api/v1/auth/register", json={"username": "zt_admin", "password": "StrongPassword123!"}).status_code == 201
        tok = client.post("/api/v1/auth/login", json={"username": "zt_admin", "password": "StrongPassword123!"}).json()["access_token"]
        admin_hdr = {"Authorization": f"Bearer {tok}"}

        # 1. Admin creates 3-use branch invitation + 1 approval-required invitation
        inv_res = client.post(
            "/api/v1/devices/invitations",
            headers=admin_hdr,
            json={"label": "Multi-City Branch PCs", "owner_username": "zt_admin", "max_uses": 3, "require_approval": False},
        )
        assert inv_res.status_code == 201
        invite_tok = inv_res.json()["token"]
        assert "python -m dlp_agent.enroll" in inv_res.json()["enroll_command"]
        inv_list = client.get("/api/v1/devices/invitations", headers=admin_hdr)
        assert inv_list.status_code == 200 and len(inv_list.json()) >= 1

        # Enroll 3 remote PCs across cities without sharing DLP_AGENT_API_KEY
        creds: dict[str, dict] = {}
        for dev_id, city in [
            ("PC-HYD-01", "Hyderabad"),
            ("PC-BLR-02", "Bengaluru"),
            ("PC-DEL-03", "Delhi"),
        ]:
            reg = client.post(
                "/api/v1/devices/register-agent",
                json={"invite_token": invite_tok, "device_id": dev_id, "device_name": f"{city} Workstation", "city_location": city},
            )
            assert reg.status_code == 201
            d = reg.json()
            assert d["device_token"].startswith("sd_dev_")
            assert len(d["command_hmac_secret"]) == 64
            cert_obj = x509.load_pem_x509_certificate(d["client_cert_pem"].encode("utf-8"))
            assert cert_obj is not None
            creds[dev_id] = d

        # 4th use of a 3-use invite must fail cleanly
        over_use = client.post(
            "/api/v1/devices/register-agent",
            json={"invite_token": invite_tok, "device_id": "PC-MUM-04", "city_location": "Mumbai"},
        )
        assert over_use.status_code == 400

        # 2. Remote PC-HYD-01 sends event using ONLY its per-device X-Device-Token
        hyd_hdr = {"X-Device-Token": creds["PC-HYD-01"]["device_token"]}
        ev_res = client.post(
            "/api/v1/events",
            headers=hyd_hdr,
            json={
                "event_uuid": str(uuid4()),
                "device_id": "PC-HYD-01",
                "username": "zt_admin",
                "event_type": "usb_file_created",
                "source_channel": "usb_drive",
                "drive_letter": "F:",
                "file_name": "Hyderabad_KYC.txt",
                "redacted_excerpt": "Aadhaar [REDACTED]",
                "ml_findings": {
                    "pii_entity_counts": {"IN_AADHAAR": 2},
                    "pii_score": 88.0,
                    "content_confidential_prob": 0.9,
                },
                "occurred_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        assert ev_res.status_code == 201
        assert ev_res.json()["alert"]["severity"] == "critical"

        # Zero-Trust device isolation: PC-HYD-01 token cannot impersonate PC-BLR-02
        spoof_res = client.get("/api/v1/agent/commands/PC-BLR-02", headers=hyd_hdr)
        assert spoof_res.status_code == 403

        # 3. Persistent WS /ws/agent connection receives signed command push + heartbeat
        with client.websocket_connect(f"/ws/agent?device_id=PC-HYD-01&token={creds['PC-HYD-01']['device_token']}") as ws:
            hello = ws.receive_json()
            assert hello == {"type": "agent_connected", "device_id": "PC-HYD-01"}
            ws.send_text('{"type": "heartbeat"}')
            ack = ws.receive_json()
            assert ack["type"] == "heartbeat_ack"

            # Verify devices list reflects live ws_connected + city + cert fingerprint
            devs = client.get("/api/v1/devices", headers=admin_hdr).json()
            hyd_dev = next(d for d in devs if d["device_id"] == "PC-HYD-01")
            assert hyd_dev["ws_connected"] is True
            assert hyd_dev["city_location"] == "Hyderabad"
            assert hyd_dev["client_cert_fingerprint"] == creds["PC-HYD-01"]["cert_fingerprint"]

        # After WS closes, ws_connected returns False cleanly
        devs_after = client.get("/api/v1/devices", headers=admin_hdr).json()
        assert next(d for d in devs_after if d["device_id"] == "PC-HYD-01")["ws_connected"] is False

        # 4. Signed remote command via /api/v1/commands + HTTP poll verification with per-device HMAC secret
        cmd_res = client.post(
            "/api/v1/commands",
            headers=admin_hdr,
            json={"device_id": "PC-HYD-01", "command_type": "system_scan", "include_user_dirs": False},
        )
        assert cmd_res.status_code == 200
        assert cmd_res.json()["signature"]
        polled = client.get("/api/v1/agent/commands/PC-HYD-01", headers=hyd_hdr).json()
        assert len(polled) == 1
        assert polled[0]["signature"] == cmd_res.json()["signature"]

        # Verify HMAC matches per-device command_hmac_secret (not master key)
        import hashlib, hmac
        p = polled[0]
        expected = hmac.new(
            creds["PC-HYD-01"]["command_hmac_secret"].encode("utf-8"),
            f"{p['command_id']}|PC-HYD-01|system_scan|{p['expires_at']}|{p['nonce']}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        assert hmac.compare_digest(p["signature"], expected)

        # 5. Revoke credential invalidates X-Device-Token cleanly
        rev = client.post("/api/v1/devices/PC-HYD-01/revoke-credential", headers=admin_hdr)
        assert rev.status_code == 200
        assert rev.json()["status"] == "revoked"
        assert client.get("/api/v1/agent/commands/PC-HYD-01", headers=hyd_hdr).status_code == 401

        # 6. Pending approval invitation blocks until admin authorizes
        inv_app = client.post(
            "/api/v1/devices/invitations",
            headers=admin_hdr,
            json={"label": "Restricted Contractor PC", "owner_username": "zt_admin", "require_approval": True},
        ).json()
        pend = client.post(
            "/api/v1/devices/register-agent",
            json={"invite_token": inv_app["token"], "device_id": "PC-CONT-09"},
        ).json()
        assert pend["status"] == "pending_approval"
        assert client.get("/api/v1/agent/commands/PC-CONT-09", headers={"X-Device-Token": pend["device_token"]}).status_code == 403
        assert client.post("/api/v1/devices/PC-CONT-09/status", headers=admin_hdr, json={"status": "authorized"}).status_code == 200
        assert client.get("/api/v1/agent/commands/PC-CONT-09", headers={"X-Device-Token": pend["device_token"]}).status_code == 200

        # 7. Section 9 REST alias endpoints
        assert client.get("/api/v1/incidents", headers=admin_hdr).status_code == 200
        assert client.get("/api/v1/policies", headers=admin_hdr).status_code == 200


def test_encrypted_offline_queue_and_enroll_cli_persistence(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    q_path = tmp_path / "offline_queue.jsonl"
    id_path = tmp_path / ".agent_identity.json"
    certs_dir = tmp_path / "agent_certs"

    with TestClient(app) as client:
        client.post("/api/v1/auth/register", json={"username": "cli_admin", "password": "StrongPassword123!"})
        tok = client.post("/api/v1/auth/login", json={"username": "cli_admin", "password": "StrongPassword123!"}).json()["access_token"]
        inv = client.post(
            "/api/v1/devices/invitations",
            headers={"Authorization": f"Bearer {tok}"},
            json={"label": "CLI Test PC", "owner_username": "cli_admin"},
        ).json()

        def _asgi_forward(request: httpx.Request) -> httpx.Response:
            r = client.request(
                request.method,
                request.url.path,
                content=request.content,
                headers={k: v for k, v in request.headers.items() if k.lower() != "host"},
            )
            clean_hdrs = {
                k: v for k, v in r.headers.items()
                if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")
            }
            return httpx.Response(r.status_code, content=r.content, headers=clean_hdrs)

        rec = enroll_with_server(
            server_url="https://sentinel.example.com",
            invite_token=inv["token"],
            device_id="PC-CLI-10",
            city_location="Pune",
            identity_path=id_path,
            certs_dir=certs_dir,
            transport=httpx.MockTransport(_asgi_forward),
        )
        assert rec["device_id"] == "PC-CLI-10"
        loaded = load_enrolled_identity(id_path)
        assert loaded is not None and loaded["device_token"] == rec["device_token"]
        assert (certs_dir / "device_cert.pem").exists()
        assert (certs_dir / "device_key.pem").exists()
        assert (certs_dir / "ca.pem").exists()

        # Simulate offline network outage -> payload must be encrypted at rest (no plaintext Aadhaar)
        def _offline_err(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("No internet", request=request)

        offline_client = BackendClient(
            backend_url="https://sentinel.example.com",
            device_token=rec["device_token"],
            offline_queue_path=q_path,
            transport=httpx.MockTransport(_offline_err),
            encrypt_offline_queue=True,
        )
        res = offline_client.send_event(
            {
                "event_uuid": "enc-q-1",
                "device_id": "PC-CLI-10",
                "username": "cli_admin",
                "event_type": "usb_file_created",
                "source_channel": "usb_drive",
                "file_name": "Secret_Pune_Payroll.csv",
                "redacted_excerpt": "TOP_SECRET_MARKER_XYZ",
                "occurred_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        assert res["queued_offline"] is True
        raw_disk = q_path.read_text(encoding="utf-8")
        assert raw_disk.startswith("ENC:")
        assert "Secret_Pune_Payroll.csv" not in raw_disk
        assert "TOP_SECRET_MARKER_XYZ" not in raw_disk
        offline_client.close()

        # Connectivity restored -> flush encrypted queue to live ASGI app using X-Device-Token
        online_client = BackendClient(
            backend_url="https://sentinel.example.com",
            device_token=rec["device_token"],
            offline_queue_path=q_path,
            transport=httpx.MockTransport(_asgi_forward),
            encrypt_offline_queue=True,
        )
        flushed = online_client.flush_offline_queue()
        assert flushed == 1
        assert not q_path.exists()
        online_client.close()


def test_cloud_deployment_manifests_exist_and_safe() -> None:
    root = Path(__file__).resolve().parents[1]
    dockerfile = (root / "deployment" / "Dockerfile").read_text(encoding="utf-8")
    compose = (root / "deployment" / "docker-compose.yml").read_text(encoding="utf-8")
    nginx = (root / "deployment" / "nginx.conf").read_text(encoding="utf-8")

    assert "uvicorn" in dockerfile and "8000" in dockerfile
    assert "postgres:" in compose and '"80:80"' in compose and '"443:443"' in compose
    assert "5432:5432" not in compose  # DB intentionally internal only
    assert "TLSv1.3" in nginx and "location /ws/" in nginx and "proxy_set_header Upgrade" in nginx

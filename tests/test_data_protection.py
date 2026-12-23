"""Tests for Layer 1 Self-Protecting Data Intelligence, Zero-Trust Access, Watermarking, Tokenization & Immutable Backups."""

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import create_app


def _setup_env(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DLP_DATABASE_PATH", str(tmp_path / "dlp_dp.db"))
    monkeypatch.setenv("DLP_PROTECTED_VAULT_DIR", str(tmp_path / "protected_vault"))
    monkeypatch.setenv("DLP_PROTECTED_DIRS", str(tmp_path / "protected_files"))
    monkeypatch.setenv("DLP_QUARANTINE_DIR", str(tmp_path / "quarantine_demo"))
    monkeypatch.setenv("DLP_AGENT_API_KEY", "test-agent-key-123456")
    monkeypatch.setenv("DLP_JWT_SECRET", "super-strong-jwt-secret-key-at-least-32-chars")
    monkeypatch.setenv("DLP_DATA_MASTER_KEY", "master-data-kek-secret-for-tests-32-chars")
    monkeypatch.setenv("DLP_BOOTSTRAP_FIRST_USER_ADMIN", "true")
    (tmp_path / "protected_files").mkdir(parents=True, exist_ok=True)
    get_settings.cache_clear()


def _register_and_login(client: TestClient, username: str, password: str = "Pass@12345") -> tuple[dict[str, str], str]:
    reg = client.post("/api/v1/auth/register", json={"username": username, "password": password})
    assert reg.status_code == 201, reg.text
    login = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}, token


def test_self_protecting_file_zero_trust_copied_container_and_revocation(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    agent_hdr = {"X-API-Key": "test-agent-key-123456"}

    with TestClient(app) as client:
        admin_hdr, _ = _register_and_login(client, "admin_dp")
        analyst_hdr, _ = _register_and_login(client, "bob_analyst")

        # Enroll trusted device DEV-TRUSTED-01 and a revoked device DEV-REVOKED-02
        client.post(
            "/api/v1/devices/enroll",
            headers=admin_hdr,
            json={
                "device_id": "DEV-TRUSTED-01",
                "device_name": "Trusted Laptop",
                "owner_username": "admin_dp",
                "os_platform": "Windows 11",
            },
        )
        client.post(
            "/api/v1/devices/enroll",
            headers=admin_hdr,
            json={
                "device_id": "DEV-REVOKED-02",
                "device_name": "Compromised Phone",
                "owner_username": "bob_analyst",
                "os_platform": "Android",
            },
        )
        client.post(
            "/api/v1/devices/DEV-REVOKED-02/status",
            headers=admin_hdr,
            json={"status": "revoked", "reason": "Zero-Trust test"},
        )

        secret_doc = "CONFIDENTIAL PAYROLL REPORT\nAadhaar: 799273987131\nPAN: ABCDE1234F\nBonus: 500000"
        prot = client.post(
            "/api/v1/data-protection/protect-text",
            headers=admin_hdr,
            json={
                "file_name": "Q4_Payroll.txt",
                "content_text": secret_doc,
                "original_mime": "text/plain",
                "policy": {
                    "allowed_users": ["admin_dp"],
                    "allowed_roles": ["admin"],
                    "require_registered_device": True,
                    "min_device_trust_score": 60,
                    "allow_copy": False,
                    "allow_download": False,
                    "allow_print": False,
                    "watermark_enabled": True,
                    "auto_lock_seconds": 180,
                },
            },
        )
        assert prot.status_code == 201, prot.text
        pf = prot.json()
        file_id = pf["file_id"]
        assert pf["classification"] in ("restricted", "confidential")
        assert pf["key_version"] == 1

        # Download portable .sdlp container (simulating file copied to USB or external folder)
        dl = client.get(f"/api/v1/data-protection/files/{file_id}/download-spf", headers=admin_hdr)
        assert dl.status_code == 200
        copied_spf_bytes = dl.content
        raw_text_container = copied_spf_bytes.decode("utf-8")
        assert "SENTINELDLP_SPF_V1" in raw_text_container
        assert "799273987131" not in raw_text_container
        assert "ABCDE1234F" not in raw_text_container
        copied_b64 = base64.b64encode(copied_spf_bytes).decode("ascii")

        # Inspect metadata without decrypting
        insp = client.post(
            "/api/v1/data-protection/spf/inspect",
            headers=analyst_hdr,
            json={"container_b64": copied_b64},
        )
        assert insp.status_code == 200
        assert insp.json()["file_id"] == file_id
        assert insp.json()["backend_is_revoked"] is False

        # 1) Unregistered device cannot open copied .sdlp
        deny_unreg = client.post(
            "/api/v1/data-protection/spf/open",
            headers=admin_hdr,
            json={"device_id": "ROGUE-PC-999", "container_b64": copied_b64},
        )
        assert deny_unreg.status_code == 200
        assert deny_unreg.json()["allowed"] is False
        assert "unregistered" in deny_unreg.json()["denial_reason"].lower()

        # 2) Unauthorized user or revoked device denied
        deny_acl = client.post(
            "/api/v1/data-protection/spf/open",
            headers=analyst_hdr,
            json={"device_id": "DEV-TRUSTED-01", "container_b64": copied_b64},
        )
        assert deny_acl.json()["allowed"] is False

        deny_rev_dev = client.post(
            "/api/v1/data-protection/spf/open",
            headers=admin_hdr,
            json={"device_id": "DEV-REVOKED-02", "container_b64": copied_b64},
        )
        assert deny_rev_dev.json()["allowed"] is False
        assert "revoked" in deny_rev_dev.json()["denial_reason"].lower()

        # 3) Authorized admin + trusted device CAN open, receives sandbox restrictions + dynamic watermark
        allowed = client.post(
            "/api/v1/data-protection/spf/open",
            headers=admin_hdr,
            json={"device_id": "DEV-TRUSTED-01", "container_b64": copied_b64, "tokenize_output": True},
        )
        assert allowed.status_code == 200
        sbx = allowed.json()
        assert sbx["allowed"] is True
        assert sbx["restrictions"]["copy_blocked"] is True
        assert sbx["restrictions"]["download_blocked"] is True
        assert sbx["restrictions"]["print_blocked"] is True
        assert "DEV-TRUSTED-01" in sbx["watermark_banner"]
        assert "TOKEN-AAD-" in sbx["rendered_content"]
        assert "799273987131" not in sbx["rendered_content"]

        # 4) Forensic watermark trace works even if visible [CONFIDENTIAL...] header is stripped!
        body_lines = [ln for ln in sbx["rendered_content"].splitlines() if "CONFIDENTIAL" not in ln and "Trace:" not in ln]
        # Note: hidden zero-width trace sits right at end of first line; keep line 0's invisible suffix without visible label
        first_line = sbx["rendered_content"].splitlines()[0]
        stripped_leak = first_line.split("]")[-1] + "\n" + "\n".join(body_lines)
        traced = client.post(
            "/api/v1/data-protection/watermark/trace",
            headers=admin_hdr,
            json={"leaked_text": stripped_leak},
        )
        assert traced.status_code == 200
        assert traced.json()["found"] is True
        assert traced.json()["matched_access_logs"][0]["username"] == "admin_dp"
        assert traced.json()["matched_access_logs"][0]["device_id"] == "DEV-TRUSTED-01"

        # 5) Vault Lock & Unlock
        lock_res = client.post(f"/api/v1/data-protection/files/{file_id}/lock", headers=admin_hdr, json={"locked": True})
        assert lock_res.json()["is_vault_locked"] is True
        deny_locked = client.post(
            f"/api/v1/data-protection/files/{file_id}/open",
            headers=admin_hdr,
            json={"device_id": "DEV-TRUSTED-01"},
        )
        assert deny_locked.json()["allowed"] is False
        client.post(f"/api/v1/data-protection/files/{file_id}/lock", headers=admin_hdr, json={"locked": False})

        # 6) Instant Revocation blocks even copied .sdlp
        rev = client.post(
            f"/api/v1/data-protection/files/{file_id}/revoke",
            headers=admin_hdr,
            json={"reason": "Suspected employee departure"},
        )
        assert rev.status_code == 200
        assert rev.json()["is_revoked"] is True
        deny_rev_file = client.post(
            "/api/v1/data-protection/spf/open",
            headers=admin_hdr,
            json={"device_id": "DEV-TRUSTED-01", "container_b64": copied_b64},
        )
        assert deny_rev_file.json()["allowed"] is False
        assert "revoked" in deny_rev_file.json()["denial_reason"].lower()

        # Restore, rotate key -> stale copied_b64 (v1) is permanently rejected while vault copy (v2) opens!
        client.post(f"/api/v1/data-protection/files/{file_id}/restore", headers=admin_hdr)
        rot = client.post(f"/api/v1/data-protection/files/{file_id}/rotate-key", headers=admin_hdr)
        assert rot.status_code == 200
        assert rot.json()["key_version"] == 2

        deny_stale_v1 = client.post(
            "/api/v1/data-protection/spf/open",
            headers=admin_hdr,
            json={"device_id": "DEV-TRUSTED-01", "container_b64": copied_b64},
        )
        assert deny_stale_v1.json()["allowed"] is False
        assert "rotated" in deny_stale_v1.json()["denial_reason"].lower()

        allow_v2 = client.post(
            f"/api/v1/data-protection/files/{file_id}/open",
            headers=admin_hdr,
            json={"device_id": "DEV-TRUSTED-01"},
        )
        assert allow_v2.json()["allowed"] is True

        # 7) Expired document policy denies access
        past_iso = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        client.put(
            f"/api/v1/data-protection/files/{file_id}/policy",
            headers=admin_hdr,
            json={"expires_at": past_iso, "require_registered_device": True, "min_device_trust_score": 60},
        )
        deny_exp = client.post(
            f"/api/v1/data-protection/files/{file_id}/open",
            headers=admin_hdr,
            json={"device_id": "DEV-TRUSTED-01"},
        )
        assert deny_exp.json()["allowed"] is False
        assert "expired" in deny_exp.json()["denial_reason"].lower()

        logs = client.get("/api/v1/data-protection/access-logs", headers=admin_hdr).json()
        assert len(logs) >= 6
        assert any(not x["allowed"] for x in logs)
        _ = agent_hdr


def test_tokenization_detokenization_and_immutable_backup_tamper_detection(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()

    with TestClient(app) as client:
        admin_hdr, _ = _register_and_login(client, "admin_tok")
        analyst_hdr, _ = _register_and_login(client, "analyst_tok")

        client.post(
            "/api/v1/devices/enroll",
            headers=admin_hdr,
            json={"device_id": "PC-SEC-01", "device_name": "SOC Terminal", "owner_username": "admin_tok", "os_platform": "Windows 11"},
        )

        # Tokenize sensitive string
        tok_res = client.post(
            "/api/v1/data-protection/tokenize",
            headers=analyst_hdr,
            json={"text": "User Aadhaar 799273987131 Card 4532 1111 2222 3333 PAN ABCDE1234F"},
        )
        assert tok_res.status_code == 200, tok_res.text
        body = tok_res.json()
        assert body["token_count"] >= 3
        assert "799273987131" not in body["tokenized_text"]
        aad_tok = next(t["token"] for t in body["tokens"] if t["entity_type"] == "IN_AADHAAR")

        # Analyst cannot detokenize directly (admin RBAC)
        deny_ana = client.post(
            "/api/v1/data-protection/detokenize",
            headers=analyst_hdr,
            json={"token": aad_tok, "device_id": "PC-SEC-01"},
        )
        assert deny_ana.status_code == 403

        # Admin on unregistered device rejected
        deny_bad_dev = client.post(
            "/api/v1/data-protection/detokenize",
            headers=admin_hdr,
            json={"token": aad_tok, "device_id": "UNREGISTERED-PC"},
        )
        assert deny_bad_dev.status_code == 403

        # Admin on trusted registered device resolves original value
        ok_det = client.post(
            "/api/v1/data-protection/detokenize",
            headers=admin_hdr,
            json={"token": aad_tok, "device_id": "PC-SEC-01"},
        )
        assert ok_det.status_code == 200
        assert ok_det.json()["original_value"] == "799273987131"

        # Immutable Backup Creation & Tamper Verification
        bkp = client.post("/api/v1/system/backup", headers=admin_hdr)
        assert bkp.status_code == 200, bkp.text
        bkp_path = Path(bkp.json()["backup_path"])

        bkps = client.get("/api/v1/data-protection/backups", headers=admin_hdr).json()
        assert len(bkps) == 1
        b_id = bkps[0]["id"]
        assert bkps[0]["version_number"] == 1
        assert bkps[0]["tamper_status"] == "clean"

        ver_ok = client.post(f"/api/v1/data-protection/backups/{b_id}/verify", headers=admin_hdr)
        assert ver_ok.status_code == 200
        assert ver_ok.json()["tamper_status"] == "clean"

        # Simulate ransomware / attacker modifying backup snapshot on disk
        data = bytearray(bkp_path.read_bytes())
        data[-1] ^= 0xFF
        bkp_path.write_bytes(bytes(data))

        ver_bad = client.post(f"/api/v1/data-protection/backups/{b_id}/verify", headers=admin_hdr)
        assert ver_bad.status_code == 200
        assert ver_bad.json()["tamper_status"] == "tampered"
        assert "TAMPER ALERT" in ver_bad.json()["message"]


def test_active_protection_engine_usb_integrity_recovery_and_apps(tmp_path: Path, monkeypatch) -> None:
    _setup_env(tmp_path, monkeypatch)
    app = create_app()
    agent_hdr = {"X-API-Key": "test-agent-key-123456"}

    with TestClient(app) as client:
        admin_hdr, _ = _register_and_login(client, "admin_active")
        client.post(
            "/api/v1/devices/enroll",
            headers=admin_hdr,
            json={"device_id": "WIN-ACTIVE-01", "device_name": "Active Endpoint", "owner_username": "admin_active", "os_platform": "Windows 11"},
        )

        # 1. Active File Locking on High-Risk Event + Temp Access Expiry
        prot = client.post(
            "/api/v1/data-protection/protect-text",
            headers=admin_hdr,
            json={"file_name": "Secret_Policy.txt", "content_text": "Confidential Aadhaar 799273987131"},
        ).json()
        fid = prot["file_id"]

        # Trigger critical alert for admin_active (>= 85) -> auto-locks vaulted file
        ev_resp = client.post(
            "/api/v1/events",
            headers=agent_hdr,
            json={
                "event_uuid": "evt-crit-autolock-1",
                "device_id": "WIN-ACTIVE-01",
                "username": "admin_active",
                "event_type": "usb_file_created",
                "source_channel": "usb_drive",
                "file_name": "leak.csv",
                "file_ext": ".csv",
                "file_size_bytes": 120_000,
                "extraction_status": "extracted",
                "char_count": 200,
                "word_count": 40,
                "drive_letter": "E:",
                "redacted_excerpt": "Aadhaar: ****7131",
                "occurred_at": datetime.now(timezone.utc).isoformat(),
                "ml_findings": {
                    "pii_score": 95.0,
                    "pii_entity_counts": {"IN_AADHAAR": 2},
                    "content_confidential_prob": 0.94,
                    "threat_score": 90.0,
                },
            },
        )
        assert ev_resp.status_code == 201, ev_resp.text
        locked_files = client.get("/api/v1/data-protection/files", headers=admin_hdr).json()
        assert locked_files[0]["is_vault_locked"] is True

        # Admin unlocks, grants 60s temporary access -> succeeds while active
        client.post(f"/api/v1/data-protection/files/{fid}/lock", headers=admin_hdr, json={"locked": False})
        temp = client.post(f"/api/v1/data-protection/files/{fid}/grant-temp", headers=admin_hdr, json={"seconds": 60})
        assert temp.status_code == 200
        assert temp.json()["policy"]["expires_at"] is not None
        opened_temp = client.post(
            f"/api/v1/data-protection/files/{fid}/open",
            headers=admin_hdr,
            json={"device_id": "WIN-ACTIVE-01"},
        )
        assert opened_temp.json()["allowed"] is True

        # 2. Real-time USB Write Protection (Unknown/Blocked denied -> Approved allowed)
        blk_usb = client.post(
            "/api/v1/active-protection/usb/write-attempt",
            headers=admin_hdr,
            json={
                "usb_id": "USB-ROGUE-404",
                "drive_letter": "F:",
                "file_name": "Payroll_Export.txt",
                "content_text": "Confidential Aadhaar 799273987131",
                "device_id": "WIN-ACTIVE-01",
            },
        )
        assert blk_usb.status_code == 200
        assert blk_usb.json()["allowed"] is False
        assert "ACCESS DENIED" in blk_usb.json()["reason"]
        assert blk_usb.json()["alert_id"] is not None

        # Approve USB drive and retry write -> allowed
        client.post(
            "/api/v1/active-protection/usb/USB-ROGUE-404/status",
            headers=admin_hdr,
            json={"status": "approved"},
        )
        ok_usb = client.post(
            "/api/v1/active-protection/usb/write-attempt",
            headers=admin_hdr,
            json={
                "usb_id": "USB-ROGUE-404",
                "drive_letter": "F:",
                "file_name": "Payroll_Export.txt",
                "content_text": "Confidential Aadhaar 799273987131",
                "device_id": "WIN-ACTIVE-01",
            },
        )
        assert ok_usb.json()["allowed"] is True

        # Windows OS USB policy toggle handles elevated or standard permissions cleanly
        os_pol = client.post("/api/v1/active-protection/usb/os-policy", headers=admin_hdr, json={"enable": True})
        assert os_pol.status_code == 200
        assert "mode" in os_pol.json()

        # 3. Data Tampering Protection & Automatic Clean-Version Recovery
        base_res = client.post(
            "/api/v1/active-protection/integrity/baseline",
            headers=admin_hdr,
            json={"file_name": "Trusted_Ledger.txt", "content_text": "Original Treasury Balance: 1000000\n"},
        )
        assert base_res.status_code == 201, base_res.text
        b_item = base_res.json()
        b_id = b_item["id"]
        assert b_item["integrity_status"] == "trusted"
        orig_hash = b_item["original_sha256"]

        tampered = client.post(f"/api/v1/active-protection/integrity/{b_id}/simulate-tamper", headers=admin_hdr)
        assert tampered.status_code == 200
        t_item = tampered.json()
        assert t_item["integrity_status"] == "modified"
        assert t_item["current_sha256"] != orig_hash
        assert "Unauthorized file modification" in t_item["alert_title"]

        recovered = client.post(f"/api/v1/active-protection/integrity/{b_id}/recover", headers=admin_hdr)
        assert recovered.status_code == 200
        r_item = recovered.json()
        assert r_item["integrity_status"] == "trusted"
        assert r_item["current_sha256"] == orig_hash
        assert Path(r_item["file_path"]).read_text(encoding="utf-8") == "Original Treasury Balance: 1000000\n"

        # 4. Unauthorized Application Protection
        ok_app = client.post(
            "/api/v1/active-protection/apps/check-access",
            headers=admin_hdr,
            json={"app_name": "sentineldlp_secure_viewer", "file_name": "Trusted_Ledger.txt", "device_id": "WIN-ACTIVE-01"},
        )
        assert ok_app.status_code == 200
        assert ok_app.json()["allowed"] is True

        bad_app = client.post(
            "/api/v1/active-protection/apps/check-access",
            headers=admin_hdr,
            json={"app_name": "unapproved_viewer.exe", "file_name": "Trusted_Ledger.txt", "device_id": "WIN-ACTIVE-01"},
        )
        assert bad_app.status_code == 200
        assert bad_app.json()["allowed"] is False
        assert bad_app.json()["alert_id"] is not None

        ov = client.get("/api/v1/active-protection/overview", headers=admin_hdr)
        assert ov.status_code == 200
        ov_data = ov.json()
        assert len(ov_data["usb_attempts"]) >= 2
        assert len(ov_data["integrity_baselines"]) >= 1
        assert len(ov_data["app_attempts"]) >= 2


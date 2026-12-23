"""Tests for Phase 4-5 capabilities: Honeyfiles, MITRE, CISA KEV, DNS tunneling, fingerprints, brute-force, session revocation, tamper-evident audit chain, predictive risk & simulations."""

import base64
from pathlib import Path
import sqlite3
import sys

from fastapi.testclient import TestClient
import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml_engine"))

from app.config import get_settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.threat_intel import fetch_cisa_kev_vulnerabilities  # noqa: E402


def test_dns_tunneling_and_privilege_escalation_indicators(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DLP_DATABASE_PATH", str(tmp_path / "p4_dns.db"))
    monkeypatch.setenv("DLP_AGENT_API_KEY", "test-api-key")
    monkeypatch.setenv("DLP_JWT_SECRET", "test-jwt-secret-long-key-32-chars!!")
    monkeypatch.setenv("DLP_ENABLE_LIVE_THREAT_INTEL", "false")
    get_settings.cache_clear()

    with TestClient(create_app()) as client:
        client.post("/api/v1/auth/register", json={"username": "p4user", "password": "pass1234"})
        tok = client.post("/api/v1/auth/login", json={"username": "p4user", "password": "pass1234"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}

        # 1. DNS tunneling high-entropy subdomain detection
        tun = client.post(
            "/api/v1/scanner/scan-link",
            headers=hdr,
            json={"url": "https://a9f3b8c2d1e4706958ab34cd12ef9807ab.exfil.evil.tk/beacon", "check_live_intel": False},
        )
        assert tun.status_code == 201
        tdata = tun.json()
        assert tdata["verdict"] == "malicious" and tdata["threat_score"] >= 74
        assert any(f["rule_id"] == "link_dns_tunneling_indicator" for f in tdata["findings"])

        # 2. Privilege escalation indicator detection in script upload
        payload = base64.b64encode(b"net localgroup administrators attacker /add\nwhoami /priv").decode("ascii")
        priv = client.post(
            "/api/v1/scanner/scan-file",
            headers=hdr,
            json={"file_name": "elevate.bat", "content_base64": payload, "check_live_intel": False},
        )
        assert priv.status_code == 201
        assert any(f["rule_id"] == "privilege_escalation_indicator" for f in priv.json()["findings"])

    get_settings.cache_clear()


def test_honeyfile_deception_renamed_duplicate_bulk_and_mitre(tmp_path: Path, monkeypatch) -> None:
    prot = tmp_path / "protected"
    prot.mkdir()
    monkeypatch.setenv("DLP_DATABASE_PATH", str(tmp_path / "p4_honey.db"))
    monkeypatch.setenv("DLP_PROTECTED_DIRS", str(prot))
    monkeypatch.setenv("DLP_AGENT_API_KEY", "test-api-key")
    monkeypatch.setenv("DLP_JWT_SECRET", "test-jwt-secret-long-key-32-chars!!")
    monkeypatch.setenv("DLP_BOOTSTRAP_FIRST_USER_ADMIN", "true")
    get_settings.cache_clear()

    with TestClient(create_app()) as client:
        client.post("/api/v1/auth/register", json={"username": "admin1", "password": "pass1234"})
        tok = client.post("/api/v1/auth/login", json={"username": "admin1", "password": "pass1234"}).json()["access_token"]
        hdr = {"Authorization": f"Bearer {tok}"}
        agent_hdr = {"X-API-Key": "test-api-key"}

        # 1. Deploy digital honeyfile decoy
        hf = client.post("/api/v1/honeyfiles", headers=hdr, json={"decoy_type": "employee_db"})
        assert hf.status_code == 201
        hdata = hf.json()
        decoy_path = Path(hdata["file_path"])
        assert decoy_path.exists()

        # 2. Copying decoy to USB triggers Priority-100 Deception Alert (T1005)
        ev = client.post(
            "/api/v1/events",
            headers=agent_hdr,
            json={
                "device_id": "WIN11-HONEY-TEST",
                "username": "insider_bob",
                "event_type": "usb_file_created",
                "source_channel": "usb_drive",
                "drive_letter": "E:",
                "file_name": "copied_payroll.csv",
                "file_sha256": hdata["sha256"],
                "occurred_at": "2026-12-23T08:00:00Z",
            },
        )
        assert ev.status_code == 201
        alert = ev.json()["alert"]
        assert alert["risk_score"] == 100 and alert["severity"] == "critical"
        assert "DECEPTION ALERT" in alert["title"]
        mitre_ids = {m["id"] for m in alert["evidence"]["mitre_techniques"]}
        assert "T1005" in mitre_ids and "T1052.001" in mitre_ids
        assert len(alert["evidence"]["shap_attribution"]) == 4

        hlist = client.get("/api/v1/honeyfiles", headers=hdr).json()
        assert hlist[0]["trigger_count"] == 1

        # 3. Renamed & duplicate confidential file fingerprint detection
        shared_sha = "f" * 64
        r1 = client.post(
            "/api/v1/events",
            headers=agent_hdr,
            json={
                "device_id": "WIN11-HONEY-TEST",
                "username": "bob",
                "event_type": "file_created",
                "source_channel": "protected_folder",
                "file_name": "Secret_Payroll.csv",
                "file_sha256": shared_sha,
                "ml_findings": {
                    "pii_entity_counts": {"IN_AADHAAR": 2},
                    "pii_score": 85.0,
                    "pii_findings": [],
                    "content_confidential_prob": 0.9,
                    "content_top_terms": [],
                },
                "occurred_at": "2026-12-23T08:01:00Z",
            },
        )
        assert r1.status_code == 201

        r2 = client.post(
            "/api/v1/events",
            headers=agent_hdr,
            json={
                "device_id": "WIN11-HONEY-TEST",
                "username": "bob",
                "event_type": "file_created",
                "source_channel": "protected_folder",
                "file_name": "harmless_notes.txt",
                "file_sha256": shared_sha,
                "occurred_at": "2026-12-23T08:02:00Z",
            },
        )
        assert r2.status_code == 201
        r2_al = r2.json()["alert"]
        assert "Renamed Confidential File Detected" in r2_al["title"]
        assert "renamed_sensitive_file_detected" in r2_al["evidence"]["policy_floors_applied"]

        # 4. Bulk file-copy burst detection (>= 5 file events within 60s)
        last_bulk = None
        for idx in range(5):
            last_bulk = client.post(
                "/api/v1/events",
                headers=agent_hdr,
                json={
                    "device_id": "WIN11-BULK",
                    "username": "bulk_user",
                    "event_type": "file_created",
                    "source_channel": "protected_folder",
                    "file_name": f"batch_{idx}.txt",
                    "occurred_at": "2026-12-23T08:03:00Z",
                },
            )
        assert last_bulk is not None and last_bulk.status_code == 201
        bulk_al = last_bulk.json()["alert"]
        assert "Bulk File-Copy Spike" in bulk_al["title"]
        assert "T1020" in {m["id"] for m in bulk_al["evidence"]["mitre_techniques"]}

        # Remove honeyfile cleanly
        del_r = client.delete(f"/api/v1/honeyfiles/{hdata['id']}", headers=hdr)
        assert del_r.status_code == 200
        assert not decoy_path.exists()

    get_settings.cache_clear()


def test_brute_force_jwt_revocation_tamper_audit_predictive_sim_export_backup(
    tmp_path: Path, monkeypatch
) -> None:
    db_file = tmp_path / "p5_all.db"
    monkeypatch.setenv("DLP_DATABASE_PATH", str(db_file))
    monkeypatch.setenv("DLP_AGENT_API_KEY", "test-api-key")
    monkeypatch.setenv("DLP_JWT_SECRET", "test-jwt-secret-long-key-32-chars!!")
    monkeypatch.setenv("DLP_BOOTSTRAP_FIRST_USER_ADMIN", "true")
    get_settings.cache_clear()

    # Verify CISA KEV catalog parser offline with mocked httpx
    def mock_cisa(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-99999",
                        "vendorProject": "Acme",
                        "product": "VPN Gateway",
                        "vulnerabilityName": "Auth Bypass",
                        "dateAdded": "2026-12-20",
                    }
                ]
            },
        )

    cisa_res = fetch_cisa_kev_vulnerabilities(
        limit=5, client=httpx.Client(transport=httpx.MockTransport(mock_cisa))
    )
    assert len(cisa_res) == 1 and cisa_res[0]["ioc_type"] == "cve"

    with TestClient(create_app()) as client:
        client.post("/api/v1/auth/register", json={"username": "admin_p5", "password": "goodpass123"})

        # 1. Brute-force 5 failed attempts triggers 429 + T1110 Critical Alert
        for _ in range(4):
            r_bad = client.post("/api/v1/auth/login", json={"username": "admin_p5", "password": "wrong"})
            assert r_bad.status_code == 401
        r_lock = client.post("/api/v1/auth/login", json={"username": "admin_p5", "password": "wrong"})
        assert r_lock.status_code == 429

        # Valid login resets failure streak and returns JWT
        tok1 = client.post("/api/v1/auth/login", json={"username": "admin_p5", "password": "goodpass123"}).json()["access_token"]
        hdr1 = {"Authorization": f"Bearer {tok1}"}
        alerts = client.get("/api/v1/alerts", headers=hdr1).json()
        assert any("Brute-Force Login Attack" in a["title"] for a in alerts)

        # 2. Alert timeline reconstruction + device trust & fingerprint
        tl = client.get(f"/api/v1/alerts/{alerts[0]['id']}/timeline", headers=hdr1)
        assert tl.status_code == 200 and tl.json()["mitre_techniques"]

        client.post(
            "/api/v1/devices/enroll",
            headers=hdr1,
            json={"device_id": "DEV-FP-01", "owner_username": "admin_p5", "os_platform": "Windows 11"},
        )
        devs = client.get("/api/v1/devices", headers=hdr1).json()
        fp_dev = next(d for d in devs if d["device_id"] == "DEV-FP-01")
        assert len(fp_dev["device_fingerprint"]) == 16 and fp_dev["trust_score"] == 100

        # 3. Predictive forecast & labeled controlled simulation
        fc = client.get("/api/v1/predictive/forecast", headers=hdr1)
        assert fc.status_code == 200
        assert "Presidio" in fc.json()["model_health"]["pii_engine"]

        sim = client.post(
            "/api/v1/simulations/run",
            headers=hdr1,
            json={"scenario": "ransomware_behavior", "persist_simulated_alert": True},
        )
        assert sim.status_code == 201
        sdata = sim.json()
        assert sdata["is_simulated"] is True and sdata["predicted_risk_score"] >= 90
        assert sdata["alert_id"] is not None

        # 4. Compliance exports & hot DB backup + hash-chain audit verify
        csv_rep = client.get("/api/v1/reports/export?format=csv", headers=hdr1)
        assert csv_rep.status_code == 200 and "alert_id,created_at" in csv_rep.text
        json_rep = client.get("/api/v1/reports/export?format=json", headers=hdr1)
        assert json_rep.status_code == 200 and json_rep.json()["summary"]["audit_chain_intact"] is True

        bk = client.post("/api/v1/system/backup", headers=hdr1)
        assert bk.status_code == 200 and Path(bk.json()["backup_path"]).exists()

        # Verify audit chain intact, then tamper a row and verify detection
        v_ok = client.get("/api/v1/audit-logs/verify", headers=hdr1).json()
        assert v_ok["intact"] is True and v_ok["chained_logs"] >= 3

        # 5. JWT single-session logout revocation & all-sessions invalidation
        assert client.post("/api/v1/auth/logout", headers=hdr1).status_code == 200
        assert client.get("/api/v1/auth/me", headers=hdr1).status_code == 401

        tok2 = client.post("/api/v1/auth/login", json={"username": "admin_p5", "password": "goodpass123"}).json()["access_token"]
        hdr2 = {"Authorization": f"Bearer {tok2}"}
        assert client.post("/api/v1/auth/revoke-sessions", headers=hdr2).status_code == 200
        assert client.get("/api/v1/auth/me", headers=hdr2).status_code == 401

        # Tamper-evident hash chain verification catches raw SQLite row edits
        raw_conn = sqlite3.connect(str(db_file))
        raw_conn.execute("UPDATE audit_logs SET action = 'tampered_action' WHERE id = (SELECT MIN(id) FROM audit_logs WHERE entry_hash != '')")
        raw_conn.commit()
        raw_conn.close()
        tok3 = client.post("/api/v1/auth/login", json={"username": "admin_p5", "password": "goodpass123"}).json()["access_token"]
        v_bad = client.get("/api/v1/audit-logs/verify", headers={"Authorization": f"Bearer {tok3}"}).json()
        assert v_bad["intact"] is False and v_bad["broken_at_id"] is not None

    get_settings.cache_clear()

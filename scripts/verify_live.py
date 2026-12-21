"""Self-contained live HTTP verification for SentinelDLP (invoked via `run verify`)."""

import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import uuid

import httpx

ROOT_DIR = Path(__file__).resolve().parents[1]
VENV_PY = ROOT_DIR / ".venv" / "Scripts" / "python.exe"


def main() -> None:
    run_dir = Path(tempfile.mkdtemp(prefix="sentinel_verify_"))
    protected_dir = run_dir / "protected_files"
    protected_dir.mkdir(parents=True, exist_ok=True)
    db_path = run_dir / "verify.db"

    port = 8775
    base_url = f"http://127.0.0.1:{port}"
    api_key = "verify-synthetic-api-key"
    jwt_secret = "verify-synthetic-jwt-secret"

    env = os.environ.copy()
    env["DLP_AGENT_API_KEY"] = api_key
    env["DLP_JWT_SECRET"] = jwt_secret
    env["DLP_DATABASE_PATH"] = str(db_path)
    env["DLP_BACKEND_URL"] = base_url
    env["DLP_PROTECTED_DIRS"] = str(protected_dir)
    env["DLP_ENABLE_DESKTOP_TOAST"] = "false"
    env["PYTHONPATH"] = f"{ROOT_DIR / 'agent'};{ROOT_DIR / 'ml_engine'}"

    backend_proc = subprocess.Popen(
        [str(VENV_PY), "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(ROOT_DIR / "backend"),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    agent_proc = None
    agent_err_path = run_dir / "agent.err.log"

    try:
        client = httpx.Client(base_url=base_url, timeout=3.0)
        for _ in range(30):
            try:
                if client.get("/health").status_code == 200:
                    break
            except Exception:
                pass
            time.sleep(0.3)
        else:
            raise RuntimeError("Backend failed health check.")

        client.post(
            "/api/v1/auth/register",
            json={"username": "verify_analyst", "password": "StrongPassword123"},
        )
        token = client.post(
            "/api/v1/auth/login",
            json={"username": "verify_analyst", "password": "StrongPassword123"},
        ).json()["access_token"]
        jwt_headers = {"Authorization": f"Bearer {token}"}

        agent_err = agent_err_path.open("w", encoding="utf-8")
        agent_proc = subprocess.Popen(
            [
                str(VENV_PY),
                "-m",
                "dlp_agent.main",
                "--monitored-dir",
                str(protected_dir),
                "--backend-url",
                base_url,
            ],
            cwd=str(ROOT_DIR),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=agent_err,
        )

        for _ in range(50):
            if agent_err_path.exists() and "Protecting directories:" in agent_err_path.read_text(
                encoding="utf-8", errors="ignore"
            ):
                break
            time.sleep(0.3)
        else:
            raise RuntimeError("Endpoint agent failed startup.")

        t0 = time.perf_counter()
        sample_file = protected_dir / f"payroll_{uuid.uuid4().hex[:6]}.txt"
        sample_file.write_text(
            "CONFIDENTIAL HR PAYROLL Salary INR 140000 PAN ABCPK1234F email employee@example.com",
            encoding="utf-8",
        )

        alerts = []
        for _ in range(30):
            alerts = client.get("/api/v1/alerts", headers=jwt_headers).json()
            if alerts:
                break
            time.sleep(0.2)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        if not alerts:
            raise RuntimeError("No alert generated within timeout.")

        alert_id = alerts[0]["id"]
        action = client.post(
            f"/api/v1/alerts/{alert_id}/action",
            json={"action": "simulate_block", "note": "Verified via cmd"},
            headers=jwt_headers,
        ).json()
        events = client.get("/api/v1/events", headers=jwt_headers).json()
        analytics = client.get("/api/v1/analytics/dashboard", headers=jwt_headers).json()

        # Verify File Upload Threat & Virus Scanner (EICAR detection) + History Cleanup
        eicar_b64 = base64.b64encode(
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        ).decode("ascii")
        scan_res = client.post(
            "/api/v1/scanner/scan-file",
            json={"file_name": "verify_eicar.txt", "content_base64": eicar_b64},
            headers=jwt_headers,
        ).json()
        cleanup_res = client.post(
            "/api/v1/history/cleanup",
            json={"scope": "file_scans"},
            headers=jwt_headers,
        ).json()

        print(
            json.dumps(
                {
                    "live_detection_ms": elapsed_ms,
                    "alert_id": alert_id,
                    "risk_score": alerts[0]["risk_score"],
                    "severity": alerts[0]["severity"],
                    "quarantine_status": action["alert"]["status"],
                    "redacted_excerpt": events[0]["redacted_excerpt"],
                    "enrolled_devices": len(analytics["devices"]),
                    "eicar_scan_verdict": scan_res["verdict"],
                    "eicar_scan_score": scan_res["threat_score"],
                    "cleanup_deleted_scans": cleanup_res["deleted"]["file_scans"],
                },
                indent=2,
            )
        )
    finally:
        if agent_proc is not None and agent_proc.poll() is None:
            agent_proc.terminate()
            agent_proc.wait(timeout=5)
        if backend_proc.poll() is None:
            backend_proc.terminate()
            backend_proc.wait(timeout=5)
        shutil.rmtree(run_dir, ignore_errors=True)


if __name__ == "__main__":
    main()

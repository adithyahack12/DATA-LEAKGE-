"""End-to-end integration test connecting Watchdog + Extractor + USB monitor to FastAPI + SQLite."""

from pathlib import Path
import time
from typing import Any

from fastapi.testclient import TestClient

from dlp_agent.usb_monitor import UsbDriveMonitor
from dlp_agent.watcher import DemoFolderWatcher, EventProcessingWorker
from dlp_ml.pii_detector import make_synthetic_aadhaar


def test_end_to_end_agent_to_backend_sqlite(
    api_client: TestClient,
    auth_headers: dict[str, str],
    tmp_path: Path,
) -> None:
    demo_dir = tmp_path / "demo_monitored"
    usb_dir = tmp_path / "simulated_usb"
    demo_dir.mkdir()
    usb_dir.mkdir()

    def send_via_test_client(payload: dict[str, Any]) -> dict[str, Any]:
        resp = api_client.post("/api/v1/events", json=payload, headers=auth_headers)
        resp.raise_for_status()
        return dict(resp.json())

    mounted: dict[str, Path] = {"Y:": usb_dir}
    worker = EventProcessingWorker(
        device_id="WIN11-E2E",
        username="e2e_user",
        send_fn=send_via_test_client,
        stabilize_timeout_seconds=1.5,
    )
    demo_watcher = DemoFolderWatcher(monitored_dir=demo_dir, worker=worker, debounce_seconds=0.1)
    usb_monitor = UsbDriveMonitor(
        device_id="WIN11-E2E",
        username="e2e_user",
        worker=worker,
        send_fn=send_via_test_client,
        poll_seconds=0.5,
        debounce_seconds=0.1,
        drive_provider=lambda: dict(mounted),
    )

    worker.start()
    demo_watcher.start()
    usb_monitor.poll_once()
    try:
        (demo_dir / "normal_notes.txt").write_text("Regular project standup agenda notes", encoding="utf-8")
        synthetic_aadhaar = make_synthetic_aadhaar("23456789012")
        (usb_dir / "synthetic_pan_export.csv").write_text(
            f"name,pan,aadhaar\nSynthetic User,ABCPK1234F,{synthetic_aadhaar}\n",
            encoding="utf-8",
        )

        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            worker.join()
            alerts = api_client.get("/api/v1/alerts", headers=auth_headers).json()
            events = api_client.get("/api/v1/events", headers=auth_headers).json()
            if len(events) >= 3 and any(a["severity"] == "critical" for a in alerts):
                break
            time.sleep(0.1)

        events = api_client.get("/api/v1/events", headers=auth_headers).json()
        alerts = api_client.get("/api/v1/alerts", headers=auth_headers).json()
        stats = api_client.get("/api/v1/stats", headers=auth_headers).json()

        assert any(e["source_channel"] == "demo_folder" and e["file_name"] == "normal_notes.txt" for e in events)
        usb_event = next(
            e for e in events if e["source_channel"] == "usb_drive" and e["file_name"] == "synthetic_pan_export.csv"
        )
        # Ensure raw PII never reaches backend event excerpt.
        assert "ABCPK1234F" not in (usb_event.get("redacted_excerpt") or "")
        assert synthetic_aadhaar.replace(" ", "") not in (usb_event.get("redacted_excerpt") or "")

        critical_alerts = [a for a in alerts if a["severity"] == "critical"]
        assert critical_alerts
        assert critical_alerts[0]["risk_score"] >= 85
        assert critical_alerts[0]["evidence"]["pii_entity_counts"]["IN_PAN"] >= 1
        assert critical_alerts[0]["evidence"]["pii_entity_counts"]["IN_AADHAAR"] >= 1
        assert stats["total_alerts"] >= 2
        assert stats["usb_events"] >= 2
    finally:
        usb_monitor.stop()
        demo_watcher.stop()
        worker.join()
        worker.stop()

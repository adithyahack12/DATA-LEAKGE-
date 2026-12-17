"""Tests for demo folder watchdog events, safety guards, and USB monitoring."""

from pathlib import Path
import time
from typing import Any

import pytest

from dlp_agent.config import AgentSettings
from dlp_agent.usb_monitor import UsbDriveMonitor
from dlp_agent.watcher import DemoFolderWatcher, EventProcessingWorker


def test_config_rejects_drive_root_and_system_dirs() -> None:
    with pytest.raises(ValueError, match="Refusing to monitor"):
        AgentSettings(monitored_dir="C:\\", agent_api_key="x").resolve_monitored_dir()

    with pytest.raises(ValueError, match="Refusing to monitor"):
        AgentSettings(monitored_dir="C:\\Windows", agent_api_key="x").resolve_monitored_dir()


def test_demo_watcher_captures_created_modified_moved_and_ignores_temp(tmp_path: Path) -> None:
    demo_dir = tmp_path / "demo_monitored"
    demo_dir.mkdir()
    sent_payloads: list[dict[str, Any]] = []

    worker = EventProcessingWorker(
        device_id="WIN11-TEST",
        username="tester",
        send_fn=lambda payload: sent_payloads.append(payload) or {"ok": True},
        stabilize_timeout_seconds=1.5,
    )
    watcher = DemoFolderWatcher(monitored_dir=demo_dir, worker=worker, debounce_seconds=0.1)
    worker.start()
    watcher.start()
    try:
        # Ignored Office lock file should produce no event.
        (demo_dir / "~$locked.docx").write_text("temp", encoding="utf-8")

        doc = demo_dir / "report.txt"
        doc.write_text("initial text", encoding="utf-8")

        # Wait until file_created has stabilized and been dispatched before modifying/renaming.
        create_deadline = time.monotonic() + 3.0
        while time.monotonic() < create_deadline:
            worker.join()
            if any(p["event_type"] == "file_created" for p in sent_payloads):
                break
            time.sleep(0.05)

        doc.write_text("initial text updated", encoding="utf-8")
        mod_deadline = time.monotonic() + 3.0
        while time.monotonic() < mod_deadline:
            worker.join()
            if any(p["event_type"] == "file_modified" for p in sent_payloads):
                break
            time.sleep(0.05)

        moved = demo_dir / "report_renamed.txt"
        doc.replace(moved)

        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            worker.join()
            event_types = {p["event_type"] for p in sent_payloads}
            if {"file_created", "file_modified", "file_moved"}.issubset(event_types):
                break
            time.sleep(0.1)

        event_types = [p["event_type"] for p in sent_payloads]
        names = [p["file_name"] for p in sent_payloads]
        assert "file_created" in event_types
        assert "file_modified" in event_types
        assert "file_moved" in event_types
        assert "~$locked.docx" not in names
    finally:
        watcher.stop()
        worker.join()
        worker.stop()


def test_usb_monitor_detects_mount_file_write_and_unmount(tmp_path: Path) -> None:
    fake_usb = tmp_path / "usb_e"
    fake_usb.mkdir()
    mounted: dict[str, Path] = {}
    sent_payloads: list[dict[str, Any]] = []

    worker = EventProcessingWorker(
        device_id="WIN11-TEST",
        username="tester",
        send_fn=lambda payload: sent_payloads.append(payload) or {"ok": True},
        stabilize_timeout_seconds=1.5,
    )
    monitor = UsbDriveMonitor(
        device_id="WIN11-TEST",
        username="tester",
        worker=worker,
        send_fn=lambda payload: sent_payloads.append(payload) or {"ok": True},
        poll_seconds=0.2,
        debounce_seconds=0.1,
        drive_provider=lambda: dict(mounted),
    )

    worker.start()
    try:
        mounted["Z:"] = fake_usb
        monitor.poll_once()
        assert "Z:" in monitor.active_drives

        # Write a file onto the simulated USB drive.
        (fake_usb / "copied_secret.txt").write_text("synthetic usb export", encoding="utf-8")

        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            worker.join()
            if any(p["event_type"] in ("usb_file_created", "usb_file_modified") for p in sent_payloads):
                break
            time.sleep(0.1)

        mounted.clear()
        monitor.poll_once()
        assert monitor.active_drives == set()

        types = [p["event_type"] for p in sent_payloads]
        assert "usb_connected" in types
        assert "usb_disconnected" in types
        assert any(t in ("usb_file_created", "usb_file_modified") for t in types)
    finally:
        monitor.stop()
        worker.join()
        worker.stop()

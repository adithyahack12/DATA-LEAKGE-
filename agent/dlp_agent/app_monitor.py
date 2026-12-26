"""Windows user-mode application process monitor for flagged transfer/archiving tools."""

import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import logging
import sys
import threading
from typing import Any, Callable
from uuid import uuid4

from dlp_agent.linux_monitor import list_linux_process_names
from dlp_agent.notifier import show_windows_toast

logger = logging.getLogger(__name__)

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def list_windows_process_names() -> set[str]:
    """Enumerate running process executable names (lowercase) via Win32 Toolhelp32 API."""
    if sys.platform != "win32":
        return set()

    kernel32 = ctypes.windll.kernel32
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        return set()

    names: set[str] = set()
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        if kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            while True:
                if entry.szExeFile:
                    names.add(str(entry.szExeFile).lower())
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snapshot)
    return names


class ApplicationMonitor:
    """Polls active applications and flags watched file-transfer or archiving tools."""

    def __init__(
        self,
        *,
        device_id: str,
        username: str,
        watched_apps: list[str],
        send_fn: Callable[[dict[str, Any]], dict[str, Any]],
        poll_seconds: float = 5.0,
        enable_desktop_toast: bool = False,
        process_provider: Callable[[], set[str]] | None = None,
    ) -> None:
        self._device_id = device_id
        self._username = username
        self._watched = {app.strip().lower() for app in watched_apps if app.strip()}
        self._send_fn = send_fn
        self._poll_seconds = poll_seconds
        self._enable_desktop_toast = enable_desktop_toast
        self._process_provider = process_provider or (
            list_linux_process_names
            if sys.platform.startswith("linux")
            else list_windows_process_names
        )
        self._active_flagged: set[str] = set()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def active_flagged_apps(self) -> set[str]:
        """Return currently running flagged transfer applications."""
        return set(self._active_flagged)

    def poll_once(self) -> None:
        """Compare running processes against watched transfer/archiving executables."""
        running = {p.lower() for p in self._process_provider()}
        detected_now = running & self._watched

        newly_launched = detected_now - self._active_flagged
        for app_name in sorted(newly_launched):
            payload: dict[str, Any] = {
                "event_uuid": str(uuid4()),
                "device_id": self._device_id,
                "username": self._username,
                "event_type": "app_policy_alert",
                "source_channel": "application",
                "file_name": app_name,
                "file_path": app_name,
                "extraction_status": "process_detected",
                "redacted_excerpt": f"Flagged transfer/archiving application launched: {app_name}",
                "metadata": {"process_name": app_name},
                "occurred_at": datetime.now(timezone.utc).isoformat(),
            }
            try:
                res = self._send_fn(payload)
                if self._enable_desktop_toast and isinstance(res, dict):
                    alert = res.get("alert")
                    if isinstance(alert, dict):
                        show_windows_toast(
                            "SentinelDLP: Application Security Alert",
                            f"{self._username} launched {app_name} (Score: {alert.get('risk_score')})",
                        )
            except Exception as exc:
                logger.warning("Failed sending app policy event for %s: %s", app_name, exc)

        self._active_flagged = detected_now

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.poll_once()
        self._thread = threading.Thread(target=self._run_loop, name="dlp-app-monitor", daemon=True)
        self._thread.start()

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self._poll_seconds):
            try:
                self.poll_once()
            except Exception as exc:
                logger.warning("Application poll error: %s", exc)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

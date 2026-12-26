"""Windows removable USB drive detection and live file-write watcher attachment."""

import ctypes
from datetime import datetime, timezone
import logging
from pathlib import Path
import sys
import threading
from typing import Any, Callable
from uuid import uuid4

from watchdog.observers import Observer

from dlp_agent.linux_monitor import list_linux_removable_mounts
from dlp_agent.watcher import EndpointFileEventHandler, EventProcessingWorker

logger = logging.getLogger(__name__)

DRIVE_REMOVABLE = 2


def list_windows_removable_drives() -> dict[str, Path]:
    """Return mapping of drive letter (e.g. 'E:') to root Path for removable Windows drives."""
    if sys.platform != "win32":
        return {}

    kernel32 = ctypes.windll.kernel32
    bitmask = kernel32.GetLogicalDrives()
    drives: dict[str, Path] = {}
    for index in range(26):
        if not (bitmask & (1 << index)):
            continue
        letter = f"{chr(ord('A') + index)}:"
        root = f"{letter}\\"
        drive_type = kernel32.GetDriveTypeW(root)
        if drive_type == DRIVE_REMOVABLE:
            root_path = Path(root)
            if root_path.exists():
                drives[letter] = root_path
    return drives


class UsbDriveMonitor:
    """Polls for removable drives and attaches Watchdog observers for USB file writes."""

    def __init__(
        self,
        *,
        device_id: str,
        username: str,
        worker: EventProcessingWorker,
        send_fn: Callable[[dict[str, Any]], dict[str, Any]],
        poll_seconds: float = 2.0,
        debounce_seconds: float = 0.75,
        drive_provider: Callable[[], dict[str, Path]] | None = None,
    ) -> None:
        self._device_id = device_id
        self._username = username
        self._worker = worker
        self._send_fn = send_fn
        self._poll_seconds = poll_seconds
        self._debounce_seconds = debounce_seconds
        self._drive_provider = drive_provider or (
            list_linux_removable_mounts
            if sys.platform.startswith("linux")
            else list_windows_removable_drives
        )
        self._active_watches: dict[str, tuple[Observer, Path]] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._usb_blocked: bool = False
        self._usb_block_reason: str = ""

    @property
    def active_drives(self) -> set[str]:
        """Return currently attached removable drive letters."""
        return set(self._active_watches.keys())

    @property
    def usb_blocked(self) -> bool:
        """Return True when removable USB write-blocking policy is active."""
        return self._usb_blocked

    def set_usb_blocked(self, blocked: bool, reason: str = "") -> dict[str, Any]:
        """Enable or lift active removable USB write-guard policy on attached drives."""
        self._usb_blocked = bool(blocked)
        self._usb_block_reason = reason.strip()
        event_type = "usb_write_blocked" if self._usb_blocked else "usb_write_unblocked"
        for letter, (_, root_path) in self._active_watches.items():
            self._emit_device_event(event_type, letter, root_path)
        return {
            "usb_blocked": self._usb_blocked,
            "active_drives": sorted(self._active_watches.keys()),
            "reason": self._usb_block_reason,
            "enforcement_mode": "agent_usb_policy_guard",
        }

    def _emit_device_event(self, event_type: str, drive_letter: str, root_path: Path) -> None:
        payload: dict[str, Any] = {
            "event_uuid": str(uuid4()),
            "device_id": self._device_id,
            "username": self._username,
            "event_type": event_type,
            "source_channel": "usb_device",
            "file_path": str(root_path),
            "drive_letter": drive_letter,
            "extraction_status": "not_applicable",
            "metadata": {"root_path": str(root_path)},
            "occurred_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            self._send_fn(payload)
        except Exception as exc:
            logger.warning("Failed sending USB device event %s (%s): %s", event_type, drive_letter, exc)

    def poll_once(self) -> None:
        """Reconcile currently mounted removable drives against active Watchdog observers."""
        current = self._drive_provider()

        # Attach newly mounted removable drives.
        for letter, root_path in current.items():
            if letter in self._active_watches:
                continue
            handler = EndpointFileEventHandler(
                worker=self._worker,
                source_channel="usb_drive",
                drive_letter=letter,
                debounce_seconds=self._debounce_seconds,
            )
            observer = Observer()
            observer.schedule(handler, str(root_path), recursive=True)
            observer.start()
            self._active_watches[letter] = (observer, root_path)
            logger.info("Attached USB write watcher to %s (%s)", letter, root_path)
            self._emit_device_event("usb_connected", letter, root_path)
            if self._usb_blocked:
                self._emit_device_event("usb_write_blocked", letter, root_path)

        # Detach removed drives.
        removed = [letter for letter in self._active_watches if letter not in current]
        for letter in removed:
            observer, root_path = self._active_watches.pop(letter)
            observer.stop()
            observer.join(timeout=3.0)
            logger.info("Detached USB write watcher from %s", letter)
            self._emit_device_event("usb_disconnected", letter, root_path)

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.poll_once()
        self._thread = threading.Thread(target=self._run_loop, name="dlp-usb-monitor", daemon=True)
        self._thread.start()

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self._poll_seconds):
            try:
                self.poll_once()
            except Exception as exc:
                logger.warning("USB poll error: %s", exc)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        for letter in list(self._active_watches.keys()):
            observer, _ = self._active_watches.pop(letter)
            observer.stop()
            observer.join(timeout=3.0)

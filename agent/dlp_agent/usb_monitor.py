"""Windows removable USB drive & PnP/MTP device detection and live file-write watcher attachment."""

import ctypes
from datetime import datetime, timezone
import logging
from pathlib import Path
import re
import sys
import threading
from typing import Any, Callable
from uuid import uuid4

from watchdog.observers import Observer

from dlp_agent.linux_monitor import list_linux_removable_mounts
from dlp_agent.watcher import EndpointFileEventHandler, EventProcessingWorker

logger = logging.getLogger(__name__)

DRIVE_REMOVABLE = 2


def list_linux_pnp_usb_devices(
    usb_bus_root: Path = Path("/sys/bus/usb/devices"),
) -> dict[str, dict[str, str]]:
    """Discover USB-plugged phones, MTP devices, and peripherals from Linux sysfs."""
    if not usb_bus_root.exists() or not usb_bus_root.is_dir():
        return {}
    out: dict[str, dict[str, str]] = {}
    try:
        for dev_dir in sorted(usb_bus_root.iterdir()):
            prod_f = dev_dir / "product"
            if not prod_f.exists():
                continue
            try:
                vid = (dev_dir / "idVendor").read_text(encoding="utf-8", errors="ignore").strip().lower()
                if vid == "1d6b":  # Linux Foundation USB root hub
                    continue
                pid = (dev_dir / "idProduct").read_text(encoding="utf-8", errors="ignore").strip().lower()
                name = prod_f.read_text(encoding="utf-8", errors="ignore").strip()
                mfg = ""
                if (dev_dir / "manufacturer").exists():
                    mfg = (dev_dir / "manufacturer").read_text(encoding="utf-8", errors="ignore").strip()
                if name:
                    key = f"LINUX-USB:{vid}:{pid}:{dev_dir.name}"
                    cls = "Android/MTP" if any(k in f"{name} {mfg}".lower() for k in ("android", "phone", "vivo", "samsung", "xiaomi", "pixel", "oneplus", "realme", "oppo", "mtp")) else "USB Peripheral"
                    out[key] = {
                        "pnp_id": key,
                        "name": name,
                        "manufacturer": mfg or "USB Device",
                        "device_class": cls,
                        "transport": "USB Sysfs",
                    }
            except OSError:
                continue
    except OSError:
        return out
    return out


def list_windows_pnp_usb_devices() -> dict[str, dict[str, str]]:
    """Discover connected Windows WPD/MTP phones, tablets, USB disks & ADB hardware via fast winreg Enum."""
    if sys.platform != "win32":
        return {}
    try:
        import winreg
    except ImportError:
        return {}

    service_classes = (
        ("WUDFRd", "WPD/MTP Portable Device", "MTP/WPD USB"),
        ("USBSTOR", "USB Storage Device", "USB Mass Storage"),
        ("WinUsb", "Android/ADB USB Device", "USB WinUSB/ADB"),
    )
    out: dict[str, dict[str, str]] = {}
    for svc_name, dev_class, transport in service_classes:
        enum_path = rf"SYSTEM\CurrentControlSet\Services\{svc_name}\Enum"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, enum_path, 0, winreg.KEY_READ) as ek:
                count_val, _ = winreg.QueryValueEx(ek, "Count")
                count = min(int(count_val or 0), 32)
                for idx in range(count):
                    try:
                        inst_id, _ = winreg.QueryValueEx(ek, str(idx))
                        inst_str = str(inst_id or "").strip()
                        if not inst_str:
                            continue
                        name = ""
                        mfg = ""
                        dev_key_path = rf"SYSTEM\CurrentControlSet\Enum\{inst_str}"
                        try:
                            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, dev_key_path, 0, winreg.KEY_READ) as dk:
                                for k in ("FriendlyName", "DeviceDesc"):
                                    try:
                                        raw_v, _ = winreg.QueryValueEx(dk, k)
                                        cleaned = re.sub(r"^@[^;]+;", "", str(raw_v or "")).strip()
                                        if cleaned:
                                            name = cleaned
                                            break
                                    except OSError:
                                        pass
                                try:
                                    raw_m, _ = winreg.QueryValueEx(dk, "Mfg")
                                    mfg = re.sub(r"^@[^;]+;", "", str(raw_m or "")).strip()
                                except OSError:
                                    pass
                        except OSError:
                            pass
                        # Strip internal Root\ / ACPI noise when inspecting USB PnP
                        if inst_str.upper().startswith(("ROOT\\", "ACPI\\", "SWD\\PRINTENUM")):
                            continue
                        out[inst_str] = {
                            "pnp_id": inst_str,
                            "name": name or inst_str.split("\\")[-1],
                            "manufacturer": mfg or "USB / Portable Hardware",
                            "device_class": dev_class,
                            "transport": transport,
                        }
                    except OSError:
                        continue
        except OSError:
            continue
    return out


def list_connected_pnp_usb_devices() -> dict[str, dict[str, str]]:
    """Return active PnP/MTP USB-attached phones, tablets, disks, or peripherals without requiring drive letters."""
    if sys.platform.startswith("linux"):
        return list_linux_pnp_usb_devices()
    if sys.platform == "win32":
        return list_windows_pnp_usb_devices()
    return {}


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
        pnp_provider: Callable[[], dict[str, dict[str, str]]] | None = None,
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
        self._pnp_provider = pnp_provider or list_connected_pnp_usb_devices
        self._active_watches: dict[str, tuple[Observer, Path]] = {}
        self._active_pnp: dict[str, dict[str, str]] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._usb_blocked: bool = False
        self._usb_block_reason: str = ""

    @property
    def active_drives(self) -> set[str]:
        """Return currently attached removable drive letters."""
        return set(self._active_watches.keys())

    @property
    def active_pnp_devices(self) -> dict[str, dict[str, str]]:
        """Return currently attached PnP/MTP USB devices (including phones without drive letters)."""
        return dict(self._active_pnp)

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

    def _emit_device_event(
        self,
        event_type: str,
        drive_letter: str,
        root_path: Path | str,
        *,
        file_name: str | None = None,
        excerpt: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "event_uuid": str(uuid4()),
            "device_id": self._device_id,
            "username": self._username,
            "event_type": event_type,
            "source_channel": "usb_device",
            "file_path": str(root_path),
            "file_name": file_name,
            "drive_letter": drive_letter,
            "extraction_status": "not_applicable",
            "redacted_excerpt": excerpt,
            "metadata": metadata or {"root_path": str(root_path)},
            "occurred_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            self._send_fn(payload)
        except Exception as exc:
            logger.warning("Failed sending USB device event %s (%s): %s", event_type, drive_letter, exc)

    def poll_once(self) -> None:
        """Reconcile currently mounted removable drives & PnP/MTP USB hardware against active watchers."""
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

        # Reconcile PnP/MTP USB hardware (Android phones, tablets, USB devices without drive letters).
        try:
            pnp_now = self._pnp_provider()
        except Exception as exc:
            logger.debug("PnP USB poll skipped: %s", exc)
            pnp_now = self._active_pnp

        for pnp_id, info in pnp_now.items():
            if pnp_id in self._active_pnp:
                continue
            self._active_pnp[pnp_id] = info
            dev_name = str(info.get("name") or pnp_id)
            mfg = str(info.get("manufacturer") or "")
            dcls = str(info.get("device_class") or "USB Device")
            self._emit_device_event(
                "usb_connected",
                "MTP/USB",
                pnp_id,
                file_name=dev_name,
                excerpt=f"USB/MTP Hardware Attached: {dev_name} ({mfg}, {dcls})",
                metadata=info,
            )

        removed_pnp = [pid for pid in self._active_pnp if pid not in pnp_now]
        for pid in removed_pnp:
            info = self._active_pnp.pop(pid)
            dev_name = str(info.get("name") or pid)
            self._emit_device_event(
                "usb_disconnected",
                "MTP/USB",
                pid,
                file_name=dev_name,
                excerpt=f"USB/MTP Hardware Detached: {dev_name}",
                metadata=info,
            )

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

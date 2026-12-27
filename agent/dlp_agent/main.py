"""CLI entrypoint for the SentinelDLP Windows endpoint monitoring agent."""

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import urlparse

from dlp_agent.app_monitor import ApplicationMonitor
from dlp_agent.bluetooth_relay import BluetoothFallbackRelay
from dlp_agent.client import BackendClient
from dlp_agent.clipboard_monitor import ClipboardMonitor
from dlp_agent.config import AgentSettings, get_agent_settings
from dlp_agent.device_scanner import remove_agent_unwanted_files, run_agent_device_sweep
from dlp_agent.enrollment import load_enrolled_identity
from dlp_agent.network_monitor import NetworkEgressMonitor
from dlp_agent.usb_monitor import UsbDriveMonitor
from dlp_agent.watcher import EventProcessingWorker, ProtectedFoldersWatcher
from dlp_agent.websocket_client import AgentWebSocketClient

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.loader import get_content_classifier, get_pii_detector  # noqa: E402

logger = logging.getLogger("dlp_agent")


class EndpointAgent:
    """Coordinates protected folder monitoring, USB drive monitoring, and application watching."""

    def __init__(self, settings: AgentSettings) -> None:
        enrolled = load_enrolled_identity(Path(settings.identity_file))
        if enrolled and not settings.device_token.strip():
            updates: dict[str, Any] = {
                "device_token": enrolled["device_token"],
                "command_hmac_secret": enrolled.get("command_hmac_secret", ""),
                "device_id": enrolled.get("device_id", settings.device_id),
            }
            if enrolled.get("server_url") and settings.backend_url == "http://127.0.0.1:8000":
                updates["backend_url"] = enrolled["server_url"]
            if enrolled.get("ca_cert_path") and not settings.tls_ca_bundle:
                updates["tls_ca_bundle"] = enrolled["ca_cert_path"]
            settings = settings.model_copy(update=updates)

        self.settings = settings
        self.protected_dirs: list[Path] = settings.resolve_protected_dirs()
        self.watched_apps: list[str] = settings.resolve_watched_apps()
        ca_raw = (settings.tls_ca_bundle or "").strip()
        verify_arg: str | bool = ca_raw if ca_raw and Path(ca_raw).exists() else True
        self._signing_secret = (
            settings.command_hmac_secret.strip() or settings.agent_api_key.strip()
        )
        self.client = BackendClient(
            backend_url=settings.backend_url,
            api_key=settings.agent_api_key,
            device_token=settings.device_token,
            timeout_seconds=settings.request_timeout_seconds,
            offline_queue_path=Path(__file__).resolve().parents[2] / "agent" / "offline_queue.jsonl",
            verify=verify_arg,
        )
        self.worker = EventProcessingWorker(
            device_id=settings.device_id,
            username=settings.username,
            send_fn=self.client.send_event,
            stabilize_timeout_seconds=settings.write_stabilize_timeout_seconds,
            enable_desktop_toast=settings.enable_desktop_toast,
        )
        self.folder_watcher = ProtectedFoldersWatcher(
            protected_dirs=self.protected_dirs,
            worker=self.worker,
            debounce_seconds=settings.debounce_seconds,
        )
        self.usb_monitor = UsbDriveMonitor(
            device_id=settings.device_id,
            username=settings.username,
            worker=self.worker,
            send_fn=self.client.send_event,
            poll_seconds=settings.usb_poll_seconds,
            debounce_seconds=settings.debounce_seconds,
        )
        self.app_monitor = (
            ApplicationMonitor(
                device_id=settings.device_id,
                username=settings.username,
                watched_apps=self.watched_apps,
                send_fn=self.client.send_event,
                poll_seconds=settings.app_poll_seconds,
                enable_desktop_toast=settings.enable_desktop_toast,
            )
            if settings.enable_app_monitor
            else None
        )
        self.clipboard_monitor = (
            ClipboardMonitor(
                device_id=settings.device_id,
                username=settings.username,
                send_fn=self.client.send_event,
                poll_seconds=settings.clipboard_poll_seconds,
                enable_desktop_toast=settings.enable_desktop_toast,
            )
            if settings.enable_clipboard_monitor
            else None
        )
        self.network_monitor = (
            NetworkEgressMonitor(
                device_id=settings.device_id,
                username=settings.username,
                watched_apps=self.watched_apps,
                send_fn=self.client.send_event,
                poll_seconds=settings.network_poll_seconds,
                burst_bytes_threshold=settings.network_burst_bytes_threshold,
                enable_desktop_toast=settings.enable_desktop_toast,
            )
            if settings.enable_network_monitor
            else None
        )
        self._stop_event = threading.Event()
        self._cmd_thread: threading.Thread | None = None
        self._power_lock = threading.Lock()
        self._protection_enabled = True
        self._monitors_running = False
        self._cached_policy: dict[str, Any] = {}
        self._device_isolated: bool = False
        self._bluetooth_relay = BluetoothFallbackRelay(on_payload=self._handle_bluetooth_payload)
        self._ws_client = (
            AgentWebSocketClient(
                backend_url=settings.backend_url,
                device_id=settings.device_id,
                device_token=settings.device_token,
                api_key=settings.agent_api_key,
                ca_cert_path=ca_raw,
                on_command=self._handle_signed_command,
                on_power_change=self.set_protection_enabled,
            )
            if settings.enable_ws_agent
            else None
        )
        self._quarantine_dir = Path(__file__).resolve().parents[2] / "quarantine_demo"
        self._seen_command_nonces: set[str] = set()

    def _build_monitors(self) -> None:
        self.folder_watcher = ProtectedFoldersWatcher(
            protected_dirs=self.protected_dirs,
            worker=self.worker,
            debounce_seconds=self.settings.debounce_seconds,
        )
        self.usb_monitor = UsbDriveMonitor(
            device_id=self.settings.device_id,
            username=self.settings.username,
            worker=self.worker,
            send_fn=self.client.send_event,
            poll_seconds=self.settings.usb_poll_seconds,
            debounce_seconds=self.settings.debounce_seconds,
        )
        self.app_monitor = (
            ApplicationMonitor(
                device_id=self.settings.device_id,
                username=self.settings.username,
                watched_apps=self.watched_apps,
                send_fn=self.client.send_event,
                poll_seconds=self.settings.app_poll_seconds,
                enable_desktop_toast=self.settings.enable_desktop_toast,
            )
            if self.settings.enable_app_monitor
            else None
        )
        self.clipboard_monitor = (
            ClipboardMonitor(
                device_id=self.settings.device_id,
                username=self.settings.username,
                send_fn=self.client.send_event,
                poll_seconds=self.settings.clipboard_poll_seconds,
                enable_desktop_toast=self.settings.enable_desktop_toast,
            )
            if self.settings.enable_clipboard_monitor
            else None
        )
        self.network_monitor = (
            NetworkEgressMonitor(
                device_id=self.settings.device_id,
                username=self.settings.username,
                watched_apps=self.watched_apps,
                send_fn=self.client.send_event,
                poll_seconds=self.settings.network_poll_seconds,
                burst_bytes_threshold=self.settings.network_burst_bytes_threshold,
                enable_desktop_toast=self.settings.enable_desktop_toast,
            )
            if self.settings.enable_network_monitor
            else None
        )

    def _start_monitors(self) -> None:
        if self._monitors_running:
            return
        self.folder_watcher.start()
        self.usb_monitor.start()
        if self.app_monitor is not None:
            self.app_monitor.start()
        if self.clipboard_monitor is not None:
            self.clipboard_monitor.start()
        if self.network_monitor is not None:
            self.network_monitor.start()
        self._monitors_running = True

    def _stop_monitors(self) -> None:
        if not self._monitors_running:
            return
        if self.network_monitor is not None:
            self.network_monitor.stop()
        if self.clipboard_monitor is not None:
            self.clipboard_monitor.stop()
        if self.app_monitor is not None:
            self.app_monitor.stop()
        self.usb_monitor.stop()
        self.folder_watcher.stop()
        self._monitors_running = False

    def set_protection_enabled(self, enabled: bool) -> None:
        """Pause or resume endpoint monitoring watchers cleanly without dropping management channel."""
        with self._power_lock:
            desired = bool(enabled)
            if desired == self._protection_enabled and desired == self._monitors_running:
                return
            self._protection_enabled = desired
            if desired:
                if not self._monitors_running:
                    self._build_monitors()
                    self._start_monitors()
                logger.info("SentinelDLP protection turned ON (monitors resumed).")
            else:
                self._stop_monitors()
                logger.info("SentinelDLP protection turned OFF (monitors paused in standby).")

    def _handle_bluetooth_payload(self, data: dict[str, Any]) -> dict[str, Any]:
        """Forward paired Bluetooth fallback telemetry or event frames cleanly to backend/offline queue."""
        try:
            if "event_type" in data and "device_id" in data:
                return self.client.send_event(data)
            return {"accepted": True, "relayed_at": datetime.now(timezone.utc).isoformat()}
        except Exception as exc:
            return {"accepted": False, "error": str(exc)}

    def _detect_host_oem_brand_model(self) -> tuple[str, str]:
        """Read exact OEM company & model on Windows/Linux cleanly without guessing."""
        if sys.platform == "win32":
            try:
                import winreg

                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS"
                ) as k:
                    mfg, _ = winreg.QueryValueEx(k, "SystemManufacturer")
                    prod, _ = winreg.QueryValueEx(k, "SystemProductName")
                    return str(mfg or "").strip(), str(prod or "").strip()
            except Exception:
                return "", ""
        if sys.platform.startswith("linux"):
            try:
                v = Path("/sys/class/dmi/id/sys_vendor").read_text(encoding="utf-8", errors="ignore").strip()
                p = Path("/sys/class/dmi/id/product_name").read_text(encoding="utf-8", errors="ignore").strip()
                return v, p
            except Exception:
                return "", ""
        return "", ""

    def _resolve_within_protected_dirs(self, raw_path: str) -> Path:
        if not raw_path or not str(raw_path).strip():
            raise ValueError("Missing file_path for remote command.")
        candidate = Path(raw_path).expanduser().resolve()
        if not any(candidate.is_relative_to(root) for root in self.protected_dirs):
            raise ValueError(
                f"Refusing path outside configured protected_dirs: {candidate}"
            )
        return candidate

    def _quarantine_index_path(self) -> Path:
        return self._quarantine_dir / ".quarantine_index.json"

    def _load_quarantine_index(self) -> dict[str, str]:
        idx_path = self._quarantine_index_path()
        if not idx_path.exists():
            return {}
        try:
            data = json.loads(idx_path.read_text(encoding="utf-8"))
            return dict(data) if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_quarantine_index(self, mapping: dict[str, str]) -> None:
        self._quarantine_dir.mkdir(parents=True, exist_ok=True)
        self._quarantine_index_path().write_text(
            json.dumps(mapping, indent=2), encoding="utf-8"
        )

    def _execute_remote_quarantine(self, raw_file_path: str, reason: str = "") -> dict[str, Any]:
        src = self._resolve_within_protected_dirs(raw_file_path)
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"Protected file not found: {src}")
        self._quarantine_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        q_name = f"remote_{stamp}_{src.name}"
        dest = (self._quarantine_dir / q_name).resolve()
        cnt = 1
        while dest.exists():
            q_name = f"remote_{stamp}_{cnt}_{src.name}"
            dest = (self._quarantine_dir / q_name).resolve()
            cnt += 1
        shutil.move(str(src), str(dest))
        idx = self._load_quarantine_index()
        idx[q_name] = str(src)
        self._save_quarantine_index(idx)
        return {
            "quarantine_name": q_name,
            "original_path": str(src),
            "quarantined_path": str(dest),
            "reason": reason or "Remote administrator quarantine command",
            "quarantined_at": datetime.now(timezone.utc).isoformat(),
        }

    def _execute_remote_release_quarantine(
        self, quarantine_name: str, destination_path: str | None = None
    ) -> dict[str, Any]:
        clean_name = Path(str(quarantine_name or "")).name
        if not clean_name or clean_name != str(quarantine_name).strip():
            raise ValueError("Invalid quarantine_name.")
        q_dir = self._quarantine_dir.resolve()
        src = (q_dir / clean_name).resolve()
        if not src.is_relative_to(q_dir) or not src.exists() or not src.is_file():
            raise FileNotFoundError(f"Quarantined file not found: {clean_name}")
        idx = self._load_quarantine_index()
        raw_dest = (destination_path or "").strip() or idx.get(clean_name, "")
        if raw_dest:
            dest = self._resolve_within_protected_dirs(raw_dest)
        else:
            fallback_name = clean_name.split("_", 2)[-1] if clean_name.startswith("remote_") else clean_name
            dest = (self.protected_dirs[0] / fallback_name).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dest))
        idx.pop(clean_name, None)
        self._save_quarantine_index(idx)
        return {
            "quarantine_name": clean_name,
            "restored_path": str(dest),
            "restored_at": datetime.now(timezone.utc).isoformat(),
        }

    def _execute_remote_isolate_device(self, isolate: bool, reason: str = "") -> dict[str, Any]:
        parsed = urlparse(self.settings.backend_url)
        mgmt_host = parsed.hostname or "127.0.0.1"
        mgmt_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        rule_name = "SentinelDLP-Agent-Isolation"
        if sys.platform == "win32":
            staged_commands = (
                [
                    ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}-AllowMgmt", "dir=out", "action=allow", f"remoteip={mgmt_host}", "protocol=TCP", f"remoteport={mgmt_port}"],
                    ["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"],
                ]
                if isolate
                else [
                    ["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"],
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}-AllowMgmt"],
                ]
            )
        else:
            staged_commands = (
                [
                    ["iptables", "-C", "OUTPUT", "-d", mgmt_host, "-p", "tcp", "--dport", str(mgmt_port), "-j", "ACCEPT"],
                    ["iptables", "-P", "OUTPUT", "DROP"],
                ]
                if isolate
                else [
                    ["iptables", "-P", "OUTPUT", "ACCEPT"],
                ]
            )
        os_enforced = False
        requires_admin = True
        allow_real = os.getenv("DLP_ALLOW_REAL_ISOLATION", "").strip().lower() == "true"
        if allow_real:
            try:
                for cmd_args in staged_commands:
                    subprocess.run(cmd_args, check=True, capture_output=True, text=True, timeout=5)
                os_enforced = True
                requires_admin = False
            except Exception as exc:
                logger.info("OS isolation skipped/non-elevated (%s); staged rules recorded.", exc)
        self._device_isolated = bool(isolate)
        return {
            "isolated": self._device_isolated,
            "os_enforced": os_enforced,
            "requires_admin": requires_admin,
            "management_channel_preserved": f"{mgmt_host}:{mgmt_port}",
            "staged_rules": [" ".join(c) for c in staged_commands],
            "reason": reason or ("Endpoint isolated with management WSS preserved" if isolate else "Endpoint network isolation lifted"),
        }

    def _handle_signed_command(self, cmd: dict) -> None:
        cmd_id = int(cmd.get("command_id", 0))
        ctype = str(cmd.get("command_type", ""))
        payload = dict(cmd.get("payload") or {})
        sig_ok, sig_reason = self.verify_remote_command(cmd)
        if not sig_ok:
            logger.warning("Rejected signed remote command #%s: %s", cmd_id, sig_reason)
            return
        try:
            if ctype == "system_scan":
                report = run_agent_device_sweep(
                    device_id=self.settings.device_id,
                    protected_dirs=self.protected_dirs,
                    watched_apps=self.watched_apps,
                    quarantine_dir=self._quarantine_dir,
                    command_id=cmd_id,
                    auto_quarantine=bool(payload.get("auto_quarantine", True)),
                    include_user_dirs=bool(payload.get("include_user_dirs", True)),
                    include_processes=bool(payload.get("include_processes", True)),
                    include_network=bool(payload.get("include_network", True)),
                    include_startup=bool(payload.get("include_startup", True)),
                    include_applications=bool(payload.get("include_applications", True)),
                )
                self.client.send_scan_report(report)
            elif ctype == "remove_unwanted":
                res = remove_agent_unwanted_files(
                    protected_dirs=self.protected_dirs,
                    target_paths=list(payload.get("paths") or []) or None,
                    include_user_dirs=bool(payload.get("include_user_dirs", True)),
                )
                self.client.complete_command(
                    cmd_id,
                    device_id=self.settings.device_id,
                    status="completed",
                    result=res,
                )
            elif ctype == "quarantine_file":
                res = self._execute_remote_quarantine(
                    str(payload.get("file_path") or ""),
                    reason=str(payload.get("reason") or ""),
                )
                self.client.complete_command(
                    cmd_id,
                    device_id=self.settings.device_id,
                    status="completed",
                    result=res,
                )
            elif ctype == "release_quarantine":
                res = self._execute_remote_release_quarantine(
                    str(payload.get("quarantine_name") or ""),
                    destination_path=payload.get("file_path"),
                )
                self.client.complete_command(
                    cmd_id,
                    device_id=self.settings.device_id,
                    status="completed",
                    result=res,
                )
            elif ctype == "refresh_policy":
                pol = self.client.get_policy_settings()
                self._cached_policy = pol
                remote_dirs = []
                for raw_d in (pol.get("protected_dirs") or []):
                    try:
                        remote_dirs.append(self.settings._validate_and_prepare_dir(str(raw_d)))
                    except Exception:
                        pass
                if remote_dirs:
                    merged: list[Path] = []
                    seen_d: set[str] = set()
                    for p in list(self.settings.resolve_protected_dirs()) + remote_dirs:
                        k = str(p.resolve()).lower()
                        if k not in seen_d:
                            seen_d.add(k)
                            merged.append(p)
                    self.protected_dirs = merged
                    self.folder_watcher.reload_dirs(self.protected_dirs)
                pwr = self.client.get_system_power()
                if "protection_enabled" in pwr:
                    self.set_protection_enabled(bool(pwr["protection_enabled"]))
                cache_path = Path(self.settings.identity_file).parent / ".policy_cache.json"
                cache_path.write_text(json.dumps(pol, indent=2), encoding="utf-8")
                self.client.complete_command(
                    cmd_id,
                    device_id=self.settings.device_id,
                    status="completed",
                    result={
                        "refreshed": True,
                        "protection_enabled": self._protection_enabled,
                        "protected_dirs": [str(p) for p in self.protected_dirs],
                        "active_pnp_devices": len(self.usb_monitor.active_pnp_devices),
                        "high_threshold": pol.get("high_threshold"),
                        "cache_path": str(cache_path),
                    },
                )
            elif ctype == "block_usb":
                res = self.usb_monitor.set_usb_blocked(
                    bool(payload.get("block", True)),
                    reason=str(payload.get("reason") or ""),
                )
                self.client.complete_command(
                    cmd_id,
                    device_id=self.settings.device_id,
                    status="completed",
                    result=res,
                )
            elif ctype == "isolate_device":
                res = self._execute_remote_isolate_device(
                    bool(payload.get("isolate", True)),
                    reason=str(payload.get("reason") or ""),
                )
                self.client.complete_command(
                    cmd_id,
                    device_id=self.settings.device_id,
                    status="completed",
                    result=res,
                )
        except Exception as exc:
            logger.warning("Failed remote command #%s (%s): %s", cmd_id, ctype, exc)
            try:
                self.client.complete_command(
                    cmd_id,
                    device_id=self.settings.device_id,
                    status="failed",
                    result={"error": str(exc)},
                )
            except Exception:
                pass

    def verify_remote_command(self, cmd: dict) -> tuple[bool, str]:
        """Verify HMAC-SHA256 command signature, UTC expiry, target device, and replay nonce."""
        cmd_id = int(cmd.get("command_id", 0))
        dev_id = str(cmd.get("device_id", ""))
        ctype = str(cmd.get("command_type", ""))
        nonce = str(cmd.get("nonce", ""))
        expires_at = str(cmd.get("expires_at", ""))
        sig = str(cmd.get("signature", ""))
        if dev_id and dev_id != self.settings.device_id:
            return False, "Command device mismatch"
        if not nonce or not expires_at or not sig:
            return False, "Missing command signature/nonce/expiry"
        replay_key = f"{cmd_id}:{nonce}"
        if replay_key in self._seen_command_nonces:
            return False, "Replay command detected"
        try:
            exp_dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) > exp_dt:
                return False, "Command expired"
        except ValueError:
            return False, "Malformed command expires_at"
        msg = f"{cmd_id}|{dev_id}|{ctype}|{expires_at}|{nonce}".encode("utf-8")
        expected_sig = hmac.new(self._signing_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False, "Invalid HMAC command signature"
        self._seen_command_nonces.add(replay_key)
        return True, "ok"

    def _remote_command_loop(self) -> None:
        """Poll backend every 1.5s for remote phone/dashboard scan & cleanup commands."""
        # Push initial device posture & inventory snapshot (skipping slow deep home walk on boot).
        try:
            initial = run_agent_device_sweep(
                device_id=self.settings.device_id,
                protected_dirs=self.protected_dirs,
                watched_apps=self.watched_apps,
                quarantine_dir=self._quarantine_dir,
                include_user_dirs=False,
                auto_quarantine=True,
            )
            self.client.send_scan_report(initial)
        except Exception as exc:
            logger.debug("Initial device scan push skipped: %s", exc)

        last_scheduled_scan = time.monotonic()
        while True:
            ws_live = self._ws_client is not None and getattr(self._ws_client, "is_connected", False)
            if self._stop_event.wait(timeout=4.0 if ws_live else 2.0):
                break
            try:
                pwr = self.client.get_system_power()
                if "protection_enabled" in pwr:
                    self.set_protection_enabled(bool(pwr["protection_enabled"]))
            except Exception:
                pass
            if self._protection_enabled and (time.monotonic() - last_scheduled_scan) >= max(60.0, self.settings.scheduled_discovery_interval_seconds):
                last_scheduled_scan = time.monotonic()
                try:
                    sched_rep = run_agent_device_sweep(
                        device_id=self.settings.device_id,
                        protected_dirs=self.protected_dirs,
                        watched_apps=self.watched_apps,
                        quarantine_dir=self._quarantine_dir,
                        include_user_dirs=False,
                        auto_quarantine=True,
                    )
                    self.client.send_scan_report(sched_rep)
                except Exception as exc:
                    logger.debug("Scheduled discovery scan skipped: %s", exc)
            try:
                self.client.flush_offline_queue(max_batch=10)
                cmds = self.client.get_pending_commands(self.settings.device_id)
            except Exception:
                continue
            for cmd in cmds:
                self._handle_signed_command(cmd)

    def start(self) -> None:
        """Enroll device, start file/USB/app monitors (when protection ON), and warm ML detectors."""
        health: dict[str, object] | None = None
        for attempt in range(12):
            try:
                health = self.client.health_check()
                break
            except Exception:
                if attempt == 11:
                    raise
                time.sleep(0.25)

        logger.info("Connected to SentinelDLP backend (%s): %s", self.settings.backend_url, health)
        try:
            oem_brand, oem_model = self._detect_host_oem_brand_model()
            self.client.enroll_device(
                {
                    "device_id": self.settings.device_id,
                    "device_name": self.settings.device_id,
                    "owner_username": self.settings.username,
                    "os_platform": f"{platform.system()} {platform.release()}",
                    "device_brand": oem_brand,
                    "device_model": oem_model,
                    "protected_paths": [str(p) for p in self.protected_dirs],
                    "monitored_apps": self.watched_apps,
                }
            )
        except Exception as exc:
            logger.warning("Device enrollment skipped: %s", exc)

        initial_enabled = True
        try:
            pwr = self.client.get_system_power()
            if "protection_enabled" in pwr:
                initial_enabled = bool(pwr["protection_enabled"])
        except Exception:
            initial_enabled = True

        self.worker.start()
        with self._power_lock:
            self._protection_enabled = initial_enabled
            if initial_enabled:
                self._start_monitors()
            else:
                logger.info("SentinelDLP starting in standby (Protection OFF).")

        # Pre-load Presidio/spaCy and TF-IDF artifacts in the background so startup is instant.
        def _warm_ml() -> None:
            try:
                get_pii_detector()
                get_content_classifier()
            except Exception as exc:
                logger.warning("ML warmup warning: %s", exc)

        threading.Thread(target=_warm_ml, name="dlp-ml-warmup", daemon=True).start()
        self._stop_event.clear()
        self._cmd_thread = threading.Thread(
            target=self._remote_command_loop,
            name="dlp-remote-cmd-sync",
            daemon=True,
        )
        self._cmd_thread.start()
        if self._ws_client is not None:
            self._ws_client.start()
        self._bluetooth_relay.start()
        logger.info("Protecting directories: %s", [str(p) for p in self.protected_dirs])

    def stop(self) -> None:
        """Stop watchers, drain worker queue, and close HTTP client."""
        self._stop_event.set()
        self._bluetooth_relay.stop()
        if self._ws_client is not None:
            self._ws_client.stop()
        if self._cmd_thread is not None and self._cmd_thread.is_alive():
            self._cmd_thread.join(timeout=2.0)
        with self._power_lock:
            self._stop_monitors()
        self.worker.join()
        self.worker.stop()
        self.client.close()
        logger.info("Endpoint agent stopped cleanly.")

    def run_forever(self) -> None:
        """Run until KeyboardInterrupt."""
        self.start()
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            logger.info("Shutdown requested via KeyboardInterrupt.")
        finally:
            self.stop()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SentinelDLP Windows Endpoint Protection Agent")
    parser.add_argument("--monitored-dir", help="Override primary protected directory")
    parser.add_argument("--protected-dirs", help="Comma-separated protected directories")
    parser.add_argument("--backend-url", help="Override FastAPI backend URL")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    settings = get_agent_settings()
    updates: dict[str, object] = {}
    if args.monitored_dir:
        updates["monitored_dir"] = args.monitored_dir
    if args.protected_dirs:
        updates["protected_dirs"] = args.protected_dirs
    if args.backend_url:
        updates["backend_url"] = args.backend_url
    if updates:
        settings = settings.model_copy(update=updates)

    agent = EndpointAgent(settings)
    agent.run_forever()


if __name__ == "__main__":
    main()

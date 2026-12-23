"""CLI entrypoint for the SentinelDLP Windows endpoint monitoring agent."""

import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import logging
from pathlib import Path
import platform
import sys
import threading
import time

from dlp_agent.app_monitor import ApplicationMonitor
from dlp_agent.client import BackendClient
from dlp_agent.clipboard_monitor import ClipboardMonitor
from dlp_agent.config import AgentSettings, get_agent_settings
from dlp_agent.device_scanner import remove_agent_unwanted_files, run_agent_device_sweep
from dlp_agent.network_monitor import NetworkEgressMonitor
from dlp_agent.usb_monitor import UsbDriveMonitor
from dlp_agent.watcher import EventProcessingWorker, ProtectedFoldersWatcher

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.loader import get_content_classifier, get_pii_detector  # noqa: E402

logger = logging.getLogger("dlp_agent")


class EndpointAgent:
    """Coordinates protected folder monitoring, USB drive monitoring, and application watching."""

    def __init__(self, settings: AgentSettings) -> None:
        self.settings = settings
        self.protected_dirs: list[Path] = settings.resolve_protected_dirs()
        self.watched_apps: list[str] = settings.resolve_watched_apps()
        self.client = BackendClient(
            backend_url=settings.backend_url,
            api_key=settings.agent_api_key,
            timeout_seconds=settings.request_timeout_seconds,
            offline_queue_path=Path(__file__).resolve().parents[2] / "agent" / "offline_queue.jsonl",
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
        self._quarantine_dir = Path(__file__).resolve().parents[2] / "quarantine_demo"
        self._seen_command_nonces: set[str] = set()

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
        expected_sig = hmac.new(self.settings.agent_api_key.strip().encode("utf-8"), msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return False, "Invalid HMAC command signature"
        self._seen_command_nonces.add(replay_key)
        return True, "ok"

    def _remote_command_loop(self) -> None:
        """Poll backend every 1.5s for remote phone/dashboard scan & cleanup commands."""
        # Push initial device posture & inventory snapshot so mobile/web dashboards stay current.
        try:
            initial = run_agent_device_sweep(
                device_id=self.settings.device_id,
                protected_dirs=self.protected_dirs,
                watched_apps=self.watched_apps,
                quarantine_dir=self._quarantine_dir,
                include_user_dirs=True,
                auto_quarantine=True,
            )
            self.client.send_scan_report(initial)
        except Exception as exc:
            logger.debug("Initial device scan push skipped: %s", exc)

        last_scheduled_scan = time.monotonic()
        while not self._stop_event.wait(timeout=1.5):
            if (time.monotonic() - last_scheduled_scan) >= max(60.0, self.settings.scheduled_discovery_interval_seconds):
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
                cmd_id = int(cmd.get("command_id", 0))
                ctype = str(cmd.get("command_type", ""))
                payload = dict(cmd.get("payload") or {})
                sig_ok, sig_reason = self.verify_remote_command(cmd)
                if not sig_ok:
                    logger.warning("Rejected signed remote command #%s: %s", cmd_id, sig_reason)
                    continue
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
                except Exception as exc:
                    logger.warning("Failed remote command #%s (%s): %s", cmd_id, ctype, exc)

    def start(self) -> None:
        """Enroll device, start file/USB/app monitors immediately, and warm ML detectors."""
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
            self.client.enroll_device(
                {
                    "device_id": self.settings.device_id,
                    "device_name": self.settings.device_id,
                    "owner_username": self.settings.username,
                    "os_platform": f"{platform.system()} {platform.release()}",
                    "protected_paths": [str(p) for p in self.protected_dirs],
                    "monitored_apps": self.watched_apps,
                }
            )
        except Exception as exc:
            logger.warning("Device enrollment skipped: %s", exc)

        self.worker.start()
        self.folder_watcher.start()
        self.usb_monitor.start()
        if self.app_monitor is not None:
            self.app_monitor.start()
        if self.clipboard_monitor is not None:
            self.clipboard_monitor.start()
        if self.network_monitor is not None:
            self.network_monitor.start()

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
        logger.info("Protecting directories: %s", [str(p) for p in self.protected_dirs])

    def stop(self) -> None:
        """Stop watchers, drain worker queue, and close HTTP client."""
        self._stop_event.set()
        if self._cmd_thread is not None and self._cmd_thread.is_alive():
            self._cmd_thread.join(timeout=2.0)
        if self.network_monitor is not None:
            self.network_monitor.stop()
        if self.clipboard_monitor is not None:
            self.clipboard_monitor.stop()
        if self.app_monitor is not None:
            self.app_monitor.stop()
        self.usb_monitor.stop()
        self.folder_watcher.stop()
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

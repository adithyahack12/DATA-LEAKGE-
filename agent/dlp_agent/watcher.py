"""Watchdog file-system monitoring with debouncing and async worker processing."""

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from pathlib import Path
import queue
import sys
import threading
import time
from typing import Any, Callable
from uuid import uuid4

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from dlp_agent.extractor import extract_document_text_and_summary, wait_for_file_ready
from dlp_agent.notifier import show_windows_toast

# Ensure sibling ml_engine package is importable when running directly from agent/.
_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.loader import get_content_classifier, get_pii_detector  # noqa: E402

logger = logging.getLogger(__name__)

TRANSIENT_SUFFIXES = {".tmp", ".part", ".crdownload", ".swp"}


@dataclass(frozen=True)
class QueuedFileEvent:
    """Internal work item queued by Watchdog callbacks."""

    event_type: str
    source_channel: str
    target_path: Path
    src_path: Path | None
    drive_letter: str | None
    occurred_at: datetime


def is_ignored_path(path: Path) -> bool:
    """Return True for transient lock/temp files that should not trigger extraction."""
    name = path.name
    if not name:
        return True
    if name.startswith("~$") or name.startswith(".~"):
        return True
    if name == ".gitkeep":
        return True
    if path.suffix.lower() in TRANSIENT_SUFFIXES:
        return True
    if "System Volume Information" in path.parts or "$RECYCLE.BIN" in path.parts:
        return True
    return False


class EventProcessingWorker:
    """Background worker that stabilizes files, extracts safe metadata, and posts telemetry."""

    def __init__(
        self,
        *,
        device_id: str,
        username: str,
        send_fn: Callable[[dict[str, Any]], dict[str, Any]],
        stabilize_timeout_seconds: float = 4.0,
        enable_desktop_toast: bool = False,
    ) -> None:
        self._device_id = device_id
        self._username = username
        self._send_fn = send_fn
        self._stabilize_timeout_seconds = stabilize_timeout_seconds
        self._enable_desktop_toast = enable_desktop_toast
        self._queue: queue.Queue[QueuedFileEvent | None] = queue.Queue()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="dlp-event-worker", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        self._queue.put(None)
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None

    def enqueue(self, item: QueuedFileEvent) -> None:
        self._queue.put(item)

    def join(self) -> None:
        """Block until all currently queued items have finished processing."""
        self._queue.join()

    def _analyze_local_content(self, raw_text: str, target: Path | None = None) -> dict[str, Any]:
        """Run Presidio PII, TF-IDF content classifier, and AI static malware rules locally."""
        threat_score = 0.0
        malware_detected = False
        threat_category: str | None = None
        threat_findings: list[dict[str, Any]] = []
        magic_type: str | None = None
        analysis_text = raw_text

        if target is not None:
            try:
                from dlp_ml.malware_rules import inspect_file_threats_static, scan_windows_amsi_buffer

                with target.open("rb") as fh:
                    sample_bytes = fh.read(4 * 1024 * 1024)
                static_res = inspect_file_threats_static(target.name, sample_bytes)
                threat_score = float(static_res.get("static_threat_score", 0.0))
                malware_detected = bool(
                    static_res.get("verdict") == "malicious" or threat_score >= 70.0
                )
                threat_category = static_res.get("threat_category")
                magic_type = static_res.get("magic_type")
                threat_findings = [
                    {
                        "rule_id": f.get("rule_id"),
                        "category": f.get("category"),
                        "severity": f.get("severity"),
                        "points": f.get("points"),
                        "title": f.get("title"),
                    }
                    for f in static_res.get("findings", [])[:8]
                ]
                amsi_res = scan_windows_amsi_buffer(
                    static_res.get("combined_scan_text") or raw_text or sample_bytes,
                    target.name,
                )
                if amsi_res.get("checked") and amsi_res.get("verdict") in ("malicious", "blocked_by_admin"):
                    malware_detected = True
                    threat_score = max(threat_score, 98.0)
                    threat_category = threat_category or "OS Kernel Antimalware (AMSI)"
                    threat_findings.insert(
                        0,
                        {
                            "rule_id": "windows_amsi_malware_detected",
                            "category": "OS Kernel Antimalware (AMSI)",
                            "severity": "critical",
                            "points": 98,
                            "title": f"Flagged by Windows Kernel AMSI (code {amsi_res.get('result_code')})",
                        },
                    )
                if not analysis_text.strip():
                    analysis_text = str(
                        static_res.get("extracted_text") or static_res.get("combined_scan_text") or ""
                    )[:60000]
            except Exception as exc:
                logger.debug("Static malware check failed on %s: %s", target, exc)

        if not analysis_text.strip():
            return {
                "pii_entity_counts": {},
                "pii_score": 0.0,
                "pii_findings": [],
                "content_confidential_prob": 0.0,
                "content_top_terms": [],
                "threat_score": threat_score,
                "malware_detected": malware_detected,
                "threat_category": threat_category,
                "threat_findings": threat_findings,
                "magic_type": magic_type,
            }
        pii = get_pii_detector().analyze(analysis_text)
        content = get_content_classifier().predict(analysis_text)
        return {
            "pii_entity_counts": pii.entity_counts,
            "pii_score": pii.pii_score,
            "pii_findings": pii.findings,
            "content_confidential_prob": content.confidential_prob,
            "content_top_terms": content.top_terms,
            "threat_score": threat_score,
            "malware_detected": malware_detected,
            "threat_category": threat_category,
            "threat_findings": threat_findings,
            "magic_type": magic_type,
        }

    def build_and_send_file_event(self, item: QueuedFileEvent) -> dict[str, Any] | None:
        """Stabilize target file, analyze locally, and dispatch safe findings to backend."""
        target = item.target_path
        ready = wait_for_file_ready(
            target,
            timeout_seconds=self._stabilize_timeout_seconds,
        )
        if not ready or not target.exists():
            logger.debug("Skipping vanished/unreadable path: %s", target)
            return None

        summary, raw_text = extract_document_text_and_summary(target)
        ml_findings = self._analyze_local_content(raw_text, target=target)
        payload: dict[str, Any] = {
            "event_uuid": str(uuid4()),
            "device_id": self._device_id,
            "username": self._username,
            "event_type": item.event_type,
            "source_channel": item.source_channel,
            "file_path": str(item.src_path or target),
            "dest_path": str(target) if item.src_path is not None else None,
            "file_name": summary.file_name,
            "file_ext": summary.file_ext,
            "file_size_bytes": summary.file_size_bytes,
            "file_sha256": summary.file_sha256,
            "drive_letter": item.drive_letter,
            "extraction_status": summary.extraction_status,
            "char_count": summary.char_count,
            "word_count": summary.word_count,
            "redacted_excerpt": summary.redacted_excerpt,
            "metadata": summary.metadata,
            "ml_findings": ml_findings,
            "occurred_at": item.occurred_at.isoformat(),
        }
        result = self._send_fn(payload)
        if self._enable_desktop_toast and isinstance(result, dict):
            alert = result.get("alert")
            if isinstance(alert, dict) and int(alert.get("risk_score", 0)) >= 60:
                prefix = (
                    "SentinelDLP: AI Virus Auto-Quarantined"
                    if alert.get("status") == "file_quarantined"
                    else "SentinelDLP: Data Leakage Alert"
                )
                show_windows_toast(
                    prefix,
                    f"{self._username} - Score: {alert.get('risk_score')} - {summary.file_name}",
                )
        return result

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            item = self._queue.get()
            try:
                if item is None:
                    return
                self.build_and_send_file_event(item)
            except Exception as exc:
                logger.warning("Failed processing file event %s: %s", item, exc)
            finally:
                self._queue.task_done()


class EndpointFileEventHandler(FileSystemEventHandler):
    """Watchdog handler capturing created, modified, and moved file events."""

    def __init__(
        self,
        *,
        worker: EventProcessingWorker,
        source_channel: str,
        drive_letter: str | None = None,
        debounce_seconds: float = 0.75,
    ) -> None:
        super().__init__()
        self._worker = worker
        self._source_channel = source_channel
        self._drive_letter = drive_letter
        self._debounce_seconds = debounce_seconds
        self._recent_lock = threading.Lock()
        self._recent_events: dict[tuple[str, str], float] = {}

    def _event_name(self, base_name: str) -> str:
        if self._source_channel == "usb_drive":
            return f"usb_{base_name}"
        return base_name

    def _is_debounced(self, event_type: str, path_str: str) -> bool:
        now = time.monotonic()
        key = (event_type, path_str.lower())
        with self._recent_lock:
            last_seen = self._recent_events.get(key)
            if last_seen is not None and (now - last_seen) < self._debounce_seconds:
                return True
            self._recent_events[key] = now
            # Bound cache growth on long-running sessions.
            if len(self._recent_events) > 1024:
                cutoff = now - max(self._debounce_seconds * 4, 5.0)
                self._recent_events = {
                    k: ts for k, ts in self._recent_events.items() if ts >= cutoff
                }
        return False

    def _enqueue_if_valid(
        self,
        *,
        base_event: str,
        target_path: Path,
        src_path: Path | None = None,
    ) -> None:
        if is_ignored_path(target_path):
            return
        event_type = self._event_name(base_event)
        if self._is_debounced(event_type, str(target_path)):
            return
        self._worker.enqueue(
            QueuedFileEvent(
                event_type=event_type,
                source_channel=self._source_channel,
                target_path=target_path,
                src_path=src_path,
                drive_letter=self._drive_letter,
                occurred_at=datetime.now(timezone.utc),
            )
        )

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._enqueue_if_valid(base_event="file_created", target_path=Path(str(event.src_path)))

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._enqueue_if_valid(base_event="file_modified", target_path=Path(str(event.src_path)))

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        dest_raw = getattr(event, "dest_path", "")
        if not dest_raw:
            return
        self._enqueue_if_valid(
            base_event="file_moved",
            target_path=Path(str(dest_raw)),
            src_path=Path(str(event.src_path)),
        )


class DemoFolderWatcher:
    """Manages Watchdog observation for a configured directory."""

    def __init__(
        self,
        *,
        monitored_dir: Path,
        worker: EventProcessingWorker,
        debounce_seconds: float = 0.75,
        source_channel: str = "demo_folder",
    ) -> None:
        self.monitored_dir = monitored_dir
        self._handler = EndpointFileEventHandler(
            worker=worker,
            source_channel=source_channel,
            debounce_seconds=debounce_seconds,
        )
        self._observer: Observer | None = None

    def start(self) -> None:
        if self._observer is not None:
            return
        observer = Observer()
        observer.schedule(self._handler, str(self.monitored_dir), recursive=True)
        observer.start()
        self._observer = observer

    def stop(self) -> None:
        if self._observer is None:
            return
        self._observer.stop()
        self._observer.join(timeout=5.0)
        self._observer = None


class ProtectedFoldersWatcher:
    """Manages Watchdog observation across one or more protected directories."""

    def __init__(
        self,
        *,
        protected_dirs: list[Path],
        worker: EventProcessingWorker,
        debounce_seconds: float = 0.75,
    ) -> None:
        self.protected_dirs = protected_dirs
        self._handler = EndpointFileEventHandler(
            worker=worker,
            source_channel="protected_folder",
            debounce_seconds=debounce_seconds,
        )
        self._observer: Observer | None = None

    def start(self) -> None:
        if self._observer is not None:
            return
        observer = Observer()
        for folder in self.protected_dirs:
            observer.schedule(self._handler, str(folder), recursive=True)
        observer.start()
        self._observer = observer

    def reload_dirs(self, new_dirs: list[Path]) -> bool:
        """Reload Watchdog observers cleanly when protected folders change dynamically."""
        norm_new = [p.expanduser().resolve() for p in new_dirs]
        norm_old = [p.expanduser().resolve() for p in self.protected_dirs]
        if norm_new == norm_old:
            return False
        was_running = self._observer is not None
        self.stop()
        self.protected_dirs = norm_new
        if was_running:
            self.start()
        return True

    def stop(self) -> None:
        if self._observer is None:
            return
        self._observer.stop()
        self._observer.join(timeout=5.0)
        self._observer = None

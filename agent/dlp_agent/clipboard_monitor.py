"""Windows user-mode clipboard PII monitor with local masking."""

import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import logging
from pathlib import Path
import sys
import threading
from typing import Any, Callable
from uuid import uuid4

from dlp_agent.extractor import redact_preview
from dlp_agent.notifier import show_windows_toast

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.loader import get_content_classifier, get_pii_detector  # noqa: E402
from dlp_ml.url_rules import analyze_url_static, extract_urls_from_text  # noqa: E402

logger = logging.getLogger(__name__)

CF_UNICODETEXT = 13


def read_windows_clipboard_text() -> str:
    """Safely read Unicode text from the Windows clipboard without altering its contents."""
    if sys.platform != "win32":
        return ""

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
    user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = wintypes.BOOL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL

    if not user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
        return ""
    if not user32.OpenClipboard(None):
        return ""
    try:
        handle = user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return ""
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return ""
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(handle)
    except Exception:
        return ""
    finally:
        user32.CloseClipboard()


class ClipboardMonitor:
    """Polls clipboard text locally for Indian/global PII and confidential content."""

    def __init__(
        self,
        *,
        device_id: str,
        username: str,
        send_fn: Callable[[dict[str, Any]], dict[str, Any]],
        poll_seconds: float = 2.0,
        enable_desktop_toast: bool = False,
        clipboard_provider: Callable[[], str] | None = None,
        max_clipboard_chars: int = 8000,
    ) -> None:
        self._device_id = device_id
        self._username = username
        self._send_fn = send_fn
        self._poll_seconds = poll_seconds
        self._enable_desktop_toast = enable_desktop_toast
        self._clipboard_provider = clipboard_provider or read_windows_clipboard_text
        self._max_clipboard_chars = max_clipboard_chars
        self._last_sha256: str | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def poll_once(self) -> dict[str, Any] | None:
        """Inspect current clipboard text once; transmit masked findings only when risky."""
        raw_text = (self._clipboard_provider() or "").strip()
        if len(raw_text) < 6:
            return None

        bounded = raw_text[: self._max_clipboard_chars]
        digest = hashlib.sha256(bounded.encode("utf-8", errors="ignore")).hexdigest()
        if digest == self._last_sha256:
            return None
        self._last_sha256 = digest

        pii_detector = get_pii_detector()
        pii_result = pii_detector.analyze(bounded)
        content_result = get_content_classifier().predict(bounded)

        # Feature 1: Real-time inspection of HTTP(S)/script URLs copied to Windows Clipboard
        clipboard_urls = extract_urls_from_text(bounded, limit=4)
        malicious_links: list[dict[str, Any]] = []
        for u in clipboard_urls:
            res_u = analyze_url_static(u)
            if int(res_u["threat_score"]) >= 42:
                malicious_links.append(res_u)
        if not clipboard_urls and bounded.lower().startswith(("javascript:", "vbscript:", "file://", "\\\\")):
            res_u = analyze_url_static(bounded.split()[0])
            if int(res_u["threat_score"]) >= 42:
                malicious_links.append(res_u)

        has_pii_or_conf = bool(pii_result.entity_counts) or content_result.confidential_prob >= 0.70
        if not has_pii_or_conf and not malicious_links:
            return None

        event_type = "clipboard_malicious_link" if (malicious_links and not pii_result.entity_counts) else "clipboard_pii_copy"
        target_name = malicious_links[0]["host"] if malicious_links else "Windows Clipboard"

        masked_text = bounded
        if pii_result.findings:
            # Redact matched spans right-to-left using detector labels without leaking raw PII.
            chars = list(bounded)
            for finding in sorted(pii_result.findings, key=lambda f: int(f["start"]), reverse=True):
                start = max(0, int(finding["start"]))
                end = min(len(chars), int(finding["end"]))
                label = str(finding.get("entity_type", "PII"))
                chars[start:end] = list(f"[REDACTED_{label}]")
            masked_text = "".join(chars)
        masked_excerpt = redact_preview(masked_text, max_chars=240)
        if malicious_links and not pii_result.entity_counts:
            top_link = malicious_links[0]
            top_title = top_link["findings"][0]["title"] if top_link["findings"] else "Suspicious URL"
            masked_excerpt = f"Copied link threat ({top_link['host']}): {top_title}"[:240]

        payload: dict[str, Any] = {
            "event_uuid": str(uuid4()),
            "device_id": self._device_id,
            "username": self._username,
            "event_type": event_type,
            "source_channel": "clipboard",
            "file_name": target_name,
            "file_path": malicious_links[0]["url"] if malicious_links else "clipboard://text",
            "extraction_status": "clipboard_scanned",
            "char_count": len(bounded),
            "word_count": len(bounded.split()),
            "redacted_excerpt": masked_excerpt,
            "metadata": {
                "clipboard_sha256": digest,
                "malicious_links_detected": [
                    {"host": m["host"], "score": m["threat_score"], "findings": m["findings"][:3]}
                    for m in malicious_links
                ],
            },
            "ml_findings": {
                "pii_entity_counts": pii_result.entity_counts,
                "pii_score": pii_result.pii_score,
                "pii_findings": pii_result.findings,
                "content_confidential_prob": max(
                    content_result.confidential_prob,
                    (malicious_links[0]["threat_score"] / 100.0) if malicious_links else 0.0,
                ),
                "content_top_terms": content_result.top_terms,
            },
            "occurred_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            res = self._send_fn(payload)
            if self._enable_desktop_toast and isinstance(res, dict):
                alert = res.get("alert")
                if isinstance(alert, dict):
                    toast_title = (
                        "SentinelDLP: Clipboard Phishing/Malware Link"
                        if malicious_links
                        else "SentinelDLP: Clipboard PII Detected"
                    )
                    show_windows_toast(
                        toast_title,
                        f"{self._username} copied risky data (Score: {alert.get('risk_score')})",
                    )
            return res
        except Exception as exc:
            logger.warning("Failed sending clipboard event: %s", exc)
            return None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="dlp-clipboard-monitor", daemon=True
        )
        self._thread.start()

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self._poll_seconds):
            try:
                self.poll_once()
            except Exception as exc:
                logger.warning("Clipboard poll error: %s", exc)

    def stop(self) -> None:
        self._stop_event.set()

"""HTTP client for sending endpoint telemetry to the FastAPI backend with offline spooling."""

import json
import logging
from pathlib import Path
import threading
from typing import Any
import httpx

logger = logging.getLogger(__name__)


class BackendClient:
    """Synchronous HTTP client with optional durable offline JSONL spooling when backend is down."""

    def __init__(
        self,
        *,
        backend_url: str,
        api_key: str,
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
        offline_queue_path: Path | str | None = None,
    ) -> None:
        if not api_key.strip():
            raise ValueError("DLP_AGENT_API_KEY must be set before starting the endpoint agent.")
        self._offline_queue_path = Path(offline_queue_path) if offline_queue_path else None
        self._queue_lock = threading.Lock()
        self._client = httpx.Client(
            base_url=backend_url.rstrip("/"),
            headers={"X-API-Key": api_key.strip()},
            timeout=timeout_seconds,
            transport=transport,
        )

    def _enqueue_offline(self, payload: dict[str, Any]) -> None:
        if self._offline_queue_path is None:
            return
        with self._queue_lock:
            self._offline_queue_path.parent.mkdir(parents=True, exist_ok=True)
            with self._offline_queue_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload) + "\n")

    def pending_offline_count(self) -> int:
        if self._offline_queue_path is None or not self._offline_queue_path.exists():
            return 0
        with self._queue_lock:
            return sum(1 for ln in self._offline_queue_path.read_text(encoding="utf-8").splitlines() if ln.strip())

    def flush_offline_queue(self, *, max_batch: int = 25) -> int:
        """Replay spooled offline events cleanly once backend connectivity resumes."""
        if self._offline_queue_path is None or not self._offline_queue_path.exists():
            return 0
        with self._queue_lock:
            lines = [ln for ln in self._offline_queue_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if not lines:
                return 0
            sent = 0
            remaining: list[str] = []
            for idx, ln in enumerate(lines):
                if sent >= max_batch:
                    remaining.extend(lines[idx:])
                    break
                try:
                    ev = json.loads(ln)
                    resp = self._client.post("/api/v1/events", json=ev)
                    resp.raise_for_status()
                    sent += 1
                except Exception:
                    remaining.extend(lines[idx:])
                    break
            if remaining:
                self._offline_queue_path.write_text("\n".join(remaining) + "\n", encoding="utf-8")
            else:
                self._offline_queue_path.unlink(missing_ok=True)
            return sent

    def send_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        """POST an endpoint event to /api/v1/events, or spool locally offline when configured."""
        try:
            response = self._client.post("/api/v1/events", json=payload)
            response.raise_for_status()
            if self._offline_queue_path is not None:
                self.flush_offline_queue(max_batch=10)
            return dict(response.json())
        except (httpx.RequestError, httpx.HTTPStatusError) as exc:
            is_retryable = isinstance(exc, httpx.RequestError) or exc.response.status_code >= 500
            if self._offline_queue_path is not None and is_retryable:
                self._enqueue_offline(payload)
                logger.warning("Backend offline; queued event %s locally.", payload.get("event_uuid"))
                return {
                    "queued_offline": True,
                    "event_uuid": payload.get("event_uuid"),
                    "pending_offline": self.pending_offline_count(),
                }
            raise

    def health_check(self) -> dict[str, Any]:
        """Check backend health endpoint."""
        response = self._client.get("/health")
        response.raise_for_status()
        return dict(response.json())

    def enroll_device(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Register or refresh this endpoint device and its protected scope."""
        response = self._client.post("/api/v1/devices/enroll", json=payload)
        response.raise_for_status()
        return dict(response.json())

    def get_pending_commands(self, device_id: str) -> list[dict[str, Any]]:
        """Poll backend for pending scan or unwanted cleanup commands targeting this endpoint."""
        response = self._client.get(f"/api/v1/agent/commands/{device_id}")
        response.raise_for_status()
        return list(response.json())

    def send_scan_report(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Upload a full file-by-file, app-by-app & virus scan report to /api/v1/agent/scan-report."""
        response = self._client.post("/api/v1/agent/scan-report", json=payload, timeout=15.0)
        response.raise_for_status()
        return dict(response.json())

    def complete_command(
        self,
        command_id: int,
        *,
        device_id: str,
        status: str,
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """Mark a non-scan remote agent command as completed."""
        response = self._client.post(
            f"/api/v1/agent/commands/{command_id}/complete",
            json={"device_id": device_id, "status": status, "result": result},
        )
        response.raise_for_status()
        return dict(response.json())

    def close(self) -> None:
        """Close the underlying HTTP connection pool."""
        self._client.close()

    def __enter__(self) -> "BackendClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

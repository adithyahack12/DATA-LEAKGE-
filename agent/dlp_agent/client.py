"""HTTP client for sending endpoint telemetry to the FastAPI backend."""

from typing import Any
import httpx


class BackendClient:
    """Synchronous HTTP client for Phase 1 event ingestion."""

    def __init__(
        self,
        *,
        backend_url: str,
        api_key: str,
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not api_key.strip():
            raise ValueError("DLP_AGENT_API_KEY must be set before starting the endpoint agent.")
        self._client = httpx.Client(
            base_url=backend_url.rstrip("/"),
            headers={"X-API-Key": api_key.strip()},
            timeout=timeout_seconds,
            transport=transport,
        )

    def send_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        """POST an endpoint event to /api/v1/events and return parsed JSON."""
        response = self._client.post("/api/v1/events", json=payload)
        response.raise_for_status()
        return dict(response.json())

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

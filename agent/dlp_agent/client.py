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

    def close(self) -> None:
        """Close the underlying HTTP connection pool."""
        self._client.close()

    def __enter__(self) -> "BackendClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

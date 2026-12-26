"""Persistent outbound WebSocket (WS/WSS) client for remote endpoint agent command push."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
import ssl
import threading
from typing import Any, Callable
from urllib.parse import urlencode, urlparse, urlunparse

logger = logging.getLogger("dlp_agent.ws")


def build_agent_ws_url(backend_url: str, *, device_id: str, token: str = "") -> str:
    """Convert an HTTP(S) server base URL into ws:// or wss:// /ws/agent endpoint."""
    parsed = urlparse(backend_url.strip().rstrip("/"))
    ws_scheme = "wss" if parsed.scheme == "https" else "ws"
    query = urlencode({"device_id": device_id, **({"token": token} if token else {})})
    base_path = parsed.path.rstrip("/")
    return urlunparse((ws_scheme, parsed.netloc, f"{base_path}/ws/agent", "", query, ""))


class AgentWebSocketClient:
    """Runs an outbound WS/WSS tunnel receiving instant signed prevention commands."""

    def __init__(
        self,
        *,
        backend_url: str,
        device_id: str,
        device_token: str = "",
        api_key: str = "",
        ca_cert_path: str = "",
        on_command: Callable[[dict[str, Any]], None],
        on_power_change: Callable[[bool], None] | None = None,
    ) -> None:
        self.backend_url = backend_url.rstrip("/")
        self.device_id = device_id
        self.device_token = device_token.strip()
        self.api_key = api_key.strip()
        self.ca_cert_path = ca_cert_path.strip()
        self.on_command = on_command
        self.on_power_change = on_power_change
        self.connected = False
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="dlp-agent-ws", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.5)

    def _run_loop(self) -> None:
        try:
            import websockets
        except ImportError:
            logger.debug("websockets package not installed; relying on HTTP command polling.")
            return

        ws_url = build_agent_ws_url(
            self.backend_url,
            device_id=self.device_id,
            token=self.device_token,
        )
        headers: dict[str, str] = {}
        if self.device_token:
            headers["X-Device-Token"] = self.device_token
        elif self.api_key:
            headers["X-API-Key"] = self.api_key

        ssl_ctx: ssl.SSLContext | None = None
        if ws_url.startswith("wss://"):
            if self.ca_cert_path and Path(self.ca_cert_path).exists():
                ssl_ctx = ssl.create_default_context(cafile=self.ca_cert_path)
            else:
                ssl_ctx = ssl.create_default_context()

        async def _session() -> None:
            while not self._stop_event.is_set():
                try:
                    connect_kwargs: dict[str, Any] = {
                        "additional_headers": headers,
                        "open_timeout": 10,
                        "ping_interval": 25,
                    }
                    if ssl_ctx is not None:
                        connect_kwargs["ssl"] = ssl_ctx
                    async with websockets.connect(ws_url, **connect_kwargs) as ws:
                        self.connected = True
                        logger.info("Established outbound WS/WSS tunnel to %s", ws_url.split("?")[0])
                        while not self._stop_event.is_set():
                            try:
                                raw = await asyncio.wait_for(ws.recv(), timeout=20.0)
                            except asyncio.TimeoutError:
                                await ws.send(json.dumps({"type": "heartbeat"}))
                                continue
                            try:
                                msg = json.loads(raw)
                            except Exception:
                                continue
                            if msg.get("type") == "remote_command" and isinstance(msg.get("command"), dict):
                                self.on_command(dict(msg["command"]))
                            elif msg.get("type") in {"agent_connected", "protection_power"} and "protection_enabled" in msg or msg.get("type") == "protection_power":
                                raw_flag = msg.get("enabled", msg.get("protection_enabled", True))
                                if self.on_power_change is not None:
                                    self.on_power_change(bool(raw_flag))
                except Exception as exc:
                    self.connected = False
                    logger.debug("WS/WSS tunnel disconnected (%s); reconnecting cleanly.", exc)
                    if self._stop_event.wait(timeout=5.0):
                        break

        try:
            asyncio.run(_session())
        except Exception:
            self.connected = False

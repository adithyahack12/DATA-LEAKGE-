"""Optional Bluetooth RFCOMM SPP fallback relay for paired Android devices during network outages."""

from __future__ import annotations

import json
import logging
import socket
import threading
from typing import Any, Callable

logger = logging.getLogger(__name__)

SPP_UUID = "00001101-0000-1000-8000-00805F9B34FB"


class BluetoothFallbackRelay:
    """Listens on Windows/Linux Bluetooth RFCOMM when adapter supports AF_BLUETOOTH."""

    def __init__(
        self,
        *,
        on_payload: Callable[[dict[str, Any]], dict[str, Any]],
        channel: int = 4,
    ) -> None:
        self._on_payload = on_payload
        self._channel = channel
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self.available: bool = False
        self.status_reason: str = "not_started"

    def start(self) -> bool:
        """Attempt to open RFCOMM socket; degrade honestly if hardware or AF_BLUETOOTH is absent."""
        af_bt = getattr(socket, "AF_BLUETOOTH", None)
        proto_rfcomm = getattr(socket, "BTPROTO_RFCOMM", None)
        if af_bt is None or proto_rfcomm is None:
            self.available = False
            self.status_reason = "af_bluetooth_not_supported_by_python_build"
            return False

        try:
            sock = socket.socket(af_bt, socket.SOCK_STREAM, proto_rfcomm)
            bt_any = getattr(socket, "BDADDR_ANY", "00:00:00:00:00:00")
            sock.bind((bt_any, self._channel))
            sock.listen(2)
            sock.settimeout(1.0)
            self._sock = sock
            self.available = True
            self.status_reason = f"listening_rfcomm_channel_{self._channel}"
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._accept_loop,
                name="dlp-bt-relay",
                daemon=True,
            )
            self._thread.start()
            logger.info("Bluetooth fallback RFCOMM relay listening on channel %s", self._channel)
            return True
        except Exception as exc:
            self.available = False
            self.status_reason = f"bluetooth_adapter_unavailable: {exc}"
            logger.info("Bluetooth RFCOMM fallback inactive (%s)", exc)
            return False

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                client, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with client:
                    raw = client.recv(16384).decode("utf-8", errors="ignore").strip()
                    if not raw:
                        continue
                    data = json.loads(raw)
                    res = self._on_payload(data if isinstance(data, dict) else {"raw": data})
                    client.sendall((json.dumps({"ok": True, "peer": str(addr), "result": res}) + "\n").encode("utf-8"))
            except Exception as exc:
                logger.debug("Bluetooth relay frame error from %s: %s", addr, exc)

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

"""User-mode network egress and transfer-connection monitor via psutil metadata."""

from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import logging
import threading
import time
from typing import Any, Callable
from uuid import uuid4

import psutil

from dlp_agent.notifier import show_windows_toast

logger = logging.getLogger(__name__)

DEFAULT_EXFIL_PORTS = {21, 22, 990, 989, 873}


@dataclass(frozen=True)
class OutboundConnectionInfo:
    """Metadata describing an active non-loopback ESTABLISHED socket."""

    process_name: str
    pid: int
    remote_ip: str
    remote_port: int


def _is_non_local_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_loopback or ip_obj.is_unspecified)
    except ValueError:
        return False


def collect_outbound_connections() -> list[OutboundConnectionInfo]:
    """Return active ESTABLISHED non-loopback TCP connections with process names."""
    results: list[OutboundConnectionInfo] = []
    proc_cache: dict[int, str] = {}
    try:
        conns = psutil.net_connections(kind="tcp")
    except Exception as exc:
        logger.debug("psutil.net_connections failed: %s", exc)
        return results

    for conn in conns:
        if conn.status != psutil.CONN_ESTABLISHED or not conn.raddr:
            continue
        remote_ip = getattr(conn.raddr, "ip", None) or conn.raddr[0]
        remote_port = int(getattr(conn.raddr, "port", None) or conn.raddr[1])
        if not remote_ip or not _is_non_local_ip(remote_ip):
            continue
        pid = int(conn.pid or 0)
        proc_name = proc_cache.get(pid)
        if proc_name is None:
            if pid > 0:
                try:
                    proc_name = psutil.Process(pid).name().lower()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = f"pid:{pid}"
            else:
                proc_name = "system"
            proc_cache[pid] = proc_name
        results.append(
            OutboundConnectionInfo(
                process_name=proc_name,
                pid=pid,
                remote_ip=remote_ip,
                remote_port=remote_port,
            )
        )
    return results


def read_total_bytes_sent() -> int:
    """Return cumulative outbound network bytes sent across NICs."""
    try:
        counters = psutil.net_io_counters()
        return int(counters.bytes_sent) if counters else 0
    except Exception:
        return 0


class NetworkEgressMonitor:
    """Monitors watched-app outbound sockets and sudden outbound byte-rate spikes."""

    def __init__(
        self,
        *,
        device_id: str,
        username: str,
        watched_apps: list[str],
        send_fn: Callable[[dict[str, Any]], dict[str, Any]],
        poll_seconds: float = 5.0,
        burst_bytes_threshold: int = 5 * 1024 * 1024,
        cooldown_seconds: float = 60.0,
        enable_desktop_toast: bool = False,
        connection_provider: Callable[[], list[OutboundConnectionInfo]] | None = None,
        bytes_sent_provider: Callable[[], int] | None = None,
    ) -> None:
        self._device_id = device_id
        self._username = username
        self._watched = {app.strip().lower() for app in watched_apps if app.strip()}
        self._send_fn = send_fn
        self._poll_seconds = poll_seconds
        self._burst_bytes_threshold = burst_bytes_threshold
        self._cooldown_seconds = cooldown_seconds
        self._enable_desktop_toast = enable_desktop_toast
        self._connection_provider = connection_provider or collect_outbound_connections
        self._bytes_sent_provider = bytes_sent_provider or read_total_bytes_sent
        self._last_bytes_sent: int | None = None
        self._recent_keys: dict[str, float] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _should_emit(self, key: str, now_mono: float) -> bool:
        prev = self._recent_keys.get(key)
        if prev is not None and (now_mono - prev) < self._cooldown_seconds:
            return False
        self._recent_keys[key] = now_mono
        return True

    def poll_once(self) -> list[dict[str, Any]]:
        """Inspect outbound sockets and byte-rate spike once."""
        emitted: list[dict[str, Any]] = []
        now_mono = time.monotonic()

        current_bytes = self._bytes_sent_provider()
        bytes_delta = 0
        if self._last_bytes_sent is not None and current_bytes >= self._last_bytes_sent:
            bytes_delta = current_bytes - self._last_bytes_sent
        self._last_bytes_sent = current_bytes

        conns = self._connection_provider()
        flagged_conn_emitted = False

        for conn in conns:
            proc = conn.process_name.lower()
            is_watched_app = proc in self._watched
            is_exfil_port = conn.remote_port in DEFAULT_EXFIL_PORTS
            if not (is_watched_app or is_exfil_port):
                continue

            dedup_key = f"conn:{proc}:{conn.remote_ip}:{conn.remote_port}"
            if not self._should_emit(dedup_key, now_mono):
                continue

            flagged_conn_emitted = True
            payload: dict[str, Any] = {
                "event_uuid": str(uuid4()),
                "device_id": self._device_id,
                "username": self._username,
                "event_type": "network_upload_detected",
                "source_channel": "network",
                "file_name": f"{proc} -> {conn.remote_ip}:{conn.remote_port}",
                "file_path": f"tcp://{conn.remote_ip}:{conn.remote_port}",
                "file_size_bytes": bytes_delta if bytes_delta > 0 else None,
                "extraction_status": "socket_metadata",
                "redacted_excerpt": (
                    f"Outbound transfer connection detected: {proc} connected to "
                    f"{conn.remote_ip}:{conn.remote_port}"
                ),
                "metadata": {
                    "process_name": proc,
                    "pid": conn.pid,
                    "remote_ip": conn.remote_ip,
                    "remote_port": conn.remote_port,
                    "bytes_sent_delta": bytes_delta,
                    "trigger": "watched_app_socket" if is_watched_app else "transfer_port",
                },
                "occurred_at": datetime.now(timezone.utc).isoformat(),
            }
            res = self._emit_payload(payload, f"{proc} -> {conn.remote_ip}:{conn.remote_port}")
            if res is not None:
                emitted.append(res)

        if not flagged_conn_emitted and bytes_delta >= self._burst_bytes_threshold:
            if self._should_emit("burst:nic", now_mono):
                mb = round(bytes_delta / (1024 * 1024), 2)
                payload = {
                    "event_uuid": str(uuid4()),
                    "device_id": self._device_id,
                    "username": self._username,
                    "event_type": "network_upload_detected",
                    "source_channel": "network",
                    "file_name": f"Outbound Upload Spike ({mb} MB)",
                    "file_path": "nic://outbound_burst",
                    "file_size_bytes": bytes_delta,
                    "extraction_status": "nic_burst_detected",
                    "redacted_excerpt": (
                        f"High-volume outbound upload burst detected ({mb} MB in "
                        f"{self._poll_seconds:.0f}s window across {len(conns)} active sockets)."
                    ),
                    "metadata": {
                        "bytes_sent_delta": bytes_delta,
                        "active_outbound_sockets": len(conns),
                        "trigger": "outbound_byte_burst",
                    },
                    "occurred_at": datetime.now(timezone.utc).isoformat(),
                }
                res = self._emit_payload(payload, f"Outbound upload burst ({mb} MB)")
                if res is not None:
                    emitted.append(res)

        return emitted

    def _emit_payload(self, payload: dict[str, Any], label: str) -> dict[str, Any] | None:
        try:
            res = self._send_fn(payload)
            if self._enable_desktop_toast and isinstance(res, dict):
                alert = res.get("alert")
                if isinstance(alert, dict):
                    show_windows_toast(
                        "SentinelDLP: Network Egress Alert",
                        f"{self._username}: {label} (Score: {alert.get('risk_score')})",
                    )
            return res
        except Exception as exc:
            logger.warning("Failed sending network egress event (%s): %s", label, exc)
            return None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._last_bytes_sent = self._bytes_sent_provider()
        self._thread = threading.Thread(
            target=self._run_loop, name="dlp-network-monitor", daemon=True
        )
        self._thread.start()

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self._poll_seconds):
            try:
                self.poll_once()
            except Exception as exc:
                logger.warning("Network monitor poll error: %s", exc)

    def stop(self) -> None:
        self._stop_event.set()

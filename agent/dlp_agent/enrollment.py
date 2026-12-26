"""Zero-Trust remote endpoint enrollment module for SentinelDLP Windows agents."""

from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path
import platform
import socket
import sys
from typing import Any

import httpx

DEFAULT_IDENTITY_PATH = Path(__file__).resolve().parents[1] / ".agent_identity.json"
DEFAULT_CERTS_DIR = Path(__file__).resolve().parents[1] / "certs"


def load_enrolled_identity(identity_path: Path | None = None) -> dict[str, Any] | None:
    """Load persisted per-device Zero-Trust credentials if this endpoint has been enrolled."""
    target = Path(identity_path or DEFAULT_IDENTITY_PATH)
    if not target.exists():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("device_token") and data.get("device_id"):
            return data
    except Exception:
        pass
    return None


def enroll_with_server(
    *,
    server_url: str,
    invite_token: str,
    device_id: str | None = None,
    device_name: str | None = None,
    city_location: str = "",
    protected_dirs: list[str] | None = None,
    watched_apps: list[str] | None = None,
    verify_tls: str | bool = True,
    identity_path: Path | None = None,
    certs_dir: Path | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Register this endpoint using an admin invitation token and store per-device credentials & X.509 cert."""
    clean_srv = server_url.strip().rstrip("/")
    clean_tok = invite_token.strip()
    if not clean_srv or not clean_tok:
        raise ValueError("Both server_url and invite_token are required for Zero-Trust enrollment.")

    dev_id = (device_id or socket.gethostname() or f"WIN-{getpass.getuser()}").strip()
    payload = {
        "invite_token": clean_tok,
        "device_id": dev_id,
        "device_name": (device_name or dev_id).strip(),
        "os_platform": f"{platform.system()} {platform.release()}",
        "city_location": city_location.strip(),
        "protected_paths": protected_dirs or [],
        "monitored_apps": watched_apps or [],
    }
    with httpx.Client(
        base_url=clean_srv,
        timeout=20.0,
        verify=verify_tls,
        transport=transport,
    ) as client:
        resp = client.post("/api/v1/devices/register-agent", json=payload)
        resp.raise_for_status()
        data = dict(resp.json())

    id_path = Path(identity_path or DEFAULT_IDENTITY_PATH)
    c_dir = Path(certs_dir or DEFAULT_CERTS_DIR)
    id_path.parent.mkdir(parents=True, exist_ok=True)
    c_dir.mkdir(parents=True, exist_ok=True)

    ca_file = c_dir / "ca.pem"
    cert_file = c_dir / "device_cert.pem"
    key_file = c_dir / "device_key.pem"
    if data.get("ca_cert_pem"):
        ca_file.write_text(str(data["ca_cert_pem"]), encoding="utf-8")
    if data.get("client_cert_pem"):
        cert_file.write_text(str(data["client_cert_pem"]), encoding="utf-8")
    if data.get("client_key_pem"):
        key_file.write_text(str(data["client_key_pem"]), encoding="utf-8")

    record = {
        "device_id": data["device_id"],
        "device_name": data["device_name"],
        "owner_username": data["owner_username"],
        "status": data["status"],
        "server_url": clean_srv,
        "websocket_url": data.get("websocket_url", ""),
        "device_token": data["device_token"],
        "credential_prefix": data.get("credential_prefix", ""),
        "command_hmac_secret": data["command_hmac_secret"],
        "cert_fingerprint": data.get("cert_fingerprint", ""),
        "ca_cert_path": str(ca_file) if ca_file.exists() else "",
        "client_cert_path": str(cert_file) if cert_file.exists() else "",
        "client_key_path": str(key_file) if key_file.exists() else "",
        "city_location": city_location.strip(),
        "policy": data.get("policy", {}),
    }
    id_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enroll remote Windows PC with SentinelDLP Zero-Trust server")
    parser.add_argument("--server", required=True, help="Central SentinelDLP HTTPS/HTTP server URL")
    parser.add_argument("--token", required=True, help="Single-use enrollment invitation token")
    parser.add_argument("--device-id", default="", help="Optional custom device identifier")
    parser.add_argument("--city", default="", help="Optional city or branch location (e.g. Hyderabad)")
    parser.add_argument(
        "--ca-cert",
        default="",
        help="Optional CA PEM file path for verifying a private/self-signed HTTPS server certificate",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Skip TLS cert validation strictly for local self-signed dev testing",
    )
    args = parser.parse_args(argv)

    verify_arg: str | bool = True
    if args.ca_cert:
        verify_arg = args.ca_cert
    elif args.insecure:
        verify_arg = False

    rec = enroll_with_server(
        server_url=args.server,
        invite_token=args.token,
        device_id=(args.device_id.strip() or None),
        city_location=args.city,
        verify_tls=verify_arg,
    )
    print(f"Enrolled device '{rec['device_id']}' (Status: {rec['status']})")
    print(f"  Server       : {rec['server_url']}")
    print(f"  Credential   : {rec['credential_prefix']}...")
    print(f"  X.509 SHA256 : {rec['cert_fingerprint'][:24]}...")
    print("Now start the agent: python -m dlp_agent.main")
    return 0


if __name__ == "__main__":
    sys.exit(main())

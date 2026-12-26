"""Local HTTPS/TLS self-signed X.509 certificate generator and status inspector for SentinelDLP."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path
import platform
import socket
import subprocess
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _detect_lan_ipv4() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return str(ip)
    except OSError:
        pass
    return "127.0.0.1"


def _parse_existing_cert(cert_path: Path) -> dict[str, Any] | None:
    if not cert_path.exists():
        return None
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        san_ips: list[str] = []
        san_dns: list[str] = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            san_ips = [str(ip) for ip in ext.get_values_for_type(x509.IPAddress)]
            san_dns = [str(d) for d in ext.get_values_for_type(x509.DNSName)]
        except x509.ExtensionNotFound:
            pass
        expires = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
        return {
            "san_ips": san_ips,
            "san_dns": san_dns,
            "expires_at": expires,
            "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        }
    except Exception:
        return None


def ensure_local_tls_cert(
    cert_dir: Path,
    *,
    extra_ips: list[str] | None = None,
    force_regenerate: bool = False,
) -> dict[str, Any]:
    """Ensure cert.pem and key.pem exist with SANs covering localhost, 127.0.0.1, ::1, and current LAN IP."""
    cert_dir = Path(cert_dir).resolve()
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / "cert.pem"
    key_path = cert_dir / "key.pem"

    lan_ip = _detect_lan_ipv4()
    desired_ips = ["127.0.0.1", "::1"]
    if lan_ip and lan_ip not in desired_ips:
        desired_ips.append(lan_ip)
    for ip_str in extra_ips or []:
        clean = ip_str.strip()
        if clean and clean not in desired_ips:
            desired_ips.append(clean)

    hostname = (socket.gethostname() or "localhost").strip()
    desired_dns = ["localhost"]
    if hostname and hostname.lower() != "localhost":
        desired_dns.append(hostname)
        if "." not in hostname:
            desired_dns.append(f"{hostname}.local")

    now = datetime.now(timezone.utc)
    if not force_regenerate and cert_path.exists() and key_path.exists():
        info = _parse_existing_cert(cert_path)
        if (
            info is not None
            and info["expires_at"] > now + timedelta(days=7)
            and all(ip in info["san_ips"] for ip in desired_ips)
            and all(d in info["san_dns"] for d in desired_dns)
        ):
            return {
                "cert_path": str(cert_path),
                "key_path": str(key_path),
                "cert_exists": True,
                "key_exists": True,
                "sha256_fingerprint": info["sha256_fingerprint"],
                "san_ips": info["san_ips"],
                "san_dns": info["san_dns"],
                "expires_at": info["expires_at"].isoformat(),
                "regenerated": False,
            }

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SentinelDLP AstraSentinex Local SOC"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"SentinelDLP ({lan_ip})"),
        ]
    )

    san_entries: list[x509.GeneralName] = [x509.DNSName(d) for d in desired_dns]
    for ip_str in desired_ips:
        try:
            san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
        except ValueError:
            pass

    expires_at = now + timedelta(days=365)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(expires_at)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                key_cert_sign=True,
                crl_sign=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)

    key_path.write_bytes(key_bytes)
    cert_path.write_bytes(cert_bytes)
    if platform.system().lower() != "windows":
        os.chmod(key_path, 0o600)

    return {
        "cert_path": str(cert_path),
        "key_path": str(key_path),
        "cert_exists": True,
        "key_exists": True,
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "san_ips": desired_ips,
        "san_dns": desired_dns,
        "expires_at": expires_at.isoformat(),
        "regenerated": True,
    }


def get_tls_cert_status(
    cert_dir: Path,
    *,
    https_active: bool = False,
) -> dict[str, Any]:
    """Inspect current local HTTPS certificate state without mutating disk unless requested."""
    cert_dir = Path(cert_dir).resolve()
    cert_path = cert_dir / "cert.pem"
    key_path = cert_dir / "key.pem"
    info = _parse_existing_cert(cert_path) if cert_path.exists() and key_path.exists() else None
    lan_ip = _detect_lan_ipv4()
    return {
        "https_active": https_active,
        "cert_ready": info is not None,
        "cert_path": str(cert_path),
        "key_path": str(key_path),
        "sha256_fingerprint": info["sha256_fingerprint"] if info else "",
        "san_ips": info["san_ips"] if info else [],
        "san_dns": info["san_dns"] if info else [],
        "expires_at": info["expires_at"].isoformat() if info else "",
        "lan_https_url": f"https://{lan_ip}:8000/dashboard",
        "download_cert_url": "/download/sentinel-tls.crt",
    }


def install_windows_user_root_cert(cert_path: Path) -> tuple[bool, str]:
    """Install cert.pem into the current Windows user's Trusted Root store cleanly via certutil."""
    if platform.system().lower() != "windows":
        return False, "Current-user Trusted Root installation helper is Windows-only."
    if not cert_path.exists():
        return False, f"Certificate file not found: {cert_path}"
    try:
        res = subprocess.run(
            ["certutil", "-user", "-addstore", "Root", str(cert_path)],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
        msg = (res.stdout or res.stderr or "").strip()
        return res.returncode == 0, msg or ("Installed into CurrentUser Trusted Root." if res.returncode == 0 else "certutil failed.")
    except Exception as exc:
        return False, str(exc)


def issue_device_client_cert(
    cert_dir: Path,
    *,
    device_id: str,
    owner_username: str,
) -> dict[str, str]:
    """Sign a unique X.509 v3 client identity certificate for an enrolled remote endpoint."""
    ca_info = ensure_local_tls_cert(cert_dir)
    ca_cert = x509.load_pem_x509_certificate(Path(ca_info["cert_path"]).read_bytes())
    ca_key = serialization.load_pem_private_key(Path(ca_info["key_path"]).read_bytes(), password=None)

    dev_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=365)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, f"SentinelDLP Endpoint ({owner_username[:32]})"),
            x509.NameAttribute(NameOID.COMMON_NAME, device_id[:64]),
        ]
    )
    serial = x509.random_serial_number()
    dev_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(dev_key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(expires_at)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_pem = dev_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    key_pem = dev_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    fp = dev_cert.fingerprint(hashes.SHA256()).hex()
    return {
        "client_cert_pem": cert_pem,
        "client_key_pem": key_pem,
        "cert_fingerprint": fp,
        "serial_hex": hex(serial),
        "expires_at": expires_at.isoformat(),
    }


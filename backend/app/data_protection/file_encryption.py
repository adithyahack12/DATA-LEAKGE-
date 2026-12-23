"""Self-Protecting File (.sdlp) AES-256-GCM encryption and Intelligent Data Vault storage."""

import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.data_protection.key_management import build_key_aad
from app.data_protection.policy_engine import ProtectionPolicy

SPF_FORMAT_MAGIC = "SENTINELDLP_SPF_V1"


def resolve_vault_path(vault_dir: Path, relative_name: str) -> Path:
    """Resolve a path inside protected_vault strictly blocking directory traversal."""
    root = vault_dir.resolve()
    root.mkdir(parents=True, exist_ok=True)
    safe_name = Path(relative_name).name
    if not safe_name or safe_name in (".", ".."):
        raise ValueError("Invalid vault filename.")
    candidate = (root / safe_name).resolve()
    candidate.relative_to(root)
    return candidate


def encrypt_to_spf_bytes(
    *,
    file_id: str,
    key_id: str,
    key_version: int,
    original_name: str,
    original_mime: str,
    plaintext: bytes,
    dek: bytes,
    classification: str,
    policy: ProtectionPolicy,
    owner_username: str,
) -> tuple[bytes, str]:
    """Encrypt raw bytes into a portable self-protecting .sdlp container (protection travels with the file)."""
    if len(dek) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte DEK.")

    sha256_plain = hashlib.sha256(plaintext).hexdigest()
    nonce = secrets.token_bytes(12)
    aad = build_key_aad(file_id=file_id, key_id=key_id, key_version=key_version)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)

    envelope: dict[str, Any] = {
        "format": SPF_FORMAT_MAGIC,
        "cipher": "AES-256-GCM",
        "file_id": file_id,
        "key_id": key_id,
        "key_version": key_version,
        "original_name": Path(original_name).name,
        "original_mime": original_mime or "application/octet-stream",
        "original_size_bytes": len(plaintext),
        "original_sha256": sha256_plain,
        "classification": classification,
        "owner_username": owner_username,
        "policy": policy.model_dump(),
        "nonce_b64": base64.b64encode(nonce).decode(),
        "aad_b64": base64.b64encode(aad).decode(),
        "ciphertext_b64": base64.b64encode(ciphertext).decode(),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "notice": (
            "Protected by SentinelDLP Self-Protecting Data Intelligence. "
            "Requires Zero-Trust authentication & key release from SentinelDLP server to open."
        ),
    }
    return json.dumps(envelope, indent=2).encode("utf-8"), sha256_plain


def parse_spf_header(container_bytes: bytes) -> dict[str, Any]:
    """Inspect .sdlp file metadata & policy without decrypting ciphertext."""
    try:
        data = json.loads(container_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid .sdlp self-protecting file container.") from exc
    if not isinstance(data, dict) or data.get("format") != SPF_FORMAT_MAGIC:
        raise ValueError("Unrecognized file format: expected SENTINELDLP_SPF_V1.")
    for req_key in ("file_id", "key_id", "key_version", "nonce_b64", "ciphertext_b64"):
        if req_key not in data:
            raise ValueError(f"Corrupt .sdlp container: missing '{req_key}'.")
    return data


def decrypt_spf_bytes(*, container_bytes: bytes, dek: bytes) -> tuple[dict[str, Any], bytes]:
    """Decrypt a verified .sdlp container using an authorized DEK."""
    header = parse_spf_header(container_bytes)
    nonce = base64.b64decode(str(header["nonce_b64"]).encode())
    ciphertext = base64.b64decode(str(header["ciphertext_b64"]).encode())
    aad = build_key_aad(
        file_id=str(header["file_id"]),
        key_id=str(header["key_id"]),
        key_version=int(header["key_version"]),
    )
    plaintext = AESGCM(dek).decrypt(nonce, ciphertext, aad)
    return header, plaintext

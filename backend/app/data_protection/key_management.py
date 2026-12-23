"""Envelope key management (HKDF master KEK + AES-256-GCM DEK wrapping)."""

import base64
import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import Settings


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256 derivation using stdlib hmac/hashlib."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def derive_master_kek(settings: Settings) -> bytes:
    """Derive 256-bit Master Key Encryption Key from configuration."""
    raw_secret = (
        settings.data_master_key.strip()
        or settings.jwt_secret.strip()
        or settings.agent_api_key.strip()
        or "sentineldlp-local-dev-kek-material"
    )
    return _hkdf_sha256(
        ikm=raw_secret.encode("utf-8"),
        salt=b"SentinelDLP-KEK-Salt-v1",
        info=b"aes256-envelope-wrapping",
        length=32,
    )


def generate_dek() -> bytes:
    """Generate a cryptographically random 256-bit Data Encryption Key."""
    return secrets.token_bytes(32)


def build_key_aad(*, file_id: str, key_id: str, key_version: int) -> bytes:
    """Construct canonical Additional Authenticated Data binding key to file identity."""
    return f"{file_id}|{key_id}|v{key_version}".encode("utf-8")


def wrap_dek(*, dek: bytes, kek: bytes, aad: bytes) -> str:
    """Encrypt a 256-bit DEK with the master KEK using AES-256-GCM."""
    if len(dek) != 32:
        raise ValueError("DEK must be exactly 32 bytes (256-bit).")
    nonce = secrets.token_bytes(12)
    ct = AESGCM(kek).encrypt(nonce, dek, aad)
    return f"v1.{base64.b64encode(nonce).decode()}.{base64.b64encode(ct).decode()}"


def unwrap_dek(*, wrapped_dek: str, kek: bytes, aad: bytes) -> bytes:
    """Unwrap a protected DEK using the master KEK and bound AAD."""
    parts = wrapped_dek.split(".", 2)
    if len(parts) != 3 or parts[0] != "v1":
        raise ValueError("Unsupported wrapped DEK format.")
    nonce = base64.b64decode(parts[1].encode())
    ct = base64.b64decode(parts[2].encode())
    return AESGCM(kek).decrypt(nonce, ct, aad)


def encrypt_secret_value(*, plaintext: str, kek: bytes, context: bytes = b"token-vault") -> tuple[str, str]:
    """Encrypt a sensitive scalar string (for Tokenization vault) using AES-256-GCM."""
    nonce = secrets.token_bytes(12)
    ct = AESGCM(kek).encrypt(nonce, plaintext.encode("utf-8"), context)
    return base64.b64encode(nonce).decode(), base64.b64encode(ct).decode()


def decrypt_secret_value(*, nonce_b64: str, ct_b64: str, kek: bytes, context: bytes = b"token-vault") -> str:
    """Decrypt a vaulted token secret."""
    nonce = base64.b64decode(nonce_b64.encode())
    ct = base64.b64decode(ct_b64.encode())
    return AESGCM(kek).decrypt(nonce, ct, context).decode("utf-8")


def rotate_protected_file_dek(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    settings: Settings,
) -> tuple[int, str, bytes, bytes]:
    """Generate a new DEK, increment key_version, and return (new_version, new_key_id, old_dek, new_dek)."""
    row = conn.execute(
        "SELECT * FROM protected_files WHERE file_id = ?",
        (file_id,),
    ).fetchone()
    if row is None:
        raise FileNotFoundError(f"Protected file '{file_id}' not found.")

    kek = derive_master_kek(settings)
    old_aad = build_key_aad(
        file_id=file_id,
        key_id=str(row["key_id"]),
        key_version=int(row["key_version"]),
    )
    old_dek = unwrap_dek(wrapped_dek=str(row["wrapped_dek"]), kek=kek, aad=old_aad)

    new_version = int(row["key_version"]) + 1
    new_key_id = f"key_{secrets.token_hex(8)}"
    new_dek = generate_dek()
    new_aad = build_key_aad(file_id=file_id, key_id=new_key_id, key_version=new_version)
    new_wrapped = wrap_dek(dek=new_dek, kek=kek, aad=new_aad)
    now_iso = datetime.now(timezone.utc).isoformat()

    conn.execute(
        """
        UPDATE protected_files
        SET key_id = ?, key_version = ?, wrapped_dek = ?, updated_at = ?
        WHERE file_id = ?
        """,
        (new_key_id, new_version, new_wrapped, now_iso, file_id),
    )
    return new_version, new_key_id, old_dek, new_dek

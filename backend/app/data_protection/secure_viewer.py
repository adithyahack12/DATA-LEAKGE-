"""Secure Workspace Sandbox, Dynamic Document Watermarking, and Intelligent Data Tokenization."""

from datetime import datetime, timedelta, timezone
import hashlib
import re
import secrets
import sqlite3
from typing import Any

from app.config import Settings
from app.data_protection.key_management import (
    decrypt_secret_value,
    derive_master_kek,
    encrypt_secret_value,
)
from app.data_protection.policy_engine import ProtectionPolicy

_TOKEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("API_SECRET", re.compile(r"\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,})\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d{4}[\s-]?){3}\d{4}\b")),
    ("IN_AADHAAR", re.compile(r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b")),
    ("IN_PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("IN_IFSC", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")),
]

_ZW_ZERO = "\u200b"
_ZW_ONE = "\u200c"
_ZW_MARKER = "\u200d"


def _encode_zero_width_tag(trace_id: str) -> str:
    """Encode an ASCII trace token into invisible zero-width Unicode bits."""
    bits = "".join(format(ord(ch), "08b") for ch in trace_id)
    encoded = "".join(_ZW_ONE if b == "1" else _ZW_ZERO for b in bits)
    return f"{_ZW_MARKER}{encoded}{_ZW_MARKER}"


def trace_watermark(leaked_text: str) -> str | None:
    """Extract forensic watermark trace ID from a leaked text excerpt."""
    start = leaked_text.find(_ZW_MARKER)
    if start < 0:
        # Fallback to visible watermark header parsing if stripped
        m = re.search(r"Trace:\s*([a-f0-9]{8,24})", leaked_text, re.IGNORECASE)
        return m.group(1) if m else None
    end = leaked_text.find(_ZW_MARKER, start + 1)
    if end < 0:
        return None
    payload = leaked_text[start + 1 : end]
    bits = "".join("1" if ch == _ZW_ONE else "0" if ch == _ZW_ZERO else "" for ch in payload)
    if not bits or len(bits) % 8 != 0:
        return None
    try:
        chars = [chr(int(bits[i : i + 8], 2)) for i in range(0, len(bits), 8)]
        return "".join(chars)
    except ValueError:
        return None


def apply_dynamic_watermark(
    text: str,
    *,
    username: str,
    device_id: str,
    file_id: str,
    session_id: str,
) -> tuple[str, str, str]:
    """Attach visible + zero-width forensic watermark tied to user, device, and session."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    trace_digest = hashlib.sha256(
        f"{username}|{device_id}|{file_id}|{session_id}".encode("utf-8")
    ).hexdigest()[:12]
    banner = (
        f"CONFIDENTIAL — User: {username} — Device: {device_id or 'UNKNOWN'} "
        f"— Time: {now_iso} — Trace: {trace_digest}"
    )
    hidden = _encode_zero_width_tag(f"{username}@{device_id}:{trace_digest}")
    watermarked = (
        f"[{banner}]{hidden}\n"
        f"{'=' * 64}\n"
        f"{text}\n"
        f"{'=' * 64}\n"
        f"[END PROTECTED COPY — {banner}]"
    )
    return watermarked, banner, trace_digest


def _mask_token_id(entity_type: str, original_sha: str) -> str:
    prefix_map = {
        "IN_AADHAAR": "AAD",
        "IN_PAN": "PAN",
        "IN_IFSC": "IFS",
        "CREDIT_CARD": "CRD",
        "API_SECRET": "KEY",
    }
    pfx = prefix_map.get(entity_type, "TOK")
    h = original_sha.upper()
    return f"TOKEN-{pfx}-{h[:4]}-{h[4:8]}"


def tokenize_sensitive_text(
    conn: sqlite3.Connection,
    *,
    text: str,
    actor: str,
    settings: Settings,
    file_id: str | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Replace Aadhaar, PAN, IFSC, Cards, and API secrets with AES-encrypted reversible tokens."""
    kek = derive_master_kek(settings)
    now_iso = datetime.now(timezone.utc).isoformat()
    created_tokens: list[dict[str, str]] = []
    seen_spans: set[str] = set()
    output = text

    for entity_type, pattern in _TOKEN_PATTERNS:
        matches = list(pattern.finditer(output))
        for m in reversed(matches):
            raw_val = m.group(0)
            if raw_val.startswith("TOKEN-"):
                continue
            canonical = re.sub(r"\s+", " ", raw_val).strip()
            sha = hashlib.sha256(f"{entity_type}:{canonical}".encode("utf-8")).hexdigest()
            token = _mask_token_id(entity_type, sha)

            existing = conn.execute("SELECT token FROM data_tokens WHERE token = ?", (token,)).fetchone()
            if existing is None:
                nonce_b64, ct_b64 = encrypt_secret_value(
                    plaintext=raw_val,
                    kek=kek,
                    context=f"tok:{token}".encode("utf-8"),
                )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO data_tokens
                        (token, entity_type, original_sha256, encrypted_value, nonce_b64, created_by, file_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (token, entity_type, sha, ct_b64, nonce_b64, actor, file_id, now_iso),
                )
            if token not in seen_spans:
                seen_spans.add(token)
                created_tokens.append({"token": token, "entity_type": entity_type})
            output = output[: m.start()] + token + output[m.end() :]

    return output, list(reversed(created_tokens))


def detokenize_value(
    conn: sqlite3.Connection,
    *,
    token: str,
    settings: Settings,
) -> tuple[str, str]:
    """Resolve an authorized TOKEN-... back to its encrypted original value."""
    row = conn.execute("SELECT * FROM data_tokens WHERE token = ?", (token.strip(),)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Token '{token}' does not exist.")
    kek = derive_master_kek(settings)
    plaintext = decrypt_secret_value(
        nonce_b64=str(row["nonce_b64"]),
        ct_b64=str(row["encrypted_value"]),
        kek=kek,
        context=f"tok:{row['token']}".encode("utf-8"),
    )
    return plaintext, str(row["entity_type"])


def build_sandbox_view(
    conn: sqlite3.Connection,
    *,
    plaintext: bytes,
    original_mime: str,
    username: str,
    device_id: str,
    file_id: str,
    policy: ProtectionPolicy,
    settings: Settings,
    tokenize_output: bool = False,
) -> dict[str, Any]:
    """Prepare time-limited Secure Workspace content with dynamic watermark & restrictions."""
    session_id = f"sbx_{secrets.token_hex(8)}"
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=policy.auto_lock_seconds)).isoformat()

    is_text = (
        original_mime.startswith("text/")
        or original_mime in ("application/json", "application/xml", "application/csv")
        or all(b >= 9 or b == 0 for b in plaintext[:256])
    )
    tokens_applied: list[dict[str, str]] = []
    if is_text:
        text = plaintext.decode("utf-8", errors="replace")
        if tokenize_output:
            text, tokens_applied = tokenize_sensitive_text(
                conn,
                text=text,
                actor=username,
                settings=settings,
                file_id=file_id,
            )
    else:
        import base64

        text = (
            f"[Binary Protected Content • {len(plaintext)} bytes • MIME: {original_mime}]\n"
            f"Base64 Preview (first 512 chars): {base64.b64encode(plaintext[:384]).decode()}"
        )

    if policy.watermark_enabled:
        rendered_text, banner, trace_id = apply_dynamic_watermark(
            text,
            username=username,
            device_id=device_id,
            file_id=file_id,
            session_id=session_id,
        )
    else:
        banner = f"Protected Session — User: {username} — Device: {device_id}"
        trace_id = hashlib.sha256(f"{username}|{device_id}|{session_id}".encode("utf-8")).hexdigest()[:12]
        rendered_text = text

    return {
        "session_id": session_id,
        "expires_at": expires_at,
        "auto_lock_seconds": policy.auto_lock_seconds,
        "watermark_banner": banner,
        "watermark_trace": trace_id,
        "tokenized": tokenize_output,
        "tokens_applied": tokens_applied,
        "restrictions": {
            "copy_blocked": not policy.allow_copy,
            "download_blocked": not policy.allow_download,
            "print_blocked": not policy.allow_print,
            "external_app_blocked": True,
        },
        "rendered_content": rendered_text,
    }

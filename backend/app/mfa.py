"""Pure-stdlib RFC 6238 TOTP Multi-Factor Authentication & QR provisioning."""

import base64
import hashlib
import hmac
import io
import secrets
import struct
import time
from urllib.parse import quote

import qrcode
import qrcode.image.svg


def generate_totp_secret(length_bytes: int = 20) -> str:
    """Generate a Base32-encoded random TOTP shared secret."""
    raw = secrets.token_bytes(length_bytes)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def build_otpauth_uri(
    *,
    secret: str,
    username: str,
    issuer: str = "SentinelDLP",
) -> str:
    """Build standard otpauth://totp URI compatible with Google/Microsoft Authenticator."""
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def generate_totp_qr_svg(otpauth_uri: str) -> str:
    """Render otpauth URI as crisp inline SVG string for authenticator enrollment."""
    img = qrcode.make(otpauth_uri, image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8", errors="ignore")


def compute_totp(
    secret: str,
    *,
    for_time: float | None = None,
    step: int = 30,
    digits: int = 6,
) -> str:
    """Compute 6-digit RFC 6238 TOTP code for a given UNIX timestamp."""
    padded = secret.strip().upper().replace(" ", "")
    missing_pad = (-len(padded)) % 8
    if missing_pad:
        padded += "=" * missing_pad
    key = base64.b32decode(padded, casefold=True)
    ts = int((for_time if for_time is not None else time.time()) // step)
    msg = struct.pack(">Q", ts)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp(
    secret: str,
    code: str,
    *,
    for_time: float | None = None,
    window: int = 1,
    step: int = 30,
) -> bool:
    """Verify a 6-digit TOTP code across +/- window 30s steps in constant time."""
    clean = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(clean) != 6 or not secret.strip():
        return False
    base_ts = for_time if for_time is not None else time.time()
    for offset in range(-window, window + 1):
        candidate = compute_totp(secret, for_time=base_ts + offset * step, step=step)
        if secrets.compare_digest(candidate, clean):
            return True
    return False

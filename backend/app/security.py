"""API key, password hashing, and JWT authentication helpers."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import secrets

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
import jwt

from app.config import Settings, get_settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)

PBKDF2_ITERATIONS = 200_000


@dataclass(frozen=True)
class AuthPrincipal:
    """Authenticated caller identity (either JWT mobile user or API-key agent)."""

    actor: str
    auth_type: str
    user_id: int | None = None
    role: str = "analyst"


def hash_password(password: str) -> str:
    """Hash a plaintext password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    try:
        scheme, iter_raw, salt_hex, hash_hex = encoded.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_raw)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, TypeError):
        return False

    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
    )
    return secrets.compare_digest(candidate, expected)


def create_access_token(
    *,
    user_id: int,
    username: str,
    role: str,
    settings: Settings,
) -> tuple[str, int]:
    """Create a signed HS256 JWT access token."""
    secret = settings.jwt_secret.strip()
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Backend DLP_JWT_SECRET is not configured.",
        )
    expires_seconds = settings.jwt_expire_minutes * 60
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=expires_seconds)).timestamp()),
    }
    token = jwt.encode(payload, secret, algorithm=settings.jwt_algorithm)
    return token, expires_seconds


def decode_access_token(token: str, settings: Settings) -> AuthPrincipal:
    """Decode and validate a JWT Bearer token."""
    secret = settings.jwt_secret.strip()
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Backend DLP_JWT_SECRET is not configured.",
        )
    try:
        claims = jwt.decode(token, secret, algorithms=[settings.jwt_algorithm])
        user_id = int(claims["sub"])
        username = str(claims["username"])
        role = str(claims.get("role", "analyst"))
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired bearer token.",
        ) from exc

    return AuthPrincipal(
        actor=username,
        auth_type="jwt",
        user_id=user_id,
        role=role,
    )


def require_agent_api_key(
    provided_key: str | None = Security(api_key_header),
    settings: Settings = Depends(get_settings),
) -> str:
    """Validate the X-API-Key header using constant-time comparison."""
    configured_key = settings.agent_api_key.strip()
    if not configured_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Backend DLP_AGENT_API_KEY is not configured.",
        )

    if not provided_key or not secrets.compare_digest(provided_key, configured_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
        )
    return provided_key


def require_jwt_user(
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> AuthPrincipal:
    """Require a valid Bearer JWT user."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer token.",
        )
    return decode_access_token(credentials.credentials, settings)


def require_mobile_or_api_key(
    credentials: HTTPAuthorizationCredentials | None = Security(bearer_scheme),
    provided_key: str | None = Security(api_key_header),
    settings: Settings = Depends(get_settings),
) -> AuthPrincipal:
    """Accept either a valid JWT Bearer token or a valid X-API-Key."""
    if credentials is not None and credentials.scheme.lower() == "bearer":
        return decode_access_token(credentials.credentials, settings)

    configured_key = settings.agent_api_key.strip()
    if not configured_key and not provided_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Backend DLP_AGENT_API_KEY is not configured.",
        )
    if provided_key:
        if not configured_key:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Backend DLP_AGENT_API_KEY is not configured.",
            )
        if secrets.compare_digest(provided_key, configured_key):
            return AuthPrincipal(actor="api_key_client", auth_type="api_key", role="admin")

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required (Bearer JWT or X-API-Key).",
    )


def require_admin_principal(
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
) -> AuthPrincipal:
    """Enforce admin-level RBAC privileges for destructive or privileged operations."""
    if principal.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required for this operation.",
        )
    return principal

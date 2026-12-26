"""API key, password hashing, and JWT authentication helpers."""

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from pathlib import Path
import secrets
import sqlite3
import threading

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
import jwt

from app.config import Settings, get_settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
device_token_header = APIKeyHeader(name="X-Device-Token", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)

PBKDF2_ITERATIONS = 200_000


@dataclass(frozen=True)
class AuthPrincipal:
    """Authenticated caller identity (JWT mobile user, API-key agent, or per-device credential)."""

    actor: str
    auth_type: str
    user_id: int | None = None
    role: str = "analyst"
    jti: str = ""
    issued_at_ts: float = 0.0
    device_id: str | None = None


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window API rate limiter."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        now = datetime.now(timezone.utc).timestamp()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please wait before retrying.",
                )
            q.append(now)


_simulation_rate_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)


def enforce_simulation_rate_limit(request: Request) -> None:
    """Apply sliding-window rate limiting to simulation/predictive execution routes."""
    host = request.client.host if request.client else "local"
    _simulation_rate_limiter.check(f"sim:{host}")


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
    now_ts = now.timestamp()
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "jti": secrets.token_hex(12),
        "iat": int(now_ts),
        "iat_ts": now_ts,
        "exp": int(now_ts + expires_seconds),
    }
    token = jwt.encode(payload, secret, algorithm=settings.jwt_algorithm)
    return token, expires_seconds


def decode_access_token(token: str, settings: Settings) -> AuthPrincipal:
    """Decode and validate a JWT Bearer token, checking session revocation if DB is initialized."""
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
        jti = str(claims.get("jti", ""))
        iat_ts = float(claims.get("iat_ts", claims.get("iat", 0)))
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired bearer token.",
        ) from exc

    db_target = settings.resolved_database_target()
    should_check = isinstance(db_target, str) and db_target.lower().startswith(
        ("postgresql://", "postgres://")
    )
    if not should_check and isinstance(db_target, Path):
        should_check = db_target.exists() and str(db_target) != ":memory:"
    if should_check:
        from app.database import connect_db

        try:
            conn = connect_db(db_target)
            try:
                if jti:
                    rev = conn.execute(
                        "SELECT 1 FROM revoked_jwt_tokens WHERE jti = ? LIMIT 1",
                        (jti,),
                    ).fetchone()
                    if rev is not None:
                        raise HTTPException(
                            status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Session revoked. Please sign in again.",
                        )
                urow = conn.execute(
                    "SELECT token_invalid_before FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                if urow is not None and str(urow["token_invalid_before"] or "").strip():
                    cutoff_ts = float(urow["token_invalid_before"])
                    if iat_ts <= cutoff_ts:
                        raise HTTPException(
                            status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="All user sessions were revoked. Please sign in again.",
                        )
            finally:
                conn.close()
        except HTTPException:
            raise
        except (sqlite3.Error, ValueError, RuntimeError):
            pass

    return AuthPrincipal(
        actor=username,
        auth_type="jwt",
        user_id=user_id,
        role=role,
        jti=jti,
        issued_at_ts=iat_ts,
    )


def hash_device_credential(token: str) -> str:
    """Return hex SHA-256 hash of a per-device bearer credential."""
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def verify_device_token(
    device_token: str,
    settings: Settings,
    *,
    expected_device_id: str | None = None,
) -> AuthPrincipal | None:
    """Verify an issued per-device X-Device-Token against authorized_devices."""
    clean = device_token.strip()
    if not clean:
        return None
    db_target = settings.resolved_database_target()
    if isinstance(db_target, Path):
        if not db_target.exists() and str(db_target) != ":memory:":
            return None
    digest = hash_device_credential(clean)
    from app.database import connect_db

    try:
        conn = connect_db(db_target)
    except (sqlite3.Error, RuntimeError):
        return None
    try:
        row = conn.execute(
            "SELECT device_id, owner_username, status, credential_hash FROM authorized_devices WHERE credential_hash = ? LIMIT 1",
            (digest,),
        ).fetchone()
    except sqlite3.Error:
        return None
    finally:
        conn.close()

    if row is None or not secrets.compare_digest(str(row["credential_hash"] or ""), digest):
        return None
    dev_id = str(row["device_id"])
    if expected_device_id and expected_device_id != dev_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Device token does not match requested target device_id.",
        )
    if str(row["status"]) != "authorized":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Device '{dev_id}' status is '{row['status']}' (must be authorized).",
        )
    return AuthPrincipal(
        actor=f"agent:{dev_id}",
        auth_type="device_token",
        role="agent",
        device_id=dev_id,
    )


def resolve_device_command_signing_secret(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    fallback_secret: str,
) -> str:
    """Return device-specific HMAC command signing secret when issued, else fallback agent key."""
    row = conn.execute(
        "SELECT command_hmac_secret FROM authorized_devices WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if row is not None and str(row["command_hmac_secret"] or "").strip():
        return str(row["command_hmac_secret"]).strip()
    return fallback_secret.strip()


def require_agent_api_key(
    provided_key: str | None = Security(api_key_header),
    provided_device_token: str | None = Security(device_token_header),
    settings: Settings = Depends(get_settings),
) -> str:
    """Validate per-device X-Device-Token or fallback shared X-API-Key header."""
    if provided_device_token:
        principal = verify_device_token(provided_device_token, settings)
        if principal is not None:
            return provided_device_token
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid per-device credential.",
        )

    configured_key = settings.agent_api_key.strip()
    if not configured_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Backend DLP_AGENT_API_KEY is not configured.",
        )

    if not provided_key or not secrets.compare_digest(provided_key, configured_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key / X-Device-Token.",
        )
    return provided_key


def require_agent_principal(
    provided_key: str | None = Security(api_key_header),
    provided_device_token: str | None = Security(device_token_header),
    settings: Settings = Depends(get_settings),
) -> AuthPrincipal:
    """Validate an endpoint caller via X-Device-Token (device-bound) or X-API-Key."""
    if provided_device_token:
        principal = verify_device_token(provided_device_token, settings)
        if principal is not None:
            return principal
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid per-device credential.",
        )
    configured_key = settings.agent_api_key.strip()
    if not configured_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Backend DLP_AGENT_API_KEY is not configured.",
        )
    if not provided_key or not secrets.compare_digest(provided_key, configured_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key / X-Device-Token.",
        )
    return AuthPrincipal(actor="api_key_agent", auth_type="api_key", role="agent")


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
    provided_device_token: str | None = Security(device_token_header),
    settings: Settings = Depends(get_settings),
) -> AuthPrincipal:
    """Accept a valid JWT Bearer token, per-device X-Device-Token, or X-API-Key."""
    if credentials is not None and credentials.scheme.lower() == "bearer":
        return decode_access_token(credentials.credentials, settings)

    if provided_device_token:
        principal = verify_device_token(provided_device_token, settings)
        if principal is not None:
            return principal
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid per-device credential.",
        )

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
        detail="Authentication required (Bearer JWT, X-Device-Token, or X-API-Key).",
    )


def sign_remote_command(
    *,
    command_id: int,
    device_id: str,
    command_type: str,
    expires_at: str,
    nonce: str,
    secret: str,
) -> str:
    """Compute HMAC-SHA256 signature binding command ID, device target, expiry & nonce."""
    msg = f"{command_id}|{device_id}|{command_type}|{expires_at}|{nonce}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def require_analyst_or_admin(
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
) -> AuthPrincipal:
    """Enforce SOC analyst or admin privileges (blocks restricted 'user' accounts)."""
    if principal.role not in ("analyst", "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analyst or Admin privileges required for this SOC operation.",
        )
    return principal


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

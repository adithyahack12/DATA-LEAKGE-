"""API key, password hashing, and JWT authentication helpers."""

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
import sqlite3
import threading

from fastapi import Depends, HTTPException, Request, Security, status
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
    jti: str = ""
    issued_at_ts: float = 0.0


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

    db_path = settings.resolved_database_path()
    if db_path.exists() and str(db_path) != ":memory:":
        try:
            conn = sqlite3.connect(str(db_path), timeout=3.0)
            conn.row_factory = sqlite3.Row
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
        except (sqlite3.Error, ValueError):
            pass

    return AuthPrincipal(
        actor=username,
        auth_type="jwt",
        user_id=user_id,
        role=role,
        jti=jti,
        issued_at_ts=iat_ts,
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

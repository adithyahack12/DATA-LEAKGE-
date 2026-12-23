"""Data access policy definition and evaluation engine."""

from datetime import datetime, timezone
import json
from typing import Any
from pydantic import BaseModel, Field


class ProtectionPolicy(BaseModel):
    """Policy attached to a self-protecting file (.sdlp) or vault document."""

    allowed_users: list[str] = Field(default_factory=list)
    allowed_roles: list[str] = Field(default_factory=lambda: ["admin", "analyst"])
    require_registered_device: bool = True
    min_device_trust_score: int = Field(default=60, ge=0, le=100)
    expires_at: str | None = None
    allow_copy: bool = False
    allow_download: bool = False
    allow_print: bool = False
    watermark_enabled: bool = True
    auto_lock_seconds: int = Field(default=300, ge=30, le=86400)


def parse_policy_json(raw: str | dict[str, Any] | None) -> ProtectionPolicy:
    """Safely deserialize policy JSON into ProtectionPolicy."""
    if raw is None:
        return ProtectionPolicy()
    if isinstance(raw, ProtectionPolicy):
        return raw
    if isinstance(raw, dict):
        return ProtectionPolicy.model_validate(raw)
    try:
        data = json.loads(raw or "{}")
    except json.JSONDecodeError:
        data = {}
    return ProtectionPolicy.model_validate(data if isinstance(data, dict) else {})


def evaluate_static_policy(
    *,
    policy: ProtectionPolicy,
    username: str,
    user_role: str,
    now_utc: datetime | None = None,
) -> tuple[bool, list[str]]:
    """Evaluate user ACL, role membership, and document expiration date."""
    failures: list[str] = []
    current = now_utc or datetime.now(timezone.utc)

    normalized_user = username.strip().lower()
    allowed_users = [u.strip().lower() for u in policy.allowed_users if u.strip()]
    allowed_roles = [r.strip().lower() for r in policy.allowed_roles if r.strip()]

    if allowed_users and normalized_user not in allowed_users and user_role.lower() != "admin":
        failures.append(f"User '{username}' is not in the document's authorized user ACL.")

    if allowed_roles and user_role.lower() not in allowed_roles and normalized_user not in allowed_users:
        failures.append(f"Role '{user_role}' is not permitted by document policy.")

    if policy.expires_at:
        try:
            exp = datetime.fromisoformat(policy.expires_at.replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if current >= exp:
                failures.append(f"Document policy expired at {policy.expires_at}.")
        except ValueError:
            failures.append("Document policy contains malformed expires_at timestamp.")

    return len(failures) == 0, failures

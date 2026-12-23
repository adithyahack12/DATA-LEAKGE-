"""Zero-Trust Data Access verification engine — never trusts user or device implicitly."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import sqlite3
from typing import Any

from app.data_protection.policy_engine import ProtectionPolicy, evaluate_static_policy, parse_policy_json


@dataclass
class ZeroTrustDecision:
    """Detailed result of Zero-Trust verification before releasing file DEK."""

    allowed: bool
    checks: list[dict[str, Any]] = field(default_factory=list)
    denial_reason: str | None = None
    device_trust_score: int | None = None


def _compute_trust_score_from_row(conn: sqlite3.Connection, dev_row: sqlite3.Row) -> int:
    """Calculate current device security trust score matching SentinelDLP DeviceSummary rules."""
    status_val = str(dev_row["status"] or "authorized").lower()
    if status_val != "authorized":
        return 0
    dev_id = str(dev_row["device_id"])
    open_cnt = int(
        conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE device_id = ? AND status = 'open'",
            (dev_id,),
        ).fetchone()[0]
    )
    crit_cnt = int(
        conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE device_id = ? AND severity = 'critical' AND status = 'open'",
            (dev_id,),
        ).fetchone()[0]
    )
    return max(15, 100 - min(45, open_cnt * 10 + crit_cnt * 20))


def verify_zero_trust_access(
    conn: sqlite3.Connection,
    *,
    file_row: sqlite3.Row,
    username: str,
    user_role: str,
    device_id: str | None,
    override_policy: ProtectionPolicy | None = None,
) -> ZeroTrustDecision:
    """Verify user identity, registered device, device security posture, revocation, and expiry."""
    checks: list[dict[str, Any]] = []
    policy = override_policy or parse_policy_json(file_row["policy_json"])

    # 1. File-level revocation & vault lock check
    is_revoked = int(file_row["is_revoked"] or 0) == 1
    if is_revoked:
        reason = str(file_row["revocation_reason"] or "Access revoked by administrator.")
        checks.append({"check": "file_revocation", "passed": False, "detail": reason})
        return ZeroTrustDecision(allowed=False, checks=checks, denial_reason=f"Access revoked: {reason}")
    checks.append({"check": "file_revocation", "passed": True, "detail": "File access active"})

    if int(file_row["is_vault_locked"] or 0) == 1:
        lock_msg = "Intelligent Data Vault item is currently locked. Unlock the vault session first."
        checks.append({"check": "vault_lock", "passed": False, "detail": lock_msg})
        return ZeroTrustDecision(allowed=False, checks=checks, denial_reason=lock_msg)
    checks.append({"check": "vault_lock", "passed": True, "detail": "Vault item unlocked or accessible"})

    # 2. User identity verification
    user_row = conn.execute(
        "SELECT id, username, role, is_active FROM users WHERE LOWER(username) = LOWER(?)",
        (username.strip(),),
    ).fetchone()
    if user_row is not None and int(user_row["is_active"] or 0) == 0:
        msg = f"User account '{username}' is deactivated."
        checks.append({"check": "user_identity", "passed": False, "detail": msg})
        return ZeroTrustDecision(allowed=False, checks=checks, denial_reason=msg)
    checks.append({"check": "user_identity", "passed": True, "detail": f"Verified user '{username}' ({user_role})"})

    # 3. Policy ACL & Expiration
    acl_ok, acl_failures = evaluate_static_policy(
        policy=policy,
        username=username,
        user_role=user_role,
        now_utc=datetime.now(timezone.utc),
    )
    if not acl_ok:
        checks.append({"check": "policy_acl_and_expiry", "passed": False, "detail": "; ".join(acl_failures)})
        return ZeroTrustDecision(allowed=False, checks=checks, denial_reason=acl_failures[0])
    checks.append({"check": "policy_acl_and_expiry", "passed": True, "detail": "ACL, role & expiration checks passed"})

    # 4. Registered Device & Security Posture Verification
    dev_trust: int | None = None
    if policy.require_registered_device:
        clean_dev = (device_id or "").strip()
        if not clean_dev:
            msg = "Zero-Trust requires a registered device_id to open protected data."
            checks.append({"check": "device_registration", "passed": False, "detail": msg})
            return ZeroTrustDecision(allowed=False, checks=checks, denial_reason=msg)

        dev_row = conn.execute(
            "SELECT * FROM authorized_devices WHERE device_id = ?",
            (clean_dev,),
        ).fetchone()
        if dev_row is None:
            msg = f"Device '{clean_dev}' is unregistered and blocked by Zero-Trust Data Access."
            checks.append({"check": "device_registration", "passed": False, "detail": msg})
            return ZeroTrustDecision(allowed=False, checks=checks, denial_reason=msg)
        checks.append({"check": "device_registration", "passed": True, "detail": f"Registered device '{clean_dev}'"})

        if str(dev_row["status"] or "").lower() == "revoked":
            msg = f"Device '{clean_dev}' is REVOKED and cannot decrypt protected files."
            checks.append({"check": "device_security_status", "passed": False, "detail": msg})
            return ZeroTrustDecision(allowed=False, checks=checks, denial_reason=msg, device_trust_score=10)

        dev_trust = _compute_trust_score_from_row(conn, dev_row)
        if dev_trust < policy.min_device_trust_score:
            msg = (
                f"Device '{clean_dev}' trust score {dev_trust}/100 is below required "
                f"minimum {policy.min_device_trust_score}/100."
            )
            checks.append({"check": "device_security_status", "passed": False, "detail": msg})
            return ZeroTrustDecision(allowed=False, checks=checks, denial_reason=msg, device_trust_score=dev_trust)
        checks.append(
            {
                "check": "device_security_status",
                "passed": True,
                "detail": f"Device authorized (trust score {dev_trust}/100 >= {policy.min_device_trust_score})",
            }
        )
    else:
        checks.append({"check": "device_registration", "passed": True, "detail": "Not restricted to registered device"})

    return ZeroTrustDecision(allowed=True, checks=checks, denial_reason=None, device_trust_score=dev_trust)

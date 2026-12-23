"""Access revocation, restoration, vault locking, and live policy management."""

from datetime import datetime, timezone
import json
import sqlite3

from app.data_protection.policy_engine import ProtectionPolicy


def revoke_file_access(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    actor: str,
    reason: str = "Revoked by administrator policy",
) -> sqlite3.Row:
    """Immediately revoke access to a protected file (blocks even copied .sdlp files)."""
    row = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Protected file '{file_id}' not found.")
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE protected_files
        SET is_revoked = 1, revoked_by = ?, revoked_at = ?, revocation_reason = ?, updated_at = ?
        WHERE file_id = ?
        """,
        (actor, now_iso, reason.strip() or "Revoked by administrator", now_iso, file_id),
    )
    updated = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    assert updated is not None
    return updated


def restore_file_access(
    conn: sqlite3.Connection,
    *,
    file_id: str,
) -> sqlite3.Row:
    """Re-enable access to a previously revoked protected file."""
    row = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Protected file '{file_id}' not found.")
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE protected_files
        SET is_revoked = 0, revoked_by = NULL, revoked_at = NULL, revocation_reason = NULL, updated_at = ?
        WHERE file_id = ?
        """,
        (now_iso, file_id),
    )
    updated = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    assert updated is not None
    return updated


def update_file_policy(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    policy: ProtectionPolicy,
) -> sqlite3.Row:
    """Attach updated access permissions, expiration, or sandbox flags to a protected file."""
    row = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Protected file '{file_id}' not found.")
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE protected_files
        SET policy_json = ?, updated_at = ?
        WHERE file_id = ?
        """,
        (json.dumps(policy.model_dump()), now_iso, file_id),
    )
    updated = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    assert updated is not None
    return updated


def set_vault_lock_state(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    locked: bool,
) -> sqlite3.Row:
    """Lock or unlock a vaulted protected file (supports Intelligent Data Vault auto-lock)."""
    row = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Protected file '{file_id}' not found.")
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "UPDATE protected_files SET is_vault_locked = ?, updated_at = ? WHERE file_id = ?",
        (1 if locked else 0, now_iso, file_id),
    )
    updated = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    assert updated is not None
    return updated

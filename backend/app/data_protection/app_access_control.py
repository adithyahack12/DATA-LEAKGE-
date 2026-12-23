"""Unauthorized application access gate and process-level containment checks."""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any
from uuid import uuid4


def list_approved_applications(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM approved_applications ORDER BY status ASC, app_name ASC").fetchall()
    return [dict(r) for r in rows]


def upsert_application_policy(
    conn: sqlite3.Connection,
    *,
    app_name: str,
    status: str,
    category: str = "custom",
    description: str = "",
    actor: str = "admin",
) -> dict[str, Any]:
    norm_name = app_name.strip().lower()
    if not norm_name:
        raise ValueError("app_name cannot be empty.")
    norm_status = "approved" if status.lower() == "approved" else "blocked"
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO approved_applications
            (app_name, category, status, description, updated_by, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(app_name) DO UPDATE SET
            status = excluded.status,
            category = excluded.category,
            description = excluded.description,
            updated_by = excluded.updated_by,
            updated_at = excluded.updated_at
        """,
        (norm_name, category, norm_status, description, actor, now_iso),
    )
    row = conn.execute("SELECT * FROM approved_applications WHERE app_name = ?", (norm_name,)).fetchone()
    assert row is not None
    return dict(row)


def list_app_access_attempts(conn: sqlite3.Connection, *, limit: int = 30) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM app_access_attempts ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [
        {
            "id": int(r["id"]),
            "app_name": str(r["app_name"]),
            "file_name": str(r["file_name"]),
            "pid": r["pid"],
            "allowed": int(r["allowed"] or 0) == 1,
            "enforcement_mode": str(r["enforcement_mode"]),
            "reason": str(r["reason"]),
            "actor": str(r["actor"]),
            "created_at": str(r["created_at"]),
        }
        for r in rows
    ]


def enforce_application_file_access(
    conn: sqlite3.Connection,
    *,
    app_name: str,
    file_name: str,
    actor: str,
    device_id: str = "WIN-ENDPOINT",
    pid: int | None = None,
    terminate_if_blocked: bool = False,
) -> dict[str, Any]:
    """Allow access only through approved viewers/applications; deny & audit unapproved apps."""
    norm_app = app_name.strip().lower()
    if not norm_app:
        raise ValueError("app_name is required.")
    now_iso = datetime.now(timezone.utc).isoformat()
    app_row = conn.execute(
        "SELECT * FROM approved_applications WHERE LOWER(app_name) = ?",
        (norm_app,),
    ).fetchone()

    is_approved = app_row is not None and str(app_row["status"]).lower() == "approved"
    enforcement_mode = "application_allowlist_gate"
    if is_approved:
        reason = f"ALLOWED: Approved application '{app_name}' permitted to access '{file_name}'."
        conn.execute(
            """
            INSERT INTO app_access_attempts
                (app_name, file_name, pid, allowed, enforcement_mode, reason, actor, created_at)
            VALUES (?, ?, ?, 1, ?, ?, ?, ?)
            """,
            (norm_app, file_name, pid, enforcement_mode, reason, actor, now_iso),
        )
        return {
            "allowed": True,
            "app_name": app_name,
            "file_name": file_name,
            "app_status": "approved",
            "enforcement_mode": enforcement_mode,
            "process_terminated": False,
            "alert_id": None,
            "reason": reason,
        }

    terminated = False
    if terminate_if_blocked and pid is not None and pid > 4:
        try:
            from app.system_scanner import terminate_suspicious_process

            res = terminate_suspicious_process(pid=pid)
            if res.get("action") == "terminated":
                terminated = True
                enforcement_mode = "os_process_containment"
        except Exception:
            pass

    reason = (
        f"ACCESS DENIED: Unapproved application '{app_name}' blocked from accessing protected document '{file_name}'."
        + (" Process terminated." if terminated else "")
    )
    conn.execute(
        """
        INSERT INTO app_access_attempts
            (app_name, file_name, pid, allowed, enforcement_mode, reason, actor, created_at)
        VALUES (?, ?, ?, 0, ?, ?, ?, ?)
        """,
        (norm_app, file_name, pid, enforcement_mode, reason, actor, now_iso),
    )

    ev_cur = conn.execute(
        """
        INSERT INTO endpoint_events (
            event_uuid, device_id, username, event_type, source_channel,
            file_path, dest_path, file_name, file_ext, file_size_bytes,
            file_sha256, drive_letter, extraction_status, char_count,
            word_count, redacted_excerpt, metadata_json, occurred_at, created_at
        )
        VALUES (?, ?, ?, 'unapproved_app_blocked', 'app_access_control', NULL, NULL, ?, '', 0, NULL, NULL, 'blocked', 0, 0, ?, ?, ?, ?)
        """,
        (
            f"appblk-{uuid4()}",
            device_id,
            actor,
            file_name,
            f"[APP BLOCKED] {app_name} -> {file_name}",
            json.dumps({"app_name": app_name, "pid": pid, "terminated": terminated}),
            now_iso,
            now_iso,
        ),
    )
    ev_id = int(ev_cur.lastrowid)
    al_cur = conn.execute(
        """
        INSERT INTO alerts (
            event_id, device_id, severity, risk_score, status,
            title, reason, evidence_json, created_at, updated_at
        )
        VALUES (?, ?, 'high', 82, 'simulated_quarantine', ?, ?, ?, ?, ?)
        """,
        (
            ev_id,
            device_id,
            f"Unapproved App Blocked: {app_name}",
            reason,
            json.dumps(
                {
                    "app_name": app_name,
                    "file_name": file_name,
                    "process_terminated": terminated,
                    "mitre_techniques": [{"id": "T1005", "name": "Data from Local System"}],
                }
            ),
            now_iso,
            now_iso,
        ),
    )
    return {
        "allowed": False,
        "app_name": app_name,
        "file_name": file_name,
        "app_status": "blocked" if app_row is not None else "unregistered",
        "enforcement_mode": enforcement_mode,
        "process_terminated": terminated,
        "alert_id": int(al_cur.lastrowid),
        "reason": reason,
    }

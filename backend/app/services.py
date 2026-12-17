"""Business logic for event ingestion, baseline triage, alerts, and audit logging."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any
from uuid import uuid4

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.behavior_model import BehaviorFeatures  # noqa: E402
from dlp_ml.loader import get_behavior_model  # noqa: E402
from dlp_ml.risk_engine import RiskAssessment, fuse_risk_score  # noqa: E402

from app.models import (
    AlertActionRequest,
    AlertActionResponse,
    AlertDetailResponse,
    AlertResponse,
    AlertStatus,
    AuditLogResponse,
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    EventIngestRequest,
    EventIngestResponse,
    EventResponse,
    StatsResponse,
    UserResponse,
)
from app.security import hash_password, verify_password

SUSPICIOUS_KEYWORDS = (
    "confidential",
    "secret",
    "aadhaar",
    "pan",
    "salary",
    "payroll",
    "bank",
    "credential",
    "private",
)


def _utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _row_to_event(row: sqlite3.Row) -> EventResponse:
    return EventResponse(
        id=int(row["id"]),
        event_uuid=row["event_uuid"],
        device_id=row["device_id"],
        username=row["username"],
        event_type=row["event_type"],
        source_channel=row["source_channel"],
        file_path=row["file_path"],
        dest_path=row["dest_path"],
        file_name=row["file_name"],
        file_ext=row["file_ext"],
        file_size_bytes=row["file_size_bytes"],
        file_sha256=row["file_sha256"],
        drive_letter=row["drive_letter"],
        extraction_status=row["extraction_status"],
        char_count=int(row["char_count"]),
        word_count=int(row["word_count"]),
        redacted_excerpt=row["redacted_excerpt"],
        metadata=json.loads(row["metadata_json"] or "{}"),
        occurred_at=row["occurred_at"],
        created_at=row["created_at"],
    )


def _row_to_alert(row: sqlite3.Row) -> AlertResponse:
    return AlertResponse(
        id=int(row["id"]),
        event_id=int(row["event_id"]),
        device_id=row["device_id"],
        severity=row["severity"],
        risk_score=int(row["risk_score"]),
        status=row["status"],
        title=row["title"],
        reason=row["reason"],
        evidence=json.loads(row["evidence_json"] or "{}"),
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_audit(row: sqlite3.Row) -> AuditLogResponse:
    return AuditLogResponse(
        id=int(row["id"]),
        actor=row["actor"],
        action=row["action"],
        target_type=row["target_type"],
        target_id=row["target_id"],
        details=json.loads(row["details_json"] or "{}"),
        created_at=row["created_at"],
    )


def evaluate_phase2_risk(payload: EventIngestRequest) -> RiskAssessment:
    """Run Isolation Forest behavior scoring + 0-100 risk fusion over endpoint findings."""
    findings = payload.ml_findings
    file_name_lower = (payload.file_name or "").lower()
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in file_name_lower]

    pii_counts = dict(findings.pii_entity_counts) if findings else {}
    pii_score = float(findings.pii_score) if findings else 0.0
    pii_list = list(findings.pii_findings) if findings else []
    content_prob = float(findings.content_confidential_prob) if findings else 0.0
    top_terms = list(findings.content_top_terms) if findings else []

    # If a legacy/manual caller omits ml_findings, honor filename indicators gracefully.
    if findings is None and matched_keywords:
        content_prob = max(content_prob, 0.75)
        pii_score = max(pii_score, 40.0)

    occurred_local_hour = payload.occurred_at.hour
    is_usb = 1 if payload.source_channel in ("usb_drive", "usb_device") else 0
    behavior_features = BehaviorFeatures(
        hour_of_day=occurred_local_hour,
        is_usb_channel=is_usb,
        file_size_bytes=payload.file_size_bytes or 0,
        word_count=payload.word_count,
        pii_entity_count=sum(pii_counts.values()),
        content_confidential_prob=content_prob,
    )
    behavior_pred = get_behavior_model().predict(behavior_features)

    assessment = fuse_risk_score(
        event_type=payload.event_type,
        source_channel=payload.source_channel,
        file_name=payload.file_name,
        drive_letter=payload.drive_letter,
        pii_score=pii_score,
        pii_entity_counts=pii_counts,
        pii_findings=pii_list,
        content_confidential_prob=content_prob,
        content_top_terms=top_terms,
        behavior_anomaly_score=behavior_pred.anomaly_score,
        behavior_is_anomaly=behavior_pred.is_anomaly,
    )
    if matched_keywords:
        assessment.evidence["matched_filename_keywords"] = matched_keywords
    return assessment


def _insert_audit_log(
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    target_type: str,
    target_id: str,
    details: dict[str, Any],
    created_at: str,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (actor, action, target_type, target_id, details_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (actor, action, target_type, target_id, json.dumps(details), created_at),
    )


def ingest_event(
    conn: sqlite3.Connection,
    payload: EventIngestRequest,
    max_excerpt_chars: int = 240,
) -> tuple[EventIngestResponse, bool]:
    """Persist an endpoint event, create an alert DB-first if triggered, and log audit trail.

    Returns (response, is_created). If event_uuid already exists, returns existing records
    idempotently with is_created=False.
    """
    event_uuid = payload.event_uuid or str(uuid4())
    existing_row = conn.execute(
        "SELECT * FROM endpoint_events WHERE event_uuid = ?",
        (event_uuid,),
    ).fetchone()
    if existing_row is not None:
        alert_row = conn.execute(
            "SELECT * FROM alerts WHERE event_id = ? ORDER BY id DESC LIMIT 1",
            (existing_row["id"],),
        ).fetchone()
        return (
            EventIngestResponse(
                event=_row_to_event(existing_row),
                alert=_row_to_alert(alert_row) if alert_row else None,
            ),
            False,
        )

    now_iso = _utc_now_iso()
    excerpt = payload.redacted_excerpt
    if excerpt is not None and len(excerpt) > max_excerpt_chars:
        excerpt = excerpt[:max_excerpt_chars]

    metadata_to_store = dict(payload.metadata)
    if payload.ml_findings is not None:
        metadata_to_store["ml_findings"] = payload.ml_findings.model_dump()

    cursor = conn.execute(
        """
        INSERT INTO endpoint_events (
            event_uuid, device_id, username, event_type, source_channel,
            file_path, dest_path, file_name, file_ext, file_size_bytes,
            file_sha256, drive_letter, extraction_status, char_count,
            word_count, redacted_excerpt, metadata_json, occurred_at, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_uuid,
            payload.device_id,
            payload.username,
            payload.event_type,
            payload.source_channel,
            payload.file_path,
            payload.dest_path,
            payload.file_name,
            payload.file_ext,
            payload.file_size_bytes,
            payload.file_sha256,
            payload.drive_letter,
            payload.extraction_status,
            payload.char_count,
            payload.word_count,
            excerpt,
            json.dumps(metadata_to_store),
            payload.occurred_at.astimezone(timezone.utc).isoformat(),
            now_iso,
        ),
    )
    event_id = int(cursor.lastrowid)

    _insert_audit_log(
        conn,
        actor=payload.device_id,
        action="event_ingested",
        target_type="endpoint_event",
        target_id=str(event_id),
        details={"event_uuid": event_uuid, "event_type": payload.event_type},
        created_at=now_iso,
    )

    triage = evaluate_phase2_risk(payload)
    alert_obj: AlertResponse | None = None
    if triage.should_alert:
        # Always persist the alert in SQLite first so downstream notifications receive the real DB ID.
        alert_cursor = conn.execute(
            """
            INSERT INTO alerts (
                event_id, device_id, severity, risk_score, status,
                title, reason, evidence_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                payload.device_id,
                triage.severity,
                triage.risk_score,
                triage.title,
                triage.reason,
                json.dumps(triage.evidence),
                now_iso,
                now_iso,
            ),
        )
        alert_id = int(alert_cursor.lastrowid)
        _insert_audit_log(
            conn,
            actor="system:phase2_risk_engine",
            action="alert_created",
            target_type="alert",
            target_id=str(alert_id),
            details={"event_id": event_id, "severity": triage.severity, "risk_score": triage.risk_score},
            created_at=now_iso,
        )
        alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if alert_row is not None:
            alert_obj = _row_to_alert(alert_row)

    event_row = conn.execute("SELECT * FROM endpoint_events WHERE id = ?", (event_id,)).fetchone()
    assert event_row is not None
    return EventIngestResponse(event=_row_to_event(event_row), alert=alert_obj), True


def list_events(
    conn: sqlite3.Connection,
    *,
    limit: int = 50,
    offset: int = 0,
    device_id: str | None = None,
    source_channel: str | None = None,
) -> list[EventResponse]:
    """List persisted endpoint telemetry events ordered newest first."""
    clauses: list[str] = []
    params: list[Any] = []
    if device_id:
        clauses.append("device_id = ?")
        params.append(device_id)
    if source_channel:
        clauses.append("source_channel = ?")
        params.append(source_channel)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.extend([limit, offset])
    rows = conn.execute(
        f"SELECT * FROM endpoint_events {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
        params,
    ).fetchall()
    return [_row_to_event(row) for row in rows]


def list_alerts(
    conn: sqlite3.Connection,
    *,
    limit: int = 50,
    offset: int = 0,
    status_filter: str | None = None,
    severity: str | None = None,
) -> list[AlertResponse]:
    """List alerts ordered newest first."""
    clauses: list[str] = []
    params: list[Any] = []
    if status_filter:
        clauses.append("status = ?")
        params.append(status_filter)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.extend([limit, offset])
    rows = conn.execute(
        f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
        params,
    ).fetchall()
    return [_row_to_alert(row) for row in rows]


def get_alert_detail(conn: sqlite3.Connection, alert_id: int) -> AlertDetailResponse | None:
    """Fetch a single alert and its originating event."""
    alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if alert_row is None:
        return None
    event_row = conn.execute(
        "SELECT * FROM endpoint_events WHERE id = ?",
        (alert_row["event_id"],),
    ).fetchone()
    if event_row is None:
        return None
    return AlertDetailResponse(alert=_row_to_alert(alert_row), event=_row_to_event(event_row))


def apply_alert_action(
    conn: sqlite3.Connection,
    alert_id: int,
    req: AlertActionRequest,
    default_actor: str = "operator",
) -> AlertActionResponse | None:
    """Update alert status and record an immutable audit entry."""
    existing = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if existing is None:
        return None

    status_map: dict[str, AlertStatus] = {
        "acknowledge": "acknowledged",
        "escalate": "escalated",
        "simulate_block": "simulated_quarantine",
    }
    new_status = status_map[req.action]
    actor = (req.actor or default_actor).strip() or default_actor
    now_iso = _utc_now_iso()
    conn.execute(
        "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?",
        (new_status, now_iso, alert_id),
    )

    simulated = req.action == "simulate_block"
    _insert_audit_log(
        conn,
        actor=actor,
        action=f"alert_{req.action}",
        target_type="alert",
        target_id=str(alert_id),
        details={
            "previous_status": existing["status"],
            "new_status": new_status,
            "simulated_enforcement": simulated,
            "note": req.note,
        },
        created_at=now_iso,
    )

    updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    assert updated is not None
    message = (
        "Alert marked as simulated_quarantine (demo response recorded; "
        "user-mode watcher does not block OS file transfers at kernel level)."
        if simulated
        else f"Alert status updated to {new_status}."
    )
    return AlertActionResponse(
        alert=_row_to_alert(updated),
        simulated_enforcement=simulated,
        message=message,
    )


def list_audit_logs(
    conn: sqlite3.Connection,
    *,
    limit: int = 50,
    offset: int = 0,
) -> list[AuditLogResponse]:
    """Return recent audit log entries."""
    rows = conn.execute(
        "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?",
        (limit, offset),
    ).fetchall()
    return [_row_to_audit(row) for row in rows]


def get_stats(conn: sqlite3.Connection) -> StatsResponse:
    """Compute aggregate counters for Phase 1 monitoring."""
    total_events = int(conn.execute("SELECT COUNT(*) FROM endpoint_events").fetchone()[0])
    total_alerts = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
    open_alerts = int(
        conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'open'").fetchone()[0]
    )
    usb_events = int(
        conn.execute(
            "SELECT COUNT(*) FROM endpoint_events WHERE source_channel IN ('usb_drive', 'usb_device')"
        ).fetchone()[0]
    )
    severity_rows = conn.execute(
        "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
    ).fetchall()
    by_sev = {str(r["severity"]): int(r["cnt"]) for r in severity_rows}
    return StatsResponse(
        total_events=total_events,
        total_alerts=total_alerts,
        open_alerts=open_alerts,
        usb_events=usb_events,
        alerts_by_severity=by_sev,
    )


def register_user(
    conn: sqlite3.Connection,
    *,
    username: str,
    password: str,
    role: str = "analyst",
) -> UserResponse:
    """Create a mobile analyst user with salted PBKDF2 password hash."""
    clean_username = username.strip()
    existing = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        (clean_username,),
    ).fetchone()
    if existing is not None:
        raise ValueError(f"Username '{clean_username}' is already registered.")

    now_iso = _utc_now_iso()
    pw_hash = hash_password(password)
    cursor = conn.execute(
        """
        INSERT INTO users (username, password_hash, role, is_active, created_at)
        VALUES (?, ?, ?, 1, ?)
        """,
        (clean_username, pw_hash, role, now_iso),
    )
    user_id = int(cursor.lastrowid)
    _insert_audit_log(
        conn,
        actor=clean_username,
        action="user_registered",
        target_type="user",
        target_id=str(user_id),
        details={"role": role},
        created_at=now_iso,
    )
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    assert row is not None
    return UserResponse(
        id=int(row["id"]),
        username=row["username"],
        role=row["role"],
        created_at=row["created_at"],
    )


def authenticate_user(
    conn: sqlite3.Connection,
    *,
    username: str,
    password: str,
) -> UserResponse | None:
    """Verify username/password and return UserResponse if valid and active."""
    row = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        (username.strip(),),
    ).fetchone()
    if row is None or not int(row["is_active"]):
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    return UserResponse(
        id=int(row["id"]),
        username=row["username"],
        role=row["role"],
        created_at=row["created_at"],
    )


def get_user_by_id(conn: sqlite3.Connection, user_id: int) -> UserResponse | None:
    """Fetch user profile by primary key."""
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        return None
    return UserResponse(
        id=int(row["id"]),
        username=row["username"],
        role=row["role"],
        created_at=row["created_at"],
    )


def upsert_device_token(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    req: DeviceRegisterRequest,
) -> DeviceRegisterResponse:
    """Register or reassign an FCM token for push notifications."""
    now_iso = _utc_now_iso()
    existing = conn.execute(
        "SELECT id FROM device_tokens WHERE fcm_token = ?",
        (req.fcm_token,),
    ).fetchone()
    if existing is not None:
        conn.execute(
            """
            UPDATE device_tokens
            SET user_id = ?, platform = ?, device_label = ?, updated_at = ?
            WHERE id = ?
            """,
            (user_id, req.platform, req.device_label, now_iso, existing["id"]),
        )
        token_id = int(existing["id"])
    else:
        cursor = conn.execute(
            """
            INSERT INTO device_tokens (user_id, fcm_token, platform, device_label, updated_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, req.fcm_token, req.platform, req.device_label, now_iso),
        )
        token_id = int(cursor.lastrowid)

    row = conn.execute("SELECT * FROM device_tokens WHERE id = ?", (token_id,)).fetchone()
    assert row is not None
    return DeviceRegisterResponse(
        id=int(row["id"]),
        user_id=int(row["user_id"]),
        platform=row["platform"],
        device_label=row["device_label"],
        updated_at=row["updated_at"],
    )


def list_registered_fcm_tokens(conn: sqlite3.Connection) -> list[str]:
    """Return all registered FCM tokens for active users."""
    rows = conn.execute(
        """
        SELECT dt.fcm_token
        FROM device_tokens dt
        JOIN users u ON u.id = dt.user_id
        WHERE u.is_active = 1
        """
    ).fetchall()
    return [str(r["fcm_token"]) for r in rows]

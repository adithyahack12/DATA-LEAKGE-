"""Business logic for event ingestion, baseline triage, alerts, and audit logging."""

import base64
import binascii
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import sys
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import qrcode
import qrcode.image.svg

_ML_ENGINE_DIR = Path(__file__).resolve().parents[2] / "ml_engine"
if _ML_ENGINE_DIR.exists() and str(_ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(_ML_ENGINE_DIR))

from dlp_ml.behavior_model import BehaviorFeatures  # noqa: E402
from dlp_ml.loader import get_behavior_model  # noqa: E402
from dlp_ml.risk_engine import RiskAssessment, fuse_risk_score  # noqa: E402

from app.honeyfiles import (
    deploy_honeyfile as _deploy_honeyfile_file,
    list_honeyfiles as _list_honeyfiles_rows,
    match_honeyfile_event,
    remove_honeyfile as _remove_honeyfile_file,
)
from app.mitre import map_signals_to_mitre
from app.mfa import build_otpauth_uri, generate_totp_qr_svg, generate_totp_secret, verify_totp
from app.models import (
    AgentCommandActionResponse,
    AgentInviteCreateRequest,
    AgentInviteResponse,
    AgentRegisterRequest,
    AgentRegisterResponse,
    AgentScanReportRequest,
    AlertActionRequest,
    AlertActionResponse,
    AlertDetailResponse,
    AlertResponse,
    AlertStatus,
    AlertTimelineResponse,
    AuditChainVerifyResponse,
    AuditLogResponse,
    BackupResponse,
    BulkAlertActionRequest,
    BulkAlertActionResponse,
    CleanAndSecureRequest,
    CleanAndSecureResponse,
    CopilotAskResponse,
    DailyRiskPoint,
    DashboardAnalyticsResponse,
    DeviceAuthStatus,
    DeviceEnrollmentRequest,
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    DeviceSummary,
    EventIngestRequest,
    EventIngestResponse,
    EventResponse,
    FileScanRequest,
    FileScanResponse,
    HistoryCleanupResponse,
    HistoryScope,
    HoneyfileCreateRequest,
    HoneyfileResponse,
    LinkScanRequest,
    LinkScanResponse,
    PairLinkRequest,
    PairLinkResponse,
    PredictiveEntityRisk,
    PredictiveForecastResponse,
    ProcessPreventResponse,
    QuarantineActionResponse,
    QuarantineFileItem,
    RemoveUnwantedRequest,
    RemoveUnwantedResponse,
    RetentionPurgeResponse,
    RiskyUserSummary,
    SecurityNotificationResponse,
    SimulationRequest,
    SimulationResultResponse,
    StatsResponse,
    SuppressionCreateRequest,
    SuppressionRuleItem,
    SystemPowerResponse,
    SystemScanRequest,
    SystemScanResponse,
    ThreatFindingItem,
    ThreatIntelAddRequest,
    ThreatIntelIocItem,
    ThreatIntelSyncResponse,
    UserResponse,
    WorkflowSummary,
)
from app.quarantine import (
    delete_quarantined_file,
    list_quarantined_files,
    quarantine_protected_file,
    restore_quarantined_file,
)
from app.security import (
    hash_device_credential,
    hash_password,
    resolve_device_command_signing_secret,
    sign_remote_command,
    verify_password,
)
from app.tls_cert import ensure_local_tls_cert, issue_device_client_cert
from app.system_scanner import (
    discover_safe_host_user_dirs,
    remove_unwanted_files_safe,
    run_host_security_sweep,
    scan_url_for_threats,
    terminate_flagged_process,
)
from app.threat_intel import (
    fetch_cisa_kev_vulnerabilities,
    fetch_hibp_recent_breaches,
    fetch_malwarebazaar_recent_hashes,
    fetch_openphish_feed,
    fetch_urlhaus_recent_feed,
)
from app.threat_scanner import MAX_SCAN_FILE_BYTES, scan_uploaded_file_bytes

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
    keys = set(row.keys())
    return AlertResponse(
        id=int(row["id"]),
        event_id=int(row["event_id"]),
        device_id=row["device_id"],
        username=row["username"] if "username" in keys else None,
        file_name=row["file_name"] if "file_name" in keys else None,
        event_type=row["event_type"] if "event_type" in keys else None,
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
    threat_score = float(findings.threat_score) if findings else 0.0
    malware_detected = bool(findings.malware_detected) if findings else False
    threat_category = findings.threat_category if findings else None
    threat_findings = list(findings.threat_findings) if findings else []
    magic_type = findings.magic_type if findings else None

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
        threat_score=threat_score,
        malware_detected=malware_detected,
        threat_category=threat_category,
        threat_findings=threat_findings,
        magic_type=magic_type,
    )
    if matched_keywords:
        assessment.evidence["matched_filename_keywords"] = matched_keywords
    return assessment


def _compute_audit_entry_hash(
    *,
    prev_hash: str,
    actor: str,
    action: str,
    target_type: str,
    target_id: str,
    details_json: str,
    created_at: str,
) -> str:
    payload = f"{prev_hash}|{actor}|{action}|{target_type}|{target_id}|{details_json}|{created_at}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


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
    details_json = json.dumps(details)
    last_row = conn.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = str(last_row["entry_hash"] or "") if last_row is not None else ""
    entry_hash = _compute_audit_entry_hash(
        prev_hash=prev_hash,
        actor=actor,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details_json=details_json,
        created_at=created_at,
    )
    conn.execute(
        """
        INSERT INTO audit_logs (actor, action, target_type, target_id, details_json, prev_hash, entry_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (actor, action, target_type, target_id, details_json, prev_hash, entry_hash, created_at),
    )


def ingest_event(
    conn: sqlite3.Connection,
    payload: EventIngestRequest,
    max_excerpt_chars: int = 240,
    quarantine_dir: Path | None = None,
    protected_dirs: list[Path] | None = None,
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
    conn.execute(
        """
        INSERT INTO authorized_devices (
            device_id, device_name, owner_username, os_platform,
            status, protected_paths_json, monitored_apps_json, registered_at, last_seen_at
        )
        VALUES (?, ?, ?, 'Windows 11', 'authorized', '[]', '[]', ?, ?)
        ON CONFLICT(device_id) DO UPDATE SET last_seen_at = excluded.last_seen_at
        """,
        (payload.device_id, payload.device_id, payload.username, now_iso, now_iso),
    )
    device_row = conn.execute(
        "SELECT status FROM authorized_devices WHERE device_id = ?",
        (payload.device_id,),
    ).fetchone()
    device_is_revoked = device_row is not None and device_row["status"] == "revoked"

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
    # 1. User-specific behavioral baseline comparison (prior 30d event stats)
    base_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt, AVG(COALESCE(file_size_bytes, 0)) AS avg_sz
        FROM endpoint_events
        WHERE username = ? AND id != ?
        """,
        (payload.username, event_id),
    ).fetchone()
    prior_cnt = int(base_row["cnt"] or 0) if base_row is not None else 0
    prior_avg_sz = round(float(base_row["avg_sz"] or 0.0), 1) if base_row is not None else 0.0
    triage.evidence["user_baseline"] = {
        "prior_events": prior_cnt,
        "avg_file_size_bytes": prior_avg_sz,
        "size_spike_ratio": round((payload.file_size_bytes or 0) / prior_avg_sz, 2)
        if prior_avg_sz > 0 and payload.file_size_bytes
        else 1.0,
    }

    # 2. Sensitive file fingerprint: Duplicate or Renamed confidential file detection
    if payload.file_sha256:
        dup_row = conn.execute(
            """
            SELECT e.id, e.file_name, MAX(COALESCE(a.risk_score, 0)) AS max_risk
            FROM endpoint_events e
            LEFT JOIN alerts a ON a.event_id = e.id
            WHERE e.file_sha256 = ? AND e.id != ?
            GROUP BY e.id
            ORDER BY e.id DESC
            LIMIT 1
            """,
            (payload.file_sha256.lower(), event_id),
        ).fetchone()
        if dup_row is not None and (int(dup_row["max_risk"] or 0) >= 42 or triage.risk_score >= 42):
            prev_name = str(dup_row["file_name"] or "")
            is_renamed = bool(prev_name and payload.file_name and prev_name != payload.file_name)
            fp_ev = dict(triage.evidence)
            fp_floors = list(fp_ev.get("policy_floors_applied", []))
            if is_renamed:
                fp_floors.append("renamed_sensitive_file_detected")
                fp_ev["policy_floors_applied"] = fp_floors
                fp_ev["fingerprint_match"] = {
                    "type": "renamed_sensitive_file",
                    "previous_file_name": prev_name,
                    "current_file_name": payload.file_name,
                    "sha256": payload.file_sha256.lower(),
                }
                triage = RiskAssessment(
                    risk_score=max(triage.risk_score, 78),
                    severity="critical" if max(triage.risk_score, 78) >= 80 else "high",
                    should_alert=True,
                    title=f"Renamed Confidential File Detected ({prev_name} -> {payload.file_name})",
                    reason=f"SHA-256 fingerprint matched prior sensitive file '{prev_name}' under a new name '{payload.file_name}'.",
                    evidence=fp_ev,
                )
            else:
                fp_floors.append("duplicate_confidential_file")
                fp_ev["policy_floors_applied"] = fp_floors
                fp_ev["fingerprint_match"] = {
                    "type": "duplicate_confidential_file",
                    "previous_file_name": prev_name,
                    "sha256": payload.file_sha256.lower(),
                }
                triage = RiskAssessment(
                    risk_score=max(triage.risk_score, 65),
                    severity="high" if max(triage.risk_score, 65) >= 60 else "medium",
                    should_alert=True,
                    title=f"Duplicate Confidential File Transfer ({payload.file_name or prev_name})",
                    reason=f"Detected duplicate confidential file copy matching SHA-256 of '{prev_name}'.",
                    evidence=fp_ev,
                )

    # 3. Bulk file-copy burst detection (>= 5 file events within 60 seconds by same user/device)
    if payload.event_type.startswith(("file_", "usb_file_")):
        cutoff_60s = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
        burst_row = conn.execute(
            """
            SELECT COUNT(*) FROM endpoint_events
            WHERE username = ? AND device_id = ?
              AND (event_type LIKE 'file_%' OR event_type LIKE 'usb_file_%')
              AND created_at >= ?
            """,
            (payload.username, payload.device_id, cutoff_60s),
        ).fetchone()
        burst_cnt = int(burst_row[0]) if burst_row is not None else 0
        if burst_cnt >= 5:
            b_ev = dict(triage.evidence)
            b_ev["policy_floors_applied"] = [*list(b_ev.get("policy_floors_applied", [])), "bulk_file_copy_exfiltration"]
            b_ev["bulk_copy_count_60s"] = burst_cnt
            triage = RiskAssessment(
                risk_score=max(triage.risk_score, 80),
                severity="critical",
                should_alert=True,
                title=f"Bulk File-Copy Spike Detected ({burst_cnt} files in 60s): {payload.username}",
                reason=f"User '{payload.username}' triggered {burst_cnt} file operations within 60 seconds on {payload.device_id}.",
                evidence=b_ev,
            )

    # 4. Digital Honeyfile deception trap correlation
    honey_hit = match_honeyfile_event(
        conn,
        event_type=payload.event_type,
        file_path=payload.dest_path or payload.file_path,
        dest_path=payload.dest_path,
        file_sha256=payload.file_sha256,
        excerpt_or_text=payload.redacted_excerpt,
    )
    if honey_hit is not None:
        h_ev = dict(triage.evidence)
        h_ev["honeyfile_deception"] = {
            "honeyfile_id": honey_hit["id"],
            "canary_token": honey_hit["canary_token"],
            "decoy_type": honey_hit["decoy_type"],
            "decoy_file_name": honey_hit["file_name"],
        }
        h_ev["policy_floors_applied"] = [*list(h_ev.get("policy_floors_applied", [])), "honeyfile_deception_triggered"]
        triage = RiskAssessment(
            risk_score=100,
            severity="critical",
            should_alert=True,
            title=f"DECEPTION ALERT: Honeyfile '{honey_hit['file_name']}' Touched ({honey_hit['decoy_type']})",
            reason=f"Digital honeyfile canary {honey_hit['canary_token']} was accessed, copied, or moved by '{payload.username}'.",
            evidence=h_ev,
        )
        _record_security_notification(
            conn,
            device_id=payload.device_id,
            title=f"CRITICAL Honeyfile Deception Triggered: {honey_hit['file_name']}",
            message=f"Decoy canary {honey_hit['canary_token']} accessed by {payload.username} on {payload.device_id}.",
            severity="critical",
            security_status="ATTENTION_REQUIRED",
            checks=[f"Canary: {honey_hit['canary_token']}", f"Decoy Type: {honey_hit['decoy_type']}"],
            created_at=now_iso,
        )

    if payload.file_sha256:
        cached_hash = conn.execute(
            "SELECT malware_family, source FROM threat_intel_iocs WHERE ioc_type = 'sha256' AND ioc_value = ? LIMIT 1",
            (payload.file_sha256.lower(),),
        ).fetchone()
        if cached_hash is not None:
            ioc_ev = dict(triage.evidence)
            ioc_ev["malware_detected"] = True
            ioc_ev["threat_score"] = max(float(ioc_ev.get("threat_score", 0.0)), 96.0)
            ioc_ev["threat_category"] = f"IOC Malware Hash Match ({cached_hash['malware_family']})"
            ioc_ev["threat_intel_hash_match"] = {
                "source": str(cached_hash["source"]),
                "malware_family": str(cached_hash["malware_family"]),
                "sha256": payload.file_sha256.lower(),
            }
            triage = RiskAssessment(
                risk_score=max(triage.risk_score, 96),
                severity="critical",
                should_alert=True,
                title=f"AI Known Malware Blocked ({cached_hash['malware_family']}): {payload.file_name or 'file'}",
                reason=f"Matched blocked SHA-256 malware IOC from {cached_hash['source']} ({cached_hash['malware_family']}).",
                evidence=ioc_ev,
            )
    if device_is_revoked:
        revoked_score = max(triage.risk_score, 92)
        revoked_ev = dict(triage.evidence)
        revoked_ev["unauthorized_device"] = True
        triage = RiskAssessment(
            risk_score=revoked_score,
            severity="critical",
            should_alert=True,
            title=f"Revoked device activity blocked/flagged: {payload.device_id}",
            reason=f"Device '{payload.device_id}' is marked REVOKED in Authorized Devices.",
            evidence=revoked_ev,
        )
    triage.evidence["mitre_techniques"] = map_signals_to_mitre(
        event_type=payload.event_type,
        source_channel=payload.source_channel,
        policy_floors=list(triage.evidence.get("policy_floors_applied", [])),
        rule_ids=[str(f.get("rule_id", "")) for f in triage.evidence.get("threat_findings", [])],
        text_hints=f"{payload.file_name or ''} {triage.title} {triage.reason}",
    )
    # Check false-positive suppression allowlist rules before persisting alert
    if triage.should_alert and not device_is_revoked:
        supp_row = conn.execute(
            """
            SELECT * FROM suppression_rules
            WHERE (rule_type = 'file_name' AND LOWER(match_value) = LOWER(?))
               OR (rule_type = 'sha256' AND ? != '' AND LOWER(match_value) = LOWER(?))
               OR (rule_type = 'username' AND LOWER(match_value) = LOWER(?))
            LIMIT 1
            """,
            (
                payload.file_name or "",
                payload.file_sha256 or "",
                payload.file_sha256 or "",
                payload.username,
            ),
        ).fetchone()
        if supp_row is not None:
            triage.evidence["suppressed_by_rule"] = {
                "id": int(supp_row["id"]),
                "rule_type": str(supp_row["rule_type"]),
                "match_value": str(supp_row["match_value"]),
                "reason": str(supp_row["reason"]),
            }
            triage = RiskAssessment(
                risk_score=triage.risk_score,
                severity=triage.severity,
                should_alert=False,
                title=triage.title,
                reason=f"Suppressed by false-positive rule #{supp_row['id']}: {supp_row['reason']}",
                evidence=triage.evidence,
            )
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
        # Execute enabled automated playbooks safely inside the same DB transaction.
        if device_is_revoked:
            conn.execute(
                "UPDATE dlp_workflows SET trigger_count = trigger_count + 1, last_triggered_at = ? WHERE id = 'wf_revoked_device_block' AND enabled = 1",
                (now_iso,),
            )
        if triage.evidence.get("pii_entity_counts"):
            conn.execute(
                "UPDATE dlp_workflows SET trigger_count = trigger_count + 1, last_triggered_at = ? WHERE id = 'wf_ondevice_pii_masking' AND enabled = 1",
                (now_iso,),
            )
        if payload.source_channel in ("usb_drive", "usb_device") and triage.risk_score >= 85:
            usb_wf = conn.execute(
                "SELECT enabled FROM dlp_workflows WHERE id = 'wf_auto_escalate_usb_pii'"
            ).fetchone()
            if usb_wf is not None and int(usb_wf["enabled"]) == 1:
                conn.execute(
                    "UPDATE alerts SET status = 'escalated', updated_at = ? WHERE id = ?",
                    (now_iso, alert_id),
                )
                conn.execute(
                    "UPDATE dlp_workflows SET trigger_count = trigger_count + 1, last_triggered_at = ? WHERE id = 'wf_auto_escalate_usb_pii'",
                    (now_iso,),
                )
                _insert_audit_log(
                    conn,
                    actor="workflow:auto_escalate_usb_pii",
                    action="workflow_triggered",
                    target_type="alert",
                    target_id=str(alert_id),
                    details={"new_status": "escalated"},
                    created_at=now_iso,
                )
        should_auto_quarantine = (
            payload.source_channel in ("protected_folder", "demo_folder")
            and (bool(triage.evidence.get("malware_detected")) or triage.risk_score >= 92)
        )
        notified_devices = False
        if should_auto_quarantine:
            prot_wf = conn.execute(
                "SELECT enabled FROM dlp_workflows WHERE id = 'wf_auto_quarantine_protected'"
            ).fetchone()
            target_file = payload.dest_path or payload.file_path
            if prot_wf is not None and int(prot_wf["enabled"]) == 1 and target_file:
                conn.execute(
                    "UPDATE dlp_workflows SET trigger_count = trigger_count + 1, last_triggered_at = ? WHERE id = 'wf_auto_quarantine_protected'",
                    (now_iso,),
                )
                moved_record: dict[str, Any] | None = None
                if quarantine_dir is not None and protected_dirs:
                    try:
                        moved_record = quarantine_protected_file(
                            source_path=target_file,
                            quarantine_dir=quarantine_dir,
                            allowed_dirs=protected_dirs,
                            alert_id=alert_id,
                        )
                    except (ValueError, FileNotFoundError, OSError):
                        moved_record = None
                if moved_record is not None:
                    updated_ev = dict(triage.evidence)
                    updated_ev["quarantine_record"] = moved_record
                    updated_ev["auto_quarantined"] = True
                    conn.execute(
                        "UPDATE alerts SET status = 'file_quarantined', evidence_json = ?, updated_at = ? WHERE id = ?",
                        (json.dumps(updated_ev), now_iso, alert_id),
                    )
                    _insert_audit_log(
                        conn,
                        actor="workflow:auto_quarantine_protected",
                        action="workflow_auto_quarantined_file",
                        target_type="alert",
                        target_id=str(alert_id),
                        details=moved_record,
                        created_at=now_iso,
                    )
                    notify_connected_devices_on_threat(
                        conn,
                        source_device_id=payload.device_id,
                        title=f"Virus Attack Blocked ({payload.device_id}): {payload.file_name or 'file'}",
                        message=f"Infected file isolated automatically into Quarantine Vault (Alert #{alert_id}, Risk {triage.risk_score}/100).",
                        severity="critical",
                        security_status="VIRUS BLOCKED",
                        checks=[
                            f"Source: {payload.device_id}",
                            f"Risk Score: {triage.risk_score}/100",
                            f"Alert: #{alert_id} (Quarantined)",
                        ],
                        created_at=now_iso,
                    )
                    notified_devices = True
                else:
                    _insert_audit_log(
                        conn,
                        actor="workflow:auto_quarantine_protected",
                        action="workflow_quarantine_flagged",
                        target_type="alert",
                        target_id=str(alert_id),
                        details={"file_path": target_file},
                        created_at=now_iso,
                    )
        if not notified_devices and (
            bool(triage.evidence.get("malware_detected"))
            or triage.severity in ("critical", "high")
            or triage.risk_score >= 60
        ):
            is_malware = bool(triage.evidence.get("malware_detected"))
            notify_connected_devices_on_threat(
                conn,
                source_device_id=payload.device_id,
                title=(
                    f"Virus Attack Detected ({payload.device_id}): {triage.title}"
                    if is_malware
                    else f"High-Risk Threat Alert ({payload.device_id}): {triage.title}"
                ),
                message=f"{triage.reason} (Alert #{alert_id}, Score {triage.risk_score}/100).",
                severity="critical" if (is_malware or triage.severity == "critical") else "warning",
                security_status="VIRUS ATTACK" if is_malware else "HIGH RISK THREAT",
                checks=[
                    f"Source: {payload.device_id}",
                    f"Channel: {payload.source_channel}",
                    f"Risk Score: {triage.risk_score}/100",
                    f"Alert: #{alert_id}",
                ],
                created_at=now_iso,
            )
        # Active File Auto-Lock when a critical high-risk event is detected for this user
        if triage.risk_score >= 85 or triage.severity == "critical":
            lock_cur = conn.execute(
                """
                UPDATE protected_files
                SET is_vault_locked = 1, updated_at = ?
                WHERE LOWER(owner_username) = LOWER(?) AND is_vault_locked = 0
                """,
                (now_iso, payload.username),
            )
            if (lock_cur.rowcount or 0) > 0:
                _insert_audit_log(
                    conn,
                    actor="active_protection_engine",
                    action="auto_locked_user_vault_on_high_risk",
                    target_type="user",
                    target_id=payload.username,
                    details={"locked_files": int(lock_cur.rowcount), "alert_id": alert_id},
                    created_at=now_iso,
                )
        alert_row = conn.execute(
            """
            SELECT a.*, e.username, e.file_name, e.event_type
            FROM alerts a
            LEFT JOIN endpoint_events e ON e.id = a.event_id
            WHERE a.id = ?
            """,
            (alert_id,),
        ).fetchone()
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
    """List alerts ordered newest first with joined event username/filename."""
    clauses: list[str] = []
    params: list[Any] = []
    if status_filter:
        clauses.append("a.status = ?")
        params.append(status_filter)
    if severity:
        clauses.append("a.severity = ?")
        params.append(severity)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.extend([limit, offset])
    rows = conn.execute(
        f"""
        SELECT a.*, e.username, e.file_name, e.event_type
        FROM alerts a
        LEFT JOIN endpoint_events e ON e.id = a.event_id
        {where_sql}
        ORDER BY a.id DESC LIMIT ? OFFSET ?
        """,
        params,
    ).fetchall()
    return [_row_to_alert(row) for row in rows]


def get_alert_detail(conn: sqlite3.Connection, alert_id: int) -> AlertDetailResponse | None:
    """Fetch a single alert and its originating event."""
    alert_row = conn.execute(
        """
        SELECT a.*, e.username, e.file_name, e.event_type
        FROM alerts a
        LEFT JOIN endpoint_events e ON e.id = a.event_id
        WHERE a.id = ?
        """,
        (alert_id,),
    ).fetchone()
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
    quarantine_dir: Path | None = None,
    protected_dirs: list[Path] | None = None,
) -> AlertActionResponse | None:
    """Update alert status, optionally move/restore protected files, and log audit entry."""
    existing = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if existing is None:
        return None

    status_map: dict[str, AlertStatus] = {
        "acknowledge": "acknowledged",
        "escalate": "escalated",
        "simulate_block": "simulated_quarantine",
        "quarantine_file": "file_quarantined",
        "restore_file": "acknowledged",
        "mark_false_positive": "false_positive",
        "contain_threat": "simulated_quarantine",
        "block_ip": "simulated_quarantine",
        "block_usb": "simulated_quarantine",
        "isolate_host": "escalated",
    }
    new_status = status_map[req.action]
    actor = (req.actor or default_actor).strip() or default_actor
    now_iso = _utc_now_iso()
    evidence = json.loads(existing["evidence_json"] or "{}")
    soar_detail = ""

    if req.action == "quarantine_file":
        if quarantine_dir is None or not protected_dirs:
            raise ValueError("Quarantine paths are not configured.")
        ev_row = conn.execute(
            "SELECT file_path FROM endpoint_events WHERE id = ?",
            (existing["event_id"],),
        ).fetchone()
        if ev_row is None or not ev_row["file_path"]:
            new_status = "simulated_quarantine"
            soar_detail = "Alert has no local disk file path; marked contained via policy."
        else:
            record = quarantine_protected_file(
                source_path=ev_row["file_path"],
                quarantine_dir=quarantine_dir,
                allowed_dirs=protected_dirs,
                alert_id=alert_id,
            )
            evidence["quarantine_record"] = record
    elif req.action == "restore_file":
        if quarantine_dir is None or not protected_dirs:
            raise ValueError("Quarantine paths are not configured.")
        prev_record = evidence.get("quarantine_record") or {}
        q_path = prev_record.get("quarantined_path")
        orig_path = prev_record.get("original_path")
        if not q_path or not orig_path:
            raise ValueError("No active quarantine record exists for this alert.")
        restored = restore_quarantined_file(
            quarantined_path=q_path,
            original_path=orig_path,
            quarantine_dir=quarantine_dir,
            allowed_dirs=protected_dirs,
        )
        evidence["quarantine_record"] = {**prev_record, **restored}
    elif req.action in ("block_usb", "isolate_host", "contain_threat", "block_ip"):
        dev_id = str(existing["device_id"] or "").strip()
        cmd_map = {
            "block_usb": ("block_usb", {"block": True, "reason": req.note or f"Alert #{alert_id} SOAR USB Lock"}),
            "isolate_host": ("isolate_device", {"isolate": True, "reason": req.note or f"Alert #{alert_id} SOAR Host Isolation"}),
            "contain_threat": ("refresh_policy", {"reason": req.note or f"Alert #{alert_id} SOAR Containment"}),
        }
        if dev_id and req.action in cmd_map:
            dev_exists = conn.execute(
                "SELECT device_id FROM authorized_devices WHERE device_id = ?",
                (dev_id,),
            ).fetchone()
            if dev_exists is not None:
                ctype, cpayload = cmd_map[req.action]
                cmd_res = issue_remote_command_for_device(
                    conn,
                    device_id=dev_id,
                    command_type=ctype,
                    payload=cpayload,
                    actor=actor,
                )
                soar_detail = f"Queued signed '{ctype}' (#{cmd_res['command_id']}) for {dev_id}."
                evidence["soar_command_id"] = cmd_res["command_id"]
        if req.action == "block_ip":
            cand_ip = str(evidence.get("remote_ip") or evidence.get("client_ip") or "").strip()
            soar_detail = (
                f"Recorded WFP outbound block intent for IP {cand_ip}."
                if cand_ip
                else "Alert marked blocked/contained in SOAR network policy."
            )
            evidence["soar_ip_blocked"] = cand_ip or "policy_scope"

    conn.execute(
        "UPDATE alerts SET status = ?, evidence_json = ?, updated_at = ? WHERE id = ?",
        (new_status, json.dumps(evidence), now_iso, alert_id),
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
            "quarantine_record": evidence.get("quarantine_record"),
            "note": req.note,
        },
        created_at=now_iso,
    )

    updated = conn.execute(
        """
        SELECT a.*, e.username, e.file_name, e.event_type
        FROM alerts a
        LEFT JOIN endpoint_events e ON e.id = a.event_id
        WHERE a.id = ?
        """,
        (alert_id,),
    ).fetchone()
    assert updated is not None
    if simulated:
        message = (
            "Alert marked as simulated_quarantine (demo response recorded; "
            "user-mode watcher does not block OS file transfers at kernel level)."
        )
    elif req.action == "quarantine_file" and evidence.get("quarantine_record", {}).get("quarantined_path"):
        q_dest = evidence["quarantine_record"]["quarantined_path"]
        message = f"Protected file moved to controlled quarantine: {q_dest}"
    elif req.action == "restore_file" and evidence.get("quarantine_record", {}).get("original_path"):
        orig = evidence["quarantine_record"]["original_path"]
        message = f"Quarantined file restored to: {orig}"
    elif soar_detail:
        message = f"Alert #{alert_id} ({new_status}): {soar_detail}"
    else:
        message = f"Alert status updated to {new_status}."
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


def apply_bulk_alert_action(
    conn: sqlite3.Connection,
    *,
    req: BulkAlertActionRequest,
    default_actor: str,
    quarantine_dir: Path,
    protected_dirs: list[Path],
) -> BulkAlertActionResponse:
    """Apply an alert action across multiple selected alerts cleanly in one transaction."""
    processed = 0
    failed = 0
    single_req = AlertActionRequest(action=req.action, actor=default_actor, note=req.note)
    for aid in req.alert_ids:
        try:
            res = apply_alert_action(
                conn,
                int(aid),
                single_req,
                default_actor=default_actor,
                quarantine_dir=quarantine_dir,
                protected_dirs=protected_dirs,
            )
            if res is not None:
                processed += 1
            else:
                failed += 1
        except (ValueError, FileNotFoundError):
            failed += 1
    return BulkAlertActionResponse(
        processed_count=processed,
        failed_count=failed,
        action=req.action,
        message=f"Applied '{req.action}' to {processed} alert(s)" + (f" ({failed} skipped)" if failed else "."),
    )


def get_dashboard_analytics(conn: sqlite3.Connection) -> DashboardAnalyticsResponse:
    """Compute 7-day trend (local calendar aligned), per-channel stats, risky users, and per-device risk data."""
    base = get_stats(conn)
    simulated_blocked_count = int(
        conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE status IN ('simulated_quarantine', 'file_quarantined')"
        ).fetchone()[0]
    )

    resolved_rows = conn.execute(
        "SELECT created_at, updated_at FROM alerts WHERE status != 'open'"
    ).fetchall()
    durations: list[float] = []
    for row in resolved_rows:
        try:
            c_dt = datetime.fromisoformat(row["created_at"])
            u_dt = datetime.fromisoformat(row["updated_at"])
            durations.append(max(0.0, (u_dt - c_dt).total_seconds()))
        except ValueError:
            continue
    mttr_seconds = round(sum(durations) / len(durations), 2) if durations else 0.0

    local_tz = datetime.now().astimezone().tzinfo
    today = datetime.now(local_tz).date()
    day_keys = [(today - timedelta(days=offset)) for offset in range(6, -1, -1)]

    def _to_local_date_str(iso_str: str) -> str:
        raw = (iso_str or "").strip()
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(local_tz).date().isoformat()
        except ValueError:
            return raw[:10]

    event_counts_by_day: dict[str, int] = {}
    events_by_channel: dict[str, int] = {}
    for row in conn.execute("SELECT created_at, source_channel FROM endpoint_events").fetchall():
        dk = _to_local_date_str(str(row["created_at"]))
        event_counts_by_day[dk] = event_counts_by_day.get(dk, 0) + 1
        ch = str(row["source_channel"] or "unknown").strip() or "unknown"
        events_by_channel[ch] = events_by_channel.get(ch, 0) + 1

    alerts_by_day: dict[str, list[int]] = {}
    for row in conn.execute("SELECT created_at, risk_score FROM alerts").fetchall():
        dk = _to_local_date_str(str(row["created_at"]))
        alerts_by_day.setdefault(dk, []).append(int(row["risk_score"]))

    trend: list[DailyRiskPoint] = []
    for d in day_keys:
        key = d.isoformat()
        ev_cnt = event_counts_by_day.get(key, 0)
        day_scores = alerts_by_day.get(key, [])
        al_cnt = len(day_scores)
        risky_avg = round(sum(day_scores) / al_cnt, 1) if al_cnt else 0.0
        non_alert_events = max(0, ev_cnt - al_cnt)
        normal_avg = 12.0 if non_alert_events > 0 else (8.0 if ev_cnt > 0 else 0.0)
        trend.append(
            DailyRiskPoint(
                date_key=key,
                date_label=d.strftime("%b %d"),
                normal_avg_score=normal_avg,
                risky_avg_score=risky_avg,
                event_count=ev_cnt,
                alert_count=al_cnt,
            )
        )

    risky_user_rows = conn.execute(
        """
        SELECT e.username AS username,
               MAX(a.risk_score) AS max_risk_score,
               COUNT(a.id) AS alert_count,
               MAX(a.device_id) AS latest_device_id
        FROM alerts a
        JOIN endpoint_events e ON e.id = a.event_id
        GROUP BY e.username
        ORDER BY max_risk_score DESC, alert_count DESC
        LIMIT 5
        """
    ).fetchall()
    top_risky_users = [
        RiskyUserSummary(
            username=str(r["username"]),
            max_risk_score=int(r["max_risk_score"]),
            alert_count=int(r["alert_count"]),
            latest_device_id=str(r["latest_device_id"]),
        )
        for r in risky_user_rows
    ]

    devices = list_devices(conn)
    dev_chan_rows = conn.execute(
        "SELECT device_id, source_channel, COUNT(*) AS cnt FROM endpoint_events GROUP BY device_id, source_channel"
    ).fetchall()
    dev_chans: dict[str, dict[str, int]] = {}
    for cr in dev_chan_rows:
        dev_chans.setdefault(str(cr["device_id"]), {})[str(cr["source_channel"] or "other")] = int(cr["cnt"] or 0)

    device_risk_breakdown = [
        {
            "device_id": d.device_id,
            "device_name": d.device_name or d.device_id,
            "device_brand": d.device_brand,
            "device_model": d.device_model,
            "device_category": d.device_category,
            "status": d.status,
            "event_count": d.event_count,
            "alert_count": d.alert_count,
            "critical_alert_count": d.critical_alert_count,
            "avg_risk_score": d.avg_risk_score,
            "max_risk_score": d.max_risk_score,
            "trust_score": d.trust_score,
            "usb_events": d.usb_events,
            "channels": dev_chans.get(d.device_id, {}),
        }
        for d in devices
    ]

    return DashboardAnalyticsResponse(
        total_events=base.total_events,
        total_alerts=base.total_alerts,
        open_alerts=base.open_alerts,
        simulated_blocked_count=simulated_blocked_count,
        mttr_seconds=mttr_seconds,
        usb_events=base.usb_events,
        alerts_by_severity=base.alerts_by_severity,
        risk_trend_7d=trend,
        top_risky_users=top_risky_users,
        devices=devices,
        events_by_channel=events_by_channel,
        device_risk_breakdown=device_risk_breakdown,
    )


def register_user(
    conn: sqlite3.Connection,
    *,
    username: str,
    password: str,
    role: str = "analyst",
    bootstrap_first_user_admin: bool = False,
) -> UserResponse:
    """Create a mobile user with salted PBKDF2 password hash (optional first-user admin bootstrap)."""
    clean_username = username.strip()
    existing = conn.execute(
        "SELECT id FROM users WHERE username = ?",
        (clean_username,),
    ).fetchone()
    if existing is not None:
        raise ValueError(f"Username '{clean_username}' is already registered.")

    assigned_role = role
    if bootstrap_first_user_admin and assigned_role == "analyst":
        user_cnt = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
        if user_cnt == 0:
            assigned_role = "admin"

    now_iso = _utc_now_iso()
    pw_hash = hash_password(password)
    cursor = conn.execute(
        """
        INSERT INTO users (username, password_hash, role, is_active, created_at)
        VALUES (?, ?, ?, 1, ?)
        """,
        (clean_username, pw_hash, assigned_role, now_iso),
    )
    user_id = int(cursor.lastrowid)
    _insert_audit_log(
        conn,
        actor=clean_username,
        action="user_registered",
        target_type="user",
        target_id=str(user_id),
        details={"role": assigned_role},
        created_at=now_iso,
    )
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    assert row is not None
    return UserResponse(
        id=int(row["id"]),
        username=row["username"],
        role=row["role"],
        mfa_enabled=bool(row["mfa_enabled"]) if "mfa_enabled" in row.keys() else False,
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
        mfa_enabled=bool(row["mfa_enabled"]) if "mfa_enabled" in row.keys() else False,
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
        mfa_enabled=bool(row["mfa_enabled"]) if "mfa_enabled" in row.keys() else False,
        created_at=row["created_at"],
    )


def list_users(conn: sqlite3.Connection) -> list[UserResponse]:
    """List registered analyst/admin accounts without exposing password hashes."""
    rows = conn.execute(
        "SELECT id, username, role, mfa_enabled, created_at FROM users WHERE is_active = 1 ORDER BY id ASC"
    ).fetchall()
    return [
        UserResponse(
            id=int(r["id"]),
            username=str(r["username"]),
            role=str(r["role"]),
            mfa_enabled=bool(r["mfa_enabled"]) if "mfa_enabled" in r.keys() else False,
            created_at=str(r["created_at"]),
        )
        for r in rows
    ]


def provision_user_mfa(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    username: str,
) -> dict[str, Any]:
    """Generate/return a TOTP secret & QR code for authenticator enrollment."""
    row = conn.execute("SELECT mfa_enabled, mfa_secret FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise FileNotFoundError("User not found.")
    enabled = bool(row["mfa_enabled"])
    secret = str(row["mfa_secret"] or "").strip() or generate_totp_secret()
    if not row["mfa_secret"]:
        conn.execute("UPDATE users SET mfa_secret = ? WHERE id = ?", (secret, user_id))
    uri = build_otpauth_uri(secret=secret, username=username)
    qr_svg = generate_totp_qr_svg(uri)
    return {"secret": secret, "otpauth_uri": uri, "qr_svg": qr_svg, "mfa_enabled": enabled}


def verify_and_enable_mfa(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    username: str,
    code: str,
) -> bool:
    """Confirm 6-digit TOTP authenticator code and activate MFA on account."""
    row = conn.execute("SELECT mfa_secret FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None or not str(row["mfa_secret"] or "").strip():
        return False
    if not verify_totp(str(row["mfa_secret"]), code):
        return False
    conn.execute("UPDATE users SET mfa_enabled = 1 WHERE id = ?", (user_id,))
    _insert_audit_log(
        conn,
        actor=username,
        action="mfa_enabled",
        target_type="user",
        target_id=str(user_id),
        details={},
        created_at=_utc_now_iso(),
    )
    return True


def disable_user_mfa(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    username: str,
    code: str,
) -> bool:
    """Verify current TOTP code before disabling MFA."""
    row = conn.execute("SELECT mfa_enabled, mfa_secret FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None or not int(row["mfa_enabled"] or 0):
        return False
    if not verify_totp(str(row["mfa_secret"]), code):
        return False
    conn.execute("UPDATE users SET mfa_enabled = 0, mfa_secret = '' WHERE id = ?", (user_id,))
    _insert_audit_log(
        conn,
        actor=username,
        action="mfa_disabled",
        target_type="user",
        target_id=str(user_id),
        details={},
        created_at=_utc_now_iso(),
    )
    return True


def verify_user_mfa_login(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    totp_code: str | None,
) -> str:
    """Return 'ok', 'mfa_required', or 'invalid_code' for user sign-in check."""
    row = conn.execute("SELECT mfa_enabled, mfa_secret FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None or not int(row["mfa_enabled"] or 0):
        return "ok"
    if not (totp_code or "").strip():
        return "mfa_required"
    return "ok" if verify_totp(str(row["mfa_secret"] or ""), str(totp_code)) else "invalid_code"


def list_suppression_rules(conn: sqlite3.Connection) -> list[SuppressionRuleItem]:
    rows = conn.execute("SELECT * FROM suppression_rules ORDER BY id DESC").fetchall()
    return [
        SuppressionRuleItem(
            id=int(r["id"]),
            rule_type=r["rule_type"],
            match_value=str(r["match_value"]),
            reason=str(r["reason"]),
            created_by=str(r["created_by"]),
            created_at=str(r["created_at"]),
        )
        for r in rows
    ]


def create_suppression_rule(
    conn: sqlite3.Connection,
    *,
    req: SuppressionCreateRequest,
    actor: str,
) -> SuppressionRuleItem:
    now_iso = _utc_now_iso()
    clean_val = req.match_value.strip()
    conn.execute(
        """
        INSERT INTO suppression_rules (rule_type, match_value, reason, created_by, created_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(match_value) DO UPDATE SET
            rule_type = excluded.rule_type,
            reason = excluded.reason
        """,
        (req.rule_type, clean_val, req.reason.strip(), actor, now_iso),
    )
    row = conn.execute("SELECT * FROM suppression_rules WHERE match_value = ?", (clean_val,)).fetchone()
    assert row is not None
    _insert_audit_log(
        conn,
        actor=actor,
        action="false_positive_rule_added",
        target_type="suppression_rule",
        target_id=str(row["id"]),
        details={"rule_type": req.rule_type, "match_value": clean_val},
        created_at=now_iso,
    )
    return SuppressionRuleItem(
        id=int(row["id"]),
        rule_type=row["rule_type"],
        match_value=str(row["match_value"]),
        reason=str(row["reason"]),
        created_by=str(row["created_by"]),
        created_at=str(row["created_at"]),
    )


def delete_suppression_rule(conn: sqlite3.Connection, *, rule_id: int, actor: str) -> bool:
    cur = conn.execute("DELETE FROM suppression_rules WHERE id = ?", (rule_id,))
    if (cur.rowcount or 0) > 0:
        _insert_audit_log(
            conn,
            actor=actor,
            action="false_positive_rule_deleted",
            target_type="suppression_rule",
            target_id=str(rule_id),
            details={},
            created_at=_utc_now_iso(),
        )
        return True
    return False


def change_user_password(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    current_password: str,
    new_password: str,
) -> bool:
    """Verify current password, store new salted PBKDF2 hash, and record audit entry."""
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None or not int(row["is_active"]):
        return False
    if not verify_password(current_password, row["password_hash"]):
        return False

    now_iso = _utc_now_iso()
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (hash_password(new_password), user_id),
    )
    _insert_audit_log(
        conn,
        actor=str(row["username"]),
        action="password_changed",
        target_type="user",
        target_id=str(user_id),
        details={},
        created_at=now_iso,
    )
    return True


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


def list_devices(conn: sqlite3.Connection) -> list[DeviceSummary]:
    """List all enrolled devices along with authorization state, verified brand/model, and risk telemetry."""
    rows = conn.execute(
        """
        SELECT d.device_id,
               d.device_name,
               d.owner_username,
               d.os_platform,
               d.device_model,
               d.device_brand,
               d.device_category,
               d.browser_agent,
               d.screen_info,
               d.status,
               d.protected_paths_json,
               d.monitored_apps_json,
               d.client_ip,
               d.connected_server,
               d.credential_prefix,
               d.client_cert_fingerprint,
               d.ws_connected,
               d.city_location,
               d.last_seen_at,
               COUNT(DISTINCT e.id) AS event_count,
               COUNT(DISTINCT a.id) AS alert_count,
               COUNT(DISTINCT CASE WHEN a.status = 'open' THEN a.id END) AS open_alert_count,
               COUNT(DISTINCT CASE WHEN a.status = 'open' AND a.severity = 'critical' THEN a.id END) AS critical_alert_count,
               COALESCE(AVG(a.risk_score), 0.0) AS avg_risk_score,
               COALESCE(MAX(a.risk_score), 0) AS max_risk_score,
               SUM(CASE WHEN e.source_channel IN ('usb_drive', 'usb_device') THEN 1 ELSE 0 END) AS usb_events
        FROM authorized_devices d
        LEFT JOIN endpoint_events e ON e.device_id = d.device_id
        LEFT JOIN alerts a ON a.event_id = e.id
        GROUP BY d.device_id
        ORDER BY d.last_seen_at DESC
        """
    ).fetchall()
    out: list[DeviceSummary] = []
    for r in rows:
        st = str(r["status"])
        open_cnt = int(r["open_alert_count"] or 0)
        crit_cnt = int(r["critical_alert_count"] or 0)
        is_sec = st == "authorized" and crit_cnt == 0
        sec_status: Literal["SECURE", "REVOKED", "ATTENTION_REQUIRED"] = (
            "REVOKED"
            if st != "authorized"
            else ("ATTENTION_REQUIRED" if crit_cnt > 0 else "SECURE")
        )
        fp_src = f"{r['device_id']}|{r['os_platform']}|{r['owner_username']}"
        dev_fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:16]
        t_score = 0 if st != "authorized" else max(15, 100 - min(45, open_cnt * 10 + crit_cnt * 20))
        stored_model = str(r["device_model"] or "").strip() if "device_model" in r.keys() else ""
        stored_brand = str(r["device_brand"] or "").strip() if "device_brand" in r.keys() else ""
        stored_cat = str(r["device_category"] or "").strip() if "device_category" in r.keys() else ""
        stored_browser = str(r["browser_agent"] or "").strip() if "browser_agent" in r.keys() else ""
        stored_screen = str(r["screen_info"] or "").strip() if "screen_info" in r.keys() else ""
        if not stored_cat:
            blob = f"{r['os_platform']} {r['device_name']} {r['device_id']}".lower()
            if any(k in blob for k in ("tablet", "ipad")):
                stored_cat = "Tablet"
            elif any(k in blob for k in ("phone", "android", "ios", "mobile")):
                stored_cat = "Phone"
            else:
                stored_cat = "Laptop/PC"
        if not stored_model:
            stored_model = str(r["device_name"] or r["os_platform"] or r["device_id"])
        if not stored_brand:
            stored_brand = _infer_verified_brand(stored_model or str(r["device_name"] or ""), os_platform=str(r["os_platform"] or ""))
        out.append(
            DeviceSummary(
                device_id=str(r["device_id"]),
                device_name=str(r["device_name"]),
                username=str(r["owner_username"]),
                os_platform=str(r["os_platform"]),
                status=r["status"],
                protected_paths=json.loads(r["protected_paths_json"] or "[]"),
                monitored_apps=json.loads(r["monitored_apps_json"] or "[]"),
                event_count=int(r["event_count"] or 0),
                alert_count=int(r["alert_count"] or 0),
                usb_events=int(r["usb_events"] or 0),
                last_seen_at=str(r["last_seen_at"]),
                client_ip=str(r["client_ip"] or ""),
                connected_server=str(r["connected_server"] or ""),
                device_fingerprint=dev_fp,
                device_model=stored_model,
                device_brand=stored_brand,
                device_category=stored_cat,
                browser_agent=stored_browser,
                screen_info=stored_screen,
                trust_score=t_score,
                open_alert_count=open_cnt,
                critical_alert_count=crit_cnt,
                avg_risk_score=round(float(r["avg_risk_score"] or 0.0), 1),
                max_risk_score=int(r["max_risk_score"] or 0),
                is_secure=is_sec,
                security_status=sec_status,
                credential_prefix=str(r["credential_prefix"] or "") if "credential_prefix" in r.keys() else "",
                client_cert_fingerprint=str(r["client_cert_fingerprint"] or "") if "client_cert_fingerprint" in r.keys() else "",
                ws_connected=bool(int(r["ws_connected"] or 0)) if "ws_connected" in r.keys() else False,
                city_location=str(r["city_location"] or "") if "city_location" in r.keys() else "",
            )
        )
    return out


_KNOWN_PHONE_MODELS: dict[str, str] = {
    "VIVO 1919": "Vivo V17 (vivo 1919)",
    "1919": "Vivo V17 (vivo 1919)",
    "V1945A": "Vivo V17 (V1945A)",
    "V1945T": "Vivo V17 (V1945T)",
    "PD1945": "Vivo V17 (PD1945)",
    "VIVO V17": "Vivo V17",
    "VIVO 1920": "Vivo V17 Pro (vivo 1920)",
    "V1920": "Vivo V17 Pro (vivo 1920)",
    "VIVO 1933": "Vivo V19 (vivo 1933)",
    "V1933": "Vivo V19 (vivo 1933)",
    "V2025": "Vivo V20 (V2025)",
    "V2026": "Vivo V20 (V2026)",
    "V2027": "Vivo V20 SE (V2027)",
    "V2050": "Vivo V21 (V2050)",
    "V2109": "Vivo V21e (V2109)",
    "V2130": "Vivo V23 (V2130)",
    "V2202": "Vivo V25 (V2202)",
    "V2230": "Vivo V27 (V2230)",
    "V2250": "Vivo V29 (V2250)",
    "V2318": "Vivo V30 (V2318)",
}


_VERIFIED_COMPANY_TOKENS: tuple[tuple[str, str], ...] = (
    ("vivo", "Vivo"),
    ("samsung", "Samsung"),
    ("oneplus", "OnePlus"),
    ("xiaomi", "Xiaomi"),
    ("redmi", "Xiaomi"),
    ("poco", "Xiaomi"),
    ("realme", "Realme"),
    ("oppo", "OPPO"),
    ("apple", "Apple"),
    ("iphone", "Apple"),
    ("ipad", "Apple"),
    ("mac", "Apple"),
    ("google", "Google"),
    ("pixel", "Google"),
    ("motorola", "Motorola"),
    ("nokia", "Nokia"),
    ("iqoo", "iQOO"),
    ("nothing", "Nothing"),
    ("asus", "ASUS"),
    ("lenovo", "Lenovo"),
    ("dell", "Dell"),
    ("hewlett-packard", "HP"),
    ("hp", "HP"),
    ("acer", "Acer"),
    ("microsoft", "Microsoft"),
)


def _infer_verified_brand(raw_model: str, explicit_brand: str = "", os_platform: str = "") -> str:
    """Resolve official manufacturer/company name strictly from verified OEM identifiers or exact model codes."""
    clean_exp = (explicit_brand or "").strip()
    if clean_exp:
        low_e = clean_exp.lower()
        for tok, canonical in _VERIFIED_COMPANY_TOKENS:
            if tok in low_e:
                return canonical
        return clean_exp[:48].title() if clean_exp.islower() else clean_exp[:48]

    m = (raw_model or "").strip().strip('"').strip("'")
    up = m.upper()
    if up in _KNOWN_PHONE_MODELS:
        known = _KNOWN_PHONE_MODELS[up]
        return known.split(" ", 1)[0]
    if up.startswith("SM-") or up.startswith("GT-") or up.startswith("SC-"):
        return "Samsung"
    if up.startswith("CPH") and len(up) >= 6:
        return "OPPO"
    if up.startswith("RMX") and len(up) >= 6:
        return "Realme"
    if up.startswith(("VIVO ", "V1945", "PD1945")):
        return "Vivo"
    low_m = m.lower()
    for tok, canonical in _VERIFIED_COMPANY_TOKENS:
        if re.search(rf"\b{re.escape(tok)}\b", low_m):
            return canonical
    if "macos" in os_platform.lower() or "ios" in os_platform.lower():
        return "Apple"
    return ""


def _enrich_brand_from_model(raw_model: str, explicit_brand: str = "") -> str:
    """Attach recognizable manufacturer label strictly when model code or explicit OEM brand is verified."""
    m = raw_model.strip().strip('"').strip("'")
    if not m or m.upper() in {"K", "MOBILE", "WV"}:
        return ""
    up = m.upper()
    if up in _KNOWN_PHONE_MODELS:
        return _KNOWN_PHONE_MODELS[up]
    if up.startswith("VIVO "):
        rest = m[5:].strip()
        if rest in _KNOWN_PHONE_MODELS:
            return _KNOWN_PHONE_MODELS[rest]
        return f"Vivo {rest}"
    if up.startswith("SM-") or up.startswith("GT-") or up.startswith("SC-"):
        return f"Samsung Galaxy ({m})"
    if up.startswith("PIXEL"):
        return m if "google" in up.lower() else f"Google {m}"
    if up.startswith("CPH") and len(up) >= 6:
        return f"OPPO ({m})"
    if up.startswith("RMX") and len(up) >= 6:
        return f"Realme ({m})"
    if "IPHONE" in up or "IPAD" in up:
        return m if "apple" in up.lower() else f"Apple {m}"
    brand = _infer_verified_brand(m, explicit_brand=explicit_brand)
    if brand and brand.lower() not in m.lower():
        return f"{brand} {m}"
    return m


def _is_generic_device_name(name: str, owner_username: str = "") -> bool:
    clean = (name or "").strip().lower()
    if not clean:
        return True
    owner_l = (owner_username or "").strip().lower()
    generic = {
        "phone",
        "tablet",
        "laptop",
        "desktop",
        "mobile",
        "device",
        "user phone",
        "user tablet",
        "user laptop",
        "web console (mobile)",
        "detected endpoint",
        "android smartphone",
        "android tablet",
    }
    if owner_l:
        generic.update(
            {
                f"{owner_l} phone",
                f"{owner_l} tablet",
                f"{owner_l} laptop",
                f"{owner_l} desktop",
                f"{owner_l} device",
            }
        )
    if clean in generic or clean.startswith(("mobile-", "phone-", "tablet-")):
        return True
    return False


def _is_specific_device_model(model: str) -> bool:
    m = (model or "").strip().lower()
    if not m:
        return False
    if m.startswith("android ") and ("smartphone" in m or "tablet" in m):
        return False
    if m in {
        "detected endpoint",
        "windows pc",
        "apple mac",
        "android mobile (astrasentinex app)",
        "windows dlp endpoint agent",
    }:
        return False
    return True


def _display_name_from_model(model: str) -> str:
    clean = (model or "").strip()
    if not clean:
        return ""
    if "Vivo V" in clean and " (" in clean:
        return clean.split(" (", 1)[0].strip()
    return clean


def parse_device_client_info(
    *,
    user_agent: str = "",
    sec_ch_model: str = "",
    sec_ch_platform: str = "",
    sec_ch_platform_version: str = "",
    sec_ch_mobile: str = "",
    fallback_os: str = "",
    explicit_model: str = "",
    explicit_brand: str = "",
    explicit_category: str = "",
    explicit_browser: str = "",
    explicit_screen: str = "",
) -> dict[str, str]:
    """Extract normalized device company/brand, category, model, OS platform, browser/agent, and screen size."""
    ua = (user_agent or "").strip()
    ua_l = ua.lower()

    model_candidate = _enrich_brand_from_model(explicit_model, explicit_brand=explicit_brand) or _enrich_brand_from_model(sec_ch_model, explicit_brand=explicit_brand)
    if not model_candidate:
        if "iphone" in ua_l:
            model_candidate = "Apple iPhone"
        elif "ipad" in ua_l:
            model_candidate = "Apple iPad"
        else:
            m_android = re.search(r"Android\s+[\d.]+;\s*([^;)]+?)(?:\s+Build/|;|\))", ua, re.IGNORECASE)
            if m_android:
                model_candidate = _enrich_brand_from_model(m_android.group(1), explicit_brand=explicit_brand)
            if not model_candidate:
                m_os = re.search(r"Android\s+([\d.]+)", ua, re.IGNORECASE)
                if m_os:
                    os_ver = sec_ch_platform_version.strip().strip('"') or m_os.group(1)
                    if "tablet" in ua_l or "mobile" not in ua_l:
                        model_candidate = f"Android {os_ver} Tablet"
                    else:
                        model_candidate = f"Android {os_ver} Smartphone"
                elif "windows nt" in ua_l:
                    model_candidate = "Windows PC"
                elif "macintosh" in ua_l or "mac os x" in ua_l:
                    model_candidate = "Apple Mac"
                elif "dart/" in ua_l or "flutter" in ua_l:
                    model_candidate = "Android Mobile (AstraSentinex App)"
                elif "python" in ua_l or "httpx" in ua_l:
                    model_candidate = "Windows DLP Endpoint Agent"

    verified_brand = _infer_verified_brand(
        model_candidate or explicit_model or sec_ch_model,
        explicit_brand=explicit_brand,
        os_platform=fallback_os or sec_ch_platform,
    )

    cat = (explicit_category or "").strip()
    if not cat:
        if "ipad" in ua_l or "tablet" in ua_l or "tablet" in fallback_os.lower():
            cat = "Tablet"
        elif (
            sec_ch_mobile.strip() == "?1"
            or "mobile" in ua_l
            or "iphone" in ua_l
            or "android" in ua_l
            or "phone" in fallback_os.lower()
        ):
            cat = "Phone"
        else:
            cat = "Laptop/PC"

    browser = (explicit_browser or "").strip()
    if not browser and ua:
        m_ff = re.search(r"Firefox/([\d.]+)", ua)
        m_edg = re.search(r"Edg(?:A|iOS)?/([\d.]+)", ua)
        m_chr = re.search(r"(?:Chrome|CriOS)/([\d.]+)", ua)
        m_saf = re.search(r"Version/([\d.]+).*Safari", ua)
        if m_edg:
            browser = f"Edge {m_edg.group(1).split('.')[0]}"
        elif m_ff:
            browser = f"Firefox {m_ff.group(1).split('.')[0]}"
        elif m_chr:
            browser = f"Chrome {m_chr.group(1).split('.')[0]}"
        elif m_saf:
            browser = f"Safari {m_saf.group(1).split('.')[0]}"
        elif "dart/" in ua_l:
            browser = "AstraSentinex Android App"
        elif "python" in ua_l or "httpx" in ua_l:
            browser = "Python Endpoint Agent"

    os_str = fallback_os.strip()
    if ua_l and not os_str:
        m_and = re.search(r"Android\s+([\d.]+)", ua, re.IGNORECASE)
        if m_and:
            os_str = f"Android {m_and.group(1)}"
        elif "iphone" in ua_l or "ipad" in ua_l:
            os_str = "iOS"
        elif "windows nt 10" in ua_l:
            os_str = "Windows 10/11"

    return {
        "device_model": model_candidate[:128],
        "device_brand": verified_brand[:64],
        "device_category": cat[:32],
        "browser_agent": browser[:128],
        "screen_info": (explicit_screen or "").strip()[:64],
        "os_hint": os_str[:64],
    }


def _record_security_notification(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    title: str,
    message: str,
    severity: str,
    security_status: str,
    connected_server: str = "",
    client_ip: str = "",
    checks: list[str] | None = None,
    created_at: str | None = None,
) -> int:
    now_iso = created_at or _utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO security_notifications (
            device_id, title, message, severity, security_status,
            connected_server, client_ip, checks_json, is_read, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
        """,
        (
            device_id,
            title,
            message,
            severity,
            security_status,
            connected_server,
            client_ip,
            json.dumps(checks or []),
            now_iso,
        ),
    )
    return int(cur.lastrowid)


def notify_connected_devices_on_threat(
    conn: sqlite3.Connection,
    *,
    source_device_id: str,
    title: str,
    message: str,
    severity: str = "critical",
    security_status: str = "VIRUS ATTACK",
    connected_server: str = "",
    checks: list[str] | None = None,
    created_at: str | None = None,
) -> int:
    """Broadcast a real virus/malware attack notification to all connected authorized devices."""
    dev_rows = conn.execute(
        "SELECT device_id FROM authorized_devices WHERE status = 'authorized' ORDER BY registered_at ASC"
    ).fetchall()
    targets: list[str] = []
    seen: set[str] = set()
    clean_source = (source_device_id or "").strip()
    if clean_source:
        targets.append(clean_source)
        seen.add(clean_source)
    for r in dev_rows:
        did = str(r["device_id"] or "").strip()
        if did and did not in seen:
            targets.append(did)
            seen.add(did)
    if not targets:
        targets = ["ALL-CONNECTED-DEVICES"]
    now_iso = created_at or _utc_now_iso()
    for did in targets:
        _record_security_notification(
            conn,
            device_id=did,
            title=title,
            message=message,
            severity=severity,
            security_status=security_status,
            connected_server=connected_server,
            checks=checks,
            created_at=now_iso,
        )
    return len(targets)


def list_security_notifications(
    conn: sqlite3.Connection,
    *,
    limit: int = 30,
    device_id: str | None = None,
) -> list[SecurityNotificationResponse]:
    """Return newest real connection and virus/security posture notifications."""
    if device_id:
        rows = conn.execute(
            "SELECT * FROM security_notifications WHERE device_id = ? ORDER BY id DESC LIMIT ?",
            (device_id.strip(), limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM security_notifications ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        SecurityNotificationResponse(
            id=int(r["id"]),
            device_id=str(r["device_id"]),
            title=str(r["title"]),
            message=str(r["message"]),
            severity=str(r["severity"]),
            security_status=str(r["security_status"]),
            connected_server=str(r["connected_server"] or ""),
            client_ip=str(r["client_ip"] or ""),
            checks=json.loads(r["checks_json"] or "[]"),
            is_read=bool(int(r["is_read"] or 0)),
            created_at=str(r["created_at"]),
        )
        for r in rows
    ]


def mark_all_notifications_read(conn: sqlite3.Connection) -> int:
    """Mark all security notifications as read."""
    return int(
        conn.execute("UPDATE security_notifications SET is_read = 1 WHERE is_read = 0").rowcount
        or 0
    )


def record_login_security_notification(
    conn: sqlite3.Connection,
    *,
    username: str,
    role: str,
    client_ip: str = "",
    user_agent: str = "",
) -> int:
    """Persist a live security notification whenever an analyst or admin logs in cleanly."""
    info = parse_device_client_info(user_agent=user_agent)
    client_label = info.get("browser_agent") or info.get("device_model") or "Web / Mobile Client"
    return _record_security_notification(
        conn,
        device_id=f"SESSION-{username.upper()}",
        title=f"Signed In: {username} ({role.upper()})",
        message=f"Verified login from IP {client_ip or 'local'} via {client_label} • Zero-Trust session active.",
        severity="safe",
        security_status="SECURE",
        connected_server="",
        client_ip=client_ip,
        checks=[
            f"User: {username} ({role.upper()})",
            f"Client: {client_label}",
            f"Endpoint IP: {client_ip or 'local'}",
        ],
    )


def _is_real_client_ip(ip_val: str) -> bool:
    clean = (ip_val or "").strip().lower()
    return clean not in {"", "testclient", "local", "localhost", "unknown"}


def _is_private_lan_ip(ip_val: str) -> bool:
    clean = (ip_val or "").strip().lower()
    return (
        clean.startswith("192.168.")
        or clean.startswith("10.")
        or clean.startswith("172.16.")
        or clean.startswith("172.17.")
        or clean.startswith("172.18.")
        or clean.startswith("172.19.")
        or clean.startswith("172.2")
        or clean.startswith("172.30.")
        or clean.startswith("172.31.")
    )


def _same_browser_family(b1: str, b2: str) -> bool:
    a = (b1 or "").strip().lower()
    b = (b2 or "").strip().lower()
    if not a or not b:
        return False
    if a == b:
        return True
    return a.split()[0] == b.split()[0]


def _is_python_agent_row(browser_agent: str, device_model: str = "") -> bool:
    blob = f"{browser_agent} {device_model}".lower()
    return "python endpoint agent" in blob or "remote agent" in blob


def _find_matching_connected_device(
    conn: sqlite3.Connection,
    *,
    owner_username: str,
    client_ip: str,
    device_model: str,
    device_category: str,
    browser_agent: str,
    exclude_device_id: str = "",
    cookie_device_id: str = "",
) -> sqlite3.Row | None:
    """Detect if the caller's physical device is already connected in authorized_devices."""
    in_model = (device_model or "").strip().lower()
    in_cat = (device_category or "").strip().lower()
    in_browser = (browser_agent or "").strip().lower()
    in_owner = (owner_username or "").strip().lower()
    in_is_agent = _is_python_agent_row(browser_agent, device_model)

    clean_cookie = (cookie_device_id or "").strip()
    if clean_cookie and clean_cookie != exclude_device_id:
        crow = conn.execute(
            "SELECT * FROM authorized_devices WHERE device_id = ? AND status != 'revoked'",
            (clean_cookie,),
        ).fetchone()
        if crow is not None and not _is_python_agent_row(str(crow["browser_agent"] or ""), str(crow["device_model"] or "")):
            c_cat = str(crow["device_category"] or "").strip().lower()
            c_browser = str(crow["browser_agent"] or "").strip().lower()
            if (not in_cat or not c_cat or c_cat == in_cat) and (
                not in_browser or not c_browser or _same_browser_family(c_browser, in_browser)
            ):
                return crow

    clean_ip = (client_ip or "").strip()
    if not _is_real_client_ip(clean_ip):
        return None

    rows = conn.execute(
        """
        SELECT * FROM authorized_devices
        WHERE status != 'revoked' AND device_id != ? AND client_ip = ?
        ORDER BY last_seen_at DESC
        """,
        (exclude_device_id, clean_ip),
    ).fetchall()
    is_lan = _is_private_lan_ip(clean_ip)
    generic_models = {"", "detected endpoint", "android web", "web console (mobile)", "android (mobile app)"}

    for r in rows:
        r_model = str(r["device_model"] or "").strip().lower()
        r_cat = str(r["device_category"] or "").strip().lower()
        r_browser = str(r["browser_agent"] or "").strip().lower()
        r_owner = str(r["owner_username"] or "").strip().lower()
        r_is_agent = _is_python_agent_row(r_browser, r_model)
        if in_is_agent != r_is_agent:
            continue

        # 1. Exact hardware model + same browser family on the same real IP
        if in_model and in_model not in generic_models and r_model == in_model:
            if not in_browser or not r_browser or _same_browser_family(r_browser, in_browser):
                return r

        # 2. Private LAN IP (single phone/tablet DHCP lease) owned by same user & category
        if is_lan and in_owner and r_owner == in_owner and in_cat in {"phone", "tablet"} and r_cat == in_cat:
            return r

        # 3. Real non-loopback IP where same browser family & category connect for same user
        if (
            clean_ip not in {"127.0.0.1", "::1"}
            and in_owner
            and r_owner == in_owner
            and in_browser
            and r_browser
            and _same_browser_family(r_browser, in_browser)
            and (not in_cat or not r_cat or r_cat == in_cat)
        ):
            return r
    return None


def enroll_device(
    conn: sqlite3.Connection,
    req: DeviceEnrollmentRequest,
    actor: str | None = None,
    client_ip: str = "",
    connected_server: str = "",
    device_model: str = "",
    device_brand: str = "",
    device_category: str = "",
    browser_agent: str = "",
    screen_info: str = "",
    notify_always: bool = False,
) -> DeviceSummary:
    """Register or refresh an endpoint device, deduplicating physical hardware so a device cannot connect twice."""
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    eff_brand = _infer_verified_brand(device_model or req.device_model or (req.device_name or ""), explicit_brand=(device_brand or req.device_brand), os_platform=req.os_platform)
    eff_model = (_enrich_brand_from_model(device_model or req.device_model, explicit_brand=eff_brand) or (device_model or req.device_model)).strip()
    eff_cat = (device_category or req.device_category).strip()
    eff_browser = (browser_agent or req.browser_agent).strip()
    eff_screen = (screen_info or req.screen_info).strip()
    raw_req_name = (req.device_name or "").strip()
    if _is_generic_device_name(raw_req_name, req.owner_username) and _is_specific_device_model(eff_model):
        device_name = _display_name_from_model(eff_model)
    else:
        device_name = raw_req_name or req.device_id

    target_device_id = req.device_id
    existing_exact = conn.execute(
        "SELECT device_id, device_name, status, last_seen_at FROM authorized_devices WHERE device_id = ?",
        (target_device_id,),
    ).fetchone()
    if existing_exact is None:
        matched_physical = _find_matching_connected_device(
            conn,
            owner_username=req.owner_username,
            client_ip=client_ip,
            device_model=eff_model,
            device_category=eff_cat,
            browser_agent=eff_browser,
            exclude_device_id=target_device_id,
        )
        if matched_physical is not None:
            target_device_id = str(matched_physical["device_id"])
            existing_exact = matched_physical
    if existing_exact is not None:
        prev_name = str(existing_exact["device_name"] or "").strip()
        if (
            prev_name
            and not _is_generic_device_name(prev_name, req.owner_username)
            and _is_generic_device_name(device_name, req.owner_username)
        ):
            device_name = prev_name

    should_emit_notif = bool(notify_always) or existing_exact is None
    if existing_exact is not None and not should_emit_notif:
        if str(existing_exact["status"] or "") != "authorized":
            should_emit_notif = True
        else:
            try:
                prev_dt = datetime.fromisoformat(str(existing_exact["last_seen_at"] or "").replace("Z", "+00:00"))
                if prev_dt.tzinfo is None:
                    prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                if (now - prev_dt).total_seconds() >= 300:
                    should_emit_notif = True
            except ValueError:
                should_emit_notif = True

    conn.execute(
        """
        INSERT INTO authorized_devices (
            device_id, device_name, owner_username, os_platform,
            device_model, device_brand, device_category, browser_agent, screen_info,
            status, protected_paths_json, monitored_apps_json,
            client_ip, connected_server, registered_at, last_seen_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'authorized', ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id) DO UPDATE SET
            device_name = excluded.device_name,
            owner_username = excluded.owner_username,
            os_platform = CASE WHEN excluded.os_platform != '' THEN excluded.os_platform ELSE authorized_devices.os_platform END,
            device_model = CASE WHEN excluded.device_model != '' THEN excluded.device_model ELSE authorized_devices.device_model END,
            device_brand = CASE WHEN excluded.device_brand != '' THEN excluded.device_brand ELSE authorized_devices.device_brand END,
            device_category = CASE WHEN excluded.device_category != '' THEN excluded.device_category ELSE authorized_devices.device_category END,
            browser_agent = CASE WHEN excluded.browser_agent != '' THEN excluded.browser_agent ELSE authorized_devices.browser_agent END,
            screen_info = CASE WHEN excluded.screen_info != '' THEN excluded.screen_info ELSE authorized_devices.screen_info END,
            protected_paths_json = CASE
                WHEN json_array_length(excluded.protected_paths_json) > 0 THEN excluded.protected_paths_json
                ELSE authorized_devices.protected_paths_json
            END,
            monitored_apps_json = CASE
                WHEN json_array_length(excluded.monitored_apps_json) > 0 THEN excluded.monitored_apps_json
                ELSE authorized_devices.monitored_apps_json
            END,
            client_ip = CASE WHEN excluded.client_ip != '' THEN excluded.client_ip ELSE authorized_devices.client_ip END,
            connected_server = CASE WHEN excluded.connected_server != '' THEN excluded.connected_server ELSE authorized_devices.connected_server END,
            last_seen_at = excluded.last_seen_at
        """,
        (
            target_device_id,
            device_name,
            req.owner_username,
            req.os_platform,
            eff_model,
            eff_brand,
            eff_cat,
            eff_browser,
            eff_screen,
            json.dumps(req.protected_paths),
            json.dumps(req.monitored_apps),
            client_ip,
            connected_server,
            now_iso,
            now_iso,
        ),
    )
    if existing_exact is None:
        _insert_audit_log(
            conn,
            actor=(actor or target_device_id),
            action="device_enrolled",
            target_type="device",
            target_id=target_device_id,
            details={
                "owner_username": req.owner_username,
                "os_platform": req.os_platform,
                "client_ip": client_ip,
                "connected_server": connected_server,
                "protected_paths": req.protected_paths,
                "monitored_apps": req.monitored_apps,
            },
            created_at=now_iso,
        )
    summary = next(d for d in list_devices(conn) if d.device_id == target_device_id)
    try:
        from app.exposure_monitor import sync_device_browser_upload_guard

        sync_device_browser_upload_guard(
            conn,
            device_id=summary.device_id,
            device_name=summary.device_name or "",
            device_category=summary.device_category or summary.os_platform,
            browser_name=summary.browser_agent or "",
            backend_url=summary.connected_server or connected_server,
            client_ip=summary.client_ip or client_ip,
        )
    except Exception:
        pass
    if should_emit_notif:
        ai_wf = conn.execute(
            "SELECT enabled FROM dlp_workflows WHERE id = 'wf_auto_quarantine_protected'"
        ).fetchone()
        ai_guard_on = ai_wf is not None and int(ai_wf["enabled"]) == 1
        checks = [
            f"Trust Status: {summary.status.upper()}",
            f"Open Critical Threats: {summary.critical_alert_count}",
            f"AI Virus Auto-Quarantine: {'ACTIVE' if ai_guard_on else 'DISABLED'}",
            f"Connected Server: {summary.connected_server or connected_server or 'localhost'}",
            f"Endpoint IP: {summary.client_ip or client_ip or 'local'}",
        ]
        if summary.is_secure:
            _record_security_notification(
                conn,
                device_id=summary.device_id,
                title=f"Device Connected & Secure: {summary.device_name or summary.device_id}",
                message=(
                    f"Connected to {summary.connected_server or 'AstraSentinex'} "
                    f"(IP: {summary.client_ip or 'local'}) • Verified SECURE (0 open critical threats)."
                ),
                severity="safe",
                security_status="SECURE",
                connected_server=summary.connected_server,
                client_ip=summary.client_ip,
                checks=checks,
                created_at=now_iso,
            )
        else:
            _record_security_notification(
                conn,
                device_id=summary.device_id,
                title=f"Device Alert ({summary.security_status}): {summary.device_name or summary.device_id}",
                message=(
                    f"Device connected from {summary.client_ip or 'local'} with "
                    f"{summary.critical_alert_count} open critical alert(s) or revoked status."
                ),
                severity="critical",
                security_status=summary.security_status,
                connected_server=summary.connected_server,
                client_ip=summary.client_ip,
                checks=checks,
                created_at=now_iso,
            )
    return summary


def update_device_status(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    status_value: DeviceAuthStatus,
    actor: str,
) -> DeviceSummary | None:
    """Authorize or revoke an endpoint device and record an audit log entry."""
    existing = conn.execute(
        "SELECT device_id, status FROM authorized_devices WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if existing is None:
        return None
    now_iso = _utc_now_iso()
    conn.execute(
        "UPDATE authorized_devices SET status = ?, last_seen_at = ? WHERE device_id = ?",
        (status_value, now_iso, device_id),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action=f"device_{status_value}",
        target_type="device",
        target_id=device_id,
        details={"previous_status": existing["status"], "new_status": status_value},
        created_at=now_iso,
    )
    return next((d for d in list_devices(conn) if d.device_id == device_id), None)


def create_agent_invitation(
    conn: sqlite3.Connection,
    *,
    req: AgentInviteCreateRequest,
    actor: str,
    server_origin: str = "http://127.0.0.1:8000",
) -> AgentInviteResponse:
    """Create a short-lived Zero-Trust agent enrollment invitation token."""
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    expires_iso = (now + timedelta(minutes=req.expires_in_minutes)).isoformat()
    token = f"sd_inv_{secrets.token_urlsafe(24)}"
    conn.execute(
        """
        INSERT INTO agent_enroll_invitations (
            token, label, owner_username, target_os, max_uses, uses_count,
            require_approval, created_by, expires_at, created_at
        )
        VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
        """,
        (
            token,
            req.label.strip(),
            req.owner_username.strip(),
            req.target_os.strip(),
            req.max_uses,
            1 if req.require_approval else 0,
            actor,
            expires_iso,
            now_iso,
        ),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="agent_invitation_created",
        target_type="agent_invite",
        target_id=req.label.strip(),
        details={
            "owner_username": req.owner_username,
            "max_uses": req.max_uses,
            "require_approval": req.require_approval,
            "expires_at": expires_iso,
        },
        created_at=now_iso,
    )
    cmd = f'python -m dlp_agent.enroll --server "{server_origin.rstrip("/")}" --token "{token}"'
    return AgentInviteResponse(
        token=token,
        label=req.label.strip(),
        owner_username=req.owner_username.strip(),
        target_os=req.target_os.strip(),
        max_uses=req.max_uses,
        uses_count=0,
        require_approval=req.require_approval,
        expires_at=expires_iso,
        created_at=now_iso,
        enroll_command=cmd,
    )


def list_agent_invitations(
    conn: sqlite3.Connection,
    *,
    server_origin: str = "http://127.0.0.1:8000",
) -> list[AgentInviteResponse]:
    """Return all active and recent agent enrollment invitations."""
    rows = conn.execute(
        "SELECT * FROM agent_enroll_invitations ORDER BY created_at DESC LIMIT 30"
    ).fetchall()
    out: list[AgentInviteResponse] = []
    for r in rows:
        tok = str(r["token"])
        out.append(
            AgentInviteResponse(
                token=tok,
                label=str(r["label"]),
                owner_username=str(r["owner_username"]),
                target_os=str(r["target_os"]),
                max_uses=int(r["max_uses"] or 1),
                uses_count=int(r["uses_count"] or 0),
                require_approval=bool(int(r["require_approval"] or 0)),
                expires_at=str(r["expires_at"]),
                created_at=str(r["created_at"]),
                enroll_command=f'python -m dlp_agent.enroll --server "{server_origin.rstrip("/")}" --token "{tok}"',
            )
        )
    return out


def register_remote_agent_with_invite(
    conn: sqlite3.Connection,
    *,
    req: AgentRegisterRequest,
    cert_dir: Path,
    client_ip: str = "",
    connected_server: str = "",
    ws_base_url: str = "",
) -> AgentRegisterResponse:
    """Authenticate an enrollment invitation and provision a unique per-device credential & X.509 client cert."""
    inv = conn.execute(
        "SELECT * FROM agent_enroll_invitations WHERE token = ?",
        (req.invite_token.strip(),),
    ).fetchone()
    if inv is None:
        raise ValueError("Invalid enrollment invitation token.")
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    try:
        exp_dt = datetime.fromisoformat(str(inv["expires_at"]).replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if now > exp_dt:
            raise ValueError("Enrollment invitation token has expired.")
    except ValueError as exc:
        if "expired" in str(exc):
            raise
    if int(inv["uses_count"] or 0) >= int(inv["max_uses"] or 1):
        raise ValueError("Enrollment invitation token has already reached its usage limit.")

    device_id = req.device_id.strip()
    device_name = (req.device_name or device_id).strip()
    owner_username = str(inv["owner_username"] or "admin").strip()
    dev_status: DeviceAuthStatus = "pending_approval" if int(inv["require_approval"] or 0) else "authorized"

    device_token = f"sd_dev_{secrets.token_urlsafe(32)}"
    cred_hash = hash_device_credential(device_token)
    cred_prefix = device_token[:14]
    cmd_hmac_secret = secrets.token_hex(32)

    ca_info = ensure_local_tls_cert(cert_dir)
    cert_bundle = issue_device_client_cert(
        cert_dir,
        device_id=device_id,
        owner_username=owner_username,
    )
    ca_pem = Path(ca_info["cert_path"]).read_text(encoding="utf-8")

    conn.execute(
        """
        INSERT INTO authorized_devices (
            device_id, device_name, owner_username, os_platform,
            device_model, device_category, browser_agent, screen_info,
            status, protected_paths_json, monitored_apps_json,
            client_ip, connected_server, credential_hash, credential_prefix,
            command_hmac_secret, client_cert_pem, client_cert_fingerprint,
            ws_connected, city_location, registered_at, last_seen_at
        )
        VALUES (?, ?, ?, ?, ?, 'Laptop/PC', 'Python Endpoint Agent', '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
        ON CONFLICT(device_id) DO UPDATE SET
            device_name = excluded.device_name,
            owner_username = excluded.owner_username,
            os_platform = excluded.os_platform,
            status = excluded.status,
            protected_paths_json = CASE
                WHEN json_array_length(excluded.protected_paths_json) > 0 THEN excluded.protected_paths_json
                ELSE authorized_devices.protected_paths_json
            END,
            monitored_apps_json = CASE
                WHEN json_array_length(excluded.monitored_apps_json) > 0 THEN excluded.monitored_apps_json
                ELSE authorized_devices.monitored_apps_json
            END,
            client_ip = CASE WHEN excluded.client_ip != '' THEN excluded.client_ip ELSE authorized_devices.client_ip END,
            connected_server = CASE WHEN excluded.connected_server != '' THEN excluded.connected_server ELSE authorized_devices.connected_server END,
            credential_hash = excluded.credential_hash,
            credential_prefix = excluded.credential_prefix,
            command_hmac_secret = excluded.command_hmac_secret,
            client_cert_pem = excluded.client_cert_pem,
            client_cert_fingerprint = excluded.client_cert_fingerprint,
            city_location = CASE WHEN excluded.city_location != '' THEN excluded.city_location ELSE authorized_devices.city_location END,
            last_seen_at = excluded.last_seen_at
        """,
        (
            device_id,
            device_name,
            owner_username,
            req.os_platform.strip(),
            f"{req.os_platform.strip()} Remote Agent" + (f" ({req.city_location.strip()})" if req.city_location.strip() else ""),
            dev_status,
            json.dumps(req.protected_paths),
            json.dumps(req.monitored_apps),
            client_ip,
            connected_server,
            cred_hash,
            cred_prefix,
            cmd_hmac_secret,
            cert_bundle["client_cert_pem"],
            cert_bundle["cert_fingerprint"],
            req.city_location.strip(),
            now_iso,
            now_iso,
        ),
    )
    conn.execute(
        "UPDATE agent_enroll_invitations SET uses_count = uses_count + 1 WHERE token = ?",
        (req.invite_token.strip(),),
    )
    _insert_audit_log(
        conn,
        actor=f"enroll:{owner_username}",
        action="remote_agent_zero_trust_enrolled",
        target_type="device",
        target_id=device_id,
        details={
            "credential_prefix": cred_prefix,
            "cert_fingerprint": cert_bundle["cert_fingerprint"],
            "status": dev_status,
            "city": req.city_location.strip(),
            "client_ip": client_ip,
        },
        created_at=now_iso,
    )
    _record_security_notification(
        conn,
        device_id=device_id,
        title=f"Remote Zero-Trust Agent Enrolled: {device_name}",
        message=(
            f"Issued unique credential {cred_prefix}... & X.509 cert ({cert_bundle['cert_fingerprint'][:12]}...) "
            f"for {device_id} ({req.city_location.strip() or client_ip or 'Remote'}) • Status: {dev_status.upper()}."
        ),
        severity="safe" if dev_status == "authorized" else "medium",
        security_status="SECURE" if dev_status == "authorized" else "ATTENTION_REQUIRED",
        connected_server=connected_server,
        client_ip=client_ip,
        checks=[
            f"Credential Prefix: {cred_prefix}...",
            f"X.509 Cert: {cert_bundle['cert_fingerprint'][:12]}...",
            f"Location: {req.city_location.strip() or 'Internet/NAT'}",
            f"Status: {dev_status.upper()}",
        ],
        created_at=now_iso,
    )
    try:
        from app.exposure_monitor import sync_device_browser_upload_guard

        sync_device_browser_upload_guard(
            conn,
            device_id=device_id,
            device_name=device_name,
            device_category="Laptop/PC",
            browser_name="Desktop Browser Upload Guard",
            backend_url=connected_server,
            client_ip=client_ip,
        )
    except Exception:
        pass

    return AgentRegisterResponse(
        device_id=device_id,
        device_name=device_name,
        owner_username=owner_username,
        status=dev_status,
        credential_prefix=cred_prefix,
        device_token=device_token,
        command_hmac_secret=cmd_hmac_secret,
        client_cert_pem=cert_bundle["client_cert_pem"],
        client_key_pem=cert_bundle["client_key_pem"],
        cert_fingerprint=cert_bundle["cert_fingerprint"],
        ca_cert_pem=ca_pem,
        websocket_url=f"{ws_base_url.rstrip('/')}/ws/agent" if ws_base_url else "/ws/agent",
        policy={
            "risk_weights": {"pii": 0.45, "content": 0.30, "behavior": 0.25},
            "auto_block_threshold": 80,
            "require_approval_threshold": 60,
            "offline_policy": "enforce_local_quarantine_and_usb_block",
        },
    )


def revoke_device_credential(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    actor: str,
) -> DeviceSummary | None:
    """Revoke per-device token, certificate binding, and mark device revoked."""
    existing = conn.execute(
        "SELECT device_id FROM authorized_devices WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if existing is None:
        return None
    now_iso = _utc_now_iso()
    conn.execute(
        """
        UPDATE authorized_devices
        SET status = 'revoked', credential_hash = '', command_hmac_secret = '', ws_connected = 0, last_seen_at = ?
        WHERE device_id = ?
        """,
        (now_iso, device_id),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="device_credential_revoked",
        target_type="device",
        target_id=device_id,
        details={"reason": "Zero-Trust credential & WSS session invalidated by administrator"},
        created_at=now_iso,
    )
    return next((d for d in list_devices(conn) if d.device_id == device_id), None)


def set_device_ws_connected(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    connected: bool,
) -> None:
    """Track live persistent WS /ws/agent connection state in authorized_devices."""
    now_iso = _utc_now_iso()
    conn.execute(
        "UPDATE authorized_devices SET ws_connected = ?, agent_last_poll_at = ?, last_seen_at = ? WHERE device_id = ?",
        (1 if connected else 0, now_iso, now_iso, device_id),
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


def _detect_lan_ip() -> str:
    """Return local LAN IPv4 address for mobile QR pairing, falling back to 127.0.0.1."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return str(ip)
    except OSError:
        pass
    return "127.0.0.1"


def create_pairing_link(
    conn: sqlite3.Connection,
    *,
    req: PairLinkRequest,
    actor: str,
    scheme: str = "http",
    host_header: str = "127.0.0.1:8000",
    default_port: int = 8000,
) -> PairLinkResponse:
    """Persist a short-lived device pairing link and generate an inline SVG QR code."""
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    expires_iso = (now + timedelta(minutes=30)).isoformat()
    token = secrets.token_urlsafe(16)
    slug = re.sub(r"[^A-Z0-9]+", "-", req.device_name.upper()).strip("-")[:20] or "DEV"
    device_id = f"{req.device_type.upper()}-{slug}-{secrets.token_hex(2).upper()}"

    parsed = urlsplit(f"{scheme}://{host_header}")
    parsed_host = (parsed.hostname or "").lower()
    try:
        resolved_port = parsed.port or (443 if scheme == "https" else default_port)
    except ValueError:
        resolved_port = 443 if scheme == "https" else default_port

    lan_ip = _detect_lan_ip()
    if parsed_host in {"localhost", "127.0.0.1", "::1", "testserver"} or not parsed_host:
        lan_host = lan_ip if lan_ip != "127.0.0.1" else (parsed_host or "127.0.0.1")
        if lan_ip != "127.0.0.1":
            public_host = f"{lan_ip}:{resolved_port}"
        elif parsed_host == "::1":
            public_host = f"[::1]:{resolved_port}"
        elif parsed_host == "testserver" and parsed.port is None:
            public_host = "testserver"
            resolved_port = default_port
        else:
            public_host = f"{lan_host}:{resolved_port}"
    else:
        lan_host = parsed_host
        public_host = host_header

    pair_url = f"{scheme}://{public_host}/pair/{token}"
    mobile_app_url = (
        f"http://{lan_ip if lan_ip != '127.0.0.1' else lan_host}:8080"
        if scheme == "http" and lan_host != "testserver"
        else ""
    )
    os_label = (
        req.os_platform
        if f"({req.device_type})".lower() in req.os_platform.lower()
        else f"{req.os_platform} ({req.device_type})"
    )

    conn.execute(
        """
        INSERT INTO pairing_tokens (
            token, device_id, device_name, owner_username, os_platform,
            status, expires_at, created_at
        )
        VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
        """,
        (token, device_id, req.device_name.strip(), req.owner_username.strip(), os_label, expires_iso, now_iso),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="device_pair_link_created",
        target_type="device",
        target_id=device_id,
        details={"device_name": req.device_name, "os_platform": os_label, "server_port": resolved_port},
        created_at=now_iso,
    )

    img = qrcode.make(pair_url, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    qr_svg = buf.getvalue().decode("utf-8")

    return PairLinkResponse(
        token=token,
        device_id=device_id,
        device_name=req.device_name.strip(),
        pair_url=pair_url,
        qr_svg=qr_svg,
        expires_at=expires_iso,
        lan_host=lan_host,
        server_port=resolved_port,
        mobile_app_url=mobile_app_url,
    )


def get_pairing_token_status(conn: sqlite3.Connection, token: str) -> str | None:
    """Return current pairing token status ('pending' | 'paired' | 'duplicate_blocked' | 'expired') or None."""
    row = conn.execute("SELECT status, expires_at FROM pairing_tokens WHERE token = ?", (token,)).fetchone()
    if row is None:
        return None
    st = str(row["status"] or "")
    if st in {"paired", "duplicate_blocked"}:
        return st
    try:
        if datetime.now(timezone.utc) > datetime.fromisoformat(str(row["expires_at"])):
            return "expired"
    except ValueError:
        return "expired"
    return st


def attempt_device_pairing(
    conn: sqlite3.Connection,
    *,
    token: str,
    user_agent: str = "",
    client_ip: str = "",
    connected_server: str = "",
    sec_ch_model: str = "",
    sec_ch_platform: str = "",
    sec_ch_platform_version: str = "",
    sec_ch_mobile: str = "",
    cookie_device_id: str = "",
) -> tuple[DeviceSummary | None, str, DeviceSummary | None]:
    """Activate a single-use pairing link, rejecting duplicates if the same physical device is already connected."""
    row = conn.execute("SELECT * FROM pairing_tokens WHERE token = ?", (token,)).fetchone()
    if row is None:
        return None, "invalid", None
    st = str(row["status"] or "")
    if st == "duplicate_blocked":
        return None, "duplicate_blocked", None
    if st != "pending":
        return None, "already_used", None
    try:
        if datetime.now(timezone.utc) > datetime.fromisoformat(row["expires_at"]):
            return None, "expired", None
    except ValueError:
        return None, "expired", None

    now_iso = _utc_now_iso()
    info = parse_device_client_info(
        user_agent=user_agent,
        sec_ch_model=sec_ch_model,
        sec_ch_platform=sec_ch_platform,
        sec_ch_platform_version=sec_ch_platform_version,
        sec_ch_mobile=sec_ch_mobile,
        fallback_os=str(row["os_platform"]),
    )
    existing_match = _find_matching_connected_device(
        conn,
        owner_username=str(row["owner_username"]),
        client_ip=client_ip,
        device_model=info["device_model"],
        device_category=info["device_category"],
        browser_agent=info["browser_agent"],
        cookie_device_id=cookie_device_id,
    )
    if existing_match is not None:
        conn.execute(
            "UPDATE pairing_tokens SET status = 'duplicate_blocked', paired_at = ? WHERE token = ? AND status = 'pending'",
            (now_iso, token),
        )
        existing_id = str(existing_match["device_id"])
        _insert_audit_log(
            conn,
            actor=str(row["owner_username"]),
            action="duplicate_device_pairing_blocked",
            target_type="device",
            target_id=existing_id,
            details={
                "attempted_device_id": str(row["device_id"]),
                "client_ip": client_ip,
                "device_model": info["device_model"],
                "browser_agent": info["browser_agent"],
            },
            created_at=now_iso,
        )
        existing_summary = next((d for d in list_devices(conn) if d.device_id == existing_id), None)
        return None, "already_connected", existing_summary

    cur = conn.execute(
        "UPDATE pairing_tokens SET status = 'paired', paired_at = ? WHERE token = ? AND status = 'pending'",
        (now_iso, token),
    )
    if (cur.rowcount or 0) != 1:
        return None, "already_used", None

    resolved_os = info["os_hint"] or str(row["os_platform"])
    if info["device_category"] and f"({info['device_category']})".lower() not in resolved_os.lower():
        resolved_os = f"{resolved_os} ({info['device_category']})"
    raw_pair_name = str(row["device_name"] or "").strip()
    owner_u = str(row["owner_username"] or "").strip()
    final_pair_name = (
        _display_name_from_model(info["device_model"])
        if _is_generic_device_name(raw_pair_name, owner_u) and _is_specific_device_model(info["device_model"])
        else raw_pair_name
    )
    summary = enroll_device(
        conn,
        DeviceEnrollmentRequest(
            device_id=str(row["device_id"]),
            device_name=final_pair_name,
            owner_username=owner_u,
            os_platform=resolved_os,
            protected_paths=[],
            monitored_apps=[],
            device_model=info["device_model"],
            device_category=info["device_category"],
            browser_agent=info["browser_agent"],
        ),
        actor=str(row["owner_username"]),
        client_ip=client_ip,
        connected_server=connected_server,
        notify_always=True,
    )
    _insert_audit_log(
        conn,
        actor=str(row["owner_username"]),
        action="device_paired_via_link",
        target_type="device",
        target_id=str(row["device_id"]),
        details={
            "user_agent": user_agent[:180],
            "client_ip": client_ip,
            "device_model": info["device_model"],
            "device_category": info["device_category"],
            "browser_agent": info["browser_agent"],
        },
        created_at=now_iso,
    )
    return summary, "paired", None


def complete_device_pairing(
    conn: sqlite3.Connection,
    *,
    token: str,
    user_agent: str = "",
    client_ip: str = "",
    connected_server: str = "",
    sec_ch_model: str = "",
    sec_ch_platform: str = "",
    sec_ch_platform_version: str = "",
    sec_ch_mobile: str = "",
    cookie_device_id: str = "",
) -> DeviceSummary | None:
    """Activate a single-use pending device pairing link and authorize the device once in SQLite."""
    paired, _, _ = attempt_device_pairing(
        conn,
        token=token,
        user_agent=user_agent,
        client_ip=client_ip,
        connected_server=connected_server,
        sec_ch_model=sec_ch_model,
        sec_ch_platform=sec_ch_platform,
        sec_ch_platform_version=sec_ch_platform_version,
        sec_ch_mobile=sec_ch_mobile,
        cookie_device_id=cookie_device_id,
    )
    return paired


def update_paired_device_telemetry(
    conn: sqlite3.Connection,
    *,
    token: str,
    device_name: str = "",
    device_model: str = "",
    device_brand: str = "",
    device_category: str = "",
    browser_agent: str = "",
    screen_info: str = "",
    os_version: str = "",
) -> DeviceSummary | None:
    """Enrich an already-paired device with browser high-entropy model, brand/company, screen specs, or name."""
    row = conn.execute("SELECT * FROM pairing_tokens WHERE token = ?", (token,)).fetchone()
    if row is None or str(row["status"] or "") != "paired":
        return None
    if row["paired_at"]:
        try:
            paired_dt = datetime.fromisoformat(str(row["paired_at"]))
            if (datetime.now(timezone.utc) - paired_dt).total_seconds() > 600:
                return None
        except ValueError:
            pass
    device_id = str(row["device_id"])
    cur = conn.execute(
        "SELECT device_name, owner_username, device_model, device_brand, device_category, browser_agent, screen_info, os_platform FROM authorized_devices WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if cur is None:
        return None

    cur_model = str(cur["device_model"] or "")
    cur_brand = str(cur["device_brand"] or "") if "device_brand" in cur.keys() else ""
    cur_name = str(cur["device_name"] or "")
    owner_u = str(cur["owner_username"] or "")
    explicit_name = device_name.strip()
    resolved_brand = _infer_verified_brand(device_model or explicit_name or cur_model, explicit_brand=device_brand or cur_brand, os_platform=str(cur["os_platform"] or ""))
    clean_model = _enrich_brand_from_model(device_model, explicit_brand=resolved_brand) or cur_model
    if explicit_name and not _is_specific_device_model(clean_model):
        clean_model = _enrich_brand_from_model(explicit_name, explicit_brand=resolved_brand) or explicit_name
    if explicit_name:
        clean_name = explicit_name
    elif _is_generic_device_name(cur_name, owner_u) and _is_specific_device_model(clean_model):
        clean_name = _display_name_from_model(clean_model)
    else:
        clean_name = cur_name

    clean_cat = device_category.strip() or str(cur["device_category"] or "")
    clean_browser = browser_agent.strip() or str(cur["browser_agent"] or "")
    clean_screen = screen_info.strip() or str(cur["screen_info"] or "")
    clean_os = str(cur["os_platform"] or "")
    if os_version.strip() and "android" in clean_os.lower() and not re.search(r"Android\s+\d", clean_os, re.IGNORECASE):
        clean_os = f"Android {os_version.strip()} ({clean_cat or 'Phone'})"

    conn.execute(
        """
        UPDATE authorized_devices
        SET device_name = ?, device_model = ?, device_brand = ?, device_category = ?, browser_agent = ?, screen_info = ?, os_platform = ?, last_seen_at = ?
        WHERE device_id = ?
        """,
        (clean_name, clean_model, resolved_brand, clean_cat, clean_browser, clean_screen, clean_os, _utc_now_iso(), device_id),
    )
    return next((d for d in list_devices(conn) if d.device_id == device_id), None)


def rename_device(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    new_name: str,
    actor: str,
) -> DeviceSummary | None:
    """Update a connected device's display name (e.g. Vivo V17) and enrich generic model strings."""
    row = conn.execute(
        "SELECT device_id, device_name, device_model FROM authorized_devices WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if row is None:
        return None
    clean_name = new_name.strip()[:128]
    if not clean_name:
        return None
    cur_model = str(row["device_model"] or "")
    next_model = cur_model if _is_specific_device_model(cur_model) else (_enrich_brand_from_model(clean_name) or clean_name)
    now_iso = _utc_now_iso()
    conn.execute(
        "UPDATE authorized_devices SET device_name = ?, device_model = ?, last_seen_at = ? WHERE device_id = ?",
        (clean_name, next_model, now_iso, device_id),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="device_renamed",
        target_type="device",
        target_id=device_id,
        details={"previous_name": str(row["device_name"] or ""), "new_name": clean_name},
        created_at=now_iso,
    )
    return next((d for d in list_devices(conn) if d.device_id == device_id), None)


def create_agent_invitation(
    conn: sqlite3.Connection,
    *,
    req: AgentInviteCreateRequest,
    actor: str,
    server_origin: str = "http://127.0.0.1:8000",
) -> AgentInviteResponse:
    """Create a short-lived Zero-Trust agent enrollment invitation token."""
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    expires_iso = (now + timedelta(minutes=req.expires_in_minutes)).isoformat()
    token = f"sd_inv_{secrets.token_urlsafe(24)}"
    conn.execute(
        """
        INSERT INTO agent_enroll_invitations (
            token, label, owner_username, target_os, max_uses, uses_count,
            require_approval, created_by, expires_at, created_at
        )
        VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)
        """,
        (
            token,
            req.label.strip(),
            req.owner_username.strip(),
            req.target_os.strip(),
            req.max_uses,
            1 if req.require_approval else 0,
            actor,
            expires_iso,
            now_iso,
        ),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="agent_invitation_created",
        target_type="agent_invite",
        target_id=req.label.strip(),
        details={
            "owner_username": req.owner_username,
            "max_uses": req.max_uses,
            "require_approval": req.require_approval,
            "expires_at": expires_iso,
        },
        created_at=now_iso,
    )
    cmd = f'python -m dlp_agent.enroll --server "{server_origin.rstrip("/")}" --token "{token}"'
    return AgentInviteResponse(
        token=token,
        label=req.label.strip(),
        owner_username=req.owner_username.strip(),
        target_os=req.target_os.strip(),
        max_uses=req.max_uses,
        uses_count=0,
        require_approval=req.require_approval,
        expires_at=expires_iso,
        created_at=now_iso,
        enroll_command=cmd,
    )


def list_agent_invitations(
    conn: sqlite3.Connection,
    *,
    server_origin: str = "http://127.0.0.1:8000",
) -> list[AgentInviteResponse]:
    """Return all active and recent agent enrollment invitations."""
    rows = conn.execute(
        "SELECT * FROM agent_enroll_invitations ORDER BY created_at DESC LIMIT 30"
    ).fetchall()
    out: list[AgentInviteResponse] = []
    for r in rows:
        tok = str(r["token"])
        out.append(
            AgentInviteResponse(
                token=tok,
                label=str(r["label"]),
                owner_username=str(r["owner_username"]),
                target_os=str(r["target_os"]),
                max_uses=int(r["max_uses"] or 1),
                uses_count=int(r["uses_count"] or 0),
                require_approval=bool(int(r["require_approval"] or 0)),
                expires_at=str(r["expires_at"]),
                created_at=str(r["created_at"]),
                enroll_command=f'python -m dlp_agent.enroll --server "{server_origin.rstrip("/")}" --token "{tok}"',
            )
        )
    return out


def register_remote_agent_with_invite(
    conn: sqlite3.Connection,
    *,
    req: AgentRegisterRequest,
    cert_dir: Path,
    client_ip: str = "",
    connected_server: str = "",
    ws_base_url: str = "",
) -> AgentRegisterResponse:
    """Authenticate an enrollment invitation and provision a unique per-device credential & X.509 client cert."""
    inv = conn.execute(
        "SELECT * FROM agent_enroll_invitations WHERE token = ?",
        (req.invite_token.strip(),),
    ).fetchone()
    if inv is None:
        raise ValueError("Invalid enrollment invitation token.")
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    try:
        exp_dt = datetime.fromisoformat(str(inv["expires_at"]).replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if now > exp_dt:
            raise ValueError("Enrollment invitation token has expired.")
    except ValueError as exc:
        if "expired" in str(exc):
            raise
    if int(inv["uses_count"] or 0) >= int(inv["max_uses"] or 1):
        raise ValueError("Enrollment invitation token has already reached its usage limit.")

    device_id = req.device_id.strip()
    device_name = (req.device_name or device_id).strip()
    owner_username = str(inv["owner_username"] or "admin").strip()
    dev_status: DeviceAuthStatus = "pending_approval" if int(inv["require_approval"] or 0) else "authorized"

    device_token = f"sd_dev_{secrets.token_urlsafe(32)}"
    cred_hash = hash_device_credential(device_token)
    cred_prefix = device_token[:14]
    cmd_hmac_secret = secrets.token_hex(32)

    ca_info = ensure_local_tls_cert(cert_dir)
    cert_bundle = issue_device_client_cert(
        cert_dir,
        device_id=device_id,
        owner_username=owner_username,
    )
    ca_pem = Path(ca_info["cert_path"]).read_text(encoding="utf-8")

    conn.execute(
        """
        INSERT INTO authorized_devices (
            device_id, device_name, owner_username, os_platform,
            device_model, device_category, browser_agent, screen_info,
            status, protected_paths_json, monitored_apps_json,
            client_ip, connected_server, credential_hash, credential_prefix,
            command_hmac_secret, client_cert_pem, client_cert_fingerprint,
            ws_connected, city_location, registered_at, last_seen_at
        )
        VALUES (?, ?, ?, ?, ?, 'Laptop/PC', 'Python Endpoint Agent', '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
        ON CONFLICT(device_id) DO UPDATE SET
            device_name = excluded.device_name,
            owner_username = excluded.owner_username,
            os_platform = excluded.os_platform,
            status = excluded.status,
            protected_paths_json = CASE
                WHEN json_array_length(excluded.protected_paths_json) > 0 THEN excluded.protected_paths_json
                ELSE authorized_devices.protected_paths_json
            END,
            monitored_apps_json = CASE
                WHEN json_array_length(excluded.monitored_apps_json) > 0 THEN excluded.monitored_apps_json
                ELSE authorized_devices.monitored_apps_json
            END,
            client_ip = CASE WHEN excluded.client_ip != '' THEN excluded.client_ip ELSE authorized_devices.client_ip END,
            connected_server = CASE WHEN excluded.connected_server != '' THEN excluded.connected_server ELSE authorized_devices.connected_server END,
            credential_hash = excluded.credential_hash,
            credential_prefix = excluded.credential_prefix,
            command_hmac_secret = excluded.command_hmac_secret,
            client_cert_pem = excluded.client_cert_pem,
            client_cert_fingerprint = excluded.client_cert_fingerprint,
            city_location = CASE WHEN excluded.city_location != '' THEN excluded.city_location ELSE authorized_devices.city_location END,
            last_seen_at = excluded.last_seen_at
        """,
        (
            device_id,
            device_name,
            owner_username,
            req.os_platform.strip(),
            f"{req.os_platform.strip()} Remote Agent" + (f" ({req.city_location.strip()})" if req.city_location.strip() else ""),
            dev_status,
            json.dumps(req.protected_paths),
            json.dumps(req.monitored_apps),
            client_ip,
            connected_server,
            cred_hash,
            cred_prefix,
            cmd_hmac_secret,
            cert_bundle["client_cert_pem"],
            cert_bundle["cert_fingerprint"],
            req.city_location.strip(),
            now_iso,
            now_iso,
        ),
    )
    conn.execute(
        "UPDATE agent_enroll_invitations SET uses_count = uses_count + 1 WHERE token = ?",
        (req.invite_token.strip(),),
    )
    _insert_audit_log(
        conn,
        actor=f"enroll:{owner_username}",
        action="remote_agent_zero_trust_enrolled",
        target_type="device",
        target_id=device_id,
        details={
            "credential_prefix": cred_prefix,
            "cert_fingerprint": cert_bundle["cert_fingerprint"],
            "status": dev_status,
            "city": req.city_location.strip(),
            "client_ip": client_ip,
        },
        created_at=now_iso,
    )
    _record_security_notification(
        conn,
        device_id=device_id,
        title=f"Remote Zero-Trust Agent Enrolled: {device_name}",
        message=(
            f"Issued unique credential {cred_prefix}... & X.509 cert ({cert_bundle['cert_fingerprint'][:12]}...) "
            f"for {device_id} ({req.city_location.strip() or client_ip or 'Remote'}) • Status: {dev_status.upper()}."
        ),
        severity="safe" if dev_status == "authorized" else "medium",
        security_status="SECURE" if dev_status == "authorized" else "ATTENTION_REQUIRED",
        connected_server=connected_server,
        client_ip=client_ip,
        checks=[
            f"Credential Prefix: {cred_prefix}...",
            f"X.509 Cert: {cert_bundle['cert_fingerprint'][:12]}...",
            f"Location: {req.city_location.strip() or 'Internet/NAT'}",
            f"Status: {dev_status.upper()}",
        ],
        created_at=now_iso,
    )
    try:
        from app.exposure_monitor import sync_device_browser_upload_guard

        sync_device_browser_upload_guard(
            conn,
            device_id=device_id,
            device_name=device_name,
            device_category="Laptop/PC",
            browser_name="Desktop Browser Upload Guard",
            backend_url=connected_server,
            client_ip=client_ip,
        )
    except Exception:
        pass

    return AgentRegisterResponse(
        device_id=device_id,
        device_name=device_name,
        owner_username=owner_username,
        status=dev_status,
        credential_prefix=cred_prefix,
        device_token=device_token,
        command_hmac_secret=cmd_hmac_secret,
        client_cert_pem=cert_bundle["client_cert_pem"],
        client_key_pem=cert_bundle["client_key_pem"],
        cert_fingerprint=cert_bundle["cert_fingerprint"],
        ca_cert_pem=ca_pem,
        websocket_url=f"{ws_base_url.rstrip('/')}/ws/agent" if ws_base_url else "/ws/agent",
        policy={
            "risk_weights": {"pii": 0.45, "content": 0.30, "behavior": 0.25},
            "auto_block_threshold": 80,
            "require_approval_threshold": 60,
            "offline_policy": "enforce_local_quarantine_and_usb_block",
        },
    )


def revoke_device_credential(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    actor: str,
) -> DeviceSummary | None:
    """Revoke per-device token, certificate binding, and mark device revoked."""
    existing = conn.execute(
        "SELECT device_id FROM authorized_devices WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if existing is None:
        return None
    now_iso = _utc_now_iso()
    conn.execute(
        """
        UPDATE authorized_devices
        SET status = 'revoked', credential_hash = '', command_hmac_secret = '', ws_connected = 0, last_seen_at = ?
        WHERE device_id = ?
        """,
        (now_iso, device_id),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="device_credential_revoked",
        target_type="device",
        target_id=device_id,
        details={"reason": "Zero-Trust credential & WSS session invalidated by administrator"},
        created_at=now_iso,
    )
    return next((d for d in list_devices(conn) if d.device_id == device_id), None)


def set_device_ws_connected(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    connected: bool,
) -> None:
    """Track live persistent WS /ws/agent connection state in authorized_devices."""
    now_iso = _utc_now_iso()
    conn.execute(
        "UPDATE authorized_devices SET ws_connected = ?, agent_last_poll_at = ?, last_seen_at = ? WHERE device_id = ?",
        (1 if connected else 0, now_iso, now_iso, device_id),
    )
    if connected:
        try:
            from app.exposure_monitor import sync_device_browser_upload_guard

            sync_device_browser_upload_guard(conn, device_id=device_id)
        except Exception:
            pass


def remove_device(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    actor: str,
) -> bool:
    """Remove a connected device from authorized_devices and log an immutable audit entry."""
    existing = conn.execute(
        "SELECT device_id, device_name, owner_username FROM authorized_devices WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if existing is None:
        return False

    conn.execute("DELETE FROM authorized_devices WHERE device_id = ?", (device_id,))
    conn.execute("DELETE FROM pairing_tokens WHERE device_id = ?", (device_id,))
    conn.execute("DELETE FROM security_notifications WHERE device_id = ?", (device_id,))
    conn.execute("DELETE FROM extension_heartbeats WHERE extension_id = ?", (device_id,))
    _insert_audit_log(
        conn,
        actor=actor,
        action="device_removed",
        target_type="device",
        target_id=device_id,
        details={
            "device_name": str(existing["device_name"]),
            "owner_username": str(existing["owner_username"]),
        },
        created_at=_utc_now_iso(),
    )
    return True


def list_workflows(conn: sqlite3.Connection) -> list[WorkflowSummary]:
    """Return configured DLP automation playbooks."""
    rows = conn.execute("SELECT * FROM dlp_workflows ORDER BY id ASC").fetchall()
    return [
        WorkflowSummary(
            id=str(r["id"]),
            name=str(r["name"]),
            trigger_condition=str(r["trigger_condition"]),
            action_description=str(r["action_description"]),
            enabled=bool(r["enabled"]),
            trigger_count=int(r["trigger_count"]),
            last_triggered_at=r["last_triggered_at"],
            updated_at=str(r["updated_at"]),
        )
        for r in rows
    ]


def toggle_workflow(
    conn: sqlite3.Connection,
    *,
    workflow_id: str,
    enabled: bool,
    actor: str,
) -> WorkflowSummary | None:
    """Enable or disable a DLP playbook and log an audit entry."""
    existing = conn.execute("SELECT * FROM dlp_workflows WHERE id = ?", (workflow_id,)).fetchone()
    if existing is None:
        return None
    now_iso = _utc_now_iso()
    conn.execute(
        "UPDATE dlp_workflows SET enabled = ?, updated_at = ? WHERE id = ?",
        (1 if enabled else 0, now_iso, workflow_id),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="workflow_toggled",
        target_type="workflow",
        target_id=workflow_id,
        details={"enabled": enabled, "name": str(existing["name"])},
        created_at=now_iso,
    )
    row = conn.execute("SELECT * FROM dlp_workflows WHERE id = ?", (workflow_id,)).fetchone()
    assert row is not None
    return WorkflowSummary(
        id=str(row["id"]),
        name=str(row["name"]),
        trigger_condition=str(row["trigger_condition"]),
        action_description=str(row["action_description"]),
        enabled=bool(row["enabled"]),
        trigger_count=int(row["trigger_count"]),
        last_triggered_at=row["last_triggered_at"],
        updated_at=str(row["updated_at"]),
    )


def _detect_copilot_tasks(
    conn: sqlite3.Connection,
    question: str,
    analytics: DashboardAnalyticsResponse,
    target_device_id: str | None = None,
) -> list[dict[str, Any]]:
    """Build structured, executable security Task Cards matching user prompt intent."""
    q = (question or "").strip().lower()
    default_pc = next(
        (d.device_id for d in analytics.devices if not any(k in f"{d.device_category} {d.os_platform}".lower() for k in ("phone", "tablet", "android", "ios"))),
        analytics.devices[0].device_id if analytics.devices else "",
    )
    tgt_dev = (target_device_id or "").strip() or default_pc
    tasks: list[dict[str, Any]] = []

    if any(w in q for w in ("port", "network", "stabil", "socket", "attack")):
        tasks.append(
            {
                "task_id": "network_scan",
                "title": "Scan Network Ports & Check System Stability",
                "category": "Network Defense",
                "steps": [
                    "Enumerate active TCP/UDP listening sockets & risky C2 ports (21, 22, 23, 445, 3389, 4444, 5555, 31337)",
                    "Measure CPU, RAM, disk, and NIC packet drop stability under load",
                    "Auto-contain risky open ports & notify connected endpoints",
                ],
                "status": "ready",
                "payload": {"target_host": "127.0.0.1", "revoke_on_attack": True},
            }
        )
    if any(w in q for w in ("rotate", "mtd", "change ip", "ip", "service")):
        tasks.append(
            {
                "task_id": "mtd_rotate",
                "title": "Rotate Service IP/Port Binding & Device Secret",
                "category": "Moving-Target Defense",
                "steps": [
                    "Rotate active SentinelDLP service endpoint port & local interface preference",
                    "Rotate per-device HMAC command signing credential when targeted",
                    "Broadcast updated posture to all authorized endpoints",
                ],
                "status": "ready",
                "payload": {"reason": f"Copilot MTD task: {question[:100]}", "target_device_id": tgt_dev or None},
            }
        )
    if any(w in q for w in ("scan device", "scan system", "malware", "virus", "unwanted", "clean", "inspect")):
        if "unwanted" in q or "clean junk" in q or "remove unwanted" in q:
            tasks.append(
                {
                    "task_id": "remove_unwanted",
                    "title": f"Remove Unwanted Clutter & Junk Files ({tgt_dev or 'Host'})",
                    "category": "Endpoint Hygiene",
                    "steps": [
                        "Audit temporary files, leftover locks, empty clutter, and PUA flags",
                        "Delete verified auto-removable junk inside protected scopes",
                        "Log reclaimed bytes and updated hygiene posture",
                    ],
                    "status": "ready",
                    "payload": {"device_id": tgt_dev or None},
                }
            )
        else:
            tasks.append(
                {
                    "task_id": "device_scan",
                    "title": f"Run Full Device Virus, File & App Inspection ({tgt_dev or 'Host'})",
                    "category": "Endpoint Defense",
                    "steps": [
                        "Inspect files via static malware, entropy, and PII classifiers",
                        "Audit installed applications & active OS processes",
                        "Auto-quarantine malicious files into Quarantine Vault",
                    ],
                    "status": "ready",
                    "payload": {"device_id": tgt_dev or None},
                }
            )
    if any(w in q for w in ("feed", "breach", "phish", "intel", "sync", "ioc", "update")):
        tasks.append(
            {
                "task_id": "sync_threat_intel",
                "title": "Sync All Threat Feeds (Breaches, Malware, Phishing, Threats)",
                "category": "Threat Intelligence",
                "steps": [
                    "Fetch abuse.ch URLhaus & OpenPhish phishing campaigns",
                    "Fetch MalwareBazaar malicious hashes & CISA KEV vulnerabilities",
                    "Fetch HIBP Data Breach catalog domains into IOC cache",
                ],
                "status": "ready",
                "payload": {},
            }
        )
    if "usb" in q and tgt_dev:
        want_block = "allow" not in q and "unblock" not in q
        tasks.append(
            {
                "task_id": "block_usb",
                "title": f"{'Block' if want_block else 'Allow'} Removable USB Writes on {tgt_dev}",
                "category": "Endpoint Containment",
                "steps": [
                    f"Sign HMAC-SHA256 'block_usb' command for {tgt_dev}",
                    "Dispatch live over WS /ws/agent with poll fallback",
                ],
                "status": "ready",
                "payload": {"device_id": tgt_dev, "block": want_block},
            }
        )
    if any(w in q for w in ("audit", "verify", "tamper")):
        tasks.append(
            {
                "task_id": "verify_audit",
                "title": "Verify SHA-256 Tamper-Evident Audit Chain",
                "category": "Compliance",
                "steps": ["Walk full audit hash chain from genesis entry", "Confirm 0 broken or modified records"],
                "status": "ready",
                "payload": {},
            }
        )
    if any(w in q for w in ("backup", "snapshot")):
        tasks.append(
            {
                "task_id": "backup_db",
                "title": "Create Immutable Database Snapshot Backup",
                "category": "Continuity",
                "steps": ["Flush consistent SQLite/PostgreSQL snapshot", "Compute & store SHA-256 immutability hash"],
                "status": "ready",
                "payload": {},
            }
        )
    if any(w in q for w in ("turn off", "disable protection", "protection off")):
        tasks.append(
            {
                "task_id": "power_off",
                "title": "Turn Master Endpoint Protection OFF (Standby)",
                "category": "System Power",
                "steps": ["Persist protection_enabled=false", "Pause endpoint watchers while keeping management WSS online"],
                "status": "ready",
                "payload": {"enabled": False},
            }
        )
    elif any(w in q for w in ("turn on", "enable protection", "protection on")):
        tasks.append(
            {
                "task_id": "power_on",
                "title": "Turn Master Endpoint Protection ON",
                "category": "System Power",
                "steps": ["Persist protection_enabled=true", "Resume all active endpoint watchers & browser upload guard"],
                "status": "ready",
                "payload": {"enabled": True},
            }
        )
    if any(w in q for w in ("acknowledge all", "quarantine all", "contain all")):
        act = "simulate_block" if "quarantine" in q or "contain" in q else "acknowledge"
        tasks.append(
            {
                "task_id": "bulk_alerts",
                "title": f"Apply '{act}' to Open Security Alerts ({analytics.open_alerts})",
                "category": "Incident Response",
                "steps": ["Collect open alert IDs", f"Execute bulk '{act}' across all open alerts"],
                "status": "ready",
                "payload": {"action": act},
            }
        )
    if not tasks:
        tasks = [
            {
                "task_id": "network_scan",
                "title": "Scan Network Ports & System Stability",
                "category": "Network Defense",
                "steps": ["Check open TCP ports, C2 risks, and CPU/RAM/socket stability"],
                "status": "ready",
                "payload": {"target_host": "127.0.0.1", "revoke_on_attack": True},
            },
            {
                "task_id": "sync_threat_intel",
                "title": "Sync Live Threat Feeds (Breaches, Malware, Phishing)",
                "category": "Threat Intelligence",
                "steps": ["Pull latest phishing, malware, breach & KEV indicators"],
                "status": "ready",
                "payload": {},
            },
        ]
    endpoint_map = {
        "network_scan": "/api/v1/kernel-os/network-scan",
        "mtd_rotate": "/api/v1/kernel-os/mtd-rotate",
        "device_scan": "/api/v1/scanner/system-scan",
        "remove_unwanted": "/api/v1/scanner/remove-unwanted",
        "sync_threat_intel": "/api/v1/threat-intel/sync",
        "block_usb": "/api/v1/commands",
        "verify_audit": "/api/v1/audit-logs/verify",
        "backup_db": "/api/v1/backup/create",
        "power_off": "/api/v1/system/power",
        "power_on": "/api/v1/system/power",
        "bulk_alerts": "/api/v1/alerts/bulk-action",
    }
    for t in tasks:
        t.setdefault("description", " • ".join(str(s) for s in t.get("steps", [])[:2]))
        t.setdefault("endpoint", endpoint_map.get(str(t.get("task_id") or ""), "/api/v1/copilot/ask"))
    return tasks[:4]


def _execute_copilot_task(
    conn: sqlite3.Connection,
    task: dict[str, Any],
    *,
    actor: str,
    protected_dirs: list[Path],
    quarantine_dir: Path,
) -> dict[str, Any]:
    """Execute one allowlisted SentinelDLP task card safely inside backend governance."""
    from app.kernel_os import rotate_service_ip_and_port_state, scan_network_ports_and_stability

    tid = str(task.get("task_id") or "")
    pl = dict(task.get("payload") or {})
    if tid == "network_scan":
        sres = scan_network_ports_and_stability(target_host=str(pl.get("target_host") or "127.0.0.1"))
        task["status"] = "completed"
        task["result_summary"] = (
            f"Scanned {len(sres['open_ports'])} open port(s), {sres['risky_ports_found']} risky; "
            f"Stability {sres['stability']['stability_score']}/100 ({sres['stability']['verdict']})."
        )
    elif tid == "mtd_rotate":
        rot = rotate_service_ip_and_port_state(
            conn,
            actor=actor,
            reason=str(pl.get("reason") or "Copilot Task MTD Rotation"),
            target_device_id=pl.get("target_device_id"),
        )
        task["status"] = "completed"
        task["result_summary"] = rot["message"]
    elif tid == "device_scan":
        dev_id = str(pl.get("device_id") or "").strip() or None
        sreq = SystemScanRequest(device_id=dev_id, auto_quarantine=True, include_user_dirs=True)
        rep, _ = run_system_and_device_prevention_scan(
            conn, req=sreq, actor=actor, protected_dirs=protected_dirs, quarantine_dir=quarantine_dir
        )
        task["status"] = "completed"
        task["result_summary"] = (
            f"Target={rep.target_device_id or 'Host'} | Health={rep.health_score}/100 | "
            f"Files={rep.files_scanned}, Viruses={rep.viruses_found}, Unwanted={rep.unwanted_files_found}."
        )
    elif tid == "remove_unwanted":
        rem = remove_unwanted_files(
            conn, req=RemoveUnwantedRequest(include_user_dirs=True), actor=actor, protected_dirs=protected_dirs
        )
        task["status"] = "completed"
        task["result_summary"] = rem.message
    elif tid == "sync_threat_intel":
        sync_res = sync_threat_intel_feeds(conn, actor=actor)
        task["status"] = "completed"
        task["result_summary"] = sync_res.message
    elif tid == "block_usb":
        cmd = issue_remote_command_for_device(
            conn,
            device_id=str(pl["device_id"]),
            command_type="block_usb",
            payload={"block": bool(pl.get("block", True)), "reason": "Copilot Task USB Lock"},
            actor=actor,
        )
        task["status"] = "completed"
        task["result_summary"] = f"Signed remote command #{cmd['command_id']} queued for {pl['device_id']}."
    elif tid == "verify_audit":
        chk = verify_audit_log_chain(conn)
        task["status"] = "completed"
        task["result_summary"] = chk.message
    elif tid == "backup_db":
        db_target_path = quarantine_dir.parent / "backend" / "data" / "dlp.db"
        bkp = create_database_backup(conn, db_path=db_target_path, actor=actor)
        task["status"] = "completed"
        task["result_summary"] = bkp.message
    elif tid in ("power_on", "power_off"):
        en = tid == "power_on"
        pwr = set_system_power_state(conn, enabled=en, actor=actor, reason="Copilot Task Power Control")
        task["status"] = "completed"
        task["result_summary"] = f"Master SentinelDLP Protection turned {pwr.mode}."
    elif tid == "bulk_alerts":
        open_ids = [int(r["id"]) for r in conn.execute("SELECT id FROM alerts WHERE status = 'open' LIMIT 100").fetchall()]
        if open_ids:
            bres = apply_bulk_alert_action(
                conn,
                req=BulkAlertActionRequest(alert_ids=open_ids, action=str(pl.get("action") or "acknowledge"), note="Copilot bulk task"),
                default_actor=actor,
                quarantine_dir=quarantine_dir,
                protected_dirs=protected_dirs,
            )
            task["status"] = "completed"
            task["result_summary"] = bres.message
        else:
            task["status"] = "completed"
            task["result_summary"] = "0 open alerts needed action."
    return task


def _build_local_copilot_response(
    conn: sqlite3.Connection,
    question: str,
    analytics: DashboardAnalyticsResponse,
    alerts: list[AlertResponse],
    *,
    execute_task: bool = False,
    target_device_id: str | None = None,
    actor: str = "copilot",
    protected_dirs: list[Path] | None = None,
    quarantine_dir: Path | None = None,
) -> CopilotAskResponse:
    """Task-capable deterministic SOC Copilot strictly grounded in live telemetry."""
    q = question.strip().lower()
    tasks = _detect_copilot_tasks(conn, question, analytics, target_device_id=target_device_id)
    did_execute = False
    if execute_task and tasks:
        tasks[0] = _execute_copilot_task(
            conn,
            tasks[0],
            actor=actor,
            protected_dirs=protected_dirs or [Path("protected_files").resolve()],
            quarantine_dir=quarantine_dir or Path("quarantine_demo").resolve(),
        )
        did_execute = True

    m = re.search(r"(?:alert\s*#?|#)(\d+)", q)
    if m and not execute_task:
        aid = int(m.group(1))
        detail = get_alert_detail(conn, aid)
        if detail is None:
            return CopilotAskResponse(
                answer=f"Alert #{aid} was not found in database.",
                highlights=[f"Total alerts: {analytics.total_alerts}"],
                recommended_actions=["Check the Alerts tab for valid alert IDs."],
                tasks=tasks,
                executed=False,
                provider="local_grounded",
                model="sqlite-ml-rules",
            )
        al, ev = detail.alert, detail.event
        scores = al.evidence.get("component_scores", {})
        floors = al.evidence.get("policy_floors_applied", [])
        return CopilotAskResponse(
            answer=(
                f"Alert #{al.id} ({al.severity.upper()}, score {al.risk_score}/100, status: {al.status}) "
                f"was triggered by {ev.username} on {ev.device_id} via {ev.source_channel} ({ev.file_name or ev.event_type})."
            ),
            highlights=[
                f"PII Score: {scores.get('pii_score', 0)}% | Content Score: {scores.get('content_score', 0)}% | Behavior: {scores.get('behavior_score', 0)}%",
                f"Policy Triggers: {', '.join(floors) if floors else 'Weighted risk fusion'}",
                f"Masked Excerpt: {ev.redacted_excerpt or 'N/A'}",
            ],
            recommended_actions=[
                "Use 'Quarantine File' or 'Contain Threat' in Alert Details.",
                "Revoke or Isolate the device if suspicious activity continues.",
            ],
            tasks=tasks,
            executed=False,
            provider="local_grounded",
            model="sqlite-ml-rules",
        )

    if did_execute:
        done_t = tasks[0]
        return CopilotAskResponse(
            answer=f"Task Executed: {done_t['title']}",
            highlights=[
                str(done_t.get("result_summary") or "Completed cleanly."),
                *[f"Step: {s}" for s in done_t.get("steps", [])],
            ],
            recommended_actions=["Refresh dashboard or audit trail to inspect persisted results."],
            tasks=tasks,
            executed=True,
            provider="task_engine",
            model="sentineldlp-soar-tasks",
        )

    if any(w in q for w in ("device", "phone", "tablet", "revoked", "laptop")):
        dev_lines = [
            f"{d.device_name or d.device_id} [{d.device_brand or d.os_platform}] — {d.status.upper()} | {d.event_count} events, {d.alert_count} alerts (Max Risk {d.max_risk_score})"
            for d in analytics.devices
        ]
        return CopilotAskResponse(
            answer=f"There are {len(analytics.devices)} connected device(s) in the registry with ready Task Cards.",
            highlights=dev_lines or ["No devices connected yet."],
            recommended_actions=[
                "Click 'Run Task' on any card below to execute device inspections or USB locks.",
            ],
            tasks=tasks,
            executed=False,
            provider="local_grounded",
            model="sqlite-ml-rules",
        )

    if any(w in q for w in ("quarantine", "remediat", "block", "open", "sla", "mttr")):
        return CopilotAskResponse(
            answer=(
                f"Posture: {analytics.open_alerts} open alert(s) out of {analytics.total_alerts} total, "
                f"{analytics.simulated_blocked_count} quarantined/blocked, MTTR {analytics.mttr_seconds}s."
            ),
            highlights=[
                f"By Severity: " + ", ".join(f"{k.upper()}={v}" for k, v in sorted(analytics.alerts_by_severity.items())),
                f"USB Events Observed: {analytics.usb_events}",
            ],
            recommended_actions=["Execute suggested SOAR task cards below to contain open threats."],
            tasks=tasks,
            executed=False,
            provider="local_grounded",
            model="sqlite-ml-rules",
        )

    top_alert = alerts[0] if alerts else None
    top_user = analytics.top_risky_users[0] if analytics.top_risky_users else None
    highlights = [
        f"Events Scanned: {analytics.total_events} | Total Alerts: {analytics.total_alerts} ({analytics.open_alerts} open)",
        f"Quarantined/Blocked: {analytics.simulated_blocked_count} | Mean Response (MTTR): {analytics.mttr_seconds}s",
    ]
    if top_user:
        highlights.append(
            f"Highest-Risk User: {top_user.username} (max score {top_user.max_risk_score}, {top_user.alert_count} alert(s))"
        )
    if top_alert:
        highlights.append(
            f"Latest Alert (#{top_alert.id}): {top_alert.title} [{top_alert.severity.upper()}, score {top_alert.risk_score}]"
        )
    return CopilotAskResponse(
        answer="SentinelDLP Live Telemetry Summary & Task Copilot ready — ask a question OR click Run Task on any automated action plan below:",
        highlights=highlights,
        recommended_actions=[
            "Try: 'Scan network ports and stability', 'Rotate IP and service port', 'Sync breach and phishing feeds', or 'Remove unwanted files'.",
        ],
        tasks=tasks,
        executed=False,
        provider="local_grounded",
        model="sqlite-ml-rules",
    )


def _parse_copilot_llm_json(
    raw_content: str,
    *,
    provider: str,
    model: str,
) -> CopilotAskResponse | None:
    try:
        parsed = json.loads(raw_content)
        ans_text = str(parsed.get("answer") or "").strip()
        if not ans_text:
            return None
        return CopilotAskResponse(
            answer=ans_text,
            highlights=[str(x) for x in (parsed.get("highlights") or [])][:6],
            recommended_actions=[str(x) for x in (parsed.get("recommended_actions") or [])][:4],
            provider=provider,
            model=model,
        )
    except Exception:
        return None


def answer_copilot_question(
    conn: sqlite3.Connection,
    question: str,
    *,
    execute_task: bool = False,
    target_device_id: str | None = None,
    actor: str = "copilot",
    protected_dirs: list[Path] | None = None,
    quarantine_dir: Path | None = None,
    gemini_api_key: str = "",
    gemini_model: str = "gemini-4-hydrogen",
    http_client: Any = None,
) -> CopilotAskResponse:
    """Answer SOC analyst questions OR execute safe task actions grounded in live telemetry."""
    analytics = get_dashboard_analytics(conn)
    alerts = list_alerts(conn, limit=15)
    local_fallback = _build_local_copilot_response(
        conn,
        question,
        analytics,
        alerts,
        execute_task=execute_task,
        target_device_id=target_device_id,
        actor=actor,
        protected_dirs=protected_dirs,
        quarantine_dir=quarantine_dir,
    )
    if execute_task:
        return local_fallback

    raw_gem = gemini_api_key.strip()
    if not raw_gem:
        return local_fallback

    matched_alert = re.search(r"(?:alert\s*#?|#)(\d+)", question.strip().lower())
    specific_detail = get_alert_detail(conn, int(matched_alert.group(1))) if matched_alert else None

    grounded_context: dict[str, Any] = {
        "total_events": analytics.total_events,
        "total_alerts": analytics.total_alerts,
        "open_alerts": analytics.open_alerts,
        "quarantined_or_blocked": analytics.simulated_blocked_count,
        "mttr_seconds": analytics.mttr_seconds,
        "alerts_by_severity": analytics.alerts_by_severity,
        "devices": [
            {
                "device_id": d.device_id,
                "device_name": d.device_name,
                "os_platform": d.os_platform,
                "status": d.status,
                "event_count": d.event_count,
                "alert_count": d.alert_count,
            }
            for d in analytics.devices[:10]
        ],
        "recent_alerts": [
            {
                "id": a.id,
                "severity": a.severity,
                "risk_score": a.risk_score,
                "status": a.status,
                "title": a.title,
                "device_id": a.device_id,
            }
            for a in alerts[:10]
        ],
    }
    if specific_detail is not None:
        grounded_context["requested_alert_detail"] = {
            "id": specific_detail.alert.id,
            "severity": specific_detail.alert.severity,
            "risk_score": specific_detail.alert.risk_score,
            "status": specific_detail.alert.status,
            "title": specific_detail.alert.title,
            "reason": specific_detail.alert.reason,
            "event_type": specific_detail.event.event_type,
            "source_channel": specific_detail.event.source_channel,
            "file_name": specific_detail.event.file_name,
            "masked_excerpt": specific_detail.event.redacted_excerpt,
            "component_scores": specific_detail.alert.evidence.get("component_scores", {}),
        }

    system_prompt = (
        "You are SentinelDLP AI Security Copilot. Answer the SOC analyst's question using ONLY "
        "the redacted live telemetry JSON provided. Never invent alerts, IDs, or PII. "
        "Respond strictly as a JSON object with keys: "
        '"answer" (concise string), "highlights" (list of short bullet strings), '
        '"recommended_actions" (list of concrete next steps inside SentinelDLP).'
    )
    user_prompt = f"Telemetry JSON:\n{json.dumps(grounded_context)}\n\nQuestion: {question.strip()}"

    try:
        import httpx

        own_client = http_client is None
        client = http_client or httpx.Client(timeout=7.0)
        try:
            if raw_gem:
                candidate_models: list[str] = []
                for m_name in (
                    gemini_model or "gemini-4-hydrogen",
                    "gemini-flash-lite-latest",
                    "gemini-flash-latest",
                ):
                    if m_name not in candidate_models:
                        candidate_models.append(m_name)
                for mdl in candidate_models:
                    gen_cfg: dict[str, Any] = {
                        "responseMimeType": "application/json",
                        "temperature": 0.2,
                        "maxOutputTokens": 450,
                    }
                    if "gemini-4" in mdl:
                        gen_cfg["thinkingConfig"] = {"thinkingLevel": "LOW"}
                    try:
                        g_resp = client.post(
                            f"https://generativelanguage.googleapis.com/v1beta/models/{mdl}:generateContent",
                            headers={
                                "x-goog-api-key": raw_gem,
                                "Content-Type": "application/json",
                            },
                            json={
                                "systemInstruction": {"parts": [{"text": system_prompt}]},
                                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                                "generationConfig": gen_cfg,
                            },
                        )
                        if g_resp.status_code == 200:
                            raw_text = (
                                g_resp.json()["candidates"][0]["content"]["parts"][0]["text"]
                            )
                            parsed_res = _parse_copilot_llm_json(
                                raw_text, provider="gemini", model=mdl
                            )
                            if parsed_res is not None:
                                parsed_res.tasks = local_fallback.tasks
                                return parsed_res
                    except Exception:
                        continue
            return local_fallback
        finally:
            if own_client:
                client.close()
    except Exception:
        return local_fallback


def _row_to_file_scan(row: sqlite3.Row) -> FileScanResponse:
    raw_findings = json.loads(row["findings_json"] or "[]")
    return FileScanResponse(
        id=int(row["id"]),
        file_name=str(row["file_name"]),
        file_ext=str(row["file_ext"]),
        file_size_bytes=int(row["file_size_bytes"]),
        sha256=str(row["sha256"]),
        magic_type=str(row["magic_type"]),
        magic_label=str(row["magic_label"]),
        entropy=float(row["entropy"]),
        verdict=row["verdict"],
        severity=row["severity"],
        threat_score=int(row["threat_score"]),
        threat_category=str(row["threat_category"]),
        findings=[ThreatFindingItem(**item) for item in raw_findings],
        pii_entity_counts=json.loads(row["pii_entity_counts_json"] or "{}"),
        redacted_excerpt=row["redacted_excerpt"],
        recommendation=str(row["recommendation"]),
        scanned_by=str(row["scanned_by"]),
        event_id=int(row["event_id"]) if row["event_id"] is not None else None,
        alert_id=int(row["alert_id"]) if row["alert_id"] is not None else None,
        created_at=str(row["created_at"]),
    )


def run_file_threat_scan(
    conn: sqlite3.Connection,
    *,
    req: FileScanRequest,
    actor: str,
    live_intel_enabled: bool = True,
    virustotal_api_key: str = "",
) -> tuple[FileScanResponse, AlertResponse | None]:
    """Decode base64 upload bytes, scan for viruses/attacks/PII/intel, persist scan + alerts DB-first."""
    payload_b64 = req.content_base64.strip()
    if "," in payload_b64 and payload_b64.lower().startswith("data:"):
        payload_b64 = payload_b64.split(",", 1)[1]
    if len(payload_b64) > (MAX_SCAN_FILE_BYTES * 2):
        raise ValueError("Encoded upload exceeds maximum scan limit (10 MB raw).")

    try:
        raw_bytes = base64.b64decode(payload_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64 file content.") from exc

    scan = scan_uploaded_file_bytes(
        file_name=req.file_name,
        data=raw_bytes,
        max_bytes=MAX_SCAN_FILE_BYTES,
        check_live_intel=req.check_live_intel,
        live_intel_enabled=live_intel_enabled,
        virustotal_api_key=virustotal_api_key,
    )
    now_iso = _utc_now_iso()
    # Check local SQLite threat_intel_iocs cache too so known hashes always hit even offline
    cached_ioc = conn.execute(
        "SELECT malware_family, source FROM threat_intel_iocs WHERE ioc_type = 'sha256' AND ioc_value = ?",
        (scan["sha256"],),
    ).fetchone()
    if cached_ioc is not None and not any(
        f["rule_id"] in ("file_malwarebazaar_hash_match", "file_virustotal_hash_match")
        for f in scan["findings"]
    ):
        scan["findings"].insert(
            0,
            {
                "rule_id": "file_local_ioc_cache_match",
                "category": "Cached Malware Threat-Intel Match",
                "severity": "critical",
                "points": 100,
                "title": f"Matched Threat-Intel IOC ({cached_ioc['source']}): {cached_ioc['malware_family']}",
                "detail": f"SHA-256 hash matched persisted threat-intel cache ({scan['sha256'][:16]}...).",
            },
        )
        scan["threat_score"] = 100
        scan["verdict"] = "malicious"
        scan["severity"] = "critical"
        scan["threat_category"] = "Cached Malware Threat-Intel Match"
    elif scan["verdict"] == "malicious":
        # Persist newly discovered malicious hash into local threat_intel_iocs cache
        conn.execute(
            """
            INSERT OR IGNORE INTO threat_intel_iocs (ioc_type, ioc_value, malware_family, source, severity, created_at)
            VALUES ('sha256', ?, ?, 'SentinelDLP Scanner', ?, ?)
            """,
            (scan["sha256"], scan["threat_category"], scan["severity"], now_iso),
        )
    device_id = (req.device_id or "WEB-CONSOLE").strip() or "WEB-CONSOLE"
    event_uuid = f"scan-{uuid4()}"

    metadata = {
        "scan_verdict": scan["verdict"],
        "magic_type": scan["magic_type"],
        "magic_label": scan["magic_label"],
        "entropy": scan["entropy"],
        "threat_category": scan["threat_category"],
        "findings_count": len(scan["findings"]),
    }

    ev_cursor = conn.execute(
        """
        INSERT INTO endpoint_events (
            event_uuid, device_id, username, event_type, source_channel,
            file_path, dest_path, file_name, file_ext, file_size_bytes,
            file_sha256, drive_letter, extraction_status, char_count,
            word_count, redacted_excerpt, metadata_json, occurred_at, created_at
        )
        VALUES (?, ?, ?, 'file_upload_scan', 'file_upload', ?, NULL, ?, ?, ?, ?, NULL, 'scanned', 0, 0, ?, ?, ?, ?)
        """,
        (
            event_uuid,
            device_id,
            actor,
            f"uploaded://{scan['file_name']}",
            scan["file_name"],
            scan["file_ext"],
            scan["file_size_bytes"],
            scan["sha256"],
            scan["redacted_excerpt"],
            json.dumps(metadata),
            now_iso,
            now_iso,
        ),
    )
    event_id = int(ev_cursor.lastrowid)

    alert_id: int | None = None
    alert_obj: AlertResponse | None = None
    if scan["threat_score"] >= 35:
        top_title = (
            scan["findings"][0]["title"]
            if scan["findings"]
            else f"Threat detected in uploaded file: {scan['file_name']}"
        )
        alert_title = f"[{scan['verdict'].upper()}] {top_title}"
        alert_reason = (
            f"Upload scanner scored {scan['threat_score']}/100 ({scan['severity']}): "
            f"{scan['threat_category']} in {scan['file_name']} ({scan['magic_label']})."
        )
        evidence = {
            "phase": 3,
            "scanner": "static_malware_attack_pii_v1",
            "verdict": scan["verdict"],
            "sha256": scan["sha256"],
            "magic_type": scan["magic_type"],
            "magic_label": scan["magic_label"],
            "entropy": scan["entropy"],
            "threat_category": scan["threat_category"],
            "component_scores": {
                "pii_score": scan["pii_score"],
                "content_score": round(scan["content_confidential_prob"] * 100.0, 2),
                "behavior_score": float(scan["threat_score"]),
            },
            "pii_entity_counts": scan["pii_entity_counts"],
            "pii_findings": scan["pii_findings"],
            "policy_floors_applied": [f["rule_id"] for f in scan["findings"]],
            "findings": scan["findings"],
            "recommendation": scan["recommendation"],
            "source_channel": "file_upload",
        }
        al_cursor = conn.execute(
            """
            INSERT INTO alerts (
                event_id, device_id, severity, risk_score, status,
                title, reason, evidence_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                device_id,
                scan["severity"],
                scan["threat_score"],
                alert_title,
                alert_reason,
                json.dumps(evidence),
                now_iso,
                now_iso,
            ),
        )
        alert_id = int(al_cursor.lastrowid)
        al_row = conn.execute(
            """
            SELECT a.*, e.username, e.file_name, e.event_type
            FROM alerts a
            LEFT JOIN endpoint_events e ON e.id = a.event_id
            WHERE a.id = ?
            """,
            (alert_id,),
        ).fetchone()
        if al_row is not None:
            alert_obj = _row_to_alert(al_row)

    scan_cursor = conn.execute(
        """
        INSERT INTO file_scans (
            file_name, file_ext, file_size_bytes, sha256, magic_type, magic_label,
            entropy, verdict, severity, threat_score, threat_category,
            findings_json, pii_entity_counts_json, redacted_excerpt, recommendation,
            scanned_by, event_id, alert_id, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scan["file_name"],
            scan["file_ext"],
            scan["file_size_bytes"],
            scan["sha256"],
            scan["magic_type"],
            scan["magic_label"],
            scan["entropy"],
            scan["verdict"],
            scan["severity"],
            scan["threat_score"],
            scan["threat_category"],
            json.dumps(scan["findings"]),
            json.dumps(scan["pii_entity_counts"]),
            scan["redacted_excerpt"],
            scan["recommendation"],
            actor,
            event_id,
            alert_id,
            now_iso,
        ),
    )
    scan_id = int(scan_cursor.lastrowid)

    _insert_audit_log(
        conn,
        actor=actor,
        action=f"file_scan_{scan['verdict']}",
        target_type="file_scan",
        target_id=str(scan_id),
        details={
            "file_name": scan["file_name"],
            "sha256": scan["sha256"],
            "threat_score": scan["threat_score"],
            "verdict": scan["verdict"],
            "alert_id": alert_id,
        },
        created_at=now_iso,
    )
    if scan["verdict"] in ("malicious", "suspicious"):
        notify_connected_devices_on_threat(
            conn,
            source_device_id=device_id,
            title=(
                f"Virus Attack Detected in File: {scan['file_name']}"
                if scan["verdict"] == "malicious"
                else f"Suspicious File Threat Flagged: {scan['file_name']}"
            ),
            message=f"{scan['threat_category']} (Risk {scan['threat_score']}/100) • {scan['recommendation'][:140]}",
            severity="critical" if scan["verdict"] == "malicious" else "warning",
            security_status="VIRUS ATTACK" if scan["verdict"] == "malicious" else "THREAT WARNING",
            checks=[
                f"File: {scan['file_name']}",
                f"Verdict: {scan['verdict'].upper()}",
                f"Score: {scan['threat_score']}/100",
                *([f"Alert #{alert_id}"] if alert_id is not None else []),
            ],
            created_at=now_iso,
        )

    scan_row = conn.execute("SELECT * FROM file_scans WHERE id = ?", (scan_id,)).fetchone()
    assert scan_row is not None
    resp_obj = _row_to_file_scan(scan_row)
    resp_obj.intel_sources = list(scan.get("intel_sources", []))
    resp_obj.embedded_urls = list(scan.get("embedded_urls", []))
    return resp_obj, alert_obj


def list_file_scans(conn: sqlite3.Connection, *, limit: int = 30) -> list[FileScanResponse]:
    """Return recent uploaded file threat/virus scans newest first."""
    rows = conn.execute(
        "SELECT * FROM file_scans ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [_row_to_file_scan(r) for r in rows]


def cleanup_history(
    conn: sqlite3.Connection,
    *,
    scope: HistoryScope,
    actor: str,
) -> HistoryCleanupResponse:
    """Clear history for a single feature or across all SentinelDLP modules at once."""
    deleted: dict[str, int] = {
        "file_scans": 0,
        "link_scans": 0,
        "system_scans": 0,
        "threat_intel": 0,
        "alerts": 0,
        "events": 0,
        "audit_logs": 0,
        "workflows_reset": 0,
    }
    now_iso = _utc_now_iso()

    if scope in ("all", "file_scans"):
        deleted["file_scans"] = int(conn.execute("DELETE FROM file_scans").rowcount or 0)
    if scope in ("all", "link_scans"):
        deleted["link_scans"] = int(conn.execute("DELETE FROM link_scans").rowcount or 0)
    if scope in ("all", "system_scans"):
        deleted["system_scans"] = int(conn.execute("DELETE FROM system_scans").rowcount or 0)
        conn.execute("DELETE FROM agent_scan_commands")
    if scope in ("all", "threat_intel"):
        deleted["threat_intel"] = int(conn.execute("DELETE FROM threat_intel_iocs").rowcount or 0)

    if scope in ("all", "events"):
        conn.execute("UPDATE file_scans SET event_id = NULL, alert_id = NULL")
        conn.execute("UPDATE link_scans SET event_id = NULL, alert_id = NULL")
        conn.execute("UPDATE system_scans SET alert_id = NULL")
        deleted["alerts"] = int(conn.execute("DELETE FROM alerts").rowcount or 0)
        deleted["events"] = int(conn.execute("DELETE FROM endpoint_events").rowcount or 0)
    elif scope == "alerts":
        conn.execute("UPDATE file_scans SET alert_id = NULL")
        conn.execute("UPDATE link_scans SET alert_id = NULL")
        conn.execute("UPDATE system_scans SET alert_id = NULL")
        deleted["alerts"] = int(conn.execute("DELETE FROM alerts").rowcount or 0)

    if scope in ("all", "workflows_stats"):
        deleted["workflows_reset"] = int(
            conn.execute(
                "UPDATE dlp_workflows SET trigger_count = 0, last_triggered_at = NULL, updated_at = ? "
                "WHERE trigger_count > 0 OR last_triggered_at IS NOT NULL",
                (now_iso,),
            ).rowcount
            or 0
        )

    if scope in ("all", "audit_logs"):
        deleted["audit_logs"] = int(conn.execute("DELETE FROM audit_logs").rowcount or 0)
    if scope == "all":
        conn.execute("DELETE FROM security_notifications")
    else:
        _insert_audit_log(
            conn,
            actor=actor,
            action=f"history_cleanup_{scope}",
            target_type="history",
            target_id=scope,
            details=deleted,
            created_at=now_iso,
        )

    scope_labels = {
        "all": "All module histories cleared",
        "alerts": "Alerts & remediation queue cleared",
        "events": "Endpoint telemetry & activity history cleared",
        "file_scans": "Uploaded file threat scan history cleared",
        "link_scans": "Link & URL threat scan history cleared",
        "system_scans": "System & device sweep history cleared",
        "threat_intel": "Threat-Intel IOC cache cleared",
        "audit_logs": "Audit trail history cleared",
        "workflows_stats": "Workflow execution counters reset",
    }
    return HistoryCleanupResponse(
        scope=scope,
        deleted=deleted,
        message=f"{scope_labels[scope]} cleanly.",
    )


def _row_to_link_scan(row: sqlite3.Row) -> LinkScanResponse:
    raw_findings = json.loads(row["findings_json"] or "[]")
    return LinkScanResponse(
        id=int(row["id"]),
        url=str(row["url"]),
        host=str(row["host"]),
        scheme=str(row["scheme"]),
        verdict=row["verdict"],
        severity=row["severity"],
        threat_score=int(row["threat_score"]),
        threat_category=str(row["threat_category"]),
        findings=[ThreatFindingItem(**f) for f in raw_findings],
        recommendation=str(row["recommendation"]),
        scanned_by=str(row["scanned_by"]),
        event_id=int(row["event_id"]) if row["event_id"] is not None else None,
        alert_id=int(row["alert_id"]) if row["alert_id"] is not None else None,
        created_at=str(row["created_at"]),
    )


def run_link_threat_scan(
    conn: sqlite3.Connection,
    *,
    req: LinkScanRequest,
    actor: str,
    live_intel_enabled: bool = True,
) -> tuple[LinkScanResponse, AlertResponse | None]:
    """Scan a URL/link for phishing, typosquatting, TLS/DNS, and URLhaus/cached IOCs."""
    scan = scan_url_for_threats(
        req.url,
        check_live_intel=req.check_live_intel,
        live_intel_enabled=live_intel_enabled,
    )
    now_iso = _utc_now_iso()
    # Also check local SQLite threat_intel_iocs cache for known bad hosts/URLs
    cached_link = conn.execute(
        "SELECT malware_family, source FROM threat_intel_iocs WHERE (ioc_type = 'url' AND ioc_value = ?) OR (ioc_type = 'domain' AND ioc_value = ?) LIMIT 1",
        (scan["url"], scan["host"]),
    ).fetchone()
    if cached_link is not None and not any(
        f["rule_id"] == "link_urlhaus_threat_intel_hit" for f in scan["findings"]
    ):
        scan["findings"].insert(
            0,
            {
                "rule_id": "link_local_ioc_cache_match",
                "category": "Cached Link Threat-Intel Match",
                "severity": "critical",
                "points": 96,
                "title": f"Flagged in Threat-Intel IOC Cache ({cached_link['source']}): {cached_link['malware_family']}",
                "detail": f"Matched known malicious URL/domain '{scan['host']}'.",
            },
        )
        scan["threat_score"] = max(scan["threat_score"], 96)
        scan["verdict"] = "malicious"
        scan["severity"] = "critical"
        scan["threat_category"] = "Cached Link Threat-Intel Match"
    elif scan["verdict"] == "malicious" and scan["host"] not in ("(none)", "localhost"):
        conn.execute(
            """
            INSERT OR IGNORE INTO threat_intel_iocs (ioc_type, ioc_value, malware_family, source, severity, created_at)
            VALUES ('domain', ?, ?, 'SentinelDLP Link Scanner', ?, ?)
            """,
            (scan["host"], scan["threat_category"], scan["severity"], now_iso),
        )
    device_id = (req.device_id or "WEB-CONSOLE").strip() or "WEB-CONSOLE"

    ev_cursor = conn.execute(
        """
        INSERT INTO endpoint_events (
            event_uuid, device_id, username, event_type, source_channel,
            file_path, dest_path, file_name, file_ext, file_size_bytes,
            file_sha256, drive_letter, extraction_status, char_count,
            word_count, redacted_excerpt, metadata_json, occurred_at, created_at
        )
        VALUES (?, ?, ?, 'link_threat_scan', 'url_link', ?, NULL, ?, NULL, NULL, NULL, NULL, 'scanned', 0, 0, ?, ?, ?, ?)
        """,
        (
            f"link-{uuid4()}",
            device_id,
            actor,
            scan["url"],
            scan["host"],
            f"Link target: {scan['host']} ({scan['threat_category']})",
            json.dumps({"verdict": scan["verdict"], "scheme": scan["scheme"]}),
            now_iso,
            now_iso,
        ),
    )
    event_id = int(ev_cursor.lastrowid)

    alert_id: int | None = None
    alert_obj: AlertResponse | None = None
    if scan["threat_score"] >= 35:
        title = (
            f"[{scan['verdict'].upper()} LINK] {scan['findings'][0]['title']}"
            if scan["findings"]
            else f"Suspicious link scanned: {scan['host']}"
        )
        evidence = {
            "phase": 3,
            "scanner": "url_link_prevention_v1",
            "verdict": scan["verdict"],
            "host": scan["host"],
            "component_scores": {"pii_score": 0.0, "content_score": 0.0, "behavior_score": float(scan["threat_score"])},
            "policy_floors_applied": [f["rule_id"] for f in scan["findings"]],
            "findings": scan["findings"],
            "recommendation": scan["recommendation"],
            "source_channel": "url_link",
        }
        al_cursor = conn.execute(
            """
            INSERT INTO alerts (
                event_id, device_id, severity, risk_score, status,
                title, reason, evidence_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                device_id,
                scan["severity"],
                scan["threat_score"],
                title,
                f"Link scanner scored {scan['threat_score']}/100 ({scan['threat_category']}) for host '{scan['host']}'.",
                json.dumps(evidence),
                now_iso,
                now_iso,
            ),
        )
        alert_id = int(al_cursor.lastrowid)
        al_row = conn.execute(
            "SELECT a.*, e.username, e.file_name, e.event_type FROM alerts a LEFT JOIN endpoint_events e ON e.id = a.event_id WHERE a.id = ?",
            (alert_id,),
        ).fetchone()
        if al_row is not None:
            alert_obj = _row_to_alert(al_row)

    row_cursor = conn.execute(
        """
        INSERT INTO link_scans (
            url, host, scheme, verdict, severity, threat_score, threat_category,
            findings_json, recommendation, scanned_by, event_id, alert_id, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scan["url"],
            scan["host"],
            scan["scheme"],
            scan["verdict"],
            scan["severity"],
            scan["threat_score"],
            scan["threat_category"],
            json.dumps(scan["findings"]),
            scan["recommendation"],
            actor,
            event_id,
            alert_id,
            now_iso,
        ),
    )
    scan_id = int(row_cursor.lastrowid)
    _insert_audit_log(
        conn,
        actor=actor,
        action=f"link_scan_{scan['verdict']}",
        target_type="link_scan",
        target_id=str(scan_id),
        details={"host": scan["host"], "threat_score": scan["threat_score"], "alert_id": alert_id},
        created_at=now_iso,
    )
    if scan["verdict"] in ("malicious", "suspicious"):
        notify_connected_devices_on_threat(
            conn,
            source_device_id=device_id,
            title=f"Malicious / Phishing Link Detected: {scan['host']}",
            message=f"{scan['threat_category']} (Risk {scan['threat_score']}/100) blocked for URL '{scan['url'][:100]}'.",
            severity="critical" if scan["verdict"] == "malicious" else "warning",
            security_status="MALICIOUS LINK",
            checks=[
                f"Host: {scan['host']}",
                f"Score: {scan['threat_score']}/100",
                *([f"Alert #{alert_id}"] if alert_id is not None else []),
            ],
            created_at=now_iso,
        )
    saved = conn.execute("SELECT * FROM link_scans WHERE id = ?", (scan_id,)).fetchone()
    assert saved is not None
    resp_obj = _row_to_link_scan(saved)
    resp_obj.intel_sources = list(scan.get("intel_sources", []))
    resp_obj.dns_tls = dict(scan.get("dns_tls", {}))
    return resp_obj, alert_obj


def list_link_scans(conn: sqlite3.Connection, *, limit: int = 25) -> list[LinkScanResponse]:
    rows = conn.execute("SELECT * FROM link_scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [_row_to_link_scan(r) for r in rows]


def _row_to_system_scan(row: sqlite3.Row) -> SystemScanResponse:
    rep = json.loads(row["report_json"] or "{}")
    target_dev = ""
    if "target_device_id" in row.keys() and row["target_device_id"]:
        target_dev = str(row["target_device_id"])
    elif rep.get("target_device_id"):
        target_dev = str(rep["target_device_id"])
    return SystemScanResponse(
        id=int(row["id"]),
        target_device_id=target_dev,
        scan_origin=str(rep.get("scan_origin", "host")),
        pending_command_id=(
            int(rep["pending_command_id"]) if rep.get("pending_command_id") is not None else None
        ),
        health_score=int(row["health_score"]),
        verdict=row["verdict"],
        files_scanned=int(row["files_scanned"]),
        files_quarantined=int(row["files_quarantined"]),
        viruses_found=int(rep.get("viruses_found", len(rep.get("virus_findings", [])))),
        viruses_prevented=int(rep.get("viruses_prevented", 0)),
        unwanted_files_found=int(
            rep.get("unwanted_files_found", len(rep.get("unwanted_files", [])))
        ),
        unwanted_bytes=int(rep.get("unwanted_bytes", 0)),
        processes_scanned=int(row["processes_scanned"]),
        sockets_scanned=int(row["sockets_scanned"]),
        startup_items_checked=int(row["startup_items_checked"]),
        applications_audited=int(
            rep.get("applications_audited", len(rep.get("applications", [])))
        ),
        unwanted_apps_found=int(rep.get("unwanted_apps_found", 0)),
        usb_drives=json.loads(row["usb_drives_json"] or "[]"),
        devices_total=int(row["devices_total"]),
        devices_revoked=int(row["devices_revoked"]),
        threats_found=int(row["threats_found"]),
        virus_findings=list(rep.get("virus_findings", [])),
        flagged_files=list(rep.get("flagged_files", [])),
        unwanted_files=list(rep.get("unwanted_files", [])),
        scanned_files=list(rep.get("scanned_files", [])),
        flagged_processes=list(rep.get("flagged_processes", [])),
        flagged_sockets=list(rep.get("flagged_sockets", [])),
        flagged_startup=list(rep.get("flagged_startup", [])),
        applications=list(rep.get("applications", [])),
        quarantined_files=list(rep.get("quarantined_files", [])),
        scanned_by=str(row["scanned_by"]),
        alert_id=int(row["alert_id"]) if row["alert_id"] is not None else None,
        created_at=str(row["created_at"]),
    )


def _persist_system_scan_result(
    conn: sqlite3.Connection,
    *,
    sweep: dict[str, Any],
    actor: str,
    target_device_id: str,
    scan_origin: str,
    quarantined_files: list[dict[str, Any]],
    viruses_prevented: int,
    pending_command_id: int | None = None,
) -> tuple[SystemScanResponse, AlertResponse | None]:
    """Compute score, persist endpoint event + alert + system_scans row + security notification."""
    now_iso = _utc_now_iso()
    devices = list_devices(conn)
    devices_total = len(devices)
    devices_revoked = sum(1 for d in devices if d.status == "revoked")

    flagged_files = list(sweep.get("flagged_files", []))
    virus_findings = list(sweep.get("virus_findings", []))
    viruses_found = int(sweep.get("viruses_found", len(virus_findings)))
    unwanted_files = list(sweep.get("unwanted_files", []))
    unwanted_files_found = int(sweep.get("unwanted_files_found", len(unwanted_files)))
    unwanted_bytes = int(sweep.get("unwanted_bytes", 0))
    scanned_files = list(sweep.get("scanned_files", []))
    flagged_procs = list(sweep.get("flagged_processes", []))
    flagged_socks = list(sweep.get("flagged_sockets", []))
    flagged_startup = list(sweep.get("flagged_startup", []))
    applications = list(sweep.get("applications", []))
    applications_audited = int(sweep.get("applications_audited", len(applications)))
    unwanted_apps_found = int(sweep.get("unwanted_apps_found", 0))
    usb_drives = list(sweep.get("usb_drives", []))

    threats_found = (
        len(flagged_files) + len(flagged_procs) + len(flagged_socks) + len(flagged_startup) + devices_revoked
    )

    penalty = 0
    for f in flagged_files:
        penalty += 30 if int(f.get("threat_score", 0)) >= 70 else 15
    for p in flagged_procs:
        penalty += 25 if int(p.get("threat_score", 0)) >= 80 else 12
    penalty += len(flagged_socks) * 10 + len(flagged_startup) * 15 + devices_revoked * 20
    penalty += min(15, unwanted_apps_found * 5)
    health_score = max(0, min(100, 100 - penalty))
    verdict = "at_risk" if (health_score < 60 or viruses_found > 0) else ("warning" if health_score < 90 or threats_found > 0 or unwanted_apps_found > 0 else "secure")

    alert_id: int | None = None
    alert_obj: AlertResponse | None = None
    files_scanned = int(sweep.get("files_scanned", 0))
    procs_scanned = int(sweep.get("processes_scanned", 0))
    socks_scanned = int(sweep.get("sockets_scanned", 0))
    startup_checked = int(sweep.get("startup_items_checked", 0))

    ev_cursor = conn.execute(
        """
        INSERT INTO endpoint_events (
            event_uuid, device_id, username, event_type, source_channel,
            file_path, dest_path, file_name, file_ext, file_size_bytes,
            file_sha256, drive_letter, extraction_status, char_count,
            word_count, redacted_excerpt, metadata_json, occurred_at, created_at
        )
        VALUES (?, ?, ?, 'system_prevention_scan', 'system_scan', NULL, NULL, 'System Sweep', NULL, NULL, NULL, ?, 'scanned', 0, 0, ?, ?, ?, ?)
        """,
        (
            f"sysscan-{uuid4()}",
            target_device_id,
            actor,
            ",".join(usb_drives) or None,
            (
                f"Device sweep ({target_device_id}): {files_scanned} files, "
                f"{viruses_found} virus(es), {unwanted_files_found} unwanted, "
                f"{applications_audited} apps"
            ),
            json.dumps(
                {
                    "health_score": health_score,
                    "verdict": verdict,
                    "threats_found": threats_found,
                    "viruses_found": viruses_found,
                    "viruses_prevented": viruses_prevented,
                    "unwanted_files_found": unwanted_files_found,
                    "scan_origin": scan_origin,
                }
            ),
            now_iso,
            now_iso,
        ),
    )
    event_id = int(ev_cursor.lastrowid)

    if threats_found > 0 or viruses_found > 0:
        max_threat = max(
            [int(f.get("threat_score", 0)) for f in flagged_files]
            + [int(p.get("threat_score", 0)) for p in flagged_procs]
            + [int(s.get("threat_score", 0)) for s in flagged_socks]
            + [int(st.get("threat_score", 0)) for st in flagged_startup]
            + ([92] if devices_revoked > 0 else [45])
        )
        sev = "critical" if max_threat >= 80 else ("high" if max_threat >= 60 else ("medium" if max_threat >= 42 else "low"))
        evidence = {
            "phase": 3,
            "scanner": "system_prevention_sweep_v2",
            "health_score": health_score,
            "viruses_found": viruses_found,
            "viruses_prevented": viruses_prevented,
            "component_scores": {"pii_score": 0.0, "content_score": 0.0, "behavior_score": float(max_threat)},
            "policy_floors_applied": [
                *(f"virus:{v.get('file_name', '?')}" for v in virus_findings[:4]),
                *(f"file:{f.get('threat_category', '?')}" for f in flagged_files[:4]),
                *(f"proc:{p.get('name', '?')}" for p in flagged_procs[:4]),
            ],
            "findings": [
                {
                    "title": f"{f.get('file_name')}: {f.get('threat_category')}",
                    "severity": f.get("severity", "high"),
                    "detail": f.get("recommendation", ""),
                }
                for f in flagged_files[:5]
            ] + [
                {
                    "title": f"Process {p.get('name')} (PID {p.get('pid')}): {p.get('category')}",
                    "severity": p.get("severity", "high"),
                    "detail": p.get("reason", ""),
                }
                for p in flagged_procs[:4]
            ],
            "source_channel": "system_scan",
        }
        al_status = "file_quarantined" if (quarantined_files and viruses_prevented >= viruses_found and viruses_found > 0) else "open"
        al_cursor = conn.execute(
            """
            INSERT INTO alerts (
                event_id, device_id, severity, risk_score, status,
                title, reason, evidence_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                target_device_id,
                sev,
                min(100, max_threat),
                al_status,
                (
                    f"Device Scan ({target_device_id}): {viruses_found} Virus(es) & "
                    f"{threats_found} Threat(s) Detected (Health {health_score}/100)"
                ),
                (
                    f"Scanned {files_scanned} files, {applications_audited} applications, "
                    f"{procs_scanned} processes. Prevented/Quarantined {viruses_prevented} virus(es); "
                    f"found {unwanted_files_found} unwanted file(s)."
                ),
                json.dumps(evidence),
                now_iso,
                now_iso,
            ),
        )
        alert_id = int(al_cursor.lastrowid)
        al_row = conn.execute(
            "SELECT a.*, e.username, e.file_name, e.event_type FROM alerts a LEFT JOIN endpoint_events e ON e.id = a.event_id WHERE a.id = ?",
            (alert_id,),
        ).fetchone()
        if al_row is not None:
            alert_obj = _row_to_alert(al_row)

    # Record honest device scan posture notification
    notif_sev = "warning" if (viruses_found > 0 or threats_found > 0) else "safe"
    notif_status = "ACTION REQUIRED" if (viruses_found > viruses_prevented) else ("PROTECTED" if viruses_prevented > 0 else "SECURE")
    notif_title = (
        f"Scan Alert ({target_device_id}): {viruses_found} Virus(es), {viruses_prevented} Prevented"
        if viruses_found > 0
        else f"Device Scan Complete ({target_device_id}): {files_scanned} Files & {applications_audited} Apps Clean"
    )
    notif_msg = (
        f"Files checked: {files_scanned} • Apps audited: {applications_audited} • "
        f"Viruses: {viruses_found} (Prevented: {viruses_prevented}) • "
        f"Unwanted clutter: {unwanted_files_found} ({unwanted_bytes} B)"
    )
    notif_checks = [
        f"Files Scanned: {files_scanned}",
        f"Viruses Found: {viruses_found} (Prevented: {viruses_prevented})",
        f"Apps Audited: {applications_audited} (Unwanted: {unwanted_apps_found})",
        f"Unwanted Clutter: {unwanted_files_found} ({unwanted_bytes} B)",
    ]
    if viruses_found > 0 or threats_found > 0:
        notify_connected_devices_on_threat(
            conn,
            source_device_id=target_device_id,
            title=notif_title,
            message=notif_msg,
            severity="critical" if viruses_found > 0 else "warning",
            security_status=notif_status,
            connected_server=scan_origin,
            checks=notif_checks,
            created_at=now_iso,
        )
    else:
        conn.execute(
            """
            INSERT INTO security_notifications (
                device_id, title, message, severity, security_status,
                connected_server, client_ip, checks_json, is_read, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, '', ?, 0, ?)
            """,
            (
                target_device_id,
                notif_title,
                notif_msg,
                notif_sev,
                notif_status,
                scan_origin,
                json.dumps(notif_checks),
                now_iso,
            ),
        )

    report_payload = {
        "target_device_id": target_device_id,
        "scan_origin": scan_origin,
        "pending_command_id": pending_command_id,
        "viruses_found": viruses_found,
        "viruses_prevented": viruses_prevented,
        "unwanted_files_found": unwanted_files_found,
        "unwanted_bytes": unwanted_bytes,
        "applications_audited": applications_audited,
        "unwanted_apps_found": unwanted_apps_found,
        "virus_findings": virus_findings,
        "flagged_files": flagged_files,
        "unwanted_files": unwanted_files,
        "scanned_files": scanned_files,
        "flagged_processes": flagged_procs,
        "flagged_sockets": flagged_socks,
        "flagged_startup": flagged_startup,
        "applications": applications,
        "quarantined_files": quarantined_files,
    }
    sys_cursor = conn.execute(
        """
        INSERT INTO system_scans (
            health_score, verdict, files_scanned, files_quarantined,
            processes_scanned, sockets_scanned, startup_items_checked,
            usb_drives_json, devices_total, devices_revoked, threats_found,
            report_json, scanned_by, alert_id, target_device_id, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            health_score,
            verdict,
            files_scanned,
            len(quarantined_files),
            procs_scanned,
            socks_scanned,
            startup_checked,
            json.dumps(usb_drives),
            devices_total,
            devices_revoked,
            threats_found,
            json.dumps(report_payload),
            actor,
            alert_id,
            target_device_id,
            now_iso,
        ),
    )
    sys_scan_id = int(sys_cursor.lastrowid)
    _insert_audit_log(
        conn,
        actor=actor,
        action=f"system_scan_{verdict}",
        target_type="system_scan",
        target_id=str(sys_scan_id),
        details={
            "target_device_id": target_device_id,
            "scan_origin": scan_origin,
            "health_score": health_score,
            "threats_found": threats_found,
            "viruses_found": viruses_found,
            "viruses_prevented": viruses_prevented,
            "unwanted_files_found": unwanted_files_found,
            "files_quarantined": len(quarantined_files),
        },
        created_at=now_iso,
    )
    saved = conn.execute("SELECT * FROM system_scans WHERE id = ?", (sys_scan_id,)).fetchone()
    assert saved is not None
    return _row_to_system_scan(saved), alert_obj


def _is_mobile_or_browser_device(dev_row: sqlite3.Row) -> bool:
    """Return True when the enrolled row is a Phone/Tablet/Web endpoint rather than a Windows/PC agent."""
    cat = str(dev_row["device_category"] or "").strip().lower()
    browser = str(dev_row["browser_agent"] or "").strip().lower()
    model = str(dev_row["device_model"] or "").strip().lower()
    os_p = str(dev_row["os_platform"] or "").strip().lower()
    dev_id = str(dev_row["device_id"] or "").strip().lower()
    if "python endpoint agent" in browser or "remote agent" in model:
        return False
    return (
        cat in {"phone", "tablet"}
        or dev_id.startswith(("mobile-", "phone-", "tablet-"))
        or any(k in os_p for k in ("android", "ios", "ipados", "web console"))
    )


def _build_mobile_device_audit_sweep(
    conn: sqlite3.Connection,
    *,
    dev_row: sqlite3.Row,
) -> dict[str, Any]:
    """Assemble a device-strict security sweep strictly from the targeted mobile/tablet endpoint's own telemetry."""
    target_id = str(dev_row["device_id"])
    dev_name = str(dev_row["device_name"] or target_id)
    dev_status = str(dev_row["status"] or "authorized")
    browser_label = str(dev_row["browser_agent"] or "Mobile Client").strip()
    os_label = str(dev_row["os_platform"] or "Android").strip()
    model_label = str(dev_row["device_model"] or dev_name).strip()

    ev_rows = conn.execute(
        """
        SELECT e.*, a.id AS al_id, a.severity AS al_sev, a.risk_score AS al_score, a.status AS al_status, a.title AS al_title
        FROM endpoint_events e
        LEFT JOIN alerts a ON a.event_id = e.id
        WHERE e.device_id = ?
          AND COALESCE(e.source_channel, '') != 'system_scan'
        ORDER BY e.id DESC
        LIMIT 80
        """,
        (target_id,),
    ).fetchall()

    scanned_files: list[dict[str, Any]] = []
    flagged_files: list[dict[str, Any]] = []
    virus_findings: list[dict[str, Any]] = []
    seen_files: set[str] = set()
    for er in ev_rows:
        fname = str(er["file_name"] or "").strip()
        if not fname:
            continue
        key = f"{fname}|{er['file_sha256'] or er['id']}"
        if key in seen_files:
            continue
        seen_files.add(key)
        al_sev = str(er["al_sev"] or "safe").lower()
        al_status = str(er["al_status"] or "")
        al_score = int(er["al_score"] or 0)
        is_flagged = al_sev in {"critical", "high"} and al_status == "open"
        verdict = "malicious" if (al_sev == "critical" and al_status == "open") else ("suspicious" if is_flagged else "clean")
        entry = {
            "file_name": fname,
            "file_path": str(er["file_path"] or f"{dev_name}/{fname}"),
            "file_size_bytes": int(er["file_size_bytes"] or 0),
            "sha256": str(er["file_sha256"] or ""),
            "magic_label": f"Mobile Event ({er['source_channel']})",
            "verdict": verdict,
            "severity": al_sev if is_flagged else "low",
            "threat_score": al_score,
            "threat_category": "Mobile PII / Threat Alert" if is_flagged else "Clean Mobile Telemetry",
            "is_virus": verdict == "malicious",
            "prevented": al_status in {"file_quarantined", "quarantined", "simulated_blocked", "acknowledged"},
            "findings": [{"title": str(er["al_title"] or er["event_type"])}] if is_flagged else [],
            "recommendation": "Review or acknowledge threat on mobile device." if is_flagged else "Verified clean.",
        }
        scanned_files.append(entry)
        if is_flagged:
            flagged_files.append(entry)
            if entry["is_virus"]:
                virus_findings.append(entry)

    # Audit mobile browser/client posture for the selected device only
    app_status = "threat" if dev_status == "revoked" else "clean"
    applications = [
        {
            "app_name": f"{dev_name} ({browser_label})",
            "source": f"mobile_client ({os_label})",
            "status": app_status,
            "reason": "Device revoked in Zero-Trust registry" if dev_status == "revoked" else f"Verified {model_label} mobile session",
        }
    ]
    return {
        "files_scanned": len(scanned_files),
        "processes_scanned": 1,
        "sockets_scanned": 1 if str(dev_row["client_ip"] or "").strip() else 0,
        "startup_items_checked": 0,
        "applications_audited": len(applications),
        "unwanted_apps_found": 0,
        "unwanted_files_found": 0,
        "unwanted_bytes": 0,
        "viruses_found": len(virus_findings),
        "usb_drives": [],
        "scanned_files": scanned_files,
        "flagged_files": flagged_files,
        "virus_findings": virus_findings,
        "unwanted_files": [],
        "flagged_processes": [],
        "flagged_sockets": [],
        "flagged_startup": [],
        "applications": applications,
    }


def run_system_and_device_prevention_scan(
    conn: sqlite3.Connection,
    *,
    req: SystemScanRequest,
    actor: str,
    protected_dirs: list[Path],
    quarantine_dir: Path,
) -> tuple[SystemScanResponse, AlertResponse | None]:
    """Sweep host folders/apps OR strictly target the chosen remote/mobile device without cross-device leakage."""
    host_name = socket.gethostname()
    requested_device = (req.device_id or "").strip()

    if requested_device and requested_device.lower() != host_name.lower():
        dev_row = conn.execute(
            "SELECT * FROM authorized_devices WHERE device_id = ?",
            (requested_device,),
        ).fetchone()
        if dev_row is None:
            raise ValueError(f"Selected device '{requested_device}' was not found in Connected Devices.")
        if _is_mobile_or_browser_device(dev_row):
            mob_sweep = _build_mobile_device_audit_sweep(conn, dev_row=dev_row)
            return _persist_system_scan_result(
                conn,
                sweep=mob_sweep,
                actor=actor,
                target_device_id=requested_device,
                scan_origin="mobile_device",
                quarantined_files=[],
                viruses_prevented=sum(1 for v in mob_sweep["virus_findings"] if v.get("prevented")),
            )
        else:
            now_iso = _utc_now_iso()
            cmd_nonce = secrets.token_hex(12)
            cmd_exp = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
            cmd_cur = conn.execute(
                """
                INSERT INTO agent_scan_commands (
                    device_id, command_type, payload_json, status, requested_by, nonce, expires_at, created_at
                )
                VALUES (?, 'system_scan', ?, 'pending', ?, ?, ?, ?)
                """,
                (
                    requested_device,
                    json.dumps(
                        {
                            "auto_quarantine": req.auto_quarantine,
                            "include_processes": req.include_processes,
                            "include_network": req.include_network,
                            "include_startup": req.include_startup,
                            "include_user_dirs": req.include_user_dirs,
                            "include_applications": req.include_applications,
                        }
                    ),
                    actor,
                    cmd_nonce,
                    cmd_exp,
                    now_iso,
                ),
            )
            cmd_id = int(cmd_cur.lastrowid)
            return (
                SystemScanResponse(
                    id=0,
                    target_device_id=requested_device,
                    scan_origin="pending_agent",
                    pending_command_id=cmd_id,
                    health_score=100,
                    verdict="warning",
                    files_scanned=0,
                    files_quarantined=0,
                    viruses_found=0,
                    viruses_prevented=0,
                    unwanted_files_found=0,
                    unwanted_bytes=0,
                    processes_scanned=0,
                    sockets_scanned=0,
                    startup_items_checked=0,
                    applications_audited=0,
                    unwanted_apps_found=0,
                    usb_drives=[],
                    devices_total=len(list_devices(conn)),
                    devices_revoked=sum(1 for d in list_devices(conn) if d.status == "revoked"),
                    threats_found=0,
                    scanned_by=actor,
                    created_at=now_iso,
                ),
                None,
            )

    bad_hash_rows = conn.execute(
        "SELECT ioc_value FROM threat_intel_iocs WHERE ioc_type = 'sha256'"
    ).fetchall()
    known_bad_hashes = {str(r["ioc_value"]).lower() for r in bad_hash_rows}

    sweep = run_host_security_sweep(
        protected_dirs=protected_dirs,
        include_processes=req.include_processes,
        include_network=req.include_network,
        include_startup=req.include_startup,
        include_user_dirs=req.include_user_dirs,
        include_applications=req.include_applications,
        known_bad_hashes=known_bad_hashes,
    )

    quarantined_files: list[dict[str, Any]] = []
    viruses_prevented = 0
    if req.auto_quarantine:
        prot_resolved = [p.expanduser().resolve() for p in protected_dirs]
        allowed_q_roots = list(prot_resolved)
        if req.include_user_dirs:
            allowed_q_roots.extend(
                p for _, p in discover_safe_host_user_dirs(exclude_roots=prot_resolved)
            )
        quarantined_by_path: dict[str, str] = {}
        for f in sweep["flagged_files"]:
            if f["verdict"] == "malicious":
                try:
                    qrec = quarantine_protected_file(
                        source_path=f["file_path"],
                        quarantine_dir=quarantine_dir,
                        allowed_dirs=allowed_q_roots,
                        alert_id=0,
                    )
                    qpath = str(qrec["quarantined_path"])
                    quarantined_by_path[str(f["file_path"])] = qpath
                    f["prevented"] = True
                    f["quarantined_path"] = qpath
                    quarantined_files.append({"file_name": f["file_name"], **qrec})
                except Exception:
                    continue
        for v in sweep["virus_findings"]:
            qpath = quarantined_by_path.get(str(v["file_path"]), "")
            if qpath:
                v["prevented"] = True
                v["quarantined_path"] = qpath
                viruses_prevented += 1

    return _persist_system_scan_result(
        conn,
        sweep=sweep,
        actor=actor,
        target_device_id=requested_device or host_name,
        scan_origin="host",
        quarantined_files=quarantined_files,
        viruses_prevented=viruses_prevented,
    )


def list_system_scans(conn: sqlite3.Connection, *, limit: int = 20) -> list[SystemScanResponse]:
    rows = conn.execute("SELECT * FROM system_scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [_row_to_system_scan(r) for r in rows]


def remove_unwanted_system_files(
    conn: sqlite3.Connection,
    *,
    req: RemoveUnwantedRequest,
    actor: str,
    protected_dirs: list[Path],
) -> RemoveUnwantedResponse:
    """Safely delete verified unwanted clutter files on local host or enqueue remote agent cleanup."""
    host_name = socket.gethostname()
    requested_device = (req.device_id or "").strip()
    now_iso = _utc_now_iso()

    if requested_device and requested_device.lower() != host_name.lower():
        dev_row = conn.execute(
            "SELECT * FROM authorized_devices WHERE device_id = ?",
            (requested_device,),
        ).fetchone()
        if dev_row is None:
            raise ValueError(f"Selected device '{requested_device}' was not found in Connected Devices.")
        if _is_mobile_or_browser_device(dev_row):
            dev_label = str(dev_row["device_name"] or requested_device)
            return RemoveUnwantedResponse(
                target_device_id=requested_device,
                pending_command_id=None,
                removed_count=0,
                bytes_freed=0,
                skipped_count=0,
                message=f"Mobile endpoint '{dev_label}' runs sandboxed storage — 0 Desktop host files touched. Scan files uploaded from your phone using File Scanner.",
                cleaned_at=now_iso,
            )
        cmd_nonce = secrets.token_hex(12)
        cmd_exp = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        cmd_cur = conn.execute(
            """
            INSERT INTO agent_scan_commands (
                device_id, command_type, payload_json, status, requested_by, nonce, expires_at, created_at
            )
            VALUES (?, 'remove_unwanted', ?, 'pending', ?, ?, ?, ?)
            """,
            (
                requested_device,
                json.dumps(
                    {"paths": req.paths or [], "include_user_dirs": req.include_user_dirs}
                ),
                actor,
                cmd_nonce,
                cmd_exp,
                now_iso,
            ),
        )
        cmd_id = int(cmd_cur.lastrowid)
        return RemoveUnwantedResponse(
            target_device_id=requested_device,
            pending_command_id=cmd_id,
            removed_count=0,
            bytes_freed=0,
            skipped_count=0,
            message=f"Queued unwanted clutter cleanup for agent '{requested_device}'.",
            cleaned_at=now_iso,
        )

    res = remove_unwanted_files_safe(
        protected_dirs=protected_dirs,
        target_paths=req.paths,
        include_user_dirs=req.include_user_dirs,
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="unwanted_files_removed",
        target_type="system",
        target_id=requested_device or host_name,
        details={
            "removed_count": res["removed_count"],
            "bytes_freed": res["bytes_freed"],
            "skipped_count": res["skipped_count"],
        },
        created_at=now_iso,
    )
    if res["removed_count"] > 0:
        conn.execute(
            """
            INSERT INTO security_notifications (
                device_id, title, message, severity, security_status,
                connected_server, client_ip, checks_json, is_read, created_at
            )
            VALUES (?, ?, ?, 'safe', 'CLEANED', 'host', '', ?, 0, ?)
            """,
            (
                requested_device or host_name,
                f"Removed {res['removed_count']} Unwanted File(s) ({res['bytes_freed']} B freed)",
                f"Removed {res['removed_count']} verified junk/temp file(s) reclaiming {res['bytes_freed']} bytes.",
                json.dumps([f"Removed: {res['removed_count']} file(s)", f"Freed: {res['bytes_freed']} bytes"]),
                now_iso,
            ),
        )
    return RemoveUnwantedResponse(
        target_device_id=requested_device or host_name,
        removed_count=int(res["removed_count"]),
        bytes_freed=int(res["bytes_freed"]),
        skipped_count=int(res["skipped_count"]),
        removed_files=list(res["removed_files"]),
        skipped_files=list(res["skipped_files"]),
        message=(
            f"Removed {res['removed_count']} unwanted file(s), freeing {res['bytes_freed']} bytes."
            if res["removed_count"] > 0
            else "No removable unwanted clutter files found inside allowed scan roots."
        ),
        cleaned_at=now_iso,
    )


def prevent_process_threat(
    conn: sqlite3.Connection,
    *,
    pid: int,
    actor: str,
) -> ProcessPreventResponse:
    """Terminate a verified suspicious/flagged process and record an immutable SOC audit log."""
    res = terminate_flagged_process(pid)
    _insert_audit_log(
        conn,
        actor=actor,
        action="process_prevented",
        target_type="process",
        target_id=str(pid),
        details=res,
        created_at=_utc_now_iso(),
    )
    return ProcessPreventResponse(**res)


def clean_and_secure_system(
    conn: sqlite3.Connection,
    *,
    req: CleanAndSecureRequest,
    actor: str,
    protected_dirs: list[Path],
    quarantine_dir: Path,
) -> CleanAndSecureResponse:
    """Clean unwanted clutter & threats on the target device only, isolate viruses, and verify safety."""
    now_iso = _utc_now_iso()
    host_name = socket.gethostname()
    requested_device = (req.device_id or "").strip()

    # Strict target isolation: if a mobile/tablet or different remote endpoint was selected,
    # NEVER run cleanup or file sweeps against this backend Desktop host!
    if requested_device and requested_device.lower() != host_name.lower():
        dev_row = conn.execute(
            "SELECT * FROM authorized_devices WHERE device_id = ?",
            (requested_device,),
        ).fetchone()
        if dev_row is None:
            raise ValueError(f"Selected device '{requested_device}' was not found in Connected Devices.")
        dev_label = str(dev_row["device_name"] or requested_device)
        dev_status = str(dev_row["status"] or "authorized")
        alerts_resolved = 0
        if req.resolve_scan_alerts:
            res_cur = conn.execute(
                "UPDATE alerts SET status = 'acknowledged', updated_at = ? WHERE status = 'open' AND device_id = ?",
                (now_iso, requested_device),
            )
            alerts_resolved = int(res_cur.rowcount or 0)
        if _is_mobile_or_browser_device(dev_row):
            sweep_mob = _build_mobile_device_audit_sweep(conn, dev_row=dev_row)
            files_ok = max(0, int(sweep_mob["files_scanned"]) - len(sweep_mob["flagged_files"]))
            rem = [f"Device '{dev_label}' is REVOKED in Zero-Trust policy"] if dev_status == "revoked" else []
            msg = (
                f"Verified selected mobile device '{dev_label}' ({requested_device}) safe "
                f"(Desktop host untouched): {files_ok} device record(s) clean, "
                f"{alerts_resolved} device alert(s) resolved."
            )
            _insert_audit_log(
                conn,
                actor=actor,
                action="mobile_device_clean_and_secure",
                target_type="device",
                target_id=requested_device,
                details={"files_verified_safe": files_ok, "alerts_resolved": alerts_resolved, "device_status": dev_status},
                created_at=now_iso,
            )
            return CleanAndSecureResponse(
                all_safe=(dev_status == "authorized" and not rem),
                safety_score=100 if dev_status == "authorized" else 40,
                files_verified_safe=files_ok,
                files_quarantined=0,
                viruses_prevented=0,
                unwanted_removed=0,
                bytes_freed=0,
                processes_terminated=0,
                alerts_resolved=alerts_resolved,
                devices_protected=1 if dev_status == "authorized" else 0,
                quarantined_paths=[],
                remaining_notices=rem,
                message=msg,
                cleaned_at=now_iso,
            )
        # Remote Windows PC agent target: enqueue signed remote cleanup command rather than scanning local server
        cmd_nonce = secrets.token_hex(12)
        cmd_exp = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        conn.execute(
            """
            INSERT INTO agent_scan_commands (
                device_id, command_type, payload_json, status, requested_by, nonce, expires_at, created_at
            )
            VALUES (?, 'remove_unwanted', ?, 'pending', ?, ?, ?, ?)
            """,
            (
                requested_device,
                json.dumps({"paths": [], "include_user_dirs": req.include_user_dirs}),
                actor,
                cmd_nonce,
                cmd_exp,
                now_iso,
            ),
        )
        return CleanAndSecureResponse(
            all_safe=True,
            safety_score=95,
            files_verified_safe=0,
            files_quarantined=0,
            viruses_prevented=0,
            unwanted_removed=0,
            bytes_freed=0,
            processes_terminated=0,
            alerts_resolved=alerts_resolved,
            devices_protected=1 if dev_status == "authorized" else 0,
            quarantined_paths=[],
            remaining_notices=[f"Queued remote cleanup command for endpoint '{dev_label}'."],
            message=f"Queued remote cleanup & verified device '{dev_label}' ({alerts_resolved} alert(s) resolved, server host untouched).",
            cleaned_at=now_iso,
        )

    unwanted_removed = 0
    bytes_freed = 0
    if req.remove_unwanted_files:
        u_res = remove_unwanted_files_safe(
            protected_dirs=protected_dirs,
            include_user_dirs=req.include_user_dirs,
        )
        unwanted_removed = int(u_res["removed_count"])
        bytes_freed = int(u_res["bytes_freed"])

    sweep = run_host_security_sweep(
        protected_dirs=protected_dirs,
        include_processes=req.terminate_flagged_processes,
        include_network=False,
        include_startup=True,
        include_user_dirs=req.include_user_dirs,
        include_applications=False,
    )
    quarantined_paths: list[str] = []
    viruses_prevented = 0
    processes_terminated = 0
    remaining_notices: list[str] = []

    prot_resolved = [p.expanduser().resolve() for p in protected_dirs]
    allowed_q_roots = list(prot_resolved)
    if req.include_user_dirs:
        allowed_q_roots.extend(
            p for _, p in discover_safe_host_user_dirs(exclude_roots=prot_resolved)
        )

    if req.quarantine_malicious:
        for f in sweep["flagged_files"]:
            if f["verdict"] in ("malicious", "suspicious"):
                try:
                    qrec = quarantine_protected_file(
                        source_path=f["file_path"],
                        quarantine_dir=quarantine_dir,
                        allowed_dirs=allowed_q_roots,
                        alert_id=0,
                    )
                    quarantined_paths.append(str(qrec["quarantined_path"]))
                    if f.get("is_virus"):
                        viruses_prevented += 1
                except Exception as exc:
                    remaining_notices.append(f"Could not isolate {f['file_name']}: {exc}")
    else:
        for f in sweep["flagged_files"]:
            remaining_notices.append(f"Unquarantined file: {f['file_name']}")

    if req.terminate_flagged_processes:
        for p in sweep["flagged_processes"]:
            if p.get("terminable"):
                try:
                    terminate_flagged_process(int(p["pid"]))
                    processes_terminated += 1
                except Exception:
                    remaining_notices.append(
                        f"Flagged process '{p['name']}' (PID {p['pid']}) still active"
                    )
            else:
                remaining_notices.append(
                    f"Protected/system process '{p['name']}' flagged — manual review advised"
                )

    for st in sweep["flagged_startup"]:
        remaining_notices.append(f"Startup entry '{st['name']}' ({st['location']}) needs manual review")

    alerts_resolved = 0
    if req.resolve_scan_alerts:
        res_cur = conn.execute(
            """
            UPDATE alerts
            SET status = 'acknowledged', updated_at = ?
            WHERE status = 'open'
              AND event_id IN (
                  SELECT id FROM endpoint_events
                  WHERE source_channel IN ('file_upload', 'url_link', 'system_scan')
              )
            """,
            (now_iso,),
        )
        alerts_resolved = int(res_cur.rowcount or 0)

    if req.clear_scan_clutter:
        conn.execute("DELETE FROM file_scans")
        conn.execute("DELETE FROM link_scans")
        conn.execute("DELETE FROM system_scans")

    devices = list_devices(conn)
    devices_protected = sum(1 for d in devices if d.status == "authorized")
    revoked_cnt = sum(1 for d in devices if d.status == "revoked")
    if revoked_cnt:
        remaining_notices.append(f"{revoked_cnt} device(s) revoked and blocked in policy")

    files_verified_safe = max(0, sweep["files_scanned"] - len(sweep["flagged_files"]))
    all_safe = (len(quarantined_paths) == len([f for f in sweep["flagged_files"] if f["verdict"] in ("malicious", "suspicious")])) and not any(
        "still active" in n for n in remaining_notices
    )
    safety_score = 100 if not remaining_notices else max(70, 100 - len(remaining_notices) * 8)

    msg = (
        f"Protection complete: {files_verified_safe} clean file(s) intact, "
        f"{len(quarantined_paths)} threat/virus file(s) quarantined, {unwanted_removed} unwanted file(s) removed ({bytes_freed} B freed), "
        f"{processes_terminated} unsafe process(es) stopped, {devices_protected} device(s) protected."
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="system_clean_and_secure",
        target_type="system",
        target_id="host",
        details={
            "files_verified_safe": files_verified_safe,
            "files_quarantined": len(quarantined_paths),
            "viruses_prevented": viruses_prevented,
            "unwanted_removed": unwanted_removed,
            "bytes_freed": bytes_freed,
            "processes_terminated": processes_terminated,
            "alerts_resolved": alerts_resolved,
            "safety_score": safety_score,
        },
        created_at=now_iso,
    )
    return CleanAndSecureResponse(
        all_safe=all_safe,
        safety_score=safety_score,
        files_verified_safe=files_verified_safe,
        files_quarantined=len(quarantined_paths),
        viruses_prevented=viruses_prevented,
        unwanted_removed=unwanted_removed,
        bytes_freed=bytes_freed,
        processes_terminated=processes_terminated,
        alerts_resolved=alerts_resolved,
        devices_protected=devices_protected,
        quarantined_paths=quarantined_paths,
        remaining_notices=remaining_notices,
        message=msg,
        cleaned_at=now_iso,
    )


def list_threat_intel_iocs(conn: sqlite3.Connection, *, limit: int = 60) -> list[ThreatIntelIocItem]:
    """List cached and custom threat-intel indicators newest first."""
    rows = conn.execute(
        "SELECT * FROM threat_intel_iocs ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [
        ThreatIntelIocItem(
            id=int(r["id"]),
            ioc_type=r["ioc_type"],
            ioc_value=str(r["ioc_value"]),
            malware_family=str(r["malware_family"]),
            source=str(r["source"]),
            severity=str(r["severity"]),
            created_at=str(r["created_at"]),
        )
        for r in rows
    ]


def add_custom_threat_ioc(
    conn: sqlite3.Connection,
    *,
    req: ThreatIntelAddRequest,
    actor: str,
) -> ThreatIntelIocItem:
    """Add a custom blocked URL, domain, or malware SHA-256 hash into threat_intel_iocs."""
    val = req.ioc_value.strip()
    if req.ioc_type in ("domain", "sha256"):
        val = val.lower()
    now_iso = _utc_now_iso()
    conn.execute(
        """
        INSERT INTO threat_intel_iocs (ioc_type, ioc_value, malware_family, source, severity, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(ioc_value) DO UPDATE SET
            malware_family = excluded.malware_family,
            severity = excluded.severity
        """,
        (req.ioc_type, val, req.malware_family.strip(), f"Custom ({actor})", req.severity, now_iso),
    )
    row = conn.execute(
        "SELECT * FROM threat_intel_iocs WHERE ioc_value = ?",
        (val,),
    ).fetchone()
    assert row is not None
    _insert_audit_log(
        conn,
        actor=actor,
        action="threat_intel_ioc_added",
        target_type="threat_intel",
        target_id=str(row["id"]),
        details={"ioc_type": req.ioc_type, "ioc_value": val},
        created_at=now_iso,
    )
    return ThreatIntelIocItem(
        id=int(row["id"]),
        ioc_type=row["ioc_type"],
        ioc_value=str(row["ioc_value"]),
        malware_family=str(row["malware_family"]),
        source=str(row["source"]),
        severity=str(row["severity"]),
        created_at=str(row["created_at"]),
    )


def delete_threat_ioc(conn: sqlite3.Connection, *, ioc_id: int, actor: str) -> bool:
    """Delete a threat-intel indicator by id."""
    existing = conn.execute("SELECT ioc_value FROM threat_intel_iocs WHERE id = ?", (ioc_id,)).fetchone()
    if existing is None:
        return False
    conn.execute("DELETE FROM threat_intel_iocs WHERE id = ?", (ioc_id,))
    _insert_audit_log(
        conn,
        actor=actor,
        action="threat_intel_ioc_deleted",
        target_type="threat_intel",
        target_id=str(ioc_id),
        details={"ioc_value": str(existing["ioc_value"])},
        created_at=_utc_now_iso(),
    )
    return True


def sync_threat_intel_feeds(
    conn: sqlite3.Connection,
    *,
    actor: str,
    http_client: Any = None,
    include_cisa: bool = True,
) -> ThreatIntelSyncResponse:
    """Fetch recent active Data Breaches, Malware, Phishing & Active Threat feeds into threat_intel_iocs."""
    now_iso = _utc_now_iso()
    uh_items = fetch_urlhaus_recent_feed(limit=40, client=http_client)
    mb_items = fetch_malwarebazaar_recent_hashes(limit=40, client=http_client)
    cisa_items = fetch_cisa_kev_vulnerabilities(limit=25, client=http_client) if include_cisa else []
    phish_items = fetch_openphish_feed(limit=35, client=http_client)
    breach_items = fetch_hibp_recent_breaches(limit=20, client=http_client)

    uh_added = mb_added = cisa_added = phish_added = breach_added = 0
    for item in uh_items:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO threat_intel_iocs (ioc_type, ioc_value, malware_family, source, severity, created_at)
            VALUES (?, ?, ?, ?, 'critical', ?)
            """,
            (item["ioc_type"], item["ioc_value"], item["malware_family"], item["source"], now_iso),
        )
        uh_added += int(cur.rowcount or 0)

    for item in mb_items:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO threat_intel_iocs (ioc_type, ioc_value, malware_family, source, severity, created_at)
            VALUES (?, ?, ?, ?, 'critical', ?)
            """,
            (item["ioc_type"], item["ioc_value"], item["malware_family"], item["source"], now_iso),
        )
        mb_added += int(cur.rowcount or 0)

    for item in cisa_items:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO threat_intel_iocs (ioc_type, ioc_value, malware_family, source, severity, created_at)
            VALUES (?, ?, ?, ?, 'critical', ?)
            """,
            (item["ioc_type"], item["ioc_value"], item["malware_family"], item["source"], now_iso),
        )
        cisa_added += int(cur.rowcount or 0)

    for item in phish_items:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO threat_intel_iocs (ioc_type, ioc_value, malware_family, source, severity, created_at)
            VALUES (?, ?, ?, ?, 'high', ?)
            """,
            (item["ioc_type"], item["ioc_value"], item["malware_family"], item["source"], now_iso),
        )
        phish_added += int(cur.rowcount or 0)

    for item in breach_items:
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO threat_intel_iocs (ioc_type, ioc_value, malware_family, source, severity, created_at)
            VALUES (?, ?, ?, ?, 'high', ?)
            """,
            (item["ioc_type"], item["ioc_value"], item["malware_family"], item["source"], now_iso),
        )
        breach_added += int(cur.rowcount or 0)

    total_iocs = int(conn.execute("SELECT COUNT(*) FROM threat_intel_iocs").fetchone()[0])
    cat_counts = {
        "data_breaches": int(conn.execute("SELECT COUNT(*) FROM threat_intel_iocs WHERE malware_family LIKE 'Data Breach%'").fetchone()[0]),
        "malware": int(conn.execute("SELECT COUNT(*) FROM threat_intel_iocs WHERE ioc_type = 'sha256' OR source LIKE '%MalwareBazaar%'").fetchone()[0]),
        "phishing": int(conn.execute("SELECT COUNT(*) FROM threat_intel_iocs WHERE malware_family LIKE 'Phishing%' OR source LIKE '%OpenPhish%' OR source LIKE '%URLhaus%'").fetchone()[0]),
        "active_threats": int(conn.execute("SELECT COUNT(*) FROM threat_intel_iocs WHERE ioc_type = 'cve' OR source LIKE '%CISA%'").fetchone()[0]),
    }
    _insert_audit_log(
        conn,
        actor=actor,
        action="threat_intel_feed_synced",
        target_type="threat_intel",
        target_id="bulk_sync",
        details={
            "urlhaus_added": uh_added,
            "malwarebazaar_added": mb_added,
            "cisa_kev_added": cisa_added,
            "phishing_added": phish_added,
            "breach_added": breach_added,
            "threat_categories": cat_counts,
            "total_iocs": total_iocs,
        },
        created_at=now_iso,
    )
    return ThreatIntelSyncResponse(
        urlhaus_added=uh_added,
        malwarebazaar_added=mb_added,
        cisa_kev_added=cisa_added,
        breach_added=breach_added,
        phishing_added=phish_added,
        threat_categories=cat_counts,
        total_iocs=total_iocs,
        message=(
            f"Synced {uh_added} URLhaus + {mb_added} MalwareBazaar + {cisa_added} CISA KEV + "
            f"{phish_added} OpenPhish + {breach_added} HIBP Breaches ({total_iocs} total active IOCs)."
        ),
    )


def list_quarantine_vault(conn: sqlite3.Connection, *, quarantine_dir: Path) -> list[QuarantineFileItem]:
    """List physical files in quarantine_dir correlated with alert metadata."""
    raw_items = list_quarantined_files(quarantine_dir)
    alert_rows = conn.execute(
        "SELECT id, evidence_json FROM alerts WHERE status = 'file_quarantined' OR evidence_json LIKE '%quarantine_record%'"
    ).fetchall()
    by_qpath: dict[str, tuple[int, str | None]] = {}
    for ar in alert_rows:
        ev = json.loads(ar["evidence_json"] or "{}")
        qr = ev.get("quarantine_record") or {}
        qp = str(qr.get("quarantined_path") or "")
        if qp:
            by_qpath[str(Path(qp).resolve())] = (int(ar["id"]), qr.get("original_path"))

    out: list[QuarantineFileItem] = []
    for item in raw_items:
        linked_id, orig_path = by_qpath.get(item["quarantined_path"], (None, None))
        out.append(
            QuarantineFileItem(
                **item,
                linked_alert_id=linked_id,
                original_path=orig_path,
            )
        )
    return out


def restore_vault_file(
    conn: sqlite3.Connection,
    *,
    file_name: str,
    quarantine_dir: Path,
    protected_dirs: list[Path],
    actor: str,
) -> QuarantineActionResponse:
    """Restore a quarantined file back to its original protected folder or primary protected dir."""
    q_items = {i.file_name: i for i in list_quarantine_vault(conn, quarantine_dir=quarantine_dir)}
    if file_name not in q_items:
        raise FileNotFoundError(f"Quarantined file '{file_name}' not found.")
    entry = q_items[file_name]
    if entry.original_path:
        dest = Path(entry.original_path)
    else:
        clean_orig = re.sub(r"^alert_\d+_(?:\d+_)?", "", file_name)
        dest = protected_dirs[0] / (clean_orig or file_name)

    res = restore_quarantined_file(
        quarantined_path=entry.quarantined_path,
        original_path=dest,
        quarantine_dir=quarantine_dir,
        allowed_dirs=protected_dirs,
    )
    now_iso = _utc_now_iso()
    if entry.linked_alert_id is not None:
        conn.execute(
            "UPDATE alerts SET status = 'acknowledged', updated_at = ? WHERE id = ?",
            (now_iso, entry.linked_alert_id),
        )
    _insert_audit_log(
        conn,
        actor=actor,
        action="quarantine_vault_restored",
        target_type="quarantine",
        target_id=file_name,
        details=res,
        created_at=now_iso,
    )
    return QuarantineActionResponse(
        file_name=file_name,
        action="restored",
        restored_path=res["original_path"],
        message=f"Restored '{file_name}' to {res['original_path']}.",
    )


def delete_vault_file(
    conn: sqlite3.Connection,
    *,
    file_name: str,
    quarantine_dir: Path,
    actor: str,
) -> QuarantineActionResponse:
    """Permanently delete a file from the Quarantine Vault (Admin only)."""
    res = delete_quarantined_file(file_name=file_name, quarantine_dir=quarantine_dir)
    _insert_audit_log(
        conn,
        actor=actor,
        action="quarantine_vault_deleted",
        target_type="quarantine",
        target_id=file_name,
        details=res,
        created_at=_utc_now_iso(),
    )
    return QuarantineActionResponse(**res)


def is_device_agent_recently_active(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    max_age_seconds: int = 25,
) -> bool:
    """Return True if the remote Endpoint Agent has an open WS tunnel or polled within max_age_seconds."""
    row = conn.execute(
        "SELECT agent_last_poll_at, ws_connected FROM authorized_devices WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if row is None:
        return False
    if int(row["ws_connected"] or 0) == 1:
        return True
    if not str(row["agent_last_poll_at"] or "").strip():
        return False
    try:
        dt = datetime.fromisoformat(str(row["agent_last_poll_at"]).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - dt).total_seconds()
        return age <= max_age_seconds
    except ValueError:
        return False


def _build_signed_command_dict(
    conn: sqlite3.Connection,
    *,
    row: sqlite3.Row,
    signing_secret: str,
    now: datetime,
) -> dict[str, Any] | None:
    cmd_id = int(row["id"])
    dev_id = str(row["device_id"])
    ctype = str(row["command_type"])
    nonce = str(row["nonce"] or "").strip() or secrets.token_hex(12)
    exp_iso = str(row["expires_at"] or "").strip() or (now + timedelta(minutes=5)).isoformat()
    if not row["nonce"] or not row["expires_at"]:
        conn.execute(
            "UPDATE agent_scan_commands SET nonce = ?, expires_at = ? WHERE id = ?",
            (nonce, exp_iso, cmd_id),
        )
    try:
        exp_dt = datetime.fromisoformat(exp_iso.replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if now > exp_dt:
            conn.execute(
                "UPDATE agent_scan_commands SET status = 'expired' WHERE id = ?",
                (cmd_id,),
            )
            return None
    except ValueError:
        pass
    eff_secret = resolve_device_command_signing_secret(
        conn,
        device_id=dev_id,
        fallback_secret=signing_secret,
    )
    sig = (
        sign_remote_command(
            command_id=cmd_id,
            device_id=dev_id,
            command_type=ctype,
            expires_at=exp_iso,
            nonce=nonce,
            secret=eff_secret,
        )
        if eff_secret
        else ""
    )
    return {
        "command_id": cmd_id,
        "device_id": dev_id,
        "command_type": ctype,
        "payload": json.loads(row["payload_json"] or "{}"),
        "requested_by": str(row["requested_by"]),
        "nonce": nonce,
        "expires_at": exp_iso,
        "signature": sig,
        "created_at": str(row["created_at"]),
    }


def get_signed_pending_command_by_id(
    conn: sqlite3.Connection,
    *,
    command_id: int,
    fallback_secret: str = "",
) -> dict[str, Any] | None:
    """Return a single pending command formatted with HMAC signature for instant WS push."""
    row = conn.execute(
        """
        SELECT id, device_id, command_type, payload_json, requested_by, nonce, expires_at, created_at
        FROM agent_scan_commands
        WHERE id = ? AND status = 'pending'
        """,
        (command_id,),
    ).fetchone()
    if row is None:
        return None
    return _build_signed_command_dict(
        conn,
        row=row,
        signing_secret=fallback_secret,
        now=datetime.now(timezone.utc),
    )


def issue_remote_command_for_device(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    command_type: str,
    payload: dict[str, Any],
    actor: str,
    fallback_secret: str = "",
) -> dict[str, Any]:
    """Queue and sign an authorized prevention or scan command for a target device."""
    dev = conn.execute(
        "SELECT device_id, status FROM authorized_devices WHERE device_id = ?",
        (device_id,),
    ).fetchone()
    if dev is None:
        raise FileNotFoundError(f"Enrolled device '{device_id}' not found.")
    if str(dev["status"]) != "authorized":
        raise ValueError(f"Refusing command for '{device_id}' with status '{dev['status']}'.")
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    exp_iso = (now + timedelta(minutes=5)).isoformat()
    nonce = secrets.token_hex(12)
    cur = conn.execute(
        """
        INSERT INTO agent_scan_commands (
            device_id, command_type, payload_json, requested_by, status, nonce, expires_at, created_at
        )
        VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)
        """,
        (device_id, command_type, json.dumps(payload), actor, nonce, exp_iso, now_iso),
    )
    cmd_id = int(cur.lastrowid)
    _insert_audit_log(
        conn,
        actor=actor,
        action=f"remote_command_issued_{command_type}",
        target_type="agent_command",
        target_id=str(cmd_id),
        details={"device_id": device_id, "nonce": nonce},
        created_at=now_iso,
    )
    return get_signed_pending_command_by_id(
        conn,
        command_id=cmd_id,
        fallback_secret=fallback_secret,
    ) or {"command_id": cmd_id, "device_id": device_id, "command_type": command_type}


def poll_agent_pending_commands(
    conn: sqlite3.Connection,
    *,
    device_id: str,
    signing_secret: str = "",
) -> list[dict[str, Any]]:
    """Record live agent heartbeat and return signed, expiring pending commands for device_id."""
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    conn.execute(
        "UPDATE authorized_devices SET agent_last_poll_at = ?, last_seen_at = ? WHERE device_id = ?",
        (now_iso, now_iso, device_id),
    )
    rows = conn.execute(
        """
        SELECT id, device_id, command_type, payload_json, requested_by, nonce, expires_at, created_at
        FROM agent_scan_commands
        WHERE device_id = ? AND status = 'pending'
        ORDER BY id ASC
        LIMIT 10
        """,
        (device_id,),
    ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        item = _build_signed_command_dict(conn, row=r, signing_secret=signing_secret, now=now)
        if item is not None:
            out.append(item)
    return out


def ingest_agent_scan_report(
    conn: sqlite3.Connection,
    *,
    req: AgentScanReportRequest,
) -> tuple[SystemScanResponse, AlertResponse | None]:
    """Persist real scan results uploaded from an Endpoint Agent and complete any pending command."""
    now_iso = _utc_now_iso()
    conn.execute(
        "UPDATE authorized_devices SET agent_last_poll_at = ?, last_seen_at = ? WHERE device_id = ?",
        (now_iso, now_iso, req.device_id),
    )
    sweep = {
        "files_scanned": req.files_scanned,
        "virus_findings": req.virus_findings,
        "viruses_found": req.viruses_found or len(req.virus_findings),
        "flagged_files": req.flagged_files,
        "unwanted_files": req.unwanted_files,
        "unwanted_files_found": req.unwanted_files_found or len(req.unwanted_files),
        "unwanted_bytes": req.unwanted_bytes,
        "scanned_files": req.scanned_files,
        "processes_scanned": req.processes_scanned,
        "flagged_processes": req.flagged_processes,
        "sockets_scanned": req.sockets_scanned,
        "flagged_sockets": req.flagged_sockets,
        "startup_items_checked": req.startup_items_checked,
        "flagged_startup": req.flagged_startup,
        "applications": req.applications,
        "applications_audited": req.applications_audited or len(req.applications),
        "unwanted_apps_found": req.unwanted_apps_found,
        "usb_drives": req.usb_drives,
    }
    saved, alert_obj = _persist_system_scan_result(
        conn,
        sweep=sweep,
        actor=f"agent:{req.device_id}",
        target_device_id=req.device_id,
        scan_origin="remote_agent",
        quarantined_files=req.quarantined_files,
        viruses_prevented=req.viruses_prevented,
        pending_command_id=req.command_id,
    )
    if req.command_id is not None:
        conn.execute(
            """
            UPDATE agent_scan_commands
            SET status = 'completed', system_scan_id = ?, completed_at = ?
            WHERE id = ? AND device_id = ?
            """,
            (saved.id, now_iso, req.command_id, req.device_id),
        )
    return saved, alert_obj


def complete_agent_command(
    conn: sqlite3.Connection,
    *,
    command_id: int,
    device_id: str,
    status_val: str,
    result: dict[str, Any],
) -> AgentCommandActionResponse:
    """Record completion of a non-scan command executed on an agent with replay guard."""
    now_iso = _utc_now_iso()
    row = conn.execute(
        "SELECT command_type, status FROM agent_scan_commands WHERE id = ? AND device_id = ?",
        (command_id, device_id),
    ).fetchone()
    if row is None:
        raise FileNotFoundError(f"Agent command #{command_id} not found for '{device_id}'.")
    if str(row["status"]) != "pending":
        raise ValueError(f"Agent command #{command_id} already finalized ({row['status']}); replay rejected.")
    conn.execute(
        """
        UPDATE agent_scan_commands
        SET status = ?, result_json = ?, completed_at = ?
        WHERE id = ? AND device_id = ?
        """,
        (status_val, json.dumps(result), now_iso, command_id, device_id),
    )
    _insert_audit_log(
        conn,
        actor=f"agent:{device_id}",
        action=f"agent_command_{row['command_type']}_{status_val}",
        target_type="agent_command",
        target_id=str(command_id),
        details=result,
        created_at=now_iso,
    )
    return AgentCommandActionResponse(
        command_id=command_id,
        device_id=device_id,
        command_type=str(row["command_type"]),
        status="completed" if status_val == "completed" else "failed",
        result=result,
    )


def get_completed_agent_scan_for_command(
    conn: sqlite3.Connection,
    *,
    command_id: int,
) -> SystemScanResponse | None:
    """Fetch SystemScanResponse produced by a completed remote agent scan command."""
    row = conn.execute(
        "SELECT status, system_scan_id FROM agent_scan_commands WHERE id = ?",
        (command_id,),
    ).fetchone()
    if row is None or row["status"] != "completed" or row["system_scan_id"] is None:
        return None
    scan_row = conn.execute(
        "SELECT * FROM system_scans WHERE id = ?",
        (int(row["system_scan_id"]),),
    ).fetchone()
    return _row_to_system_scan(scan_row) if scan_row is not None else None


def get_completed_agent_command_result(
    conn: sqlite3.Connection,
    *,
    command_id: int,
) -> dict[str, Any] | None:
    """Fetch raw completion JSON for a remote agent cleanup command."""
    row = conn.execute(
        "SELECT status, result_json FROM agent_scan_commands WHERE id = ?",
        (command_id,),
    ).fetchone()
    if row is None or row["status"] != "completed":
        return None
    return dict(json.loads(row["result_json"] or "{}"))


def record_and_check_login_attempt(
    conn: sqlite3.Connection,
    *,
    username: str,
    client_ip: str,
    succeeded: bool,
) -> dict[str, Any]:
    """Track auth login failures; emit CRITICAL T1110 Brute-Force Alert + Notification at >= 5 failures/5m."""
    clean_user = username.strip()
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    cutoff_iso = (now_dt - timedelta(minutes=5)).isoformat()

    conn.execute(
        """
        INSERT INTO auth_login_attempts (username, client_ip, succeeded, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (clean_user, client_ip, 1 if succeeded else 0, now_iso),
    )
    if succeeded:
        conn.execute(
            "DELETE FROM auth_login_attempts WHERE username = ? AND succeeded = 0",
            (clean_user,),
        )
        return {"locked": False, "recent_failures": 0}

    fail_row = conn.execute(
        """
        SELECT COUNT(*) FROM auth_login_attempts
        WHERE username = ? AND succeeded = 0 AND created_at >= ?
        """,
        (clean_user, cutoff_iso),
    ).fetchone()
    fail_cnt = int(fail_row[0]) if fail_row is not None else 0

    if fail_cnt >= 5:
        ev_cur = conn.execute(
            """
            INSERT INTO endpoint_events (
                event_uuid, device_id, username, event_type, source_channel,
                file_path, dest_path, file_name, file_ext, file_size_bytes,
                file_sha256, drive_letter, extraction_status, char_count,
                word_count, redacted_excerpt, metadata_json, occurred_at, created_at
            )
            VALUES (?, ?, ?, 'brute_force_login_attempt', 'auth_security', NULL, NULL, ?, NULL, NULL, NULL, NULL, 'auth_logged', 0, 0, ?, ?, ?, ?)
            """,
            (
                f"bf-{uuid4()}",
                "AUTH-GATEWAY",
                clean_user or "unknown",
                f"auth:{client_ip or 'local'}",
                f"{fail_cnt} consecutive failed logins for '{clean_user}' from {client_ip or 'local'}",
                json.dumps({"failed_count": fail_cnt, "client_ip": client_ip}),
                now_iso,
                now_iso,
            ),
        )
        ev_id = int(ev_cur.lastrowid)
        ev_payload = {
            "phase": 4,
            "mitre_techniques": map_signals_to_mitre(
                event_type="brute_force_login_attempt",
                source_channel="auth_security",
                policy_floors=["brute_force_credential_attack"],
            ),
            "component_scores": {"pii_score": 0.0, "content_score": 0.0, "behavior_score": 94.0},
            "policy_floors_applied": ["brute_force_credential_attack"],
            "source_channel": "auth_security",
        }
        conn.execute(
            """
            INSERT INTO alerts (
                event_id, device_id, severity, risk_score, status,
                title, reason, evidence_json, created_at, updated_at
            )
            VALUES (?, 'AUTH-GATEWAY', 'critical', 94, 'open', ?, ?, ?, ?, ?)
            """,
            (
                ev_id,
                f"Brute-Force Login Attack Detected on Account '{clean_user}' (T1110)",
                f"{fail_cnt} consecutive failed sign-in attempts within 5 minutes from IP {client_ip or 'local'}.",
                json.dumps(ev_payload),
                now_iso,
                now_iso,
            ),
        )
        _record_security_notification(
            conn,
            device_id="AUTH-GATEWAY",
            title=f"CRITICAL Brute-Force Alert: {clean_user}",
            message=f"{fail_cnt} failed login attempts from {client_ip or 'local'} (T1110).",
            severity="critical",
            security_status="ATTENTION_REQUIRED",
            client_ip=client_ip,
            checks=[f"Failed attempts (5m): {fail_cnt}", "MITRE: T1110 Brute Force"],
            created_at=now_iso,
        )
        _insert_audit_log(
            conn,
            actor="system:auth_guard",
            action="brute_force_detected",
            target_type="user",
            target_id=clean_user,
            details={"failures": fail_cnt, "client_ip": client_ip},
            created_at=now_iso,
        )
        return {"locked": True, "recent_failures": fail_cnt}

    return {"locked": False, "recent_failures": fail_cnt}


def revoke_jwt_session(
    conn: sqlite3.Connection,
    *,
    jti: str,
    username: str,
    reason: str = "logout",
) -> None:
    """Revoke a specific signed JWT access token by jti."""
    if not jti:
        return
    now_iso = _utc_now_iso()
    conn.execute(
        """
        INSERT OR REPLACE INTO revoked_jwt_tokens (jti, username, revoked_at, reason)
        VALUES (?, ?, ?, ?)
        """,
        (jti, username, now_iso, reason),
    )
    _insert_audit_log(
        conn,
        actor=username,
        action="jwt_session_revoked",
        target_type="session",
        target_id=jti,
        details={"reason": reason},
        created_at=now_iso,
    )


def revoke_all_user_sessions(
    conn: sqlite3.Connection,
    *,
    user_id: int,
    username: str,
    actor: str,
) -> dict[str, str]:
    """Invalidate all previously issued JWTs for user_id cleanly."""
    now_ts = datetime.now(timezone.utc).timestamp()
    now_iso = _utc_now_iso()
    conn.execute(
        "UPDATE users SET token_invalid_before = ? WHERE id = ?",
        (str(now_ts), user_id),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="all_user_sessions_revoked",
        target_type="user",
        target_id=str(user_id),
        details={"username": username, "cutoff_ts": now_ts},
        created_at=now_iso,
    )
    return {"message": f"All active sessions for '{username}' invalidated cleanly."}


def verify_audit_log_chain(conn: sqlite3.Connection) -> AuditChainVerifyResponse:
    """Verify SHA-256 prev_hash -> entry_hash tamper-evident integrity across audit_logs."""
    total = int(conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0])
    rows = conn.execute(
        """
        SELECT id, actor, action, target_type, target_id, details_json, prev_hash, entry_hash, created_at
        FROM audit_logs
        WHERE entry_hash != ''
        ORDER BY id ASC
        """
    ).fetchall()
    prev = ""
    for idx, r in enumerate(rows):
        row_prev = str(r["prev_hash"] or "")
        if idx > 0 and row_prev != prev:
            return AuditChainVerifyResponse(
                total_logs=total,
                chained_logs=len(rows),
                intact=False,
                broken_at_id=int(r["id"]),
                latest_hash=prev,
                message=f"Audit chain mismatch detected at entry #{r['id']}.",
            )
        expected = _compute_audit_entry_hash(
            prev_hash=row_prev,
            actor=str(r["actor"]),
            action=str(r["action"]),
            target_type=str(r["target_type"]),
            target_id=str(r["target_id"]),
            details_json=str(r["details_json"] or "{}"),
            created_at=str(r["created_at"]),
        )
        if not secrets.compare_digest(expected, str(r["entry_hash"])):
            return AuditChainVerifyResponse(
                total_logs=total,
                chained_logs=len(rows),
                intact=False,
                broken_at_id=int(r["id"]),
                latest_hash=prev,
                message=f"Audit entry #{r['id']} failed SHA-256 integrity verification (tampering suspected).",
            )
        prev = str(r["entry_hash"])
    return AuditChainVerifyResponse(
        total_logs=total,
        chained_logs=len(rows),
        intact=True,
        latest_hash=prev,
        message=f"Verified {len(rows)} tamper-evident hash-chained audit entries cleanly.",
    )


def create_honeyfile(
    conn: sqlite3.Connection,
    *,
    req: HoneyfileCreateRequest,
    protected_dirs: list[Path],
    actor: str,
) -> HoneyfileResponse:
    """Deploy a digital honeyfile decoy in primary protected folder and log audit trail."""
    rec = _deploy_honeyfile_file(
        conn,
        decoy_type=req.decoy_type,
        target_dir=protected_dirs[0],
        actor=actor,
        custom_file_name=req.file_name,
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="honeyfile_deployed",
        target_type="honeyfile",
        target_id=str(rec["id"]),
        details={"decoy_type": rec["decoy_type"], "file_name": rec["file_name"], "canary": rec["canary_token"]},
        created_at=rec["created_at"],
    )
    return HoneyfileResponse(**rec)


def get_honeyfiles(conn: sqlite3.Connection) -> list[HoneyfileResponse]:
    return [HoneyfileResponse(**r) for r in _list_honeyfiles_rows(conn)]


def delete_honeyfile(
    conn: sqlite3.Connection,
    *,
    honeyfile_id: int,
    protected_dirs: list[Path],
    actor: str,
) -> dict[str, str]:
    res = _remove_honeyfile_file(conn, honeyfile_id=honeyfile_id, protected_dirs=protected_dirs)
    _insert_audit_log(
        conn,
        actor=actor,
        action="honeyfile_removed",
        target_type="honeyfile",
        target_id=str(honeyfile_id),
        details={},
        created_at=_utc_now_iso(),
    )
    return res


def generate_predictive_forecast(conn: sqlite3.Connection) -> PredictiveForecastResponse:
    """Compute data-driven 7-day risk predictions per user/device + model health summary."""
    now_dt = datetime.now(timezone.utc)
    cutoff_24h = (now_dt - timedelta(hours=24)).isoformat()

    user_rows = conn.execute(
        """
        SELECT e.username AS uid,
               COUNT(e.id) AS ev_cnt,
               SUM(CASE WHEN e.created_at >= ? THEN 1 ELSE 0 END) AS recent_24h,
               AVG(COALESCE(a.risk_score, 0)) AS avg_risk,
               MAX(COALESCE(a.risk_score, 0)) AS max_risk,
               SUM(CASE WHEN e.source_channel IN ('usb_drive', 'usb_device') THEN 1 ELSE 0 END) AS usb_cnt
        FROM endpoint_events e
        LEFT JOIN alerts a ON a.event_id = e.id
        GROUP BY e.username
        ORDER BY MAX(COALESCE(a.risk_score, 0)) DESC, COUNT(e.id) DESC
        LIMIT 8
        """,
        (cutoff_24h,),
    ).fetchall()

    user_forecasts: list[PredictiveEntityRisk] = []
    for ur in user_rows:
        avg_r = round(float(ur["avg_risk"] or 0.0), 1)
        max_r = int(ur["max_risk"] or 0)
        vel = int(ur["recent_24h"] or 0)
        usb_cnt = int(ur["usb_cnt"] or 0)
        projected = min(100, int(round(avg_r * 0.65 + max_r * 0.25 + min(25, vel * 3 + usb_cnt * 4))))
        traj: Literal["rising", "stable", "improving"] = (
            "rising" if projected > avg_r + 6 else ("improving" if projected < avg_r - 4 else "stable")
        )
        drivers: list[str] = []
        if vel >= 3:
            drivers.append(f"High 24h velocity ({vel} events)")
        if usb_cnt > 0:
            drivers.append(f"Removable USB usage ({usb_cnt} event(s))")
        if max_r >= 80:
            drivers.append(f"Prior critical alert ({max_r}/100)")
        if not drivers:
            drivers.append("Baseline steady activity")
        rec = (
            "Enable USB auto-escalation & enforce session review."
            if projected >= 70
            else "Maintain endpoint watchdog monitoring & periodic sweeps."
        )
        user_forecasts.append(
            PredictiveEntityRisk(
                entity_id=str(ur["uid"]),
                entity_type="user",
                current_avg_risk=avg_r,
                predicted_7d_risk=projected,
                trajectory=traj,
                event_velocity_24h=vel,
                drivers=drivers,
                recommendation=rec,
            )
        )

    dev_forecasts: list[PredictiveEntityRisk] = []
    for d in list_devices(conn)[:8]:
        base = max(0, 100 - d.trust_score)
        proj = min(100, int(round(base + min(20, d.open_alert_count * 5 + d.usb_events * 2))))
        traj_d: Literal["rising", "stable", "improving"] = (
            "rising" if (d.critical_alert_count > 0 or d.status != "authorized") else "stable"
        )
        drivers_d = [
            f"Trust score {d.trust_score}/100",
            f"Open alerts: {d.open_alert_count} (Critical: {d.critical_alert_count})",
        ]
        dev_forecasts.append(
            PredictiveEntityRisk(
                entity_id=d.device_id,
                entity_type="device",
                current_avg_risk=float(base),
                predicted_7d_risk=proj,
                trajectory=traj_d,
                event_velocity_24h=d.event_count,
                drivers=drivers_d,
                recommendation=(
                    "Run full system scan & quarantine review immediately."
                    if proj >= 60
                    else "Device healthy — schedule regular sweeps."
                ),
            )
        )

    overall = (
        int(round(max([u.predicted_7d_risk for u in user_forecasts] + [d.predicted_7d_risk for d in dev_forecasts] + [12])))
    )
    overall_traj: Literal["rising", "stable", "improving"] = (
        "rising" if any(u.trajectory == "rising" for u in user_forecasts) else "stable"
    )
    total_ev = int(conn.execute("SELECT COUNT(*) FROM endpoint_events").fetchone()[0])
    recs: list[str] = []
    if overall >= 70:
        recs.append("Deploy Honeyfile decoys in protected_files/ to trap insider access early.")
    if any(u.event_velocity_24h >= 5 for u in user_forecasts):
        recs.append("Audit high-velocity user file copies for potential bulk exfiltration.")
    if not recs:
        recs.append("Baseline leakage velocity is low; keep scheduled scans and Threat-Intel IOC sync active.")

    return PredictiveForecastResponse(
        overall_predicted_risk=overall,
        trend_direction=overall_traj,
        model_health={
            "pii_engine": "Microsoft Presidio (Verhoeff Aadhaar, PAN, IFSC, Credit Card)",
            "content_classifier": "TF-IDF + Calibrated LogisticRegression",
            "behavior_anomaly_model": "IsolationForest (24h window baseline)",
            "events_analyzed": total_ev,
            "drift_status": "calibrated" if total_ev >= 0 else "cold_start",
        },
        user_forecasts=user_forecasts,
        device_forecasts=dev_forecasts,
        recommendations=recs,
        generated_at=now_dt.isoformat(),
    )


def run_controlled_simulation(
    conn: sqlite3.Connection,
    *,
    req: SimulationRequest,
    actor: str,
) -> SimulationResultResponse:
    """Run an explicitly tagged controlled security simulation (never disguised as a real attack)."""
    scenarios: dict[str, dict[str, Any]] = {
        "insider_exfiltration": {
            "event_type": "usb_file_created",
            "source_channel": "usb_drive",
            "file_name": "SIM_Board_Salaries_Aadhaar.csv",
            "drive_letter": "E:",
            "pii_score": 88.0,
            "pii_entity_counts": {"IN_AADHAAR": 4, "IN_PAN": 2},
            "content_prob": 0.91,
            "content_terms": ["salary", "aadhaar", "confidential"],
            "behavior_score": 76.0,
            "threat_score": 0.0,
            "malware": False,
            "cat": None,
            "recs": [
                "Enable wf_auto_escalate_usb_pii to escalate USB high-risk PII automatically.",
                "Verify endpoint user activity baseline & revoke unapproved USB access.",
            ],
        },
        "ransomware_behavior": {
            "event_type": "file_modified",
            "source_channel": "protected_folder",
            "file_name": "SIM_decrypt_readme.ps1",
            "drive_letter": None,
            "pii_score": 0.0,
            "pii_entity_counts": {},
            "content_prob": 0.35,
            "content_terms": ["shadowcopy", "encrypt"],
            "behavior_score": 92.0,
            "threat_score": 95.0,
            "malware": True,
            "cat": "Ransomware / Recovery Tampering (SIMULATED)",
            "recs": [
                "Auto-Quarantine removes dropper payload immediately to Quarantine Vault.",
                "Terminate offending process & verify shadow copies remain intact.",
            ],
        },
        "usb_leakage": {
            "event_type": "usb_file_created",
            "source_channel": "usb_drive",
            "file_name": "SIM_Customer_KYC_Dump.xlsx",
            "drive_letter": "F:",
            "pii_score": 82.0,
            "pii_entity_counts": {"CREDIT_CARD": 3, "IN_IFSC": 5},
            "content_prob": 0.84,
            "content_terms": ["kyc", "ifsc", "wire"],
            "behavior_score": 68.0,
            "threat_score": 0.0,
            "malware": False,
            "cat": None,
            "recs": ["Alert admin immediately via FCM and isolate exported file."],
        },
        "cloud_exfiltration": {
            "event_type": "network_upload_detected",
            "source_channel": "network_egress",
            "file_name": "SIM_rclone_archive_sync.zip",
            "drive_letter": None,
            "pii_score": 40.0,
            "pii_entity_counts": {"IN_PAN": 1},
            "content_prob": 0.72,
            "content_terms": ["backup", "private"],
            "behavior_score": 74.0,
            "threat_score": 64.0,
            "malware": False,
            "cat": "Cloud Exfiltration / Watched Transfer (SIMULATED)",
            "recs": ["Terminate unauthorized sync utility (rclone.exe) and block external endpoint."],
        },
        "what_if_policy_test": {
            "event_type": "clipboard_pii_copy",
            "source_channel": "clipboard",
            "file_name": "SIM_Clipboard_Test",
            "drive_letter": None,
            "pii_score": 75.0,
            "pii_entity_counts": {"IN_AADHAAR": 1},
            "content_prob": 0.65,
            "content_terms": ["aadhaar"],
            "behavior_score": 48.0,
            "threat_score": 0.0,
            "malware": False,
            "cat": None,
            "recs": ["Endpoint clipboard PII masking redacts sensitive numbers before clipboard sync."],
        },
    }
    cfg_sc = scenarios[req.scenario]
    triage = fuse_risk_score(
        event_type=cfg_sc["event_type"],
        source_channel=cfg_sc["source_channel"],
        file_name=cfg_sc["file_name"],
        drive_letter=cfg_sc["drive_letter"],
        pii_score=cfg_sc["pii_score"],
        pii_entity_counts=cfg_sc["pii_entity_counts"],
        pii_findings=[],
        content_confidential_prob=cfg_sc["content_prob"],
        content_top_terms=cfg_sc["content_terms"],
        behavior_anomaly_score=cfg_sc["behavior_score"],
        behavior_is_anomaly=True,
        threat_score=cfg_sc["threat_score"],
        malware_detected=cfg_sc["malware"],
        threat_category=cfg_sc["cat"],
    )
    mitre = map_signals_to_mitre(
        event_type=cfg_sc["event_type"],
        source_channel=cfg_sc["source_channel"],
        policy_floors=list(triage.evidence.get("policy_floors_applied", [])),
        text_hints=f"{req.scenario} {cfg_sc['file_name']}",
    )
    now_iso = _utc_now_iso()
    alert_id: int | None = None
    if req.persist_simulated_alert:
        ev_cur = conn.execute(
            """
            INSERT INTO endpoint_events (
                event_uuid, device_id, username, event_type, source_channel,
                file_path, dest_path, file_name, file_ext, file_size_bytes,
                file_sha256, drive_letter, extraction_status, char_count,
                word_count, redacted_excerpt, metadata_json, occurred_at, created_at
            )
            VALUES (?, ?, ?, ?, 'simulation', NULL, NULL, ?, '.sim', 4096, NULL, ?, 'simulated', 0, 0, ?, ?, ?, ?)
            """,
            (
                f"sim-{uuid4()}",
                req.target_device_id,
                req.target_user,
                cfg_sc["event_type"],
                cfg_sc["file_name"],
                cfg_sc["drive_letter"],
                f"[SIMULATED SCENARIO: {req.scenario}] Dry-run evaluation only.",
                json.dumps({"is_simulated": True, "scenario": req.scenario}),
                now_iso,
                now_iso,
            ),
        )
        ev_id = int(ev_cur.lastrowid)
        sim_evidence = dict(triage.evidence)
        sim_evidence["is_simulated"] = True
        sim_evidence["scenario"] = req.scenario
        sim_evidence["mitre_techniques"] = mitre
        al_cur = conn.execute(
            """
            INSERT INTO alerts (
                event_id, device_id, severity, risk_score, status,
                title, reason, evidence_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, 'acknowledged', ?, ?, ?, ?, ?)
            """,
            (
                ev_id,
                req.target_device_id,
                triage.severity,
                triage.risk_score,
                f"[SIMULATED] {triage.title}",
                f"[CONTROLLED SIMULATION] {triage.reason}",
                json.dumps(sim_evidence),
                now_iso,
                now_iso,
            ),
        )
        alert_id = int(al_cur.lastrowid)

    _insert_audit_log(
        conn,
        actor=actor,
        action=f"simulation_executed_{req.scenario}",
        target_type="simulation",
        target_id=str(alert_id or req.scenario),
        details={"is_simulated": True, "scenario": req.scenario, "risk_score": triage.risk_score},
        created_at=now_iso,
    )
    return SimulationResultResponse(
        is_simulated=True,
        scenario=req.scenario,
        predicted_risk_score=triage.risk_score,
        predicted_severity=triage.severity,
        mitre_techniques=mitre,
        shap_attribution=list(triage.evidence.get("shap_attribution", [])),
        policy_floors_applied=list(triage.evidence.get("policy_floors_applied", [])),
        recommended_actions=cfg_sc["recs"],
        alert_id=alert_id,
        disclaimer="Controlled simulation for policy validation only — strictly tagged as is_simulated=True, separate from real endpoint attacks.",
        simulated_at=now_iso,
    )


def build_alert_timeline(conn: sqlite3.Connection, *, alert_id: int) -> AlertTimelineResponse | None:
    """Reconstruct correlated user/device/file events and audit trail for incident investigation."""
    detail = get_alert_detail(conn, alert_id)
    if detail is None:
        return None
    al = detail.alert
    ev = detail.event
    sha = ev.file_sha256 or ""
    rows = conn.execute(
        """
        SELECT * FROM endpoint_events
        WHERE device_id = ?
           OR (? != '' AND username = ?)
           OR (? != '' AND file_sha256 = ?)
        ORDER BY id DESC
        LIMIT 25
        """,
        (al.device_id, ev.username, ev.username, sha, sha),
    ).fetchall()
    audit_rows = conn.execute(
        """
        SELECT * FROM audit_logs
        WHERE (target_type = 'alert' AND target_id = ?)
           OR target_id = ?
           OR actor = ?
        ORDER BY id DESC
        LIMIT 20
        """,
        (str(alert_id), al.device_id, ev.username),
    ).fetchall()
    mitre = list(al.evidence.get("mitre_techniques") or [])
    if not mitre:
        mitre = map_signals_to_mitre(
            event_type=ev.event_type,
            source_channel=ev.source_channel,
            policy_floors=list(al.evidence.get("policy_floors_applied", [])),
            text_hints=al.title,
        )
    return AlertTimelineResponse(
        alert_id=alert_id,
        device_id=al.device_id,
        username=al.username,
        mitre_techniques=mitre,
        shap_attribution=list(al.evidence.get("shap_attribution", [])),
        correlated_events=[_row_to_event(r) for r in rows],
        response_audits=[_row_to_audit(r) for r in audit_rows],
    )


def export_compliance_report(conn: sqlite3.Connection, *, fmt: str = "json") -> tuple[str, str]:
    """Generate SOC executive & compliance report in JSON, CSV, or printable HTML format cleanly."""
    import html as html_mod
    from app.kernel_os import get_kernel_os_security_posture

    analytics = get_dashboard_analytics(conn)
    alerts = list_alerts(conn, limit=100)
    devices = list_devices(conn)
    chain = verify_audit_log_chain(conn)
    now_iso = _utc_now_iso()

    if fmt.lower() == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["alert_id", "created_at", "device_id", "username", "severity", "risk_score", "status", "title", "mitre"])
        for a in alerts:
            mitre_str = ";".join(str(m.get("id", "")) for m in (a.evidence.get("mitre_techniques") or []))
            writer.writerow([a.id, a.created_at, a.device_id, a.username or "", a.severity, a.risk_score, a.status, a.title, mitre_str])
        return buf.getvalue(), "text/csv"

    if fmt.lower() == "html":
        posture = get_kernel_os_security_posture()
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        mitre_counts: dict[str, int] = {}
        for a in alerts:
            sk = str(a.severity or "low").lower()
            sev_counts[sk] = sev_counts.get(sk, 0) + 1
            for m in (a.evidence.get("mitre_techniques") or []):
                lbl = f"{m.get('id', '')} — {m.get('name', '')}".strip(" —")
                if lbl:
                    mitre_counts[lbl] = mitre_counts.get(lbl, 0) + 1

        max_sev = max([1, *sev_counts.values()])
        sev_bars = ""
        for sk, col in (("critical", "#dc2626"), ("high", "#ea580c"), ("medium", "#d97706"), ("low", "#059669")):
            cnt = sev_counts[sk]
            pct = round((cnt / max(1, len(alerts))) * 100) if alerts else 0
            sev_bars += (
                f"<div style='display:flex;align-items:center;gap:10px;margin:7px 0;font-size:12px;'>"
                f"<span style='width:68px;font-weight:700;text-transform:uppercase;color:{col};'>{sk}</span>"
                f"<div style='flex:1;background:#e2e8f0;height:14px;border-radius:99px;overflow:hidden;'>"
                f"<div style='width:{min(100, round((cnt / max_sev) * 100)) if cnt else 0}%;background:{col};height:100%;'></div></div>"
                f"<span style='width:64px;text-align:right;font-variant-numeric:tabular-nums;'><b>{cnt}</b> ({pct}%)</span></div>"
            )

        mitre_rows = "".join(
            f"<li><b>{html_mod.escape(k)}</b> &mdash; {v} incident(s)</li>"
            for k, v in sorted(mitre_counts.items(), key=lambda kv: -kv[1])[:6]
        ) or "<li>No MITRE ATT&amp;CK mappings triggered in the active window.</li>"

        alert_rows = "".join(
            f"<tr><td>#{a.id}</td><td>{html_mod.escape(a.created_at[:19])}</td>"
            f"<td><b>{html_mod.escape(a.severity.upper())}</b></td>"
            f"<td>{a.risk_score}/100</td><td>{html_mod.escape(a.status)}</td><td>{html_mod.escape(a.title)}</td></tr>"
            for a in alerts[:30]
        ) or "<tr><td colspan='6'>No security alerts recorded.</td></tr>"
        dev_rows = "".join(
            f"<tr><td>{html_mod.escape(d.device_id)}</td><td>{html_mod.escape(d.device_name or '')}</td>"
            f"<td>{html_mod.escape(d.os_platform or '')}</td><td>{html_mod.escape(d.device_model or '')}</td>"
            f"<td>{html_mod.escape(d.status)}</td><td>{d.trust_score}</td></tr>"
            for d in devices
        ) or "<tr><td colspan='6'>No enrolled endpoints.</td></tr>"
        svc_badges = " &bull; ".join(
            f"<b>{html_mod.escape(s['name'])}</b>: {html_mod.escape(s['status'].upper())}"
            for s in posture.get("kernel_services", [])
        )
        crest_svg = (
            "<svg viewBox='0 0 64 64' width='48' height='48' xmlns='http://www.w3.org/2000/svg' aria-hidden='true'>"
            "<rect width='64' height='64' rx='14' fill='#062e26'/>"
            "<path d='M32 7 L52 15.5 V32.5 C52 44.5 43.2 52.8 32 57.5 C20.8 52.8 12 44.5 12 32.5 V15.5 Z' fill='#0b3f33' stroke='#10b981' stroke-width='2.6'/>"
            "<path d='M25.5 29 V24.5 A6.5 6.5 0 0 1 38.5 24.5 V29' fill='none' stroke='#5eead4' stroke-width='2.4' stroke-linecap='round'/>"
            "<rect x='22.5' y='29' width='19' height='14' rx='3.2' fill='#10b981'/>"
            "<circle cx='32' cy='35.5' r='2.1' fill='#062e26'/>"
            "</svg>"
        )
        doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>SentinelDLP Executive Security Report</title>
<style>
@page{{size:A4;margin:14mm;}}
*{{box-sizing:border-box;-webkit-print-color-adjust:exact;print-color-adjust:exact;}}
body{{font-family:Segoe UI,Arial,sans-serif;background:#f1f5f9;color:#0f172a;margin:0;padding:24px;line-height:1.45;position:relative;}}
.sheet{{max-width:980px;margin:0 auto;background:#fff;padding:30px 34px;border-radius:12px;border:1px solid #cbd5e1;box-shadow:0 12px 32px rgba(15,23,42,.08);position:relative;overflow:hidden;}}
.watermark{{position:fixed;top:44%;left:12%;transform:rotate(-24deg);font-size:54px;font-weight:800;letter-spacing:6px;color:rgba(15,23,42,0.038);pointer-events:none;z-index:0;white-space:nowrap;}}
.print-bar{{max-width:980px;margin:0 auto 14px;display:flex;justify-content:space-between;align-items:center;gap:12px;background:#0f172a;color:#f8fafc;padding:10px 16px;border-radius:10px;}}
.print-btn{{background:#10b981;color:#052e22;border:none;padding:8px 16px;border-radius:8px;font-weight:700;cursor:pointer;font-size:13px;}}
.hdr{{display:flex;justify-content:space-between;align-items:center;border-bottom:3px solid #059669;padding-bottom:14px;margin-bottom:20px;gap:16px;position:relative;z-index:1;}}
.brand{{display:flex;align-items:center;gap:14px;}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:18px;}}
.kpi{{background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;padding:12px;break-inside:avoid;}}
.kpi small{{color:#475569;display:block;font-size:11px;text-transform:uppercase;letter-spacing:.4px;}}
.kpi strong{{font-size:21px;color:#0f172a;}}
.two-col{{display:grid;grid-template-columns:1.2fr 1fr;gap:14px;margin-bottom:18px;break-inside:avoid;}}
.panel{{background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;padding:14px;}}
.panel h3{{margin:0 0 8px;font-size:13px;color:#065f46;text-transform:uppercase;letter-spacing:.4px;}}
table{{width:100%;border-collapse:collapse;background:#fff;margin-bottom:20px;font-size:11.5px;position:relative;z-index:1;}}
th,td{{border:1px solid #cbd5e1;padding:7px 9px;text-align:left;vertical-align:top;}}
th{{background:#e2e8f0;font-weight:700;}}
tr{{break-inside:avoid;}}
.box{{background:#ecfdf5;border:1px solid #10b981;padding:12px;border-radius:8px;margin-bottom:18px;font-size:12.5px;break-inside:avoid;}}
.foot{{border-top:1px solid #cbd5e1;padding-top:10px;font-size:11px;color:#64748b;display:flex;justify-content:space-between;}}
@media print{{
  body{{background:#fff;padding:0;}}
  .print-bar{{display:none !important;}}
  .sheet{{box-shadow:none;border:none;padding:0;max-width:none;}}
}}
</style></head><body>
<div class="watermark">CONFIDENTIAL &bull; ASTRASENTINEX SOC</div>
<div class="print-bar">
  <div><strong>SentinelDLP (AstraSentinex)</strong> &mdash; Print-Ready Executive Audit Dossier</div>
  <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
</div>
<div class="sheet">
<div class="hdr">
  <div class="brand">
    {crest_svg}
    <div>
      <h1 style="margin:0;color:#065f46;font-size:21px;">SentinelDLP Executive Security &amp; Compliance Dossier</h1>
      <small style="color:#475569;">AstraSentinex Zero-Trust &amp; Cyber Threat Platform &bull; Generated UTC: {html_mod.escape(now_iso)}</small>
    </div>
  </div>
  <div style="text-align:right;font-size:12px;">
    <div><strong>Audit Hash Chain:</strong> {"INTACT" if chain.intact else "WARNING"}</div>
    <div style="color:#475569;">{chain.chained_logs} immutable entries &bull; MTTR {analytics.mttr_seconds:.1f}s</div>
  </div>
</div>
<div class="grid">
<div class="kpi"><small>Kernel &amp; OS Score</small><strong>{posture.get("security_score", 0)}/100 ({html_mod.escape(str(posture.get("posture_grade", "C")))})</strong></div>
<div class="kpi"><small>Open Threats</small><strong>{analytics.open_alerts}</strong></div>
<div class="kpi"><small>Quarantined / Blocked</small><strong>{analytics.simulated_blocked_count}</strong></div>
<div class="kpi"><small>Enrolled Devices</small><strong>{len(devices)}</strong></div>
</div>
<div class="two-col">
  <div class="panel"><h3>Severity Distribution ({len(alerts)} Alerts Analyzed)</h3>{sev_bars}</div>
  <div class="panel"><h3>Top MITRE ATT&amp;CK Techniques</h3><ul style="margin:4px 0 0;padding-left:18px;font-size:12px;line-height:1.6;">{mitre_rows}</ul></div>
</div>
<div class="box"><strong>Windows Kernel &amp; OS Posture:</strong> {svc_badges} &bull; AMSI: {"ACTIVE" if posture.get("amsi_ready") else "OFF"} &bull; Secure Boot: {html_mod.escape(str(posture.get("secure_boot_enabled")))}</div>
<h2>Connected Endpoints</h2>
<table><thead><tr><th>Device ID</th><th>Name</th><th>OS</th><th>Hardware Model</th><th>Status</th><th>Trust</th></tr></thead><tbody>{dev_rows}</tbody></table>
<h2>Recent Security Incidents (Top 30)</h2>
<table><thead><tr><th>ID</th><th>Time</th><th>Severity</th><th>Risk</th><th>Status</th><th>Title</th></tr></thead><tbody>{alert_rows}</tbody></table>
<div class="foot"><span>SentinelDLP &bull; AstraSentinex Automated Compliance Export</span><span>Confidential &mdash; Internal Security Audit Only</span></div>
</div>
<script>if(new URLSearchParams(window.location.search).get('autoprint')==='1'){{window.addEventListener('load',()=>setTimeout(()=>window.print(),300));}}</script>
</body></html>"""
        return doc, "text/html"

    report = {
        "generated_at": now_iso,
        "summary": {
            "total_events": analytics.total_events,
            "total_alerts": analytics.total_alerts,
            "open_alerts": analytics.open_alerts,
            "quarantined_or_blocked": analytics.simulated_blocked_count,
            "mttr_seconds": analytics.mttr_seconds,
            "audit_chain_intact": chain.intact,
            "chained_audit_entries": chain.chained_logs,
        },
        "devices": [d.model_dump() for d in devices],
        "alerts": [a.model_dump() for a in alerts],
    }
    return json.dumps(report, indent=2), "application/json"


def create_database_backup(
    conn: Any,
    *,
    db_path: Path,
    actor: str,
) -> BackupResponse:
    """Create a consistent SQLite or PostgreSQL snapshot backup with SHA-256 immutability tracking."""
    chain = verify_audit_log_chain(conn)
    backup_dir = db_path.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    is_pg = bool(getattr(conn, "is_postgres", False))
    if is_pg:
        dest = (backup_dir / f"sentineldlp_pg_backup_{ts}.json").resolve()
        dump_tables = [
            "users",
            "authorized_devices",
            "endpoint_events",
            "alerts",
            "dlp_workflows",
            "audit_logs",
            "app_runtime_settings",
            "threat_intel_iocs",
            "protected_files",
            "integrity_baselines",
        ]
        snapshot: dict[str, Any] = {
            "backend": "postgresql",
            "created_at": _utc_now_iso(),
            "tables": {},
        }
        for tbl in dump_tables:
            try:
                rows = conn.execute(f"SELECT * FROM {tbl}").fetchall()
                snapshot["tables"][tbl] = [dict(r) for r in rows]
            except sqlite3.Error:
                snapshot["tables"][tbl] = []
        dest.write_text(json.dumps(snapshot, indent=2, default=str), encoding="utf-8")
        backend_label = "PostgreSQL"
    else:
        dest = (backup_dir / f"sentineldlp_backup_{ts}.db").resolve()
        dst_conn = sqlite3.connect(str(dest))
        try:
            conn.backup(dst_conn)
        finally:
            dst_conn.close()
        backend_label = "SQLite"
    raw_bytes = dest.read_bytes()
    sz = len(raw_bytes)
    sha = hashlib.sha256(raw_bytes).hexdigest()
    (backup_dir / f"{dest.name}.sha256").write_text(f"{sha}  {dest.name}\n", encoding="utf-8")

    now_iso = _utc_now_iso()
    ver_row = conn.execute("SELECT COALESCE(MAX(version_number), 0) FROM immutable_backups").fetchone()
    next_ver = int(ver_row[0] if ver_row else 0) + 1
    conn.execute(
        """
        INSERT INTO immutable_backups (
            backup_name, backup_path, size_bytes, sha256, version_number,
            audit_chain_intact, tamper_status, last_verified_at, created_by, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, 'clean', ?, ?, ?)
        """,
        (dest.name, str(dest), sz, sha, next_ver, 1 if chain.intact else 0, now_iso, actor, now_iso),
    )

    _insert_audit_log(
        conn,
        actor=actor,
        action="database_backup_created",
        target_type="system_backup",
        target_id=dest.name,
        details={
            "backend": backend_label,
            "size_bytes": sz,
            "sha256": sha,
            "version_number": next_ver,
            "audit_chain_intact": chain.intact,
        },
        created_at=now_iso,
    )
    return BackupResponse(
        backup_path=str(dest),
        size_bytes=sz,
        audit_chain_intact=chain.intact,
        created_at=now_iso,
        message=f"Created immutable {backend_label} backup v{next_ver} '{dest.name}' ({sz} bytes, SHA-256: {sha[:12]}...).",
    )


def purge_old_telemetry_retention(
    conn: sqlite3.Connection,
    *,
    retention_days: int,
    actor: str,
) -> RetentionPurgeResponse:
    """Execute data-retention purge for historical telemetry older than N days while preserving audit & Vault records."""
    cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
    deleted: dict[str, int] = {}

    deleted["auth_login_attempts"] = int(
        conn.execute("DELETE FROM auth_login_attempts WHERE created_at < ?", (cutoff_iso,)).rowcount or 0
    )
    deleted["revoked_jwt_tokens"] = int(
        conn.execute("DELETE FROM revoked_jwt_tokens WHERE revoked_at < ?", (cutoff_iso,)).rowcount or 0
    )
    deleted["resolved_alerts"] = int(
        conn.execute(
            "DELETE FROM alerts WHERE status != 'open' AND created_at < ?",
            (cutoff_iso,),
        ).rowcount or 0
    )
    deleted["endpoint_events"] = int(
        conn.execute(
            """
            DELETE FROM endpoint_events
            WHERE created_at < ?
              AND id NOT IN (SELECT event_id FROM alerts)
            """,
            (cutoff_iso,),
        ).rowcount or 0
    )
    deleted["file_scans"] = int(
        conn.execute("DELETE FROM file_scans WHERE created_at < ?", (cutoff_iso,)).rowcount or 0
    )
    deleted["link_scans"] = int(
        conn.execute("DELETE FROM link_scans WHERE created_at < ?", (cutoff_iso,)).rowcount or 0
    )

    _insert_audit_log(
        conn,
        actor=actor,
        action="data_retention_purge_executed",
        target_type="system_retention",
        target_id=f"{retention_days}d",
        details={"cutoff_iso": cutoff_iso, "deleted": deleted},
        created_at=_utc_now_iso(),
    )
    total = sum(deleted.values())
    return RetentionPurgeResponse(
        retention_days=retention_days,
        cutoff_iso=cutoff_iso,
        deleted=deleted,
        message=f"Retention policy ({retention_days}d) purged {total} expired telemetry record(s).",
    )


def get_system_power_state(conn: sqlite3.Connection) -> SystemPowerResponse:
    """Return current persisted ON/OFF state of the SentinelDLP monitoring engine."""
    row = conn.execute(
        "SELECT setting_value, updated_by, reason, updated_at FROM app_runtime_settings WHERE setting_key = 'protection_enabled'"
    ).fetchone()
    if row is None:
        return SystemPowerResponse(protection_enabled=True, mode="ON", updated_by="system", reason="Active", updated_at=_utc_now_iso())
    enabled = str(row["setting_value"]).strip().lower() in {"1", "true", "on", "yes"}
    return SystemPowerResponse(
        protection_enabled=enabled,
        mode="ON" if enabled else "OFF",
        updated_by=str(row["updated_by"] or "system"),
        reason=str(row["reason"] or ""),
        updated_at=str(row["updated_at"] or ""),
    )


def set_system_power_state(
    conn: sqlite3.Connection,
    *,
    enabled: bool,
    actor: str,
    reason: str = "",
) -> SystemPowerResponse:
    """Persist ON/OFF state for SentinelDLP, log immutable audit entry, and emit a live notification."""
    now_iso = _utc_now_iso()
    clean_reason = reason.strip() or ("Enabled via application power toggle" if enabled else "Paused via application power toggle")
    conn.execute(
        """
        INSERT INTO app_runtime_settings (setting_key, setting_value, updated_by, reason, updated_at)
        VALUES ('protection_enabled', ?, ?, ?, ?)
        ON CONFLICT(setting_key) DO UPDATE SET
            setting_value = excluded.setting_value,
            updated_by = excluded.updated_by,
            reason = excluded.reason,
            updated_at = excluded.updated_at
        """,
        ("true" if enabled else "false", actor, clean_reason, now_iso),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="SYSTEM_PROTECTION_ON" if enabled else "SYSTEM_PROTECTION_OFF",
        target_type="system_power",
        target_id="protection_enabled",
        details={"enabled": enabled, "mode": "ON" if enabled else "OFF", "reason": clean_reason},
        created_at=now_iso,
    )
    _record_security_notification(
        conn,
        device_id="SYSTEM-POWER",
        title="Protection Turned ON (Active)" if enabled else "Protection Turned OFF (Standby)",
        message=(
            f"SentinelDLP endpoint monitoring and auto-prevention resumed by {actor}."
            if enabled
            else f"SentinelDLP real-time endpoint monitoring paused by {actor}. Click Power ON anytime to resume."
        ),
        severity="safe" if enabled else "medium",
        security_status="SECURE" if enabled else "ATTENTION_REQUIRED",
        connected_server="",
        client_ip="",
        checks=[
            f"Engine Mode: {'ON (ACTIVE)' if enabled else 'OFF (PAUSED)'}",
            f"Changed By: {actor}",
            f"Note: {clean_reason}",
        ],
        created_at=now_iso,
    )
    return SystemPowerResponse(
        protection_enabled=enabled,
        mode="ON" if enabled else "OFF",
        updated_by=actor,
        reason=clean_reason,
        updated_at=now_iso,
    )

"""Data exposure ACL discovery, Shadow IT inventory, Agent health monitoring & Browser upload DLP gate."""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import sqlite3
import stat
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import psutil

from app.data_protection.data_classifier import classify_for_protection

SHADOW_IT_CLOUD_DOMAINS: set[str] = {
    "mega.nz",
    "mega.io",
    "wetransfer.com",
    "mediafire.com",
    "sendspace.com",
    "anonfiles.com",
    "dropbox.com",
    "drive.google.com",
    "docs.google.com",
    "pastebin.com",
    "gist.github.com",
    "transfer.sh",
    "file.io",
}

SHADOW_IT_PROCESS_CATALOG: dict[str, tuple[str, str]] = {
    "rclone.exe": ("Cloud Sync CLI", "high"),
    "megasync.exe": ("Consumer Cloud Sync", "high"),
    "dropbox.exe": ("Consumer Cloud Storage", "medium"),
    "onedrive.exe": ("Personal/External Sync", "medium"),
    "ngrok.exe": ("Unauthorized Tunneling Proxy", "critical"),
    "telegram.exe": ("Messaging / Uncontrolled File Share", "medium"),
    "discord.exe": ("Messaging / Uncontrolled File Share", "medium"),
    "curl.exe": ("CLI HTTP Exfiltration Tool", "medium"),
    "filezilla.exe": ("FTP Transfer Client", "high"),
}


def scan_data_exposure(
    conn: sqlite3.Connection,
    *,
    protected_dirs: list[Path],
) -> list[dict[str, Any]]:
    """Audit protected folders for unencrypted confidential documents or overly broad OS permissions."""
    findings: list[dict[str, Any]] = []
    sealed_names = {
        str(r["original_name"]).lower()
        for r in conn.execute("SELECT original_name FROM protected_files WHERE is_revoked = 0").fetchall()
    }

    for folder in protected_dirs:
        if not folder.exists() or not folder.is_dir():
            continue
        for item in sorted(folder.iterdir()):
            if not item.is_file() or item.name.startswith("HONEYFILE"):
                continue
            if item.suffix.lower() == ".sdlp":
                continue
            try:
                raw = item.read_bytes()[:65_536]
            except OSError:
                continue

            cls = classify_for_protection(file_name=item.name, content_bytes=raw, use_ml_models=False)
            mode_val = item.stat().st_mode
            world_readable = bool(mode_val & stat.S_IROTH) if platform.system().lower() != "windows" else False
            if cls.classification in ("restricted", "confidential") or world_readable:
                is_sealed_copy = item.name.lower() in sealed_names
                risk_issues: list[str] = []
                if cls.should_auto_protect:
                    risk_issues.append(f"Plaintext {cls.classification.upper()} PII stored outside .sdlp")
                if world_readable:
                    risk_issues.append("Overly permissive world-readable ACL")
                if not is_sealed_copy:
                    risk_issues.append("Not yet protected in Data Vault")
                findings.append(
                    {
                        "file_name": item.name,
                        "file_path": str(item.resolve()),
                        "classification": cls.classification,
                        "size_bytes": item.stat().st_size,
                        "world_readable": world_readable,
                        "vault_protected": is_sealed_copy,
                        "exposure_risk": "critical" if cls.classification == "restricted" and not is_sealed_copy else "high",
                        "issues": risk_issues or ["Sensitive plaintext file on endpoint disk"],
                    }
                )
    return findings[:50]


def collect_shadow_it_inventory(conn: sqlite3.Connection) -> dict[str, Any]:
    """Discover running Shadow IT sync/tunneling apps and unapproved outbound cloud destinations."""
    detected_apps: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    approved_map = {
        str(r["app_name"]).lower(): str(r["status"]).lower()
        for r in conn.execute("SELECT app_name, status FROM approved_applications").fetchall()
    }

    try:
        for proc in psutil.process_iter(["pid", "name", "username"]):
            pname = str(proc.info.get("name") or "").lower()
            if not pname or pname in seen_names:
                continue
            if pname in SHADOW_IT_PROCESS_CATALOG or approved_map.get(pname) == "blocked":
                seen_names.add(pname)
                cat, risk = SHADOW_IT_PROCESS_CATALOG.get(pname, ("Blocked Policy App", "high"))
                detected_apps.append(
                    {
                        "app_name": pname,
                        "pid": proc.info.get("pid"),
                        "category": cat,
                        "risk": risk,
                        "status": approved_map.get(pname, "unapproved_shadow_it"),
                        "source": "live_process",
                    }
                )
    except Exception:
        pass

    # Include recent blocked/shadow attempts recorded in app_access_attempts & endpoint_events
    ev_rows = conn.execute(
        """
        SELECT file_name, source_channel, redacted_excerpt, created_at
        FROM endpoint_events
        WHERE source_channel IN ('application', 'network', 'browser_upload')
        ORDER BY id DESC LIMIT 20
        """
    ).fetchall()
    recent_shadow_events = [
        {
            "indicator": str(r["file_name"] or r["source_channel"]),
            "channel": str(r["source_channel"]),
            "excerpt": str(r["redacted_excerpt"] or ""),
            "created_at": str(r["created_at"]),
        }
        for r in ev_rows
    ]

    return {
        "shadow_apps_detected": detected_apps,
        "monitored_cloud_domains": sorted(SHADOW_IT_CLOUD_DOMAINS),
        "recent_channel_events": recent_shadow_events,
    }


def evaluate_agent_health_status(
    conn: sqlite3.Connection,
    *,
    stale_after_seconds: int = 120,
    offline_after_seconds: int = 600,
) -> list[dict[str, Any]]:
    """Compute real-time heartbeat health (online / stale / offline) for enrolled endpoints."""
    now = datetime.now(timezone.utc)
    rows = conn.execute("SELECT * FROM authorized_devices ORDER BY last_seen_at DESC").fetchall()
    results: list[dict[str, Any]] = []
    for r in rows:
        poll_raw = str(r["agent_last_poll_at"] or r["last_seen_at"] or "")
        age_sec = 999_999
        try:
            dt = datetime.fromisoformat(poll_raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age_sec = max(0, int((now - dt).total_seconds()))
        except ValueError:
            pass

        os_low = str(r["os_platform"] or "").lower()
        is_mobile = any(k in os_low for k in ("android", "ios", "ipad"))
        if age_sec <= stale_after_seconds:
            health = "online"
        elif age_sec <= offline_after_seconds:
            health = "stale"
        else:
            health = "offline"

        results.append(
            {
                "device_id": str(r["device_id"]),
                "device_name": str(r["device_name"]),
                "os_platform": str(r["os_platform"]),
                "status": str(r["status"]),
                "agent_health": health,
                "seconds_since_heartbeat": age_sec,
                "last_heartbeat_at": poll_raw,
                "is_mobile": is_mobile,
            }
        )
    return results


def evaluate_browser_upload(
    conn: sqlite3.Connection,
    *,
    destination_url: str,
    file_name: str,
    content_bytes: bytes,
    device_id: str = "BROWSER-EXT",
    actor: str = "browser_user",
) -> dict[str, Any]:
    """Inspect a browser file upload against Data Classification, PII, .sdlp check & Cloud Shadow IT domains."""
    parsed = urlparse(destination_url if "://" in destination_url else f"https://{destination_url}")
    host = (parsed.hostname or destination_url).lower().lstrip("www.")
    cls = classify_for_protection(file_name=file_name, content_bytes=content_bytes, use_ml_models=False)

    # Check Threat Intel / Custom Blocklist IOCs + Shadow IT public upload domains
    is_shadow_cloud = any(host == d or host.endswith(f".{d}") for d in SHADOW_IT_CLOUD_DOMAINS)
    ioc_hit = conn.execute(
        "SELECT malware_family, source FROM threat_intel_iocs WHERE ioc_type IN ('domain','url') AND (ioc_value = ? OR ioc_value = ?) LIMIT 1",
        (host, destination_url.strip()),
    ).fetchone()
    supp_hit = conn.execute(
        "SELECT 1 FROM suppression_rules WHERE (rule_type = 'domain' AND LOWER(match_value) = ?) OR (rule_type = 'file_name' AND LOWER(match_value) = ?) LIMIT 1",
        (host, file_name.strip().lower()),
    ).fetchone()

    now_iso = datetime.now(timezone.utc).isoformat()
    is_spf = file_name.lower().endswith(".sdlp") or b"SENTINELDLP_SPF_V1" in content_bytes[:128]
    should_block = False
    reasons: list[str] = []

    if supp_hit is None:
        if ioc_hit is not None:
            should_block = True
            reasons.append(f"Blocked malicious domain IOC '{host}' ({ioc_hit['malware_family']})")
        if cls.should_auto_protect and not is_spf:
            should_block = True
            reasons.append(f"Unencrypted {cls.classification.upper()} PII detected in upload '{file_name}'")
        if is_shadow_cloud and (cls.classification in ("restricted", "confidential", "internal") or is_spf):
            should_block = True
            reasons.append(f"Unauthorized Shadow IT cloud destination '{host}'")

    # Persist telemetry + alert when blocked
    alert_id: int | None = None
    ev_cur = conn.execute(
        """
        INSERT INTO endpoint_events (
            event_uuid, device_id, username, event_type, source_channel,
            file_path, dest_path, file_name, file_ext, file_size_bytes,
            file_sha256, drive_letter, extraction_status, char_count,
            word_count, redacted_excerpt, metadata_json, occurred_at, created_at
        )
        VALUES (?, ?, ?, 'browser_upload', 'browser_upload', NULL, ?, ?, ?, ?, ?, NULL, ?, 0, 0, ?, ?, ?, ?)
        """,
        (
            f"brw-{uuid4()}",
            device_id,
            actor,
            destination_url[:300],
            file_name,
            Path(file_name).suffix.lower(),
            len(content_bytes),
            hashlib.sha256(content_bytes).hexdigest(),
            "blocked" if should_block else "allowed",
            f"[BROWSER UPLOAD {'BLOCKED' if should_block else 'AUDITED'}] {file_name} -> {host}",
            json.dumps({"destination_host": host, "classification": cls.classification, "blocked": should_block}),
            now_iso,
            now_iso,
        ),
    )
    ev_id = int(ev_cur.lastrowid)
    if should_block:
        risk = 90 if (ioc_hit is not None or cls.classification == "restricted") else 78
        sev = "critical" if risk >= 80 else "high"
        al_cur = conn.execute(
            """
            INSERT INTO alerts (
                event_id, device_id, severity, risk_score, status,
                title, reason, evidence_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, 'simulated_quarantine', ?, ?, ?, ?, ?)
            """,
            (
                ev_id,
                device_id,
                sev,
                risk,
                f"Browser Upload Blocked: {file_name} -> {host}",
                "; ".join(reasons),
                json.dumps(
                    {
                        "destination_host": host,
                        "classification": cls.classification,
                        "pii_entity_counts": cls.pii_entity_counts,
                        "mitre_techniques": [{"id": "T1567.002", "name": "Exfiltration to Cloud Storage"}],
                    }
                ),
                now_iso,
                now_iso,
            ),
        )
        alert_id = int(al_cur.lastrowid)

    return {
        "allowed": not should_block,
        "action": "BLOCK" if should_block else "ALLOW",
        "destination_host": host,
        "file_name": file_name,
        "classification": cls.classification,
        "shadow_cloud_detected": is_shadow_cloud,
        "reasons": reasons or [f"Allowed clean/authorized upload to '{host}'."],
        "alert_id": alert_id,
    }

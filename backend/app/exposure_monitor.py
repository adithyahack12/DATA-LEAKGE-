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

    # Record live extension telemetry & scan/block counters cleanly
    ext_id = (device_id or "BROWSER-EXTENSION").strip() or "BROWSER-EXTENSION"
    dev_row = conn.execute(
        "SELECT device_id, device_name, device_category, browser_agent, os_platform, connected_server, client_ip FROM authorized_devices WHERE device_id = ?",
        (ext_id,),
    ).fetchone()
    is_mobile = False
    default_browser_lbl = "Chrome/Edge MV3"
    if dev_row is not None:
        cat_blob = f"{dev_row['device_category'] or ''} {dev_row['os_platform'] or ''} {ext_id}".lower()
        is_mobile = any(k in cat_blob for k in ("phone", "tablet", "android", "ios", "ipad", "mobile"))
        b_raw = str(dev_row["browser_agent"] or "").strip()
        default_browser_lbl = b_raw or ("Mobile Browser Upload Guard" if is_mobile else "Desktop Browser Upload Guard")

    existing_ext = conn.execute(
        "SELECT scanned_uploads, blocked_uploads FROM extension_heartbeats WHERE extension_id = ?",
        (ext_id,),
    ).fetchone()
    if existing_ext is None:
        conn.execute(
            """
            INSERT INTO extension_heartbeats (
                extension_id, browser_name, extension_version, backend_url,
                last_page_host, client_ip, scanned_uploads, blocked_uploads, last_seen_at, created_at
            )
            VALUES (?, ?, '1.1.0', ?, ?, ?, 1, ?, ?, ?)
            """,
            (
                ext_id,
                default_browser_lbl,
                str(dev_row["connected_server"] or "") if dev_row is not None else "",
                host[:256],
                str(dev_row["client_ip"] or "") if dev_row is not None else "",
                1 if should_block else 0,
                now_iso,
                now_iso,
            ),
        )
    else:
        conn.execute(
            """
            UPDATE extension_heartbeats
            SET last_page_host = ?, scanned_uploads = scanned_uploads + 1,
                blocked_uploads = blocked_uploads + ?, last_seen_at = ?
            WHERE extension_id = ?
            """,
            (host[:256], 1 if should_block else 0, now_iso, ext_id),
        )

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
            json.dumps(
                {
                    "destination_host": host,
                    "classification": cls.classification,
                    "blocked": should_block,
                    "mobile_endpoint": is_mobile,
                }
            ),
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
                        "source_channel": "browser_upload",
                        "mobile_endpoint": is_mobile,
                        "mitre_techniques": [{"id": "T1567.002", "name": "Exfiltration to Cloud Storage"}],
                    }
                ),
                now_iso,
                now_iso,
            ),
        )
        alert_id = int(al_cur.lastrowid)
        try:
            from app.services import notify_connected_devices_on_threat

            notify_connected_devices_on_threat(
                conn,
                source_device_id=device_id,
                title=f"Browser Upload Blocked ({device_id}): {file_name}",
                message=f"Blocked sensitive upload '{file_name}' -> '{host}'. {'; '.join(reasons)}",
                severity=sev,
                security_status="POLICY BLOCKED",
                connected_server=host,
                checks=[f"Channel: browser_upload", f"Destination: {host}", f"Risk: {risk}/100"],
                created_at=now_iso,
            )
        except Exception:
            pass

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


def record_browser_extension_heartbeat(
    conn: sqlite3.Connection,
    *,
    extension_id: str,
    browser_name: str,
    extension_version: str,
    backend_url: str = "",
    last_page_host: str = "",
    client_ip: str = "",
) -> dict[str, Any]:
    """Persist or update live heartbeat status from a Chrome/Edge SentinelDLP extension."""
    now_iso = datetime.now(timezone.utc).isoformat()
    ext_id = (extension_id or "CHROME-EXTENSION").strip()[:128]
    safe_host = last_page_host.strip()[:256]
    if "://" in safe_host:
        safe_host = (urlparse(safe_host).hostname or safe_host)[:256]
    existing = conn.execute(
        "SELECT scanned_uploads, blocked_uploads, created_at FROM extension_heartbeats WHERE extension_id = ?",
        (ext_id,),
    ).fetchone()
    if existing is None:
        conn.execute(
            """
            INSERT INTO extension_heartbeats (
                extension_id, browser_name, extension_version, backend_url,
                last_page_host, client_ip, scanned_uploads, blocked_uploads, last_seen_at, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?)
            """,
            (
                ext_id,
                browser_name.strip()[:128] or "Chrome/Edge MV3",
                extension_version.strip()[:32] or "1.0.0",
                backend_url.strip()[:256],
                safe_host,
                client_ip.strip()[:64],
                now_iso,
                now_iso,
            ),
        )
        scanned = 0
        blocked = 0
    else:
        conn.execute(
            """
            UPDATE extension_heartbeats
            SET browser_name = ?, extension_version = ?, backend_url = ?,
                last_page_host = CASE WHEN ? != '' THEN ? ELSE last_page_host END,
                client_ip = CASE WHEN ? != '' THEN ? ELSE client_ip END,
                last_seen_at = ?
            WHERE extension_id = ?
            """,
            (
                browser_name.strip()[:128] or "Chrome/Edge MV3",
                extension_version.strip()[:32] or "1.0.0",
                backend_url.strip()[:256],
                safe_host,
                safe_host,
                client_ip.strip()[:64],
                client_ip.strip()[:64],
                now_iso,
                ext_id,
            ),
        )
        scanned = int(existing["scanned_uploads"])
        blocked = int(existing["blocked_uploads"])

    return {
        "extension_id": ext_id,
        "browser_name": browser_name.strip()[:128] or "Chrome/Edge MV3",
        "extension_version": extension_version.strip()[:32] or "1.0.0",
        "backend_url": backend_url.strip()[:256],
        "last_page_host": safe_host,
        "client_ip": client_ip.strip()[:64],
        "scanned_uploads": scanned,
        "blocked_uploads": blocked,
        "health": "online",
        "seconds_since_heartbeat": 0,
        "last_seen_at": now_iso,
    }


def sync_device_browser_upload_guard(
    conn: Any,
    *,
    device_id: str,
    device_name: str = "",
    device_category: str = "",
    browser_name: str = "",
    backend_url: str = "",
    last_page_host: str = "",
    client_ip: str = "",
) -> dict[str, Any]:
    """Automatically bind or refresh Browser Upload DLP Guard for a connected device."""
    clean_id = (device_id or "").strip()[:128]
    if not clean_id:
        return {}
    cat_low = (device_category or "").strip().lower()
    is_mob = any(k in cat_low or k in clean_id.lower() for k in ("phone", "tablet", "android", "ios", "ipad", "mobile"))
    resolved_browser = (
        browser_name.strip()
        or ("Mobile Browser Upload Guard" if is_mob else "Endpoint Browser Upload Guard")
    )
    host_val = last_page_host.strip()
    if not host_val and backend_url.strip():
        host_val = (urlparse(backend_url.strip()).hostname or "")
    return record_browser_extension_heartbeat(
        conn,
        extension_id=clean_id,
        browser_name=resolved_browser,
        extension_version="1.1.0",
        backend_url=backend_url,
        last_page_host=host_val,
        client_ip=client_ip,
    )


def sync_all_connected_devices_browser_guards(conn: Any) -> int:
    """Ensure every currently authorized connected device has an active Browser Upload Guard registration."""
    rows = conn.execute(
        """
        SELECT device_id, device_name, device_category, os_platform, browser_agent, connected_server, client_ip
        FROM authorized_devices
        WHERE status = 'authorized'
        """
    ).fetchall()
    count = 0
    for r in rows:
        cat = str(r["device_category"] or "").strip()
        os_plat = str(r["os_platform"] or "").strip()
        browser_raw = str(r["browser_agent"] or "").strip()
        if not browser_raw:
            is_m = any(k in f"{cat} {os_plat}".lower() for k in ("phone", "tablet", "android", "ios", "mobile"))
            browser_raw = "Mobile Browser Upload Guard" if is_m else "Desktop Browser Upload Guard"
        sync_device_browser_upload_guard(
            conn,
            device_id=str(r["device_id"]),
            device_name=str(r["device_name"] or ""),
            device_category=cat or os_plat,
            browser_name=browser_raw,
            backend_url=str(r["connected_server"] or ""),
            client_ip=str(r["client_ip"] or ""),
        )
        count += 1
    return count


def get_browser_extension_status(
    conn: sqlite3.Connection,
    *,
    stale_after_seconds: int = 90,
    offline_after_seconds: int = 300,
) -> dict[str, Any]:
    """Return aggregated browser extension connection health and upload guard counters across connected devices."""
    now = datetime.now(timezone.utc)
    rows = conn.execute("SELECT * FROM extension_heartbeats ORDER BY last_seen_at DESC").fetchall()
    dev_rows = conn.execute(
        "SELECT device_id, device_name, device_category, os_platform FROM authorized_devices"
    ).fetchall()
    dev_map = {str(d["device_id"]): d for d in dev_rows}
    items: list[dict[str, Any]] = []
    online_count = 0
    total_scanned = 0
    total_blocked = 0
    best_health = "not_connected"
    rank = {"online": 3, "stale": 2, "offline": 1, "not_connected": 0}

    for r in rows:
        ext_id = str(r["extension_id"])
        dev = dev_map.get(ext_id)
        dev_name = str(dev["device_name"] or ext_id) if dev is not None else ""
        dev_cat = str(dev["device_category"] or "") if dev is not None else ""
        os_plat = str(dev["os_platform"] or "") if dev is not None else ""
        is_mob = any(
            k in f"{dev_cat} {os_plat} {ext_id} {r['browser_name']}".lower()
            for k in ("phone", "tablet", "android", "ios", "ipad", "mobile")
        )
        seen_raw = str(r["last_seen_at"] or "")
        age_sec = 999_999
        try:
            dt = datetime.fromisoformat(seen_raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age_sec = max(0, int((now - dt).total_seconds()))
        except ValueError:
            pass
        if age_sec <= stale_after_seconds:
            health = "online"
            online_count += 1
        elif age_sec <= offline_after_seconds:
            health = "stale"
        else:
            health = "offline"
        if rank[health] > rank[best_health]:
            best_health = health
        scanned = int(r["scanned_uploads"] or 0)
        blocked = int(r["blocked_uploads"] or 0)
        total_scanned += scanned
        total_blocked += blocked
        items.append(
            {
                "extension_id": ext_id,
                "browser_name": str(r["browser_name"]),
                "extension_version": str(r["extension_version"]),
                "backend_url": str(r["backend_url"]),
                "last_page_host": str(r["last_page_host"]),
                "client_ip": str(r["client_ip"]),
                "scanned_uploads": scanned,
                "blocked_uploads": blocked,
                "health": health,
                "seconds_since_heartbeat": age_sec,
                "last_seen_at": seen_raw,
                "device_name": dev_name,
                "device_category": dev_cat,
                "os_platform": os_plat,
                "is_mobile": is_mob,
            }
        )

    return {
        "status": best_health,
        "online_count": online_count,
        "total_registered": len(items),
        "total_scanned_uploads": total_scanned,
        "total_blocked_uploads": total_blocked,
        "extensions": items,
    }

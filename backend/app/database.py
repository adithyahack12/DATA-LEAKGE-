"""SQLite persistence layer and schema management."""

from contextlib import contextmanager
import sqlite3
from pathlib import Path
from typing import Iterator

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS endpoint_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uuid TEXT NOT NULL UNIQUE,
    device_id TEXT NOT NULL,
    username TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_channel TEXT NOT NULL,
    file_path TEXT,
    dest_path TEXT,
    file_name TEXT,
    file_ext TEXT,
    file_size_bytes INTEGER,
    file_sha256 TEXT,
    drive_letter TEXT,
    extraction_status TEXT,
    char_count INTEGER NOT NULL DEFAULT 0,
    word_count INTEGER NOT NULL DEFAULT 0,
    redacted_excerpt TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    occurred_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_occurred_at ON endpoint_events(occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_device_id ON endpoint_events(device_id);
CREATE INDEX IF NOT EXISTS idx_events_source_channel ON endpoint_events(source_channel);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL REFERENCES endpoint_events(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL CHECK(risk_score >= 0 AND risk_score <= 100),
    status TEXT NOT NULL DEFAULT 'open',
    title TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS device_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fcm_token TEXT NOT NULL UNIQUE,
    platform TEXT NOT NULL DEFAULT 'android',
    device_label TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_device_tokens_user_id ON device_tokens(user_id);

CREATE TABLE IF NOT EXISTS authorized_devices (
    device_id TEXT PRIMARY KEY,
    device_name TEXT NOT NULL,
    owner_username TEXT NOT NULL,
    os_platform TEXT NOT NULL DEFAULT 'Windows 11',
    status TEXT NOT NULL DEFAULT 'authorized',
    protected_paths_json TEXT NOT NULL DEFAULT '[]',
    monitored_apps_json TEXT NOT NULL DEFAULT '[]',
    registered_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pairing_tokens (
    token TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    owner_username TEXT NOT NULL,
    os_platform TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    expires_at TEXT NOT NULL,
    paired_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dlp_workflows (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    trigger_condition TEXT NOT NULL,
    action_description TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    trigger_count INTEGER NOT NULL DEFAULT 0,
    last_triggered_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS file_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_name TEXT NOT NULL,
    file_ext TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    magic_type TEXT NOT NULL,
    magic_label TEXT NOT NULL,
    entropy REAL NOT NULL DEFAULT 0.0,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    threat_score INTEGER NOT NULL CHECK(threat_score >= 0 AND threat_score <= 100),
    threat_category TEXT NOT NULL,
    findings_json TEXT NOT NULL DEFAULT '[]',
    pii_entity_counts_json TEXT NOT NULL DEFAULT '{}',
    redacted_excerpt TEXT,
    recommendation TEXT NOT NULL,
    scanned_by TEXT NOT NULL,
    event_id INTEGER REFERENCES endpoint_events(id) ON DELETE SET NULL,
    alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_file_scans_created_at ON file_scans(created_at);

CREATE TABLE IF NOT EXISTS link_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    host TEXT NOT NULL,
    scheme TEXT NOT NULL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL,
    threat_score INTEGER NOT NULL CHECK(threat_score >= 0 AND threat_score <= 100),
    threat_category TEXT NOT NULL,
    findings_json TEXT NOT NULL DEFAULT '[]',
    recommendation TEXT NOT NULL,
    scanned_by TEXT NOT NULL,
    event_id INTEGER REFERENCES endpoint_events(id) ON DELETE SET NULL,
    alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_link_scans_created_at ON link_scans(created_at);

CREATE TABLE IF NOT EXISTS system_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    health_score INTEGER NOT NULL CHECK(health_score >= 0 AND health_score <= 100),
    verdict TEXT NOT NULL,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    files_quarantined INTEGER NOT NULL DEFAULT 0,
    processes_scanned INTEGER NOT NULL DEFAULT 0,
    sockets_scanned INTEGER NOT NULL DEFAULT 0,
    startup_items_checked INTEGER NOT NULL DEFAULT 0,
    usb_drives_json TEXT NOT NULL DEFAULT '[]',
    devices_total INTEGER NOT NULL DEFAULT 0,
    devices_revoked INTEGER NOT NULL DEFAULT 0,
    threats_found INTEGER NOT NULL DEFAULT 0,
    report_json TEXT NOT NULL DEFAULT '{}',
    scanned_by TEXT NOT NULL,
    alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_system_scans_created_at ON system_scans(created_at);

CREATE TABLE IF NOT EXISTS threat_intel_iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL UNIQUE,
    malware_family TEXT NOT NULL,
    source TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'critical',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'safe',
    security_status TEXT NOT NULL DEFAULT 'SECURE',
    connected_server TEXT NOT NULL DEFAULT '',
    client_ip TEXT NOT NULL DEFAULT '',
    checks_json TEXT NOT NULL DEFAULT '[]',
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sec_notif_created_at ON security_notifications(created_at);

CREATE TABLE IF NOT EXISTS agent_scan_commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    command_type TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    requested_by TEXT NOT NULL,
    system_scan_id INTEGER REFERENCES system_scans(id) ON DELETE SET NULL,
    result_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_agent_cmd_device_status ON agent_scan_commands(device_id, status);

CREATE TABLE IF NOT EXISTS honeyfiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canary_token TEXT NOT NULL UNIQUE,
    decoy_type TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    trigger_count INTEGER NOT NULL DEFAULT 0,
    last_triggered_at TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_jwt_tokens (
    jti TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT 'logout'
);

CREATE TABLE IF NOT EXISTS auth_login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    client_ip TEXT NOT NULL DEFAULT '',
    succeeded INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_login_attempts_user_time ON auth_login_attempts(username, created_at);
"""


def connect_sqlite(db_path: Path | str) -> sqlite3.Connection:
    """Open a configured SQLite connection with foreign keys and WAL mode."""
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path_str, check_same_thread=False, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    if path_str != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def init_db(db_path: Path | str) -> None:
    """Initialize SQLite schema if tables do not already exist."""
    conn = connect_sqlite(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        existing_cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(authorized_devices)").fetchall()
        }
        if "client_ip" not in existing_cols:
            conn.execute(
                "ALTER TABLE authorized_devices ADD COLUMN client_ip TEXT NOT NULL DEFAULT ''"
            )
        if "connected_server" not in existing_cols:
            conn.execute(
                "ALTER TABLE authorized_devices ADD COLUMN connected_server TEXT NOT NULL DEFAULT ''"
            )
        if "agent_last_poll_at" not in existing_cols:
            conn.execute(
                "ALTER TABLE authorized_devices ADD COLUMN agent_last_poll_at TEXT NOT NULL DEFAULT ''"
            )
        sys_cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(system_scans)").fetchall()
        }
        if "target_device_id" not in sys_cols:
            conn.execute(
                "ALTER TABLE system_scans ADD COLUMN target_device_id TEXT NOT NULL DEFAULT ''"
            )
        user_cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "token_invalid_before" not in user_cols:
            conn.execute(
                "ALTER TABLE users ADD COLUMN token_invalid_before TEXT NOT NULL DEFAULT ''"
            )
        audit_cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(audit_logs)").fetchall()
        }
        if "prev_hash" not in audit_cols:
            conn.execute(
                "ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''"
            )
        if "entry_hash" not in audit_cols:
            conn.execute(
                "ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''"
            )
        now_iso = "2026-12-21T00:00:00+00:00"
        default_workflows = [
            (
                "wf_revoked_device_block",
                "Zero-Trust Revoked Device Escalation",
                "Any event from a REVOKED device",
                "Force Critical (92+) alert & log policy block",
                1,
            ),
            (
                "wf_ondevice_pii_masking",
                "On-Device Indian PII Redaction",
                "Aadhaar, PAN, IFSC, or Credit Card detected",
                "Mask sensitive values on endpoint before ingest",
                1,
            ),
            (
                "wf_auto_quarantine_protected",
                "Auto-Quarantine AI Virus & Critical Files",
                "AI-detected malware/virus or protected folder risk_score >= 85",
                "Automatically move entire infected/critical file into Quarantine Vault (quarantine_demo/)",
                1,
            ),
            (
                "wf_auto_escalate_usb_pii",
                "Auto-Escalate USB PII Exfiltration",
                "USB file write containing Aadhaar or PAN",
                "Escalate alert priority & record SOC audit event",
                0,
            ),
        ]
        for wf_id, name, trig, act, enabled in default_workflows:
            conn.execute(
                """
                INSERT OR IGNORE INTO dlp_workflows
                    (id, name, trigger_condition, action_description, enabled, trigger_count, updated_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (wf_id, name, trig, act, enabled, now_iso),
            )
        conn.commit()
    finally:
        conn.close()


@contextmanager
def get_db_connection(db_path: Path | str) -> Iterator[sqlite3.Connection]:
    """Yield a transactional SQLite connection."""
    conn = connect_sqlite(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

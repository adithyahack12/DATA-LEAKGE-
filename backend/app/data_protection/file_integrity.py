"""Data tampering protection (SHA-256 baseline FIM) and automatic clean-version recovery."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any
from uuid import uuid4


def _ensure_within_allowed_dirs(target: Path, allowed_dirs: list[Path]) -> Path:
    resolved = target.expanduser().resolve()
    for base in allowed_dirs:
        base_res = base.expanduser().resolve()
        try:
            resolved.relative_to(base_res)
            return resolved
        except ValueError:
            continue
    raise ValueError(
        f"Path '{resolved}' is outside SentinelDLP protected/demo directories. Write operations restricted to controlled folders."
    )


def baseline_protected_file_integrity(
    conn: sqlite3.Connection,
    *,
    file_path: Path | None,
    file_name: str,
    initial_content: bytes | None,
    allowed_dirs: list[Path],
    vault_dir: Path,
    actor: str,
) -> dict[str, Any]:
    """Register a protected file, capture its SHA-256 fingerprint, and store a clean trusted version."""
    allowed_dirs[0].mkdir(parents=True, exist_ok=True)
    target = file_path if file_path is not None else (allowed_dirs[0] / Path(file_name).name)
    resolved = _ensure_within_allowed_dirs(target, allowed_dirs)

    if initial_content is not None:
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_bytes(initial_content)
        raw = initial_content
    elif resolved.exists() and resolved.is_file():
        raw = resolved.read_bytes()
    else:
        raise FileNotFoundError(f"Protected document '{resolved}' does not exist and no initial_content was provided.")

    sha = hashlib.sha256(raw).hexdigest()
    now_iso = datetime.now(timezone.utc).isoformat()
    versions_dir = (vault_dir.resolve() / "integrity_versions").resolve()
    versions_dir.mkdir(parents=True, exist_ok=True)

    existing = conn.execute(
        "SELECT * FROM integrity_baselines WHERE file_path = ?",
        (str(resolved),),
    ).fetchone()
    if existing is None:
        cur = conn.execute(
            """
            INSERT INTO integrity_baselines (
                file_path, file_name, original_sha256, current_sha256, size_bytes,
                integrity_status, trusted_version_num, last_checked_at, created_by, created_at
            )
            VALUES (?, ?, ?, ?, ?, 'trusted', 1, ?, ?, ?)
            """,
            (str(resolved), resolved.name, sha, sha, len(raw), now_iso, actor, now_iso),
        )
        baseline_id = int(cur.lastrowid)
        ver_num = 1
    else:
        baseline_id = int(existing["id"])
        ver_num = int(existing["trusted_version_num"]) + 1
        conn.execute(
            """
            UPDATE integrity_baselines
            SET original_sha256 = ?, current_sha256 = ?, size_bytes = ?,
                integrity_status = 'trusted', trusted_version_num = ?, last_checked_at = ?
            WHERE id = ?
            """,
            (sha, sha, len(raw), ver_num, now_iso, baseline_id),
        )

    blob_name = f"b{baseline_id}_v{ver_num}_{sha[:12]}_{resolved.name}"
    blob_path = (versions_dir / blob_name).resolve()
    blob_path.relative_to(versions_dir)
    blob_path.write_bytes(raw)

    conn.execute(
        """
        INSERT INTO file_versions
            (baseline_id, version_num, sha256, backup_blob_path, size_bytes, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (baseline_id, ver_num, sha, str(blob_path), len(raw), actor, now_iso),
    )
    row = conn.execute("SELECT * FROM integrity_baselines WHERE id = ?", (baseline_id,)).fetchone()
    assert row is not None
    return _row_to_baseline(row)


def _row_to_baseline(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "file_path": str(row["file_path"]),
        "file_name": str(row["file_name"]),
        "original_sha256": str(row["original_sha256"]),
        "current_sha256": str(row["current_sha256"]),
        "size_bytes": int(row["size_bytes"]),
        "integrity_status": str(row["integrity_status"]),
        "trusted_version_num": int(row["trusted_version_num"]),
        "last_checked_at": str(row["last_checked_at"]),
        "created_by": str(row["created_by"]),
        "created_at": str(row["created_at"]),
    }


def list_integrity_baselines(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM integrity_baselines ORDER BY id DESC").fetchall()
    return [_row_to_baseline(r) for r in rows]


def verify_file_integrity(
    conn: sqlite3.Connection,
    *,
    baseline_id: int,
    actor: str,
    device_id: str = "WIN-ENDPOINT",
) -> dict[str, Any]:
    """Verify current disk SHA-256 against original trusted fingerprint; raise alert on tampering."""
    row = conn.execute("SELECT * FROM integrity_baselines WHERE id = ?", (baseline_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Integrity baseline #{baseline_id} not found.")

    path = Path(str(row["file_path"]))
    now_iso = datetime.now(timezone.utc).isoformat()
    orig_sha = str(row["original_sha256"])

    if not path.exists():
        cur_sha = "MISSING_ON_DISK"
        status_val = "missing"
        sz = 0
    else:
        raw = path.read_bytes()
        cur_sha = hashlib.sha256(raw).hexdigest()
        sz = len(raw)
        status_val = "trusted" if cur_sha == orig_sha else "modified"

    conn.execute(
        """
        UPDATE integrity_baselines
        SET current_sha256 = ?, size_bytes = ?, integrity_status = ?, last_checked_at = ?
        WHERE id = ?
        """,
        (cur_sha, sz, status_val, now_iso, baseline_id),
    )

    alert_id: int | None = None
    alert_title: str | None = None
    if status_val != "trusted":
        alert_title = f"Unauthorized file modification: {row['file_name']}"
        reason = (
            f"Data tampering detected on '{row['file_name']}'. "
            f"Original SHA-256: {orig_sha[:16]}... != Current: {cur_sha[:16]}... (Status: {status_val.upper()})."
        )
        ev_cur = conn.execute(
            """
            INSERT INTO endpoint_events (
                event_uuid, device_id, username, event_type, source_channel,
                file_path, dest_path, file_name, file_ext, file_size_bytes,
                file_sha256, drive_letter, extraction_status, char_count,
                word_count, redacted_excerpt, metadata_json, occurred_at, created_at
            )
            VALUES (?, ?, ?, 'file_tampered', 'file_integrity_monitor', ?, NULL, ?, '', ?, ?, NULL, 'tampered', 0, 0, ?, ?, ?, ?)
            """,
            (
                f"fim-{uuid4()}",
                device_id,
                actor,
                str(path),
                str(row["file_name"]),
                sz,
                cur_sha,
                f"[TAMPER ALERT] {row['file_name']} SHA-256 mismatch.",
                json.dumps({"original_sha256": orig_sha, "current_sha256": cur_sha, "integrity_status": status_val}),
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
            VALUES (?, ?, 'high', 84, 'open', ?, ?, ?, ?, ?)
            """,
            (
                ev_id,
                device_id,
                alert_title,
                reason,
                json.dumps(
                    {
                        "original_sha256": orig_sha,
                        "current_sha256": cur_sha,
                        "integrity_status": status_val,
                        "mitre_techniques": [{"id": "T1565.001", "name": "Stored Data Manipulation"}],
                    }
                ),
                now_iso,
                now_iso,
            ),
        )
        alert_id = int(al_cur.lastrowid)

    updated = conn.execute("SELECT * FROM integrity_baselines WHERE id = ?", (baseline_id,)).fetchone()
    assert updated is not None
    out = _row_to_baseline(updated)
    out["alert_id"] = alert_id
    out["alert_title"] = alert_title
    return out


def simulate_tamper_on_demo_file(
    conn: sqlite3.Connection,
    *,
    baseline_id: int,
    allowed_dirs: list[Path],
    actor: str,
) -> dict[str, Any]:
    """Modify a controlled protected demo file and immediately verify SHA-256 tampering."""
    row = conn.execute("SELECT * FROM integrity_baselines WHERE id = ?", (baseline_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Integrity baseline #{baseline_id} not found.")
    resolved = _ensure_within_allowed_dirs(Path(str(row["file_path"])), allowed_dirs)
    existing = resolved.read_bytes() if resolved.exists() else b""
    tampered = existing + b"\n# [UNAUTHORIZED_TAMPER_TEST] Modified outside approved channel\n"
    resolved.write_bytes(tampered)
    return verify_file_integrity(conn, baseline_id=baseline_id, actor=actor)


def recover_trusted_version(
    conn: sqlite3.Connection,
    *,
    baseline_id: int,
    allowed_dirs: list[Path],
    actor: str,
) -> dict[str, Any]:
    """Restore the last clean verified version of a tampered/modified protected file."""
    row = conn.execute("SELECT * FROM integrity_baselines WHERE id = ?", (baseline_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Integrity baseline #{baseline_id} not found.")
    ver_row = conn.execute(
        "SELECT * FROM file_versions WHERE baseline_id = ? ORDER BY version_num DESC LIMIT 1",
        (baseline_id,),
    ).fetchone()
    if ver_row is None:
        raise FileNotFoundError(f"No clean version snapshot exists for baseline #{baseline_id}.")

    blob_path = Path(str(ver_row["backup_blob_path"]))
    if not blob_path.exists():
        raise FileNotFoundError("Trusted version snapshot file missing from vault.")

    clean_bytes = blob_path.read_bytes()
    clean_sha = hashlib.sha256(clean_bytes).hexdigest()
    if clean_sha != str(ver_row["sha256"]):
        raise ValueError("Clean version snapshot failed SHA-256 pre-recovery verification.")

    dest = _ensure_within_allowed_dirs(Path(str(row["file_path"])), allowed_dirs)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(clean_bytes)

    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        UPDATE integrity_baselines
        SET current_sha256 = ?, size_bytes = ?, integrity_status = 'trusted', last_checked_at = ?
        WHERE id = ?
        """,
        (clean_sha, len(clean_bytes), now_iso, baseline_id),
    )
    updated = conn.execute("SELECT * FROM integrity_baselines WHERE id = ?", (baseline_id,)).fetchone()
    assert updated is not None
    out = _row_to_baseline(updated)
    out["recovered_version"] = int(ver_row["version_num"])
    out["message"] = (
        f"Recovered trusted v{ver_row['version_num']} of '{row['file_name']}' "
        f"(SHA-256 verified: {clean_sha[:14]}...)."
    )
    return out

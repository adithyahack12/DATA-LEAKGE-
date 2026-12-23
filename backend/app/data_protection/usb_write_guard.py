"""Real-time USB device control, write-protection enforcement, and safe demo gate."""

from datetime import datetime, timezone
import hashlib
import json
import platform
import sqlite3
from typing import Any
from uuid import uuid4

from app.data_protection.data_classifier import classify_for_protection

_DRIVE_REMOVABLE = 2


def detect_connected_usb_drives() -> list[dict[str, Any]]:
    """Inspect attached removable USB drives on Windows via Win32 ctypes."""
    if platform.system().lower() != "windows":
        return []
    try:
        import ctypes

        k32 = ctypes.windll.kernel32
        buf = ctypes.create_unicode_buffer(512)
        n = k32.GetLogicalDriveStringsW(511, buf)
        raw = buf.value[:n] if n else ""
        drives = [d for d in raw.split("\x00") if d]
        out: list[dict[str, Any]] = []
        for root in drives:
            if k32.GetDriveTypeW(root) != _DRIVE_REMOVABLE:
                continue
            vol_name = ctypes.create_unicode_buffer(261)
            fs_name = ctypes.create_unicode_buffer(261)
            serial = ctypes.c_uint32(0)
            k32.GetVolumeInformationW(
                root,
                vol_name,
                260,
                ctypes.byref(serial),
                None,
                None,
                fs_name,
                260,
            )
            serial_hex = f"{serial.value:08X}"
            label = vol_name.value.strip() or f"Removable Drive ({root[:2]})"
            usb_id = f"USB-{serial_hex}-{root[:1].upper()}"
            out.append(
                {
                    "usb_id": usb_id,
                    "label": label,
                    "drive_letter": root[:2],
                    "serial_number": serial_hex,
                    "vendor_product": f"Removable {fs_name.value or 'FAT32/NTFS'} ({root[:2]})",
                }
            )
        return out
    except Exception:
        return []


def get_windows_usb_write_policy() -> dict[str, Any]:
    """Read Windows HKLM StorageDevicePolicies WriteProtect state safely."""
    if platform.system().lower() != "windows":
        return {
            "os": platform.system(),
            "kernel_write_protect": False,
            "requires_admin": False,
            "mode": "controlled_application_gate",
            "detail": "USB Write Guard enforcing through SentinelDLP policy gate.",
        }
    try:
        import winreg

        key_path = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, "WriteProtect")
                wp = int(val) == 1
        except FileNotFoundError:
            wp = False
        return {
            "os": "Windows",
            "kernel_write_protect": wp,
            "requires_admin": False,
            "mode": "windows_registry_and_policy_gate" if wp else "controlled_application_gate",
            "detail": (
                "HKLM\\...\\StorageDevicePolicies\\WriteProtect = 1 (OS removable write-protect active)"
                if wp
                else "Registry WriteProtect is 0; SentinelDLP Active USB Write Guard active."
            ),
        }
    except PermissionError:
        return {
            "os": "Windows",
            "kernel_write_protect": False,
            "requires_admin": True,
            "mode": "controlled_demo_enforced",
            "detail": "Administrator elevation required to query/write HKLM StorageDevicePolicies; demo write-gate active.",
        }
    except Exception as exc:
        return {
            "os": "Windows",
            "kernel_write_protect": False,
            "requires_admin": True,
            "mode": "controlled_demo_enforced",
            "detail": str(exc),
        }


def set_windows_usb_write_protect(enable: bool) -> dict[str, Any]:
    """Attempt real Windows HKLM StorageDevicePolicies WriteProtect enforcement."""
    if platform.system().lower() != "windows":
        return {
            "applied_os_registry": False,
            "kernel_write_protect": False,
            "requires_admin": False,
            "mode": "controlled_demo_enforced",
            "message": "Non-Windows host: USB Write Guard enforced inside SentinelDLP demo engine.",
        }
    try:
        import winreg

        key_path = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "WriteProtect", 0, winreg.REG_DWORD, 1 if enable else 0)
        return {
            "applied_os_registry": True,
            "kernel_write_protect": enable,
            "requires_admin": False,
            "mode": "windows_registry_enforced",
            "message": (
                "Windows OS-level USB WriteProtect ENABLED in HKLM StorageDevicePolicies."
                if enable
                else "Windows OS-level USB WriteProtect disabled."
            ),
        }
    except PermissionError:
        return {
            "applied_os_registry": False,
            "kernel_write_protect": False,
            "requires_admin": True,
            "mode": "controlled_demo_enforced",
            "message": (
                "Standard user privileges detected: HKLM kernel USB WriteProtect requires running backend as Administrator. "
                "SentinelDLP Controlled Demo USB Write-Gate remains ACTIVE and blocks unauthorized drives."
            ),
        }
    except Exception as exc:
        return {
            "applied_os_registry": False,
            "kernel_write_protect": False,
            "requires_admin": True,
            "mode": "controlled_demo_enforced",
            "message": f"Registry toggle skipped ({exc}); SentinelDLP USB Write-Gate active.",
        }


def sync_detected_usb_drives(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Sync physically connected USB drives into usb_devices (unknown drives default to 'blocked')."""
    now_iso = datetime.now(timezone.utc).isoformat()
    for drv in detect_connected_usb_drives():
        conn.execute(
            """
            INSERT INTO usb_devices
                (usb_id, label, drive_letter, vendor_product, serial_number, status, blocked_attempts, last_seen_at, created_at)
            VALUES (?, ?, ?, ?, ?, 'blocked', 0, ?, ?)
            ON CONFLICT(usb_id) DO UPDATE SET
                drive_letter = excluded.drive_letter,
                last_seen_at = excluded.last_seen_at
            """,
            (
                drv["usb_id"],
                drv["label"],
                drv["drive_letter"],
                drv["vendor_product"],
                drv["serial_number"],
                now_iso,
                now_iso,
            ),
        )
    return list_usb_devices(conn)


def register_usb_device(
    conn: sqlite3.Connection,
    *,
    usb_id: str,
    label: str,
    drive_letter: str = "U:",
    vendor_product: str = "Removable USB Flash Drive",
    serial_number: str = "",
    status: str = "blocked",
    actor: str = "admin",
) -> dict[str, Any]:
    """Register a removable USB drive as approved or blocked."""
    now_iso = datetime.now(timezone.utc).isoformat()
    clean_id = usb_id.strip() or f"USB-{hashlib.sha256(label.encode()).hexdigest()[:8].upper()}"
    conn.execute(
        """
        INSERT INTO usb_devices
            (usb_id, label, drive_letter, vendor_product, serial_number, status, blocked_attempts, approved_by, last_seen_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
        ON CONFLICT(usb_id) DO UPDATE SET
            label = excluded.label,
            drive_letter = excluded.drive_letter,
            vendor_product = excluded.vendor_product,
            status = excluded.status,
            approved_by = excluded.approved_by,
            last_seen_at = excluded.last_seen_at
        """,
        (
            clean_id,
            label.strip() or clean_id,
            drive_letter.strip() or "U:",
            vendor_product.strip(),
            serial_number.strip(),
            "approved" if status == "approved" else "blocked",
            actor if status == "approved" else None,
            now_iso,
            now_iso,
        ),
    )
    row = conn.execute("SELECT * FROM usb_devices WHERE usb_id = ?", (clean_id,)).fetchone()
    assert row is not None
    return dict(row)


def set_usb_device_status(
    conn: sqlite3.Connection,
    *,
    usb_id: str,
    status: str,
    actor: str,
) -> dict[str, Any]:
    """Approve or block a USB drive for removable file writes."""
    row = conn.execute("SELECT * FROM usb_devices WHERE usb_id = ?", (usb_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"USB device '{usb_id}' not found.")
    norm = "approved" if status == "approved" else "blocked"
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "UPDATE usb_devices SET status = ?, approved_by = ?, last_seen_at = ? WHERE usb_id = ?",
        (norm, actor if norm == "approved" else None, now_iso, usb_id),
    )
    updated = conn.execute("SELECT * FROM usb_devices WHERE usb_id = ?", (usb_id,)).fetchone()
    assert updated is not None
    return dict(updated)


def list_usb_devices(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM usb_devices ORDER BY last_seen_at DESC").fetchall()
    return [dict(r) for r in rows]


def list_usb_write_attempts(conn: sqlite3.Connection, *, limit: int = 40) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM usb_write_attempts ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [
        {
            "id": int(r["id"]),
            "usb_id": str(r["usb_id"]),
            "drive_letter": str(r["drive_letter"]),
            "file_name": str(r["file_name"]),
            "classification": str(r["classification"]),
            "allowed": int(r["allowed"] or 0) == 1,
            "reason": str(r["reason"]),
            "os_enforced": int(r["os_enforced"] or 0) == 1,
            "actor": str(r["actor"]),
            "created_at": str(r["created_at"]),
        }
        for r in rows
    ]


def enforce_usb_write_attempt(
    conn: sqlite3.Connection,
    *,
    usb_id: str,
    drive_letter: str,
    file_name: str,
    content_bytes: bytes,
    actor: str,
    device_id: str = "WIN-ENDPOINT",
) -> dict[str, Any]:
    """Evaluate and enforce removable USB write policy (denies unknown/unapproved USB drives)."""
    now_iso = datetime.now(timezone.utc).isoformat()
    cls = classify_for_protection(file_name=file_name, content_bytes=content_bytes, use_ml_models=False)
    clean_usb = usb_id.strip() or f"UNKNOWN-USB-{drive_letter or 'X'}"
    clean_drv = (drive_letter or "U:").strip().upper()
    if len(clean_drv) == 1:
        clean_drv = f"{clean_drv}:"

    usb_row = conn.execute("SELECT * FROM usb_devices WHERE usb_id = ?", (clean_usb,)).fetchone()
    if usb_row is None:
        # Unknown USB drive auto-registered in blocked posture!
        conn.execute(
            """
            INSERT INTO usb_devices
                (usb_id, label, drive_letter, vendor_product, serial_number, status, blocked_attempts, last_seen_at, created_at)
            VALUES (?, ?, ?, 'Unrecognized Removable Drive', 'UNKNOWN', 'blocked', 0, ?, ?)
            """,
            (clean_usb, f"Unknown USB ({clean_drv})", clean_drv, now_iso, now_iso),
        )
        usb_row = conn.execute("SELECT * FROM usb_devices WHERE usb_id = ?", (clean_usb,)).fetchone()

    assert usb_row is not None
    usb_status = str(usb_row["status"]).lower()
    win_pol = get_windows_usb_write_policy()
    os_enf = bool(win_pol.get("kernel_write_protect", False))

    if usb_status != "approved":
        reason = (
            f"ACCESS DENIED: Write of {cls.classification.upper()} file '{file_name}' "
            f"to unauthorized USB '{clean_usb}' ({clean_drv}) BLOCKED by SentinelDLP USB Write Guard."
        )
        conn.execute(
            "UPDATE usb_devices SET blocked_attempts = blocked_attempts + 1, last_seen_at = ? WHERE usb_id = ?",
            (now_iso, clean_usb),
        )
        conn.execute(
            """
            INSERT INTO usb_write_attempts
                (usb_id, drive_letter, file_name, classification, allowed, reason, os_enforced, actor, created_at)
            VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?)
            """,
            (clean_usb, clean_drv, file_name, cls.classification, reason, 1 if os_enf else 0, actor, now_iso),
        )

        # Raise correlated alert for USB blocked transfer attempt
        ev_cur = conn.execute(
            """
            INSERT INTO endpoint_events (
                event_uuid, device_id, username, event_type, source_channel,
                file_path, dest_path, file_name, file_ext, file_size_bytes,
                file_sha256, drive_letter, extraction_status, char_count,
                word_count, redacted_excerpt, metadata_json, occurred_at, created_at
            )
            VALUES (?, ?, ?, 'usb_write_blocked', 'usb_device_control', NULL, ?, ?, '', ?, ?, ?, 'blocked', 0, 0, ?, ?, ?, ?)
            """,
            (
                f"usbblk-{uuid4()}",
                device_id,
                actor,
                f"{clean_drv}\\{file_name}",
                file_name,
                len(content_bytes),
                hashlib.sha256(content_bytes).hexdigest(),
                clean_drv,
                f"[BLOCKED USB WRITE] {clean_usb} ({clean_drv}) denied.",
                json.dumps({"usb_id": clean_usb, "classification": cls.classification, "os_enforced": os_enf}),
                now_iso,
                now_iso,
            ),
        )
        ev_id = int(ev_cur.lastrowid)
        risk = 92 if cls.should_auto_protect else 78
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
                f"USB Write Blocked on {clean_usb} ({clean_drv})",
                reason,
                json.dumps(
                    {
                        "usb_id": clean_usb,
                        "drive_letter": clean_drv,
                        "classification": cls.classification,
                        "mitre_techniques": [{"id": "T1052.001", "name": "Exfiltration over USB"}],
                    }
                ),
                now_iso,
                now_iso,
            ),
        )
        return {
            "allowed": False,
            "usb_id": clean_usb,
            "usb_status": usb_status,
            "drive_letter": clean_drv,
            "file_name": file_name,
            "classification": cls.classification,
            "os_enforced": os_enf,
            "alert_id": int(al_cur.lastrowid),
            "reason": reason,
        }

    reason = (
        f"ALLOWED: Approved USB drive '{clean_usb}' ({clean_drv}) permitted "
        f"to receive '{file_name}' (audited)."
    )
    conn.execute(
        "UPDATE usb_devices SET last_seen_at = ? WHERE usb_id = ?",
        (now_iso, clean_usb),
    )
    conn.execute(
        """
        INSERT INTO usb_write_attempts
            (usb_id, drive_letter, file_name, classification, allowed, reason, os_enforced, actor, created_at)
        VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
        """,
        (clean_usb, clean_drv, file_name, cls.classification, reason, 1 if os_enf else 0, actor, now_iso),
    )
    return {
        "allowed": True,
        "usb_id": clean_usb,
        "usb_status": usb_status,
        "drive_letter": clean_drv,
        "file_name": file_name,
        "classification": cls.classification,
        "os_enforced": os_enf,
        "alert_id": None,
        "reason": reason,
    }

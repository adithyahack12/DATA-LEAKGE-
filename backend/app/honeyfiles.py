"""Digital Honeyfile deception generator and decoy-trigger correlation engine."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import secrets
import sqlite3
from typing import Any

DECOY_TEMPLATES: dict[str, dict[str, str]] = {
    "confidential_doc": {
        "file_name": "Q4_Acquisition_Confidential_Brief.txt",
        "title": "Fake Confidential Document",
        "body": (
            "INTERNAL BOARD EYES ONLY — STRATEGIC M&A VALUATION\n"
            "Project Titan Acquisition Reserve: INR 420 Cr\n"
            "Authorized Custodian: Finance Committee Only\n"
        ),
    },
    "employee_db": {
        "file_name": "Executive_Payroll_Master_Decoy.csv",
        "title": "Fake Employee PII Database",
        "body": (
            "employee_id,full_name,aadhaar_synthetic,pan_synthetic,salary_ctc\n"
            "EMP-901,Aarav Synthetic,2345 6789 0123,ABCDE1234F,4850000\n"
            "EMP-902,Meera Decoy,3456 7890 1234,BCDEF2345G,5200000\n"
        ),
    },
    "financial_record": {
        "file_name": "Treasury_SWIFT_Settlement_Decoy.csv",
        "title": "Fake Financial Record",
        "body": (
            "settlement_id,account_ifsc,settlement_ref,amount_inr\n"
            "TXN-8841,SBIN0000999,DEC-WIRE-99401,95000000\n"
        ),
    },
    "api_credentials": {
        "file_name": "Production_Cloud_Secrets_Decoy.env.txt",
        "title": "Fake API Credential Decoy",
        "body": (
            "# DO NOT DISTRIBUTE — PRODUCTION INFRASTRUCTURE KEYS (DECOY)\n"
            "AWS_ACCESS_KEY_ID=AKIA_DECOY_TRAP_884201\n"
            "DATABASE_ADMIN_PASSWORD=decoy_trap_credential_do_not_use\n"
        ),
    },
}


def _compute_canary_block(canary_token: str) -> str:
    return f"# SENTINEL_HONEYFILE_CANARY:{canary_token}\n"


def deploy_honeyfile(
    conn: sqlite3.Connection,
    *,
    decoy_type: str,
    target_dir: Path,
    actor: str,
    custom_file_name: str | None = None,
) -> dict[str, Any]:
    """Create a realistic synthetic decoy file inside target_dir and register its canary token + SHA-256."""
    tpl = DECOY_TEMPLATES.get(decoy_type)
    if tpl is None:
        raise ValueError(f"Unsupported decoy_type '{decoy_type}'.")

    root = target_dir.expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    raw_name = Path(custom_file_name.strip()).name if (custom_file_name and custom_file_name.strip()) else tpl["file_name"]
    dest = (root / raw_name).resolve()
    if not dest.is_relative_to(root):
        raise ValueError("Invalid honeyfile path.")
    if dest.exists():
        stem = dest.stem
        suf = dest.suffix
        dest = (root / f"{stem}_{secrets.token_hex(2)}{suf}").resolve()

    canary_token = f"HF-{secrets.token_hex(8).upper()}"
    content = tpl["body"] + _compute_canary_block(canary_token)
    data = content.encode("utf-8")
    dest.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    now_iso = datetime.now(timezone.utc).isoformat()

    cur = conn.execute(
        """
        INSERT INTO honeyfiles (
            canary_token, decoy_type, file_name, file_path, sha256,
            trigger_count, last_triggered_at, created_by, created_at
        )
        VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?)
        """,
        (canary_token, decoy_type, dest.name, str(dest), sha, actor, now_iso),
    )
    return {
        "id": int(cur.lastrowid),
        "canary_token": canary_token,
        "decoy_type": decoy_type,
        "file_name": dest.name,
        "file_path": str(dest),
        "sha256": sha,
        "trigger_count": 0,
        "last_triggered_at": None,
        "created_by": actor,
        "created_at": now_iso,
    }


def list_honeyfiles(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM honeyfiles ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


def remove_honeyfile(
    conn: sqlite3.Connection,
    *,
    honeyfile_id: int,
    protected_dirs: list[Path],
) -> dict[str, str]:
    row = conn.execute("SELECT * FROM honeyfiles WHERE id = ?", (honeyfile_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Honeyfile #{honeyfile_id} not found.")
    p = Path(str(row["file_path"])).resolve()
    allowed = [d.expanduser().resolve() for d in protected_dirs]
    if p.exists() and p.is_file() and any(p.is_relative_to(d) for d in allowed):
        p.unlink()
    conn.execute("DELETE FROM honeyfiles WHERE id = ?", (honeyfile_id,))
    return {"message": f"Honeyfile '{row['file_name']}' deactivated and removed."}


def match_honeyfile_event(
    conn: sqlite3.Connection,
    *,
    event_type: str,
    file_path: str | None,
    dest_path: str | None,
    file_sha256: str | None,
    excerpt_or_text: str | None,
) -> dict[str, Any] | None:
    """Detect unauthorized interaction, copying, movement, or upload of a deployed Honeyfile."""
    rows = conn.execute("SELECT * FROM honeyfiles").fetchall()
    if not rows:
        return None

    now = datetime.now(timezone.utc)
    fp_norm = str(Path(file_path).resolve()).lower() if file_path else ""
    dp_norm = str(Path(dest_path).resolve()).lower() if dest_path else ""
    sha_norm = (file_sha256 or "").strip().lower()
    txt = excerpt_or_text or ""

    for r in rows:
        h_path = str(Path(str(r["file_path"])).resolve()).lower()
        h_sha = str(r["sha256"]).lower()
        token = str(r["canary_token"])

        matched = False
        if token and token in txt:
            matched = True
        elif sha_norm and sha_norm == h_sha:
            matched = True
        elif fp_norm and fp_norm == h_path or dp_norm and dp_norm == h_path:
            # Avoid false self-trigger on initial Watchdog file_created right when deployed
            try:
                dep_dt = datetime.fromisoformat(str(r["created_at"]).replace("Z", "+00:00"))
                age = (now - dep_dt).total_seconds()
            except ValueError:
                age = 999.0
            if event_type == "file_created" and age < 3.5:
                matched = False
            else:
                matched = True

        if matched:
            now_iso = now.isoformat()
            conn.execute(
                "UPDATE honeyfiles SET trigger_count = trigger_count + 1, last_triggered_at = ? WHERE id = ?",
                (now_iso, int(r["id"])),
            )
            return dict(r)
    return None

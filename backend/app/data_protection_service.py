"""Service orchestration for Self-Protecting Files, Zero-Trust Access, Tokenization, Sandbox & Backups."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
from typing import Any

from app.config import Settings
from app.data_protection.access_control import ZeroTrustDecision, verify_zero_trust_access
from app.data_protection.access_revocation import (
    restore_file_access,
    revoke_file_access,
    set_vault_lock_state,
    update_file_policy,
)
from app.data_protection.app_access_control import (
    enforce_application_file_access,
    list_app_access_attempts,
    list_approved_applications,
    upsert_application_policy,
)
from app.data_protection.data_classifier import classify_for_protection
from app.data_protection.file_encryption import (
    decrypt_spf_bytes,
    encrypt_to_spf_bytes,
    parse_spf_header,
    resolve_vault_path,
)
from app.data_protection.file_integrity import (
    baseline_protected_file_integrity,
    list_integrity_baselines,
    recover_trusted_version,
    simulate_tamper_on_demo_file,
    verify_file_integrity,
)
from app.data_protection.key_management import (
    build_key_aad,
    derive_master_kek,
    generate_dek,
    rotate_protected_file_dek,
    unwrap_dek,
    wrap_dek,
)
from app.data_protection.policy_engine import ProtectionPolicy, parse_policy_json
from app.data_protection.secure_viewer import (
    build_sandbox_view,
    detokenize_value,
    tokenize_sensitive_text,
    trace_watermark,
)
from app.data_protection.usb_write_guard import (
    enforce_usb_write_attempt,
    get_windows_usb_write_policy,
    list_usb_devices,
    list_usb_write_attempts,
    register_usb_device,
    set_usb_device_status,
    set_windows_usb_write_protect,
    sync_detected_usb_drives,
)
from app.models import (
    AppAccessCheckRequest,
    AppAccessCheckResponse,
    AppPolicyUpsertRequest,
    DataAccessLogItem,
    DetokenizeResponse,
    ImmutableBackupItem,
    IntegrityBaselineItem,
    IntegrityBaselineRequest,
    ProtectedFileSummary,
    ProtectionPolicyModel,
    SecureViewerSessionResponse,
    SpfInspectResponse,
    TempAccessRequest,
    TokenizeTextResponse,
    UsbDeviceItem,
    UsbRegisterRequest,
    UsbWriteAttemptRequest,
    UsbWriteAttemptResult,
    WatermarkTraceResponse,
    ZeroTrustCheckItem,
)
from app.security import AuthPrincipal
from app.services import _insert_audit_log, _utc_now_iso


def _row_to_protected_summary(row: sqlite3.Row) -> ProtectedFileSummary:
    pol = parse_policy_json(row["policy_json"])
    return ProtectedFileSummary(
        file_id=str(row["file_id"]),
        key_id=str(row["key_id"]),
        key_version=int(row["key_version"]),
        original_name=str(row["original_name"]),
        original_mime=str(row["original_mime"]),
        original_size_bytes=int(row["original_size_bytes"]),
        original_sha256=str(row["original_sha256"]),
        classification=str(row["classification"]),
        policy=ProtectionPolicyModel.model_validate(pol.model_dump()),
        is_revoked=int(row["is_revoked"] or 0) == 1,
        revoked_by=row["revoked_by"],
        revoked_at=row["revoked_at"],
        revocation_reason=row["revocation_reason"],
        is_vault_locked=int(row["is_vault_locked"] or 0) == 1,
        owner_username=str(row["owner_username"]),
        auto_protected=int(row["auto_protected"] or 0) == 1,
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


def _record_data_access_log(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    username: str,
    device_id: str,
    action: str,
    allowed: bool,
    denial_reason: str | None = None,
    checks: list[dict[str, Any]] | None = None,
    watermark_trace: str | None = None,
    client_ip: str = "",
) -> None:
    now_iso = _utc_now_iso()
    conn.execute(
        """
        INSERT INTO data_access_logs
            (file_id, username, device_id, action, allowed, denial_reason, checks_json, watermark_trace, client_ip, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            file_id,
            username,
            device_id,
            action,
            1 if allowed else 0,
            denial_reason,
            json.dumps(checks or []),
            watermark_trace,
            client_ip,
            now_iso,
        ),
    )
    _insert_audit_log(
        conn,
        actor=username,
        action=f"data_protection_{action}_{'allowed' if allowed else 'denied'}",
        target_type="protected_file",
        target_id=file_id,
        details={
            "device_id": device_id,
            "allowed": allowed,
            "denial_reason": denial_reason,
            "watermark_trace": watermark_trace,
        },
        created_at=now_iso,
    )


def protect_bytes_to_vault(
    conn: sqlite3.Connection,
    *,
    file_name: str,
    plaintext: bytes,
    original_mime: str,
    owner_username: str,
    settings: Settings,
    policy_override: ProtectionPolicyModel | None = None,
    auto_classify: bool = True,
    auto_protected: bool = False,
) -> ProtectedFileSummary:
    """Classify, encrypt with AES-256-GCM + envelope DEK, and store portable .sdlp in Vault."""
    cls_res = classify_for_protection(
        file_name=file_name,
        content_bytes=plaintext,
        use_ml_models=auto_classify,
    )
    eff_policy = (
        ProtectionPolicy.model_validate(policy_override.model_dump())
        if policy_override is not None
        else cls_res.recommended_policy
    )

    file_id = f"spf_{secrets.token_hex(8)}"
    key_id = f"key_{secrets.token_hex(8)}"
    key_version = 1
    dek = generate_dek()
    kek = derive_master_kek(settings)
    aad = build_key_aad(file_id=file_id, key_id=key_id, key_version=key_version)
    wrapped_dek = wrap_dek(dek=dek, kek=kek, aad=aad)

    spf_bytes, orig_sha = encrypt_to_spf_bytes(
        file_id=file_id,
        key_id=key_id,
        key_version=key_version,
        original_name=file_name,
        original_mime=original_mime,
        plaintext=plaintext,
        dek=dek,
        classification=cls_res.classification,
        policy=eff_policy,
        owner_username=owner_username,
    )

    vault_dir = settings.resolved_protected_vault_dir()
    blob_path = resolve_vault_path(vault_dir, f"{file_id}.sdlp")
    blob_path.write_bytes(spf_bytes)

    now_iso = _utc_now_iso()
    conn.execute(
        """
        INSERT INTO protected_files (
            file_id, key_id, key_version, original_name, original_mime,
            original_size_bytes, original_sha256, classification, wrapped_dek,
            vault_blob_path, policy_json, is_revoked, is_vault_locked,
            owner_username, auto_protected, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?)
        """,
        (
            file_id,
            key_id,
            key_version,
            Path(file_name).name,
            original_mime or "application/octet-stream",
            len(plaintext),
            orig_sha,
            cls_res.classification,
            wrapped_dek,
            str(blob_path),
            json.dumps(eff_policy.model_dump()),
            owner_username,
            1 if auto_protected else 0,
            now_iso,
            now_iso,
        ),
    )
    _record_data_access_log(
        conn,
        file_id=file_id,
        username=owner_username,
        device_id="SERVER-VAULT",
        action="protected",
        allowed=True,
        checks=[{"check": "classification", "passed": True, "detail": f"Classified as {cls_res.classification}"}],
    )
    row = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    assert row is not None
    return _row_to_protected_summary(row)


def list_protected_files(conn: sqlite3.Connection, *, limit: int = 100) -> list[ProtectedFileSummary]:
    """List encrypted self-protecting .sdlp files in the Intelligent Data Vault."""
    rows = conn.execute(
        "SELECT * FROM protected_files ORDER BY created_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [_row_to_protected_summary(r) for r in rows]


def export_spf_container_bytes(
    conn: sqlite3.Connection,
    *,
    file_id: str,
) -> tuple[str, bytes]:
    """Return raw AES-256-GCM encrypted .sdlp container bytes for portable sharing."""
    row = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Protected file '{file_id}' not found.")
    blob_path = Path(str(row["vault_blob_path"]))
    if not blob_path.exists():
        raise FileNotFoundError(f"Vault container missing on disk for '{file_id}'.")
    orig = Path(str(row["original_name"])).name
    return f"{orig}.sdlp", blob_path.read_bytes()


def inspect_spf_container_service(
    conn: sqlite3.Connection,
    *,
    container_bytes: bytes,
) -> SpfInspectResponse:
    """Inspect .sdlp metadata and check backend Zero-Trust revocation state without decrypting."""
    hdr = parse_spf_header(container_bytes)
    fid = str(hdr["file_id"])
    row = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (fid,)).fetchone()
    pol = parse_policy_json(row["policy_json"] if row is not None else hdr.get("policy"))
    return SpfInspectResponse(
        format=str(hdr["format"]),
        cipher=str(hdr.get("cipher", "AES-256-GCM")),
        file_id=fid,
        key_id=str(hdr["key_id"]),
        key_version=int(hdr["key_version"]),
        original_name=str(hdr.get("original_name", "protected.bin")),
        classification=str(hdr.get("classification", "confidential")),
        owner_username=str(hdr.get("owner_username", "unknown")),
        policy=ProtectionPolicyModel.model_validate(pol.model_dump()),
        backend_is_revoked=bool(row is not None and int(row["is_revoked"] or 0) == 1),
        backend_registered=row is not None,
        created_at=str(hdr.get("created_at", "")),
    )


def open_protected_file_sandbox(
    conn: sqlite3.Connection,
    *,
    file_id: str | None,
    principal: AuthPrincipal,
    device_id: str | None,
    settings: Settings,
    tokenize_output: bool = False,
    container_b64: str | None = None,
    raw_container_bytes: bytes | None = None,
    client_ip: str = "",
) -> SecureViewerSessionResponse:
    """Verify Zero-Trust policy, unwrap DEK, decrypt .sdlp, and return sandboxed watermarked session."""
    container_bytes = raw_container_bytes
    if container_bytes is None and container_b64:
        try:
            container_bytes = base64.b64decode(container_b64.encode("utf-8"))
        except Exception as exc:
            raise ValueError("Invalid base64 encoding for container_b64.") from exc

    hdr: dict[str, Any] | None = None
    if container_bytes is not None:
        hdr = parse_spf_header(container_bytes)
        file_id = str(hdr["file_id"])

    if not file_id:
        raise ValueError("Either file_id or .sdlp container must be provided.")

    row = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    if row is None:
        _record_data_access_log(
            conn,
            file_id=file_id,
            username=principal.actor,
            device_id=(device_id or "").strip(),
            action="open",
            allowed=False,
            denial_reason="Unknown .sdlp file_id — key release denied.",
            client_ip=client_ip,
        )
        return SecureViewerSessionResponse(
            allowed=False,
            file_id=file_id,
            original_name=str(hdr.get("original_name", "unknown") if hdr else "unknown"),
            classification=str(hdr.get("classification", "restricted") if hdr else "restricted"),
            checks=[ZeroTrustCheckItem(check="key_management", passed=False, detail="File key not registered or deleted.")],
            denial_reason="Unknown .sdlp file_id — key release denied.",
        )

    if container_bytes is None:
        blob_path = Path(str(row["vault_blob_path"]))
        if not blob_path.exists():
            raise FileNotFoundError(f"Vault container missing on disk for '{file_id}'.")
        container_bytes = blob_path.read_bytes()
        hdr = parse_spf_header(container_bytes)

    # Check key version freshness so rotated keys invalidate stale copied .sdlp copies!
    policy = parse_policy_json(row["policy_json"])
    if int(hdr["key_version"]) != int(row["key_version"]) or str(hdr["key_id"]) != str(row["key_id"]):
        reason = (
            f"Stale key version v{hdr['key_version']} (active key is v{row['key_version']}). "
            "Key was rotated or superseded."
        )
        checks = [{"check": "key_version", "passed": False, "detail": reason}]
        _record_data_access_log(
            conn,
            file_id=file_id,
            username=principal.actor,
            device_id=(device_id or "").strip(),
            action="open",
            allowed=False,
            denial_reason=reason,
            checks=checks,
            client_ip=client_ip,
        )
        return SecureViewerSessionResponse(
            allowed=False,
            file_id=file_id,
            original_name=str(row["original_name"]),
            classification=str(row["classification"]),
            checks=[ZeroTrustCheckItem(**c) for c in checks],
            denial_reason=reason,
        )

    zt: ZeroTrustDecision = verify_zero_trust_access(
        conn,
        file_row=row,
        username=principal.actor,
        user_role=principal.role,
        device_id=device_id,
        override_policy=policy,
    )
    if not zt.allowed:
        _record_data_access_log(
            conn,
            file_id=file_id,
            username=principal.actor,
            device_id=(device_id or "").strip(),
            action="open",
            allowed=False,
            denial_reason=zt.denial_reason,
            checks=zt.checks,
            client_ip=client_ip,
        )
        return SecureViewerSessionResponse(
            allowed=False,
            file_id=file_id,
            original_name=str(row["original_name"]),
            classification=str(row["classification"]),
            checks=[ZeroTrustCheckItem(**c) for c in zt.checks],
            denial_reason=zt.denial_reason,
        )

    kek = derive_master_kek(settings)
    aad = build_key_aad(
        file_id=file_id,
        key_id=str(row["key_id"]),
        key_version=int(row["key_version"]),
    )
    dek = unwrap_dek(wrapped_dek=str(row["wrapped_dek"]), kek=kek, aad=aad)
    _, plaintext = decrypt_spf_bytes(container_bytes=container_bytes, dek=dek)

    sbx = build_sandbox_view(
        conn,
        plaintext=plaintext,
        original_mime=str(row["original_mime"]),
        username=principal.actor,
        device_id=(device_id or "REGISTERED").strip(),
        file_id=file_id,
        policy=policy,
        settings=settings,
        tokenize_output=tokenize_output,
    )
    _record_data_access_log(
        conn,
        file_id=file_id,
        username=principal.actor,
        device_id=(device_id or "").strip(),
        action="open",
        allowed=True,
        checks=zt.checks,
        watermark_trace=sbx["watermark_trace"],
        client_ip=client_ip,
    )
    return SecureViewerSessionResponse(
        allowed=True,
        file_id=file_id,
        original_name=str(row["original_name"]),
        classification=str(row["classification"]),
        checks=[ZeroTrustCheckItem(**c) for c in zt.checks],
        session_id=sbx["session_id"],
        expires_at=sbx["expires_at"],
        auto_lock_seconds=sbx["auto_lock_seconds"],
        watermark_banner=sbx["watermark_banner"],
        watermark_trace=sbx["watermark_trace"],
        tokenized=sbx["tokenized"],
        tokens_applied=sbx["tokens_applied"],
        restrictions=sbx["restrictions"],
        rendered_content=sbx["rendered_content"],
    )


def revoke_protected_file_service(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    actor: str,
    reason: str,
) -> ProtectedFileSummary:
    updated = revoke_file_access(conn, file_id=file_id, actor=actor, reason=reason)
    _record_data_access_log(
        conn,
        file_id=file_id,
        username=actor,
        device_id="ADMIN-POLICY",
        action="revoke",
        allowed=True,
        checks=[{"check": "revocation", "passed": True, "detail": reason}],
    )
    return _row_to_protected_summary(updated)


def restore_protected_file_service(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    actor: str,
) -> ProtectedFileSummary:
    updated = restore_file_access(conn, file_id=file_id)
    _record_data_access_log(
        conn,
        file_id=file_id,
        username=actor,
        device_id="ADMIN-POLICY",
        action="restore",
        allowed=True,
    )
    return _row_to_protected_summary(updated)


def update_protected_file_policy_service(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    policy_req: ProtectionPolicyModel,
    actor: str,
) -> ProtectedFileSummary:
    pol = ProtectionPolicy.model_validate(policy_req.model_dump())
    updated = update_file_policy(conn, file_id=file_id, policy=pol)
    _record_data_access_log(
        conn,
        file_id=file_id,
        username=actor,
        device_id="ADMIN-POLICY",
        action="policy_update",
        allowed=True,
    )
    return _row_to_protected_summary(updated)


def set_vault_lock_service(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    locked: bool,
    actor: str,
) -> ProtectedFileSummary:
    updated = set_vault_lock_state(conn, file_id=file_id, locked=locked)
    _record_data_access_log(
        conn,
        file_id=file_id,
        username=actor,
        device_id="VAULT-LOCK",
        action="lock" if locked else "unlock",
        allowed=True,
    )
    return _row_to_protected_summary(updated)


def rotate_file_key_service(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    actor: str,
    settings: Settings,
) -> ProtectedFileSummary:
    """Rotate AES-256-GCM DEK and re-encrypt the stored .sdlp vault blob, invalidating stale copies."""
    row = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Protected file '{file_id}' not found.")
    blob_path = Path(str(row["vault_blob_path"]))
    container_bytes = blob_path.read_bytes()

    new_version, new_key_id, old_dek, new_dek = rotate_protected_file_dek(
        conn, file_id=file_id, settings=settings
    )
    _, plaintext = decrypt_spf_bytes(container_bytes=container_bytes, dek=old_dek)
    pol = parse_policy_json(row["policy_json"])
    new_spf, _ = encrypt_to_spf_bytes(
        file_id=file_id,
        key_id=new_key_id,
        key_version=new_version,
        original_name=str(row["original_name"]),
        original_mime=str(row["original_mime"]),
        plaintext=plaintext,
        dek=new_dek,
        classification=str(row["classification"]),
        policy=pol,
        owner_username=str(row["owner_username"]),
    )
    blob_path.write_bytes(new_spf)
    _record_data_access_log(
        conn,
        file_id=file_id,
        username=actor,
        device_id="KEY-ROTATION",
        action="rotate_key",
        allowed=True,
        checks=[{"check": "key_rotation", "passed": True, "detail": f"Rotated DEK to v{new_version}"}],
    )
    updated = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    assert updated is not None
    return _row_to_protected_summary(updated)


def tokenize_text_service(
    conn: sqlite3.Connection,
    *,
    text: str,
    actor: str,
    settings: Settings,
    file_id: str | None = None,
) -> TokenizeTextResponse:
    tokenized, tokens = tokenize_sensitive_text(
        conn, text=text, actor=actor, settings=settings, file_id=file_id
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="data_tokenized",
        target_type="data_tokens",
        target_id=file_id or "inline",
        details={"token_count": len(tokens)},
        created_at=_utc_now_iso(),
    )
    return TokenizeTextResponse(
        tokenized_text=tokenized,
        tokens=tokens,
        token_count=len(tokens),
    )


def detokenize_value_service(
    conn: sqlite3.Connection,
    *,
    token: str,
    principal: AuthPrincipal,
    settings: Settings,
    device_id: str | None = None,
) -> DetokenizeResponse:
    """Enforce RBAC + device trust if device_id passed before revealing original tokenized secret."""
    if device_id:
        dev_row = conn.execute("SELECT * FROM authorized_devices WHERE device_id = ?", (device_id,)).fetchone()
        if dev_row is None or str(dev_row["status"]).lower() == "revoked":
            _record_data_access_log(
                conn,
                file_id=token,
                username=principal.actor,
                device_id=device_id,
                action="detokenize",
                allowed=False,
                denial_reason="Zero-Trust denied detokenization from unregistered or revoked device.",
            )
            raise PermissionError("Zero-Trust denied detokenization: device is unregistered or revoked.")

    original, entity_type = detokenize_value(conn, token=token, settings=settings)
    _record_data_access_log(
        conn,
        file_id=token,
        username=principal.actor,
        device_id=(device_id or "API"),
        action="detokenize",
        allowed=True,
    )
    return DetokenizeResponse(
        token=token,
        entity_type=entity_type,
        original_value=original,
        audited=True,
    )


def trace_leaked_watermark_service(
    conn: sqlite3.Connection,
    *,
    leaked_text: str,
) -> WatermarkTraceResponse:
    extracted = trace_watermark(leaked_text)
    if not extracted:
        return WatermarkTraceResponse(found=False, trace_id=None, matched_access_logs=[])
    trace_code = extracted.split(":")[-1]
    rows = conn.execute(
        "SELECT * FROM data_access_logs WHERE watermark_trace = ? ORDER BY id DESC LIMIT 10",
        (trace_code,),
    ).fetchall()
    return WatermarkTraceResponse(
        found=True,
        trace_id=extracted,
        matched_access_logs=[
            {
                "id": int(r["id"]),
                "file_id": str(r["file_id"]),
                "username": str(r["username"]),
                "device_id": str(r["device_id"]),
                "watermark_trace": r["watermark_trace"],
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ],
    )


def list_data_access_logs(conn: sqlite3.Connection, *, limit: int = 50) -> list[DataAccessLogItem]:
    rows = conn.execute("SELECT * FROM data_access_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    out: list[DataAccessLogItem] = []
    for r in rows:
        try:
            checks = json.loads(r["checks_json"] or "[]")
        except json.JSONDecodeError:
            checks = []
        out.append(
            DataAccessLogItem(
                id=int(r["id"]),
                file_id=str(r["file_id"]),
                username=str(r["username"]),
                device_id=str(r["device_id"]),
                action=str(r["action"]),
                allowed=int(r["allowed"] or 0) == 1,
                denial_reason=r["denial_reason"],
                checks=checks if isinstance(checks, list) else [],
                watermark_trace=r["watermark_trace"],
                client_ip=str(r["client_ip"] or ""),
                created_at=str(r["created_at"]),
            )
        )
    return out


def list_immutable_backups(conn: sqlite3.Connection, *, limit: int = 25) -> list[ImmutableBackupItem]:
    rows = conn.execute("SELECT * FROM immutable_backups ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [
        ImmutableBackupItem(
            id=int(r["id"]),
            backup_name=str(r["backup_name"]),
            backup_path=str(r["backup_path"]),
            size_bytes=int(r["size_bytes"]),
            sha256=str(r["sha256"]),
            version_number=int(r["version_number"]),
            audit_chain_intact=int(r["audit_chain_intact"] or 1) == 1,
            tamper_status=str(r["tamper_status"]),
            last_verified_at=r["last_verified_at"],
            created_by=str(r["created_by"]),
            created_at=str(r["created_at"]),
        )
        for r in rows
    ]


def verify_immutable_backup(
    conn: sqlite3.Connection,
    *,
    backup_id: int,
    actor: str,
) -> ImmutableBackupItem:
    """Re-hash backup snapshot on disk and detect unauthorized modification or ransomware tampering."""
    row = conn.execute("SELECT * FROM immutable_backups WHERE id = ?", (backup_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Immutable backup #{backup_id} not found.")
    path = Path(str(row["backup_path"]))
    now_iso = _utc_now_iso()

    if not path.exists():
        status_val = "missing"
        msg = f"CRITICAL: Backup snapshot '{row['backup_name']}' is missing from disk!"
        sqlite_ok = False
    else:
        actual_sha = hashlib.sha256(path.read_bytes()).hexdigest()
        sqlite_ok = actual_sha == str(row["sha256"])
        if sqlite_ok and path.suffix.lower() == ".json":
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
                sqlite_ok = isinstance(parsed, dict) and isinstance(parsed.get("tables"), dict)
            except (ValueError, OSError):
                sqlite_ok = False
        elif sqlite_ok:
            # Verify SQLite page integrity
            try:
                chk_conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
                res = chk_conn.execute("PRAGMA integrity_check").fetchone()
                chk_conn.close()
                sqlite_ok = res is not None and str(res[0]).lower() == "ok"
            except sqlite3.Error:
                sqlite_ok = False
        status_val = "clean" if sqlite_ok else "tampered"
        msg = (
            f"Backup '{row['backup_name']}' (v{row['version_number']}) passed SHA-256 + integrity verification."
            if sqlite_ok
            else f"TAMPER ALERT: SHA-256 or integrity mismatch on '{row['backup_name']}'!"
        )

    conn.execute(
        "UPDATE immutable_backups SET tamper_status = ?, last_verified_at = ? WHERE id = ?",
        (status_val, now_iso, backup_id),
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="immutable_backup_verified",
        target_type="immutable_backup",
        target_id=str(backup_id),
        details={"backup_name": str(row["backup_name"]), "tamper_status": status_val},
        created_at=now_iso,
    )
    updated = conn.execute("SELECT * FROM immutable_backups WHERE id = ?", (backup_id,)).fetchone()
    assert updated is not None
    return ImmutableBackupItem(
        id=int(updated["id"]),
        backup_name=str(updated["backup_name"]),
        backup_path=str(updated["backup_path"]),
        size_bytes=int(updated["size_bytes"]),
        sha256=str(updated["sha256"]),
        version_number=int(updated["version_number"]),
        audit_chain_intact=int(updated["audit_chain_intact"] or 1) == 1,
        tamper_status=str(updated["tamper_status"]),
        last_verified_at=updated["last_verified_at"],
        created_by=str(updated["created_by"]),
        created_at=str(updated["created_at"]),
        message=msg,
    )


def grant_temporary_access_service(
    conn: sqlite3.Connection,
    *,
    file_id: str,
    req: TempAccessRequest,
    actor: str,
) -> ProtectedFileSummary:
    """Attach a short-lived expires_at timestamp (e.g., 60s) to demonstrate Data Access Expiry."""
    row = conn.execute("SELECT * FROM protected_files WHERE file_id = ?", (file_id,)).fetchone()
    if row is None:
        raise FileNotFoundError(f"Protected file '{file_id}' not found.")
    pol = parse_policy_json(row["policy_json"])
    pol.expires_at = (datetime.now(timezone.utc) + timedelta(seconds=req.seconds)).isoformat()
    if req.allowed_users:
        pol.allowed_users = list(req.allowed_users)
    updated = update_file_policy(conn, file_id=file_id, policy=pol)
    _record_data_access_log(
        conn,
        file_id=file_id,
        username=actor,
        device_id="TEMP-GRANT",
        action="grant_temp_access",
        allowed=True,
        checks=[{"check": "temp_expiry", "passed": True, "detail": f"Expires in {req.seconds}s at {pol.expires_at}"}],
    )
    return _row_to_protected_summary(updated)


def get_active_protection_overview(conn: sqlite3.Connection) -> dict[str, Any]:
    """Return unified snapshot for Active Data Protection Engine demo & enforcement panels."""
    usb_devs = sync_detected_usb_drives(conn)
    return {
        "usb_policy": get_windows_usb_write_policy(),
        "usb_devices": [UsbDeviceItem(**d).model_dump() for d in usb_devs],
        "usb_attempts": list_usb_write_attempts(conn, limit=30),
        "integrity_baselines": [IntegrityBaselineItem(**b).model_dump() for b in list_integrity_baselines(conn)],
        "approved_applications": list_approved_applications(conn),
        "app_attempts": list_app_access_attempts(conn, limit=30),
    }


def register_usb_device_service(
    conn: sqlite3.Connection,
    *,
    req: UsbRegisterRequest,
    actor: str,
) -> UsbDeviceItem:
    item = register_usb_device(
        conn,
        usb_id=req.usb_id,
        label=req.label,
        drive_letter=req.drive_letter,
        vendor_product=req.vendor_product,
        serial_number=req.serial_number,
        status=req.status,
        actor=actor,
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action=f"usb_device_registered_{req.status}",
        target_type="usb_device",
        target_id=item["usb_id"],
        details={"label": item["label"], "drive_letter": item["drive_letter"]},
        created_at=_utc_now_iso(),
    )
    return UsbDeviceItem(**item)


def set_usb_status_service(
    conn: sqlite3.Connection,
    *,
    usb_id: str,
    status_val: str,
    actor: str,
) -> UsbDeviceItem:
    item = set_usb_device_status(conn, usb_id=usb_id, status=status_val, actor=actor)
    _insert_audit_log(
        conn,
        actor=actor,
        action=f"usb_device_{status_val}",
        target_type="usb_device",
        target_id=usb_id,
        details={},
        created_at=_utc_now_iso(),
    )
    return UsbDeviceItem(**item)


def enforce_usb_write_service(
    conn: sqlite3.Connection,
    *,
    req: UsbWriteAttemptRequest,
    actor: str,
) -> UsbWriteAttemptResult:
    res = enforce_usb_write_attempt(
        conn,
        usb_id=req.usb_id,
        drive_letter=req.drive_letter,
        file_name=req.file_name,
        content_bytes=req.content_text.encode("utf-8"),
        actor=actor,
        device_id=req.device_id,
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="usb_write_allowed" if res["allowed"] else "usb_write_blocked",
        target_type="usb_device",
        target_id=res["usb_id"],
        details={"file_name": req.file_name, "allowed": res["allowed"], "alert_id": res.get("alert_id")},
        created_at=_utc_now_iso(),
    )
    return UsbWriteAttemptResult(**res)


def toggle_windows_usb_os_policy_service(
    conn: sqlite3.Connection,
    *,
    enable: bool,
    actor: str,
) -> dict[str, Any]:
    res = set_windows_usb_write_protect(enable)
    _insert_audit_log(
        conn,
        actor=actor,
        action="windows_usb_write_protect_toggled",
        target_type="usb_policy",
        target_id="HKLM_StorageDevicePolicies",
        details=res,
        created_at=_utc_now_iso(),
    )
    return res


def baseline_integrity_service(
    conn: sqlite3.Connection,
    *,
    req: IntegrityBaselineRequest,
    settings: Settings,
    actor: str,
) -> IntegrityBaselineItem:
    item = baseline_protected_file_integrity(
        conn,
        file_path=Path(req.file_path) if req.file_path else None,
        file_name=req.file_name,
        initial_content=req.content_text.encode("utf-8") if req.content_text is not None else None,
        allowed_dirs=settings.resolved_protected_dirs(),
        vault_dir=settings.resolved_protected_vault_dir(),
        actor=actor,
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="file_integrity_baselined",
        target_type="integrity_baseline",
        target_id=str(item["id"]),
        details={"file_name": item["file_name"], "sha256": item["original_sha256"]},
        created_at=_utc_now_iso(),
    )
    return IntegrityBaselineItem(**item)


def verify_integrity_service(
    conn: sqlite3.Connection,
    *,
    baseline_id: int,
    actor: str,
) -> IntegrityBaselineItem:
    item = verify_file_integrity(conn, baseline_id=baseline_id, actor=actor)
    _insert_audit_log(
        conn,
        actor=actor,
        action=f"file_integrity_checked_{item['integrity_status']}",
        target_type="integrity_baseline",
        target_id=str(baseline_id),
        details={
            "original_sha256": item["original_sha256"],
            "current_sha256": item["current_sha256"],
            "alert_id": item.get("alert_id"),
        },
        created_at=_utc_now_iso(),
    )
    return IntegrityBaselineItem(**item)


def simulate_tamper_service(
    conn: sqlite3.Connection,
    *,
    baseline_id: int,
    settings: Settings,
    actor: str,
) -> IntegrityBaselineItem:
    item = simulate_tamper_on_demo_file(
        conn,
        baseline_id=baseline_id,
        allowed_dirs=settings.resolved_protected_dirs(),
        actor=actor,
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="file_integrity_tamper_detected",
        target_type="integrity_baseline",
        target_id=str(baseline_id),
        details={"original_sha256": item["original_sha256"], "current_sha256": item["current_sha256"]},
        created_at=_utc_now_iso(),
    )
    return IntegrityBaselineItem(**item)


def recover_integrity_service(
    conn: sqlite3.Connection,
    *,
    baseline_id: int,
    settings: Settings,
    actor: str,
) -> IntegrityBaselineItem:
    item = recover_trusted_version(
        conn,
        baseline_id=baseline_id,
        allowed_dirs=settings.resolved_protected_dirs(),
        actor=actor,
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="file_integrity_recovered_trusted_version",
        target_type="integrity_baseline",
        target_id=str(baseline_id),
        details={"sha256": item["original_sha256"], "version": item.get("recovered_version")},
        created_at=_utc_now_iso(),
    )
    return IntegrityBaselineItem(**item)


def upsert_app_policy_service(
    conn: sqlite3.Connection,
    *,
    req: AppPolicyUpsertRequest,
    actor: str,
) -> dict[str, Any]:
    res = upsert_application_policy(
        conn,
        app_name=req.app_name,
        status=req.status,
        category=req.category,
        description=req.description,
        actor=actor,
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action=f"app_policy_{res['status']}",
        target_type="application_policy",
        target_id=res["app_name"],
        details={},
        created_at=_utc_now_iso(),
    )
    return res


def check_app_access_service(
    conn: sqlite3.Connection,
    *,
    req: AppAccessCheckRequest,
    actor: str,
) -> AppAccessCheckResponse:
    res = enforce_application_file_access(
        conn,
        app_name=req.app_name,
        file_name=req.file_name,
        actor=actor,
        device_id=req.device_id,
        pid=req.pid,
        terminate_if_blocked=req.terminate_if_blocked,
    )
    _insert_audit_log(
        conn,
        actor=actor,
        action="app_file_access_allowed" if res["allowed"] else "app_file_access_blocked",
        target_type="application_policy",
        target_id=req.app_name,
        details={"file_name": req.file_name, "allowed": res["allowed"], "alert_id": res.get("alert_id")},
        created_at=_utc_now_iso(),
    )
    return AppAccessCheckResponse(**res)


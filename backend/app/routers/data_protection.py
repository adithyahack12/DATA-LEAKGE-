"""Self-Protecting Files (.sdlp), Zero-Trust Data Access, Active Data Protection, and Integrity router."""

import base64

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from app.config import Settings, get_settings
from app.data_protection_service import (
    baseline_integrity_service,
    check_app_access_service,
    detokenize_value_service,
    enforce_usb_write_service,
    export_spf_container_bytes,
    get_active_protection_overview,
    grant_temporary_access_service,
    inspect_spf_container_service,
    list_data_access_logs,
    list_immutable_backups,
    list_protected_files,
    open_protected_file_sandbox,
    protect_bytes_to_vault,
    recover_integrity_service,
    register_usb_device_service,
    restore_protected_file_service,
    revoke_protected_file_service,
    rotate_file_key_service,
    set_usb_status_service,
    set_vault_lock_service,
    simulate_tamper_service,
    toggle_windows_usb_os_policy_service,
    tokenize_text_service,
    trace_leaked_watermark_service,
    update_protected_file_policy_service,
    upsert_app_policy_service,
    verify_immutable_backup,
    verify_integrity_service,
)
from app.database import get_db_connection
from app.models import (
    AppAccessCheckRequest,
    AppAccessCheckResponse,
    AppPolicyUpsertRequest,
    DataAccessLogItem,
    DetokenizeRequest,
    DetokenizeResponse,
    ImmutableBackupItem,
    IntegrityBaselineItem,
    IntegrityBaselineRequest,
    LockVaultRequest,
    ProtectFileTextRequest,
    ProtectedFileSummary,
    ProtectionPolicyModel,
    RevokeFileRequest,
    SecureViewerSessionResponse,
    SpfInspectRequest,
    SpfInspectResponse,
    TempAccessRequest,
    TokenizeTextRequest,
    TokenizeTextResponse,
    UsbDeviceItem,
    UsbOsPolicyToggleRequest,
    UsbRegisterRequest,
    UsbStatusRequest,
    UsbWriteAttemptRequest,
    UsbWriteAttemptResult,
    WatermarkTraceRequest,
    WatermarkTraceResponse,
    ZeroTrustOpenRequest,
)
from app.security import AuthPrincipal, require_admin_principal, require_mobile_or_api_key

router = APIRouter(tags=["data-protection"])


@router.post(
    "/api/v1/data-protection/protect-text",
    response_model=ProtectedFileSummary,
    status_code=status.HTTP_201_CREATED,
)
def post_protect_text_file(
    req: ProtectFileTextRequest,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> ProtectedFileSummary:
    if req.content_base64:
        try:
            raw = base64.b64decode(req.content_base64.encode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid content_base64 payload.") from exc
    elif req.content_text is not None:
        raw = req.content_text.encode("utf-8")
    else:
        raise HTTPException(status_code=400, detail="Either content_text or content_base64 is required.")
    if not raw:
        raise HTTPException(status_code=400, detail="Protected document content cannot be empty.")
    if len(raw) > 5 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Protected vault limit is 5 MB.")
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return protect_bytes_to_vault(
            conn,
            file_name=req.file_name,
            plaintext=raw,
            original_mime=req.original_mime,
            owner_username=principal.actor,
            settings=cfg,
            policy_override=req.policy,
            auto_classify=req.auto_classify,
        )


@router.post(
    "/api/v1/data-protection/protect-upload",
    response_model=ProtectedFileSummary,
    status_code=status.HTTP_201_CREATED,
)
def post_protect_uploaded_file(
    req: ProtectFileTextRequest,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> ProtectedFileSummary:
    return post_protect_text_file(req=req, principal=principal, cfg=cfg)


@router.get(
    "/api/v1/data-protection/files",
    response_model=list[ProtectedFileSummary],
    dependencies=[Depends(require_mobile_or_api_key)],
)
def get_protected_files_list(
    limit: int = Query(default=100, ge=1, le=200),
    cfg: Settings = Depends(get_settings),
) -> list[ProtectedFileSummary]:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return list_protected_files(conn, limit=limit)


@router.get("/api/v1/data-protection/files/{file_id}/download-spf")
def get_download_spf_container(
    file_id: str,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> Response:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            fname, blob = export_spf_container_bytes(conn, file_id=file_id)
            _ = principal
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=blob,
        media_type="application/vnd.sentineldlp.spf+json",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.post(
    "/api/v1/data-protection/files/{file_id}/open",
    response_model=SecureViewerSessionResponse,
)
def post_open_protected_file_sandbox(
    file_id: str,
    req: ZeroTrustOpenRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> SecureViewerSessionResponse:
    client_ip = request.client.host if request.client else ""
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return open_protected_file_sandbox(
                conn,
                file_id=file_id,
                principal=principal,
                device_id=req.device_id,
                settings=cfg,
                tokenize_output=req.tokenize_output,
                container_b64=req.container_b64,
                client_ip=client_ip,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/api/v1/data-protection/spf/open",
    response_model=SecureViewerSessionResponse,
)
def post_open_copied_spf_container(
    req: ZeroTrustOpenRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> SecureViewerSessionResponse:
    if not req.container_b64:
        raise HTTPException(
            status_code=400,
            detail="container_b64 is required to open an external .sdlp container.",
        )
    client_ip = request.client.host if request.client else ""
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return open_protected_file_sandbox(
                conn,
                file_id=None,
                principal=principal,
                device_id=req.device_id,
                settings=cfg,
                tokenize_output=req.tokenize_output,
                container_b64=req.container_b64,
                client_ip=client_ip,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/api/v1/data-protection/spf/inspect",
    response_model=SpfInspectResponse,
    dependencies=[Depends(require_mobile_or_api_key)],
)
def post_inspect_spf_container(
    req: SpfInspectRequest,
    cfg: Settings = Depends(get_settings),
) -> SpfInspectResponse:
    try:
        raw = base64.b64decode(req.container_b64.encode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 .sdlp container.") from exc
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return inspect_spf_container_service(conn, container_bytes=raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/api/v1/data-protection/files/{file_id}/revoke",
    response_model=ProtectedFileSummary,
)
def post_revoke_protected_file(
    file_id: str,
    req: RevokeFileRequest,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> ProtectedFileSummary:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return revoke_protected_file_service(
                conn, file_id=file_id, actor=principal.actor, reason=req.reason
            )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/api/v1/data-protection/files/{file_id}/restore",
    response_model=ProtectedFileSummary,
)
def post_restore_protected_file(
    file_id: str,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> ProtectedFileSummary:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return restore_protected_file_service(conn, file_id=file_id, actor=principal.actor)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.put(
    "/api/v1/data-protection/files/{file_id}/policy",
    response_model=ProtectedFileSummary,
)
def put_update_protected_file_policy(
    file_id: str,
    req: ProtectionPolicyModel,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> ProtectedFileSummary:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return update_protected_file_policy_service(
                conn, file_id=file_id, policy_req=req, actor=principal.actor
            )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/api/v1/data-protection/files/{file_id}/lock",
    response_model=ProtectedFileSummary,
)
def post_lock_vault_file(
    file_id: str,
    req: LockVaultRequest,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> ProtectedFileSummary:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return set_vault_lock_service(
                conn, file_id=file_id, locked=req.locked, actor=principal.actor
            )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/api/v1/data-protection/files/{file_id}/rotate-key",
    response_model=ProtectedFileSummary,
)
def post_rotate_protected_file_key(
    file_id: str,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> ProtectedFileSummary:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return rotate_file_key_service(
                conn, file_id=file_id, actor=principal.actor, settings=cfg
            )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/api/v1/data-protection/tokenize",
    response_model=TokenizeTextResponse,
)
def post_tokenize_text(
    req: TokenizeTextRequest,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> TokenizeTextResponse:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return tokenize_text_service(
            conn,
            text=req.text,
            actor=principal.actor,
            settings=cfg,
            file_id=req.file_id,
        )


@router.post(
    "/api/v1/data-protection/detokenize",
    response_model=DetokenizeResponse,
)
def post_detokenize_value(
    req: DetokenizeRequest,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> DetokenizeResponse:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return detokenize_value_service(
                conn,
                token=req.token,
                principal=principal,
                settings=cfg,
                device_id=req.device_id,
            )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/api/v1/data-protection/watermark/trace",
    response_model=WatermarkTraceResponse,
    dependencies=[Depends(require_mobile_or_api_key)],
)
def post_trace_watermark(
    req: WatermarkTraceRequest,
    cfg: Settings = Depends(get_settings),
) -> WatermarkTraceResponse:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return trace_leaked_watermark_service(conn, leaked_text=req.leaked_text)


@router.get(
    "/api/v1/data-protection/access-logs",
    response_model=list[DataAccessLogItem],
    dependencies=[Depends(require_mobile_or_api_key)],
)
def get_data_access_logs(
    limit: int = Query(default=50, ge=1, le=200),
    cfg: Settings = Depends(get_settings),
) -> list[DataAccessLogItem]:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return list_data_access_logs(conn, limit=limit)


@router.get(
    "/api/v1/data-protection/backups",
    response_model=list[ImmutableBackupItem],
    dependencies=[Depends(require_mobile_or_api_key)],
)
def get_immutable_backups_list(
    limit: int = Query(default=25, ge=1, le=100),
    cfg: Settings = Depends(get_settings),
) -> list[ImmutableBackupItem]:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return list_immutable_backups(conn, limit=limit)


@router.post(
    "/api/v1/data-protection/backups/{backup_id}/verify",
    response_model=ImmutableBackupItem,
    dependencies=[Depends(require_mobile_or_api_key)],
)
def post_verify_immutable_backup(
    backup_id: int,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> ImmutableBackupItem:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return verify_immutable_backup(conn, backup_id=backup_id, actor=principal.actor)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/api/v1/data-protection/files/{file_id}/grant-temp",
    response_model=ProtectedFileSummary,
)
def post_grant_temp_access(
    file_id: str,
    req: TempAccessRequest,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> ProtectedFileSummary:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return grant_temporary_access_service(
                conn, file_id=file_id, req=req, actor=principal.actor
            )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get(
    "/api/v1/active-protection/overview",
    dependencies=[Depends(require_mobile_or_api_key)],
)
def get_active_protection_status(
    cfg: Settings = Depends(get_settings),
) -> dict:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return get_active_protection_overview(conn)


@router.post(
    "/api/v1/active-protection/usb/register",
    response_model=UsbDeviceItem,
    status_code=status.HTTP_201_CREATED,
)
def post_register_usb_device(
    req: UsbRegisterRequest,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> UsbDeviceItem:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return register_usb_device_service(conn, req=req, actor=principal.actor)


@router.post(
    "/api/v1/active-protection/usb/{usb_id}/status",
    response_model=UsbDeviceItem,
)
def post_set_usb_device_status(
    usb_id: str,
    req: UsbStatusRequest,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> UsbDeviceItem:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return set_usb_status_service(
                conn, usb_id=usb_id, status_val=req.status, actor=principal.actor
            )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/api/v1/active-protection/usb/write-attempt",
    response_model=UsbWriteAttemptResult,
)
def post_usb_write_attempt(
    req: UsbWriteAttemptRequest,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> UsbWriteAttemptResult:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return enforce_usb_write_service(conn, req=req, actor=principal.actor)


@router.post("/api/v1/active-protection/usb/os-policy")
def post_toggle_usb_os_policy(
    req: UsbOsPolicyToggleRequest,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> dict:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return toggle_windows_usb_os_policy_service(
            conn, enable=req.enable, actor=principal.actor
        )


@router.post(
    "/api/v1/active-protection/integrity/baseline",
    response_model=IntegrityBaselineItem,
    status_code=status.HTTP_201_CREATED,
)
def post_baseline_integrity(
    req: IntegrityBaselineRequest,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> IntegrityBaselineItem:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return baseline_integrity_service(conn, req=req, settings=cfg, actor=principal.actor)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/api/v1/active-protection/integrity/{baseline_id}/verify",
    response_model=IntegrityBaselineItem,
)
def post_verify_integrity(
    baseline_id: int,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> IntegrityBaselineItem:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return verify_integrity_service(conn, baseline_id=baseline_id, actor=principal.actor)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post(
    "/api/v1/active-protection/integrity/{baseline_id}/simulate-tamper",
    response_model=IntegrityBaselineItem,
)
def post_simulate_tamper(
    baseline_id: int,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> IntegrityBaselineItem:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return simulate_tamper_service(conn, baseline_id=baseline_id, settings=cfg, actor=principal.actor)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/api/v1/active-protection/integrity/{baseline_id}/recover",
    response_model=IntegrityBaselineItem,
)
def post_recover_integrity(
    baseline_id: int,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> IntegrityBaselineItem:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return recover_integrity_service(conn, baseline_id=baseline_id, settings=cfg, actor=principal.actor)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/api/v1/active-protection/apps/policy")
def post_upsert_app_policy(
    req: AppPolicyUpsertRequest,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> dict:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return upsert_app_policy_service(conn, req=req, actor=principal.actor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/api/v1/active-protection/apps/check-access",
    response_model=AppAccessCheckResponse,
)
def post_check_app_access(
    req: AppAccessCheckRequest,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> AppAccessCheckResponse:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return check_app_access_service(conn, req=req, actor=principal.actor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

"""File, URL/Link, and Endpoint System Prevention Scanner & Agent Command router."""

import time

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.config import Settings, get_settings
from app.database import get_db_connection
from app.fcm_service import dispatch_alert_notification
from app.kernel_os import get_effective_protected_dirs
from app.models import (
    AgentCommandActionResponse,
    AgentScanReportRequest,
    CleanAndSecureRequest,
    CleanAndSecureResponse,
    FileScanRequest,
    FileScanResponse,
    LinkScanRequest,
    LinkScanResponse,
    ProcessPreventRequest,
    ProcessPreventResponse,
    RemoveUnwantedRequest,
    RemoveUnwantedResponse,
    SystemScanRequest,
    SystemScanResponse,
)
from app.security import (
    AuthPrincipal,
    require_admin_principal,
    require_agent_principal,
    require_mobile_or_api_key,
)
from app.services import (
    clean_and_secure_system,
    complete_agent_command,
    get_completed_agent_command_result,
    get_completed_agent_scan_for_command,
    get_signed_pending_command_by_id,
    ingest_agent_scan_report,
    is_device_agent_recently_active,
    list_file_scans,
    list_link_scans,
    list_registered_fcm_tokens,
    list_system_scans,
    poll_agent_pending_commands,
    prevent_process_threat,
    remove_unwanted_system_files,
    run_file_threat_scan,
    run_link_threat_scan,
    run_system_and_device_prevention_scan,
)

router = APIRouter(tags=["scanner"])


def _push_ws(request: Request, kind: str, detail: str = "") -> None:
    fn = getattr(request.app.state, "notify_ws", None)
    if callable(fn):
        fn(kind, detail)


@router.post(
    "/api/v1/scanner/scan-file",
    response_model=FileScanResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_scan_file(
    req: FileScanRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> FileScanResponse:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            scan_result, alert_obj = run_file_threat_scan(
                conn,
                req=req,
                actor=principal.actor,
                live_intel_enabled=cfg.enable_live_threat_intel,
                virustotal_api_key=cfg.virustotal_api_key,
            )
            tokens = list_registered_fcm_tokens(conn) if alert_obj is not None else []
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    if alert_obj is not None:
        dispatch_alert_notification(
            alert=alert_obj,
            tokens=tokens,
            settings=cfg,
            custom_sender=getattr(request.app.state, "fcm_sender", None),
        )
    if scan_result.verdict in ("malicious", "suspicious"):
        _push_ws(
            request,
            "virus_attack" if scan_result.verdict == "malicious" else "alert_created",
            f"{scan_result.file_name} ({scan_result.threat_category})",
        )
    return scan_result


@router.get(
    "/api/v1/scanner/history",
    response_model=list[FileScanResponse],
    dependencies=[Depends(require_mobile_or_api_key)],
)
def get_scan_history(
    limit: int = Query(default=30, ge=1, le=100),
    cfg: Settings = Depends(get_settings),
) -> list[FileScanResponse]:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return list_file_scans(conn, limit=limit)


@router.post(
    "/api/v1/scanner/scan-link",
    response_model=LinkScanResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_scan_link(
    req: LinkScanRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> LinkScanResponse:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            res, alert_obj = run_link_threat_scan(
                conn,
                req=req,
                actor=principal.actor,
                live_intel_enabled=cfg.enable_live_threat_intel,
            )
            tokens = list_registered_fcm_tokens(conn) if alert_obj is not None else []
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    if alert_obj is not None:
        dispatch_alert_notification(
            alert=alert_obj,
            tokens=tokens,
            settings=cfg,
            custom_sender=getattr(request.app.state, "fcm_sender", None),
        )
    if res.verdict in ("malicious", "suspicious"):
        _push_ws(request, "virus_attack", f"Malicious link flagged: {res.host}")
    return res


@router.get(
    "/api/v1/scanner/link-history",
    response_model=list[LinkScanResponse],
    dependencies=[Depends(require_mobile_or_api_key)],
)
def get_link_history(
    limit: int = Query(default=25, ge=1, le=100),
    cfg: Settings = Depends(get_settings),
) -> list[LinkScanResponse]:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return list_link_scans(conn, limit=limit)


@router.post(
    "/api/v1/scanner/system-scan",
    response_model=SystemScanResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_system_scan(
    req: SystemScanRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> SystemScanResponse:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        eff_dirs = get_effective_protected_dirs(conn, cfg.resolved_protected_dirs())
        res, alert_obj = run_system_and_device_prevention_scan(
            conn,
            req=req,
            actor=principal.actor,
            protected_dirs=eff_dirs,
            quarantine_dir=cfg.resolved_quarantine_dir(),
        )
        tokens = list_registered_fcm_tokens(conn) if alert_obj is not None else []
        agent_live = (
            is_device_agent_recently_active(conn, device_id=res.target_device_id)
            if res.pending_command_id is not None
            else False
        )
    if alert_obj is not None:
        dispatch_alert_notification(
            alert=alert_obj,
            tokens=tokens,
            settings=cfg,
            custom_sender=getattr(request.app.state, "fcm_sender", None),
        )
    if res.viruses_found > 0:
        _push_ws(request, "virus_attack", f"{res.viruses_found} virus(es) detected on {res.target_device_id}")
    if res.pending_command_id is not None:
        push_fn = getattr(request.app.state, "push_command_to_agent", None)
        if callable(push_fn):
            with get_db_connection(cfg.resolved_database_target()) as conn:
                cmd_payload = get_signed_pending_command_by_id(
                    conn,
                    command_id=res.pending_command_id,
                    fallback_secret=cfg.agent_api_key.strip(),
                )
            if cmd_payload is not None:
                push_fn(res.target_device_id, cmd_payload)
    if res.pending_command_id is not None and agent_live:
        for _ in range(18):
            time.sleep(0.25)
            with get_db_connection(cfg.resolved_database_target()) as conn:
                done = get_completed_agent_scan_for_command(
                    conn,
                    command_id=res.pending_command_id,
                )
                if done is not None:
                    return done
    return res


@router.post(
    "/api/v1/scanner/remove-unwanted",
    response_model=RemoveUnwantedResponse,
)
def post_remove_unwanted(
    req: RemoveUnwantedRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> RemoveUnwantedResponse:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        eff_dirs = get_effective_protected_dirs(conn, cfg.resolved_protected_dirs())
        res = remove_unwanted_system_files(
            conn,
            req=req,
            actor=principal.actor,
            protected_dirs=eff_dirs,
        )
        agent_live = (
            is_device_agent_recently_active(conn, device_id=res.target_device_id)
            if res.pending_command_id is not None
            else False
        )
    if res.pending_command_id is not None:
        push_fn = getattr(request.app.state, "push_command_to_agent", None)
        if callable(push_fn):
            with get_db_connection(cfg.resolved_database_target()) as conn:
                cmd_payload = get_signed_pending_command_by_id(
                    conn,
                    command_id=res.pending_command_id,
                    fallback_secret=cfg.agent_api_key.strip(),
                )
            if cmd_payload is not None:
                push_fn(res.target_device_id, cmd_payload)
    if res.pending_command_id is not None and agent_live:
        for _ in range(18):
            time.sleep(0.25)
            with get_db_connection(cfg.resolved_database_target()) as conn:
                done = get_completed_agent_command_result(
                    conn,
                    command_id=res.pending_command_id,
                )
                if done is not None:
                    return RemoveUnwantedResponse(
                        target_device_id=res.target_device_id,
                        pending_command_id=res.pending_command_id,
                        removed_count=int(done.get("removed_count", 0)),
                        bytes_freed=int(done.get("bytes_freed", 0)),
                        skipped_count=int(done.get("skipped_count", 0)),
                        removed_files=list(done.get("removed_files", [])),
                        skipped_files=list(done.get("skipped_files", [])),
                        message=str(done.get("message", "Remote device unwanted clutter removed.")),
                        cleaned_at=str(done.get("cleaned_at", res.cleaned_at)),
                    )
    return res


@router.get("/api/v1/agent/commands/{device_id}")
def get_agent_commands(
    device_id: str,
    principal: AuthPrincipal = Depends(require_agent_principal),
    cfg: Settings = Depends(get_settings),
) -> list[dict]:
    if principal.auth_type == "device_token" and principal.device_id != device_id:
        raise HTTPException(status_code=403, detail="Device token mismatch for requested device_id.")
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return poll_agent_pending_commands(
            conn,
            device_id=device_id,
            signing_secret=cfg.agent_api_key.strip(),
        )


@router.post(
    "/api/v1/agent/scan-report",
    response_model=SystemScanResponse,
    status_code=status.HTTP_201_CREATED,
)
def post_agent_scan_report(
    req: AgentScanReportRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_agent_principal),
    cfg: Settings = Depends(get_settings),
) -> SystemScanResponse:
    if principal.auth_type == "device_token" and principal.device_id != req.device_id:
        raise HTTPException(status_code=403, detail="Device token mismatch for scan report device_id.")
    with get_db_connection(cfg.resolved_database_target()) as conn:
        saved, alert_obj = ingest_agent_scan_report(conn, req=req)
        tokens = list_registered_fcm_tokens(conn) if alert_obj is not None else []
    if alert_obj is not None:
        dispatch_alert_notification(
            alert=alert_obj,
            tokens=tokens,
            settings=cfg,
            custom_sender=getattr(request.app.state, "fcm_sender", None),
        )
    if saved.viruses_found > 0:
        _push_ws(request, "virus_attack", f"{saved.viruses_found} virus(es) reported by {req.device_id}")
    return saved


@router.post(
    "/api/v1/agent/commands/{command_id}/complete",
    response_model=AgentCommandActionResponse,
)
def post_agent_command_complete(
    command_id: int,
    payload: dict,
    principal: AuthPrincipal = Depends(require_agent_principal),
    cfg: Settings = Depends(get_settings),
) -> AgentCommandActionResponse:
    device_id = str(payload.get("device_id", "")).strip()
    if not device_id:
        raise HTTPException(status_code=400, detail="device_id is required.")
    if principal.auth_type == "device_token" and principal.device_id != device_id:
        raise HTTPException(status_code=403, detail="Device token mismatch for command completion.")
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return complete_agent_command(
                conn,
                command_id=command_id,
                device_id=device_id,
                status_val=str(payload.get("status", "completed")),
                result=dict(payload.get("result") or {}),
            )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get(
    "/api/v1/scanner/system-history",
    response_model=list[SystemScanResponse],
    dependencies=[Depends(require_mobile_or_api_key)],
)
def get_system_scan_history(
    limit: int = Query(default=20, ge=1, le=100),
    cfg: Settings = Depends(get_settings),
) -> list[SystemScanResponse]:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        return list_system_scans(conn, limit=limit)


@router.post(
    "/api/v1/scanner/prevent-process",
    response_model=ProcessPreventResponse,
)
def post_prevent_process(
    req: ProcessPreventRequest,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> ProcessPreventResponse:
    try:
        with get_db_connection(cfg.resolved_database_target()) as conn:
            return prevent_process_threat(conn, pid=req.pid, actor=principal.actor)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post(
    "/api/v1/scanner/clean-and-secure",
    response_model=CleanAndSecureResponse,
)
def post_clean_and_secure(
    req: CleanAndSecureRequest,
    principal: AuthPrincipal = Depends(require_mobile_or_api_key),
    cfg: Settings = Depends(get_settings),
) -> CleanAndSecureResponse:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        eff_dirs = get_effective_protected_dirs(conn, cfg.resolved_protected_dirs())
        return clean_and_secure_system(
            conn,
            req=req,
            actor=principal.actor,
            protected_dirs=eff_dirs,
            quarantine_dir=cfg.resolved_quarantine_dir(),
        )

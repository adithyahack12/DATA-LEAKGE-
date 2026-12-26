"""Windows Kernel/OS Posture, Live Sockets, Defender+AMSI, WFP Firewall, and SOAR Containment router."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.config import Settings, get_settings
from app.database import get_db_connection
from app.kernel_os import (
    _resolve_within_protected_dirs,
    block_target_windows_firewall,
    get_kernel_os_security_posture,
    get_live_kernel_network_telemetry,
    remove_windows_firewall_rule,
    scan_file_with_windows_defender,
)
from app.models import (
    AlertActionRequest,
    KernelDefenderScanRequest,
    KernelDefenderScanResponse,
    KernelFirewallBlockRequest,
    KernelFirewallBlockResponse,
    KernelLiveTelemetryResponse,
    KernelOsPostureResponse,
    SoarContainRequest,
    SoarContainResponse,
)
from app.quarantine import quarantine_protected_file
from app.security import (
    AuthPrincipal,
    require_admin_principal,
    require_analyst_or_admin,
    require_mobile_or_api_key,
)
from app.services import _insert_audit_log, _utc_now_iso, apply_alert_action, notify_connected_devices_on_threat
from app.system_scanner import terminate_flagged_process

router = APIRouter(prefix="/api/v1/kernel-os", tags=["kernel-os"])


def _push_ws(request: Request, kind: str, detail: str = "") -> None:
    fn = getattr(request.app.state, "notify_ws", None)
    if callable(fn):
        fn(kind, detail)


@router.get(
    "/posture",
    response_model=KernelOsPostureResponse,
    dependencies=[Depends(require_mobile_or_api_key)],
)
def get_kernel_os_posture() -> KernelOsPostureResponse:
    return KernelOsPostureResponse(**get_kernel_os_security_posture())


@router.get(
    "/live-telemetry",
    response_model=KernelLiveTelemetryResponse,
    dependencies=[Depends(require_analyst_or_admin)],
)
def get_kernel_live_telemetry(
    limit: int = Query(default=40, ge=5, le=120),
    cfg: Settings = Depends(get_settings),
) -> KernelLiveTelemetryResponse:
    with get_db_connection(cfg.resolved_database_target()) as conn:
        rows = conn.execute(
            "SELECT ioc_value FROM threat_intel_iocs WHERE ioc_type = 'ip'"
        ).fetchall()
    bad_ips = {str(r["ioc_value"]).strip() for r in rows if r["ioc_value"]}
    return KernelLiveTelemetryResponse(
        **get_live_kernel_network_telemetry(bad_ips=bad_ips, limit=limit)
    )


@router.post(
    "/defender-scan",
    response_model=KernelDefenderScanResponse,
)
def post_kernel_defender_scan(
    req: KernelDefenderScanRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_analyst_or_admin),
    cfg: Settings = Depends(get_settings),
) -> KernelDefenderScanResponse:
    try:
        res = scan_file_with_windows_defender(
            file_path=req.file_path,
            protected_dirs=cfg.resolved_protected_dirs(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    with get_db_connection(cfg.resolved_database_target()) as conn:
        _insert_audit_log(
            conn,
            actor=principal.actor,
            action="KERNEL_OS_DEFENDER_AMSI_SCAN",
            target_type="file",
            target_id=res["file_name"],
            details=res,
            created_at=_utc_now_iso(),
        )
        if res.get("overall_verdict") == "malicious":
            notify_connected_devices_on_threat(
                conn,
                source_device_id="KERNEL-OS-DEFENDER",
                title=f"Virus Attack Detected (Defender/AMSI): {res['file_name']}",
                message=f"Windows Defender ({res['defender_verdict']}) & AMSI ({res['amsi_verdict']}) flagged malware inside '{res['file_name']}'.",
                severity="critical",
                security_status="VIRUS ATTACK",
                connected_server="Windows Kernel",
                checks=[
                    f"File: {res['file_name']}",
                    f"Defender: {res['defender_verdict']}",
                    f"Kernel AMSI: {res['amsi_verdict']}",
                ],
            )
    if res.get("overall_verdict") == "malicious":
        _push_ws(request, "virus_attack", f"Defender/AMSI detected malware in {res['file_name']}")
    return KernelDefenderScanResponse(**res)


@router.post(
    "/firewall/block",
    response_model=KernelFirewallBlockResponse,
)
def post_kernel_firewall_block(
    req: KernelFirewallBlockRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> KernelFirewallBlockResponse:
    try:
        res = block_target_windows_firewall(
            target_value=req.target_value,
            target_type=req.target_type,
            rule_label=req.rule_label,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    with get_db_connection(cfg.resolved_database_target()) as conn:
        _insert_audit_log(
            conn,
            actor=principal.actor,
            action="KERNEL_OS_WFP_FIREWALL_BLOCK",
            target_type="firewall_rule",
            target_id=res["rule_name"],
            details=res,
            created_at=_utc_now_iso(),
        )
    _push_ws(request, "kernel_firewall", res["rule_name"])
    return KernelFirewallBlockResponse(**res)


@router.post(
    "/contain-threat",
    response_model=SoarContainResponse,
)
def post_kernel_soar_contain(
    req: SoarContainRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> SoarContainResponse:
    if (
        req.alert_id is None
        and not req.file_path.strip()
        and req.pid is None
        and not req.remote_ip.strip()
    ):
        raise HTTPException(
            status_code=400,
            detail="Provide at least one target (alert_id, file_path, pid, or remote_ip).",
        )

    actions: list[dict[str, Any]] = []
    requires_admin_fw = False

    if req.file_path.strip():
        try:
            target_file = _resolve_within_protected_dirs(
                req.file_path, cfg.resolved_protected_dirs()
            )
            q_res = quarantine_protected_file(
                source_path=target_file,
                quarantine_dir=cfg.resolved_quarantine_dir(),
                allowed_dirs=cfg.resolved_protected_dirs(),
                alert_id=req.alert_id or 0,
            )
            actions.append(
                {
                    "step": "file_quarantine",
                    "status": "completed",
                    "detail": q_res["quarantined_path"],
                }
            )
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    if req.pid is not None:
        try:
            p_res = terminate_flagged_process(req.pid)
            actions.append(
                {
                    "step": "process_termination",
                    "status": "completed",
                    "detail": p_res["message"],
                }
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    if req.remote_ip.strip():
        try:
            fw_res = block_target_windows_firewall(
                target_value=req.remote_ip.strip(),
                target_type="ip",
                rule_label=f"SOAR-{req.alert_id or req.pid or 'IP'}",
            )
            requires_admin_fw = bool(fw_res.get("requires_admin"))
            actions.append(
                {
                    "step": "wfp_firewall_block",
                    "status": (
                        "enforced"
                        if fw_res.get("enforced_in_os_kernel")
                        else "admin_required"
                    ),
                    "detail": fw_res["message"],
                    "command_preview": fw_res.get("command_preview", ""),
                }
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    with get_db_connection(cfg.resolved_database_target()) as conn:
        if req.alert_id is not None:
            a_res = apply_alert_action(
                conn,
                req.alert_id,
                AlertActionRequest(
                    action="simulate_block",
                    note=req.notes or "Automated SOAR multi-layer containment",
                ),
                default_actor=principal.actor,
                quarantine_dir=cfg.resolved_quarantine_dir(),
                protected_dirs=cfg.resolved_protected_dirs(),
            )
            if a_res is None:
                raise HTTPException(status_code=404, detail=f"Alert {req.alert_id} not found.")
            actions.append(
                {
                    "step": "alert_containment",
                    "status": a_res.alert.status,
                    "detail": f"Alert #{req.alert_id} updated to {a_res.alert.status}",
                }
            )
        summary = f"SOAR playbook ran {len(actions)} containment step(s)."
        _insert_audit_log(
            conn,
            actor=principal.actor,
            action="KERNEL_OS_SOAR_CONTAINMENT",
            target_type="soar_playbook",
            target_id=str(req.alert_id or req.remote_ip or req.pid or req.file_path),
            details={"actions": actions, "summary": summary},
            created_at=_utc_now_iso(),
        )
    _push_ws(request, "soar_contain", summary)
    return SoarContainResponse(
        actions_executed=actions,
        summary=summary,
        requires_admin_for_firewall=requires_admin_fw,
    )


@router.delete("/firewall/{rule_name}")
def delete_kernel_firewall_rule(
    rule_name: str,
    principal: AuthPrincipal = Depends(require_admin_principal),
    cfg: Settings = Depends(get_settings),
) -> dict:
    try:
        res = remove_windows_firewall_rule(rule_name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    with get_db_connection(cfg.resolved_database_target()) as conn:
        _insert_audit_log(
            conn,
            actor=principal.actor,
            action="KERNEL_OS_WFP_FIREWALL_UNBLOCK",
            target_type="firewall_rule",
            target_id=rule_name,
            details=res,
            created_at=_utc_now_iso(),
        )
    return res

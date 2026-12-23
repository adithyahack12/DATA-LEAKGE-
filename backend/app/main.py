"""FastAPI application entrypoint for the AI-DLP backend."""

from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator, Callable
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.config import Settings, get_settings
from app.database import get_db_connection, init_db
from app.fcm_service import dispatch_alert_notification
import html
import time

from app.models import (
    AdminCreateUserRequest,
    AgentCommandActionResponse,
    AgentScanReportRequest,
    AlertActionRequest,
    AlertActionResponse,
    AlertDetailResponse,
    AlertResponse,
    AlertTimelineResponse,
    AuditChainVerifyResponse,
    AuditLogResponse,
    BackupResponse,
    ChangePasswordRequest,
    CleanAndSecureRequest,
    CleanAndSecureResponse,
    CopilotAskRequest,
    CopilotAskResponse,
    DashboardAnalyticsResponse,
    DeviceEnrollmentRequest,
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    DeviceStatusActionRequest,
    DeviceSummary,
    EventIngestRequest,
    EventIngestResponse,
    EventResponse,
    FileScanRequest,
    FileScanResponse,
    HistoryCleanupRequest,
    HistoryCleanupResponse,
    HoneyfileCreateRequest,
    HoneyfileResponse,
    LinkScanRequest,
    LinkScanResponse,
    PairLinkRequest,
    PairLinkResponse,
    PolicySettingsResponse,
    PredictiveForecastResponse,
    ProcessPreventRequest,
    ProcessPreventResponse,
    QuarantineActionResponse,
    QuarantineFileItem,
    RemoveUnwantedRequest,
    RemoveUnwantedResponse,
    SecurityNotificationResponse,
    SimulationRequest,
    SimulationResultResponse,
    StatsResponse,
    SystemScanRequest,
    SystemScanResponse,
    ThreatIntelAddRequest,
    ThreatIntelIocItem,
    ThreatIntelSyncResponse,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
    WorkflowSummary,
    WorkflowToggleRequest,
)
from app.security import (
    AuthPrincipal,
    create_access_token,
    enforce_simulation_rate_limit,
    require_admin_principal,
    require_agent_api_key,
    require_jwt_user,
    require_mobile_or_api_key,
)
from app.services import (
    add_custom_threat_ioc,
    answer_copilot_question,
    apply_alert_action,
    authenticate_user,
    build_alert_timeline,
    change_user_password,
    clean_and_secure_system,
    cleanup_history,
    complete_agent_command,
    complete_device_pairing,
    create_database_backup,
    create_honeyfile,
    create_pairing_link,
    delete_honeyfile,
    delete_threat_ioc,
    delete_vault_file,
    enroll_device,
    export_compliance_report,
    generate_predictive_forecast,
    get_completed_agent_command_result,
    get_alert_detail,
    get_completed_agent_scan_for_command,
    get_dashboard_analytics,
    get_honeyfiles,
    poll_agent_pending_commands,
    get_stats,
    get_user_by_id,
    ingest_agent_scan_report,
    ingest_event,
    is_device_agent_recently_active,
    list_alerts,
    list_audit_logs,
    list_devices,
    list_events,
    list_file_scans,
    list_link_scans,
    list_quarantine_vault,
    list_registered_fcm_tokens,
    list_security_notifications,
    list_system_scans,
    list_threat_intel_iocs,
    list_users,
    list_workflows,
    mark_all_notifications_read,
    prevent_process_threat,
    record_and_check_login_attempt,
    register_user,
    remove_device,
    remove_unwanted_system_files,
    restore_vault_file,
    revoke_all_user_sessions,
    revoke_jwt_session,
    run_controlled_simulation,
    run_file_threat_scan,
    run_link_threat_scan,
    run_system_and_device_prevention_scan,
    sync_threat_intel_feeds,
    toggle_workflow,
    update_device_status,
    upsert_device_token,
    verify_audit_log_chain,
)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Initialize SQLite schema when the backend starts."""
    settings = get_settings()
    init_db(settings.resolved_database_path())
    yield


def create_app(
    fcm_sender: Callable[[AlertResponse, list[str], dict[str, str]], int] | None = None,
) -> FastAPI:
    """Construct and configure the FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.4.0",
        description="AI-DLP backend with endpoint telemetry, ML risk fusion, JWT mobile auth, and FCM.",
        lifespan=lifespan,
    )

    configured_origins = [
        origin.strip()
        for origin in settings.cors_allow_origins.split(",")
        if origin.strip()
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=configured_origins,
        allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$|^https://[a-zA-Z0-9-]+\.onrender\.com$",
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )
    app.add_middleware(GZipMiddleware, minimum_size=1024)

    @app.get("/health")
    def health(cfg: Settings = Depends(get_settings)) -> dict[str, object]:
        db_path = cfg.resolved_database_path()
        init_db(db_path)
        return {
            "status": "ok",
            "phase": 3,
            "database": str(db_path),
            "api_key_configured": bool(cfg.agent_api_key.strip()),
            "jwt_configured": bool(cfg.jwt_secret.strip()),
            "fcm_configured": bool(cfg.firebase_credentials_path.strip()),
        }

    @app.post(
        "/api/v1/auth/register",
        response_model=UserResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def post_register(
        req: UserRegisterRequest,
        cfg: Settings = Depends(get_settings),
    ) -> UserResponse:
        if not cfg.allow_self_register:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Self-registration is disabled.",
            )
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return register_user(
                    conn,
                    username=req.username,
                    password=req.password,
                    bootstrap_first_user_admin=cfg.bootstrap_first_user_admin,
                )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc

    @app.post("/api/v1/auth/login", response_model=TokenResponse)
    def post_login(
        req: UserLoginRequest,
        request: Request,
        cfg: Settings = Depends(get_settings),
    ) -> TokenResponse:
        forwarded_for = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        client_ip = forwarded_for or (request.client.host if request.client else "")
        with get_db_connection(cfg.resolved_database_path()) as conn:
            user = authenticate_user(conn, username=req.username, password=req.password)
            attempt_res = record_and_check_login_attempt(
                conn,
                username=req.username,
                client_ip=client_ip,
                succeeded=(user is not None),
            )
        if user is None:
            if attempt_res.get("locked"):
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Repeated failed logins detected (T1110 Brute-Force Alert logged). Please try again later.",
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )
        token, expires_in = create_access_token(
            user_id=user.id,
            username=user.username,
            role=user.role,
            settings=cfg,
        )
        return TokenResponse(
            access_token=token,
            expires_in_seconds=expires_in,
            user=user,
        )

    @app.post("/api/v1/auth/logout")
    def post_logout(
        principal: AuthPrincipal = Depends(require_jwt_user),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, str]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            revoke_jwt_session(conn, jti=principal.jti, username=principal.actor, reason="logout")
        return {"message": "Signed out cleanly and session token revoked."}

    @app.post("/api/v1/auth/revoke-sessions")
    def post_revoke_sessions(
        principal: AuthPrincipal = Depends(require_jwt_user),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, str]:
        if principal.user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token.")
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return revoke_all_user_sessions(
                conn,
                user_id=principal.user_id,
                username=principal.actor,
                actor=principal.actor,
            )

    @app.get("/api/v1/auth/me", response_model=UserResponse)
    def get_me(
        principal: AuthPrincipal = Depends(require_jwt_user),
        cfg: Settings = Depends(get_settings),
    ) -> UserResponse:
        if principal.user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token.")
        with get_db_connection(cfg.resolved_database_path()) as conn:
            user = get_user_by_id(conn, principal.user_id)
        if user is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
        return user

    @app.get("/api/v1/auth/users", response_model=list[UserResponse])
    def get_users(
        principal: AuthPrincipal = Depends(require_jwt_user),
        cfg: Settings = Depends(get_settings),
    ) -> list[UserResponse]:
        if principal.user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token.")
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_users(conn)

    @app.post(
        "/api/v1/auth/users",
        response_model=UserResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def post_create_user(
        req: AdminCreateUserRequest,
        principal: AuthPrincipal = Depends(require_jwt_user),
        cfg: Settings = Depends(get_settings),
    ) -> UserResponse:
        if principal.role != "admin" and not cfg.allow_self_register:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin privileges required to add accounts.",
            )
        assigned_role = req.role if principal.role == "admin" else "analyst"
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return register_user(
                    conn,
                    username=req.username,
                    password=req.password,
                    role=assigned_role,
                )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc

    @app.post("/api/v1/auth/change-password")
    def post_change_password(
        req: ChangePasswordRequest,
        principal: AuthPrincipal = Depends(require_jwt_user),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, str]:
        if principal.user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token.")
        with get_db_connection(cfg.resolved_database_path()) as conn:
            ok = change_user_password(
                conn,
                user_id=principal.user_id,
                current_password=req.current_password,
                new_password=req.new_password,
            )
        if not ok:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current password is incorrect.",
            )
        return {"message": "Password updated successfully."}

    @app.post(
        "/api/v1/mobile/devices/register",
        response_model=DeviceRegisterResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def post_register_device(
        req: DeviceRegisterRequest,
        principal: AuthPrincipal = Depends(require_jwt_user),
        cfg: Settings = Depends(get_settings),
    ) -> DeviceRegisterResponse:
        if principal.user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token.")
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return upsert_device_token(conn, user_id=principal.user_id, req=req)

    @app.post(
        "/api/v1/events",
        response_model=EventIngestResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_agent_api_key)],
    )
    def post_event(
        payload: EventIngestRequest,
        response: Response,
        cfg: Settings = Depends(get_settings),
    ) -> EventIngestResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            result, is_created = ingest_event(
                conn,
                payload,
                max_excerpt_chars=cfg.max_excerpt_chars,
                quarantine_dir=cfg.resolved_quarantine_dir(),
                protected_dirs=cfg.resolved_protected_dirs(),
            )
            tokens = (
                list_registered_fcm_tokens(conn)
                if (is_created and result.alert is not None)
                else []
            )
        # SQLite transaction is committed before sending FCM push with real database alert ID.
        if is_created and result.alert is not None:
            dispatch_alert_notification(
                alert=result.alert,
                tokens=tokens,
                settings=cfg,
                custom_sender=fcm_sender,
            )
        if not is_created:
            response.status_code = status.HTTP_200_OK
        return result

    @app.get(
        "/api/v1/events",
        response_model=list[EventResponse],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_events(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        device_id: str | None = Query(default=None),
        source_channel: str | None = Query(default=None),
        cfg: Settings = Depends(get_settings),
    ) -> list[EventResponse]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_events(
                conn,
                limit=limit,
                offset=offset,
                device_id=device_id,
                source_channel=source_channel,
            )

    @app.get(
        "/api/v1/alerts",
        response_model=list[AlertResponse],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_alerts(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        status_filter: str | None = Query(default=None, alias="status"),
        severity: str | None = Query(default=None),
        cfg: Settings = Depends(get_settings),
    ) -> list[AlertResponse]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_alerts(
                conn,
                limit=limit,
                offset=offset,
                status_filter=status_filter,
                severity=severity,
            )

    @app.get(
        "/api/v1/alerts/{alert_id}",
        response_model=AlertDetailResponse,
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_alert(
        alert_id: int,
        cfg: Settings = Depends(get_settings),
    ) -> AlertDetailResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            detail = get_alert_detail(conn, alert_id)
        if detail is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Alert {alert_id} not found.",
            )
        return detail

    @app.post(
        "/api/v1/alerts/{alert_id}/action",
        response_model=AlertActionResponse,
    )
    def post_alert_action(
        alert_id: int,
        req: AlertActionRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> AlertActionResponse:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                result = apply_alert_action(
                    conn,
                    alert_id,
                    req,
                    default_actor=principal.actor,
                    quarantine_dir=cfg.resolved_quarantine_dir(),
                    protected_dirs=cfg.resolved_protected_dirs(),
                )
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
        if result is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Alert {alert_id} not found.",
            )
        return result

    @app.get(
        "/api/v1/audit-logs",
        response_model=list[AuditLogResponse],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_audit_logs(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        cfg: Settings = Depends(get_settings),
    ) -> list[AuditLogResponse]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_audit_logs(conn, limit=limit, offset=offset)

    @app.get(
        "/api/v1/audit-logs/verify",
        response_model=AuditChainVerifyResponse,
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_audit_chain_verify(
        cfg: Settings = Depends(get_settings),
    ) -> AuditChainVerifyResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return verify_audit_log_chain(conn)

    @app.get(
        "/api/v1/alerts/{alert_id}/timeline",
        response_model=AlertTimelineResponse,
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_alert_timeline(
        alert_id: int,
        cfg: Settings = Depends(get_settings),
    ) -> AlertTimelineResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            tl = build_alert_timeline(conn, alert_id=alert_id)
        if tl is None:
            raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
        return tl

    @app.get(
        "/api/v1/stats",
        response_model=StatsResponse,
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_dashboard_stats(
        cfg: Settings = Depends(get_settings),
    ) -> StatsResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return get_stats(conn)

    @app.get(
        "/api/v1/analytics/dashboard",
        response_model=DashboardAnalyticsResponse,
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_analytics_dashboard(
        cfg: Settings = Depends(get_settings),
    ) -> DashboardAnalyticsResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return get_dashboard_analytics(conn)

    @app.post(
        "/api/v1/devices/enroll",
        response_model=DeviceSummary,
    )
    def post_enroll_device(
        req: DeviceEnrollmentRequest,
        request: Request,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> DeviceSummary:
        forwarded_for = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        client_ip = forwarded_for or (request.client.host if request.client else "")
        host_header = request.headers.get("host") or f"{cfg.host}:{cfg.port}"
        connected_server = f"{request.url.scheme}://{host_header}"
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return enroll_device(
                conn,
                req,
                actor=principal.actor,
                client_ip=client_ip,
                connected_server=connected_server,
            )

    @app.get(
        "/api/v1/notifications",
        response_model=list[SecurityNotificationResponse],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_notifications(
        limit: int = Query(default=30, ge=1, le=100),
        cfg: Settings = Depends(get_settings),
    ) -> list[SecurityNotificationResponse]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_security_notifications(conn, limit=limit)

    @app.post("/api/v1/notifications/read-all")
    def post_mark_notifications_read(
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, int]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            updated = mark_all_notifications_read(conn)
        return {"marked_read": updated}

    @app.post(
        "/api/v1/devices/pair-link",
        response_model=PairLinkResponse,
    )
    def post_create_pair_link(
        req: PairLinkRequest,
        request: Request,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> PairLinkResponse:
        host_header = request.headers.get("host") or f"{cfg.host}:{cfg.port}"
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return create_pairing_link(
                conn,
                req=req,
                actor=principal.actor,
                scheme=request.url.scheme,
                host_header=host_header,
            )

    @app.get("/pair/{token}", include_in_schema=False)
    def get_pair_landing(
        token: str,
        request: Request,
        cfg: Settings = Depends(get_settings),
    ) -> HTMLResponse:
        ua = request.headers.get("user-agent", "")
        forwarded_for = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        client_ip = forwarded_for or (request.client.host if request.client else "")
        host_header = request.headers.get("host") or f"{cfg.host}:{cfg.port}"
        connected_server = f"{request.url.scheme}://{host_header}"
        with get_db_connection(cfg.resolved_database_path()) as conn:
            paired = complete_device_pairing(
                conn,
                token=token,
                user_agent=ua,
                client_ip=client_ip,
                connected_server=connected_server,
            )
        if paired is None:
            return HTMLResponse(
                content=(
                    "<!doctype html><html><body style='background:#080c0b;color:#f8fafc;"
                    "font-family:Segoe UI,sans-serif;display:flex;align-items:center;"
                    "justify-content:center;min-height:100vh;padding:24px;text-align:center;'>"
                    "<div style='max-width:420px;background:#101816;border:1px solid #ef4444;"
                    "border-radius:16px;padding:28px;'>"
                    "<h2 style='color:#ef4444;margin-bottom:10px;'>Pairing Link Expired or Invalid</h2>"
                    "<p style='color:#94a3b8;font-size:14px;'>Generate a new pairing link or QR code "
                    "from the AstraSentinex Devices tab.</p></div></body></html>"
                ),
                status_code=status.HTTP_404_NOT_FOUND,
            )
        safe_name = html.escape(paired.device_name or paired.device_id)
        safe_os = html.escape(paired.os_platform)
        safe_owner = html.escape(paired.username)
        safe_srv = html.escape(paired.connected_server or connected_server)
        safe_ip = html.escape(paired.client_ip or client_ip or "local")
        badge_color = "#10b981" if paired.is_secure else "#ef4444"
        badge_text = "DEVICE VERIFIED SECURE" if paired.is_secure else paired.security_status
        return HTMLResponse(
            content=(
                "<!doctype html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'/>"
                "<title>AstraSentinex - Device Connected & Secure</title></head>"
                "<body style='background:radial-gradient(circle at top,#112620,#080c0b 65%);color:#f8fafc;"
                "font-family:Segoe UI,sans-serif;display:flex;align-items:center;justify-content:center;"
                "min-height:100vh;margin:0;padding:24px;text-align:center;'>"
                f"<div style='max-width:440px;width:100%;background:#101816;border:1px solid {badge_color};"
                "border-radius:18px;padding:30px;box-shadow:0 20px 50px rgba(0,0,0,.55);'>"
                f"<div style='font-size:44px;margin-bottom:10px;'>{'&#128737;' if paired.is_secure else '&#9888;'}</div>"
                f"<div style='display:inline-block;padding:4px 10px;border-radius:99px;font-size:11px;font-weight:700;background:rgba(16,185,129,0.16);color:{badge_color};border:1px solid {badge_color};margin-bottom:10px;'>{badge_text}</div>"
                f"<h2 style='margin:0 0 8px;color:{badge_color};'>Device Connected to AstraSentinex</h2>"
                f"<p style='margin:0 0 14px;color:#cbd5e1;font-size:14px;'><strong>{safe_name}</strong> ({safe_os}) "
                f"is connected and protected for <strong>{safe_owner}</strong>.</p>"
                "<div style='text-align:left;background:#070b0a;border:1px solid #1b2825;border-radius:10px;padding:12px;font-size:12px;color:#94a3b8;margin-bottom:18px;line-height:1.7;'>"
                f"<div>&#8226; Connected Server: <strong style='color:#f8fafc;'>{safe_srv}</strong></div>"
                f"<div>&#8226; Endpoint IP: <strong style='color:#f8fafc;'>{safe_ip}</strong></div>"
                f"<div>&#8226; Open Critical Threats: <strong style='color:{badge_color};'>{paired.critical_alert_count}</strong></div>"
                "<div>&#8226; Notification Sent: <strong style='color:#10b981;'>Live SOC Alert Dispatched</strong></div>"
                "</div>"
                "<a href='/dashboard' style='display:inline-block;padding:11px 18px;border-radius:10px;"
                "background:#10b981;color:#052e22;font-weight:700;text-decoration:none;font-size:14px;'>"
                "Open SentinelDLP Console</a></div></body></html>"
            )
        )

    @app.get(
        "/api/v1/settings/policy",
        response_model=PolicySettingsResponse,
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_policy_settings(
        cfg: Settings = Depends(get_settings),
    ) -> PolicySettingsResponse:
        provider, active_model = cfg.resolved_ai_provider_and_model()
        return PolicySettingsResponse(
            app_name=cfg.app_name,
            env=cfg.env,
            allow_self_register=cfg.allow_self_register,
            jwt_expire_minutes=cfg.jwt_expire_minutes,
            api_key_configured=bool(cfg.agent_api_key.strip()),
            jwt_configured=bool(cfg.jwt_secret.strip()),
            fcm_configured=bool(cfg.firebase_credentials_path.strip()),
            gemini_configured=bool(cfg.resolved_gemini_api_key()),
            gemini_model=cfg.gemini_model,
            ai_provider=provider,
            ai_model=active_model,
            quarantine_dir=str(cfg.resolved_quarantine_dir()),
            protected_dirs=[str(p) for p in cfg.resolved_protected_dirs()],
            risk_weights={"pii": 0.45, "content": 0.30, "behavior": 0.25},
            severity_thresholds={
                "low": "35-41",
                "medium": "42-59",
                "high": "60-79",
                "critical": "80-100",
            },
            active_sensors=[
                "Protected Folders Watcher (Watchdog)",
                "Removable USB Drive Monitor (DRIVE_REMOVABLE)",
                "Windows Clipboard PII & Phishing-Link Scanner (CF_UNICODETEXT)",
                "Transfer & Archiving Application Monitor",
                "Outbound Network Egress Metadata Monitor (psutil)",
            ],
        )

    @app.get(
        "/api/v1/devices",
        response_model=list[DeviceSummary],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_devices(
        cfg: Settings = Depends(get_settings),
    ) -> list[DeviceSummary]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_devices(conn)

    @app.post(
        "/api/v1/devices/{device_id}/status",
        response_model=DeviceSummary,
    )
    def post_device_status(
        device_id: str,
        req: DeviceStatusActionRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> DeviceSummary:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            updated = update_device_status(
                conn,
                device_id=device_id,
                status_value=req.status,
                actor=(req.actor or principal.actor),
            )
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Device '{device_id}' not found.",
            )
        return updated

    @app.delete("/api/v1/devices/{device_id}")
    def delete_device(
        device_id: str,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, str]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            removed = remove_device(conn, device_id=device_id, actor=principal.actor)
        if not removed:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Device '{device_id}' not found.",
            )
        return {"message": f"Device '{device_id}' removed."}

    @app.get(
        "/api/v1/workflows",
        response_model=list[WorkflowSummary],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_workflows(
        cfg: Settings = Depends(get_settings),
    ) -> list[WorkflowSummary]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_workflows(conn)

    @app.post(
        "/api/v1/workflows/{workflow_id}/toggle",
        response_model=WorkflowSummary,
    )
    def post_toggle_workflow(
        workflow_id: str,
        req: WorkflowToggleRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> WorkflowSummary:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            updated = toggle_workflow(
                conn,
                workflow_id=workflow_id,
                enabled=req.enabled,
                actor=principal.actor,
            )
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Workflow '{workflow_id}' not found.",
            )
        return updated

    @app.post(
        "/api/v1/copilot/ask",
        response_model=CopilotAskResponse,
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def post_copilot_ask(
        req: CopilotAskRequest,
        cfg: Settings = Depends(get_settings),
    ) -> CopilotAskResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return answer_copilot_question(
                conn,
                req.question,
                gemini_api_key=cfg.resolved_gemini_api_key(),
                gemini_model=cfg.gemini_model,
            )

    @app.post(
        "/api/v1/scanner/scan-file",
        response_model=FileScanResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def post_scan_file(
        req: FileScanRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> FileScanResponse:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                scan_result, alert_obj = run_file_threat_scan(
                    conn,
                    req=req,
                    actor=principal.actor,
                    live_intel_enabled=cfg.enable_live_threat_intel,
                    virustotal_api_key=cfg.virustotal_api_key,
                )
                tokens = (
                    list_registered_fcm_tokens(conn) if alert_obj is not None else []
                )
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
                custom_sender=fcm_sender,
            )
        return scan_result

    @app.get(
        "/api/v1/scanner/history",
        response_model=list[FileScanResponse],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_scan_history(
        limit: int = Query(default=30, ge=1, le=100),
        cfg: Settings = Depends(get_settings),
    ) -> list[FileScanResponse]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_file_scans(conn, limit=limit)

    @app.post(
        "/api/v1/scanner/scan-link",
        response_model=LinkScanResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def post_scan_link(
        req: LinkScanRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> LinkScanResponse:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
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
                custom_sender=fcm_sender,
            )
        return res

    @app.get(
        "/api/v1/scanner/link-history",
        response_model=list[LinkScanResponse],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_link_history(
        limit: int = Query(default=25, ge=1, le=100),
        cfg: Settings = Depends(get_settings),
    ) -> list[LinkScanResponse]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_link_scans(conn, limit=limit)

    @app.post(
        "/api/v1/scanner/system-scan",
        response_model=SystemScanResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def post_system_scan(
        req: SystemScanRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> SystemScanResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            res, alert_obj = run_system_and_device_prevention_scan(
                conn,
                req=req,
                actor=principal.actor,
                protected_dirs=cfg.resolved_protected_dirs(),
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
                custom_sender=fcm_sender,
            )
        if res.pending_command_id is not None and agent_live:
            for _ in range(18):
                time.sleep(0.25)
                with get_db_connection(cfg.resolved_database_path()) as conn:
                    done = get_completed_agent_scan_for_command(
                        conn,
                        command_id=res.pending_command_id,
                    )
                    if done is not None:
                        return done
        return res

    @app.post(
        "/api/v1/scanner/remove-unwanted",
        response_model=RemoveUnwantedResponse,
    )
    def post_remove_unwanted(
        req: RemoveUnwantedRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> RemoveUnwantedResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            res = remove_unwanted_system_files(
                conn,
                req=req,
                actor=principal.actor,
                protected_dirs=cfg.resolved_protected_dirs(),
            )
            agent_live = (
                is_device_agent_recently_active(conn, device_id=res.target_device_id)
                if res.pending_command_id is not None
                else False
            )
        if res.pending_command_id is not None and agent_live:
            for _ in range(18):
                time.sleep(0.25)
                with get_db_connection(cfg.resolved_database_path()) as conn:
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

    @app.get(
        "/api/v1/agent/commands/{device_id}",
        dependencies=[Depends(require_agent_api_key)],
    )
    def get_agent_commands(
        device_id: str,
        cfg: Settings = Depends(get_settings),
    ) -> list[dict]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return poll_agent_pending_commands(conn, device_id=device_id)

    @app.post(
        "/api/v1/agent/scan-report",
        response_model=SystemScanResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_agent_api_key)],
    )
    def post_agent_scan_report(
        req: AgentScanReportRequest,
        cfg: Settings = Depends(get_settings),
    ) -> SystemScanResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            saved, alert_obj = ingest_agent_scan_report(conn, req=req)
            tokens = list_registered_fcm_tokens(conn) if alert_obj is not None else []
        if alert_obj is not None:
            dispatch_alert_notification(
                alert=alert_obj,
                tokens=tokens,
                settings=cfg,
                custom_sender=fcm_sender,
            )
        return saved

    @app.post(
        "/api/v1/agent/commands/{command_id}/complete",
        response_model=AgentCommandActionResponse,
        dependencies=[Depends(require_agent_api_key)],
    )
    def post_agent_command_complete(
        command_id: int,
        payload: dict,
        cfg: Settings = Depends(get_settings),
    ) -> AgentCommandActionResponse:
        device_id = str(payload.get("device_id", "")).strip()
        if not device_id:
            raise HTTPException(status_code=400, detail="device_id is required.")
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return complete_agent_command(
                    conn,
                    command_id=command_id,
                    device_id=device_id,
                    status_val=str(payload.get("status", "completed")),
                    result=dict(payload.get("result") or {}),
                )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get(
        "/api/v1/scanner/system-history",
        response_model=list[SystemScanResponse],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_system_scan_history(
        limit: int = Query(default=20, ge=1, le=100),
        cfg: Settings = Depends(get_settings),
    ) -> list[SystemScanResponse]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_system_scans(conn, limit=limit)

    @app.post(
        "/api/v1/scanner/prevent-process",
        response_model=ProcessPreventResponse,
    )
    def post_prevent_process(
        req: ProcessPreventRequest,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> ProcessPreventResponse:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return prevent_process_threat(conn, pid=req.pid, actor=principal.actor)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    @app.post(
        "/api/v1/scanner/clean-and-secure",
        response_model=CleanAndSecureResponse,
    )
    def post_clean_and_secure(
        req: CleanAndSecureRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> CleanAndSecureResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return clean_and_secure_system(
                conn,
                req=req,
                actor=principal.actor,
                protected_dirs=cfg.resolved_protected_dirs(),
                quarantine_dir=cfg.resolved_quarantine_dir(),
            )

    @app.post(
        "/api/v1/history/cleanup",
        response_model=HistoryCleanupResponse,
    )
    def post_history_cleanup(
        req: HistoryCleanupRequest,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> HistoryCleanupResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return cleanup_history(conn, scope=req.scope, actor=principal.actor)

    # --- Quarantine Vault Routes ---
    @app.get(
        "/api/v1/quarantine/files",
        response_model=list[QuarantineFileItem],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_quarantine_files(
        cfg: Settings = Depends(get_settings),
    ) -> list[QuarantineFileItem]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_quarantine_vault(conn, quarantine_dir=cfg.resolved_quarantine_dir())

    @app.post(
        "/api/v1/quarantine/files/{file_name}/restore",
        response_model=QuarantineActionResponse,
    )
    def post_restore_quarantine_file(
        file_name: str,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> QuarantineActionResponse:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return restore_vault_file(
                    conn,
                    file_name=file_name,
                    quarantine_dir=cfg.resolved_quarantine_dir(),
                    protected_dirs=cfg.resolved_protected_dirs(),
                    actor=principal.actor,
                )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    @app.delete(
        "/api/v1/quarantine/files/{file_name}",
        response_model=QuarantineActionResponse,
    )
    def delete_quarantine_vault_file(
        file_name: str,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> QuarantineActionResponse:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return delete_vault_file(
                    conn,
                    file_name=file_name,
                    quarantine_dir=cfg.resolved_quarantine_dir(),
                    actor=principal.actor,
                )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    # --- Live Threat-Intel & Custom IOC Blocklist Routes ---
    @app.get(
        "/api/v1/threat-intel/iocs",
        response_model=list[ThreatIntelIocItem],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_threat_intel_iocs(
        limit: int = Query(default=60, ge=1, le=200),
        cfg: Settings = Depends(get_settings),
    ) -> list[ThreatIntelIocItem]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_threat_intel_iocs(conn, limit=limit)

    @app.post(
        "/api/v1/threat-intel/sync",
        response_model=ThreatIntelSyncResponse,
    )
    def post_sync_threat_intel(
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> ThreatIntelSyncResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return sync_threat_intel_feeds(conn, actor=principal.actor)

    @app.post(
        "/api/v1/threat-intel/iocs",
        response_model=ThreatIntelIocItem,
        status_code=status.HTTP_201_CREATED,
    )
    def post_add_threat_intel_ioc(
        req: ThreatIntelAddRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> ThreatIntelIocItem:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return add_custom_threat_ioc(conn, req=req, actor=principal.actor)

    @app.delete("/api/v1/threat-intel/iocs/{ioc_id}")
    def delete_threat_intel_ioc(
        ioc_id: int,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, str]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            ok = delete_threat_ioc(conn, ioc_id=ioc_id, actor=principal.actor)
        if not ok:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"IOC #{ioc_id} not found.")
        return {"message": f"Threat-Intel IOC #{ioc_id} deleted."}

    # --- Phase 4-5: Digital Honeyfile Deception, Predictive Risk, Controlled Simulations, Reports & Backup ---
    @app.get(
        "/api/v1/honeyfiles",
        response_model=list[HoneyfileResponse],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_honeyfiles_list(
        cfg: Settings = Depends(get_settings),
    ) -> list[HoneyfileResponse]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return get_honeyfiles(conn)

    @app.post(
        "/api/v1/honeyfiles",
        response_model=HoneyfileResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def post_deploy_honeyfile(
        req: HoneyfileCreateRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> HoneyfileResponse:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return create_honeyfile(
                    conn,
                    req=req,
                    protected_dirs=cfg.resolved_protected_dirs(),
                    actor=principal.actor,
                )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/v1/honeyfiles/{honeyfile_id}")
    def delete_honeyfile_route(
        honeyfile_id: int,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, str]:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return delete_honeyfile(
                    conn,
                    honeyfile_id=honeyfile_id,
                    protected_dirs=cfg.resolved_protected_dirs(),
                    actor=principal.actor,
                )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get(
        "/api/v1/predictive/forecast",
        response_model=PredictiveForecastResponse,
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_predictive_forecast(
        cfg: Settings = Depends(get_settings),
    ) -> PredictiveForecastResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return generate_predictive_forecast(conn)

    @app.post(
        "/api/v1/simulations/run",
        response_model=SimulationResultResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(enforce_simulation_rate_limit)],
    )
    def post_run_simulation(
        req: SimulationRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> SimulationResultResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return run_controlled_simulation(conn, req=req, actor=principal.actor)

    @app.get(
        "/api/v1/reports/export",
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_export_report(
        format: str = Query(default="json", pattern="^(json|csv)$"),
        cfg: Settings = Depends(get_settings),
    ) -> Response:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            content, media = export_compliance_report(conn, fmt=format)
        ext = "csv" if format.lower() == "csv" else "json"
        return Response(
            content=content,
            media_type=media,
            headers={"Content-Disposition": f'attachment; filename="sentineldlp_report.{ext}"'},
        )

    @app.post(
        "/api/v1/system/backup",
        response_model=BackupResponse,
    )
    def post_system_backup(
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> BackupResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return create_database_backup(
                conn,
                db_path=cfg.resolved_database_path(),
                actor=principal.actor,
            )

    static_dir = Path(__file__).resolve().parent / "static"
    static_dashboard = static_dir / "dashboard.html"
    web_build_dir = Path(__file__).resolve().parents[2] / "mobile_app" / "build" / "web"

    if static_dir.exists():
        app.mount(
            "/static",
            StaticFiles(directory=str(static_dir)),
            name="static_assets",
        )

    if static_dashboard.exists():

        @app.get("/", include_in_schema=False)
        def redirect_root_to_dashboard() -> RedirectResponse:
            return RedirectResponse(url="/dashboard")

        @app.get("/dashboard", include_in_schema=False)
        @app.get("/dashboard/", include_in_schema=False)
        def serve_instant_dashboard() -> FileResponse:
            return FileResponse(str(static_dashboard), media_type="text/html")

    elif web_build_dir.exists() and (web_build_dir / "index.html").exists():

        @app.get("/", include_in_schema=False)
        def redirect_root_to_dashboard() -> RedirectResponse:
            return RedirectResponse(url="/dashboard/")

        app.mount(
            "/dashboard",
            StaticFiles(directory=str(web_build_dir), html=True),
            name="sentinel_dashboard",
        )

    return app


app = create_app()

"""FastAPI application entrypoint for the AI-DLP backend."""

from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator, Callable
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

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
from app.database import get_db_connection, init_db
from app.exposure_monitor import (
    collect_shadow_it_inventory,
    evaluate_agent_health_status,
    evaluate_browser_upload,
    scan_data_exposure,
)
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
    AppAccessCheckRequest,
    AppAccessCheckResponse,
    AppPolicyUpsertRequest,
    AuditChainVerifyResponse,
    AuditLogResponse,
    BackupResponse,
    BrowserUploadCheckRequest,
    BrowserUploadCheckResponse,
    ChangePasswordRequest,
    CleanAndSecureRequest,
    CleanAndSecureResponse,
    CopilotAskRequest,
    CopilotAskResponse,
    DataAccessLogItem,
    DashboardAnalyticsResponse,
    DetokenizeRequest,
    DetokenizeResponse,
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
    ImmutableBackupItem,
    IntegrityBaselineItem,
    IntegrityBaselineRequest,
    LinkScanRequest,
    LinkScanResponse,
    LockVaultRequest,
    MfaSetupResponse,
    MfaVerifyRequest,
    PairLinkRequest,
    PairLinkResponse,
    PairTelemetryUpdateRequest,
    PolicySettingsResponse,
    PredictiveForecastResponse,
    ProcessPreventRequest,
    ProcessPreventResponse,
    ProtectFileTextRequest,
    ProtectedFileSummary,
    ProtectionPolicyModel,
    QuarantineActionResponse,
    QuarantineFileItem,
    RemoveUnwantedRequest,
    RemoveUnwantedResponse,
    RetentionPurgeRequest,
    RetentionPurgeResponse,
    RevokeFileRequest,
    SecureViewerSessionResponse,
    SecurityNotificationResponse,
    SimulationRequest,
    SimulationResultResponse,
    SpfInspectRequest,
    SpfInspectResponse,
    StatsResponse,
    SuppressionCreateRequest,
    SuppressionRuleItem,
    SystemScanRequest,
    SystemScanResponse,
    TempAccessRequest,
    ThreatIntelAddRequest,
    ThreatIntelIocItem,
    ThreatIntelSyncResponse,
    TokenResponse,
    TokenizeTextRequest,
    TokenizeTextResponse,
    UsbDeviceItem,
    UsbOsPolicyToggleRequest,
    UsbRegisterRequest,
    UsbStatusRequest,
    UsbWriteAttemptRequest,
    UsbWriteAttemptResult,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
    WatermarkTraceRequest,
    WatermarkTraceResponse,
    WorkflowSummary,
    WorkflowToggleRequest,
    ZeroTrustOpenRequest,
)
from app.security import (
    AuthPrincipal,
    create_access_token,
    decode_access_token,
    enforce_simulation_rate_limit,
    require_admin_principal,
    require_analyst_or_admin,
    require_agent_api_key,
    require_jwt_user,
    require_mobile_or_api_key,
)
from app.services import (
    _detect_lan_ip,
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
    create_suppression_rule,
    delete_honeyfile,
    delete_suppression_rule,
    delete_threat_ioc,
    delete_vault_file,
    disable_user_mfa,
    enroll_device,
    export_compliance_report,
    generate_predictive_forecast,
    get_completed_agent_command_result,
    get_alert_detail,
    get_completed_agent_scan_for_command,
    get_dashboard_analytics,
    get_honeyfiles,
    get_pairing_token_status,
    list_suppression_rules,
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
    parse_device_client_info,
    prevent_process_threat,
    provision_user_mfa,
    purge_old_telemetry_retention,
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
    update_paired_device_telemetry,
    upsert_device_token,
    verify_and_enable_mfa,
    verify_audit_log_chain,
    verify_user_mfa_login,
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
        allow_origin_regex=(
            r"^https?://(localhost|127\.0\.0\.1|\[::1\]|"
            r"192\.168\.\d{1,3}\.\d{1,3}|"
            r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"172\.(1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})(:\d+)?$|"
            r"^https://[a-zA-Z0-9-]+\.onrender\.com$"
        ),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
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
        with get_db_connection(cfg.resolved_database_path()) as conn:
            mfa_status = verify_user_mfa_login(conn, user_id=user.id, totp_code=req.totp_code)
        if mfa_status == "mfa_required":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA_REQUIRED: Enter your 6-digit TOTP authenticator code.",
            )
        if mfa_status == "invalid_code":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid 6-digit TOTP authenticator code.",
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

    @app.post("/api/v1/auth/mfa/setup", response_model=MfaSetupResponse)
    def post_mfa_setup(
        principal: AuthPrincipal = Depends(require_jwt_user),
        cfg: Settings = Depends(get_settings),
    ) -> MfaSetupResponse:
        if principal.user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token.")
        with get_db_connection(cfg.resolved_database_path()) as conn:
            data = provision_user_mfa(conn, user_id=principal.user_id, username=principal.actor)
        return MfaSetupResponse(**data)

    @app.post("/api/v1/auth/mfa/enable")
    def post_mfa_enable(
        req: MfaVerifyRequest,
        principal: AuthPrincipal = Depends(require_jwt_user),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, str]:
        if principal.user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token.")
        with get_db_connection(cfg.resolved_database_path()) as conn:
            ok = verify_and_enable_mfa(conn, user_id=principal.user_id, username=principal.actor, code=req.code)
        if not ok:
            raise HTTPException(status_code=400, detail="Invalid 6-digit authenticator verification code.")
        return {"message": "TOTP Multi-Factor Authentication is now ENABLED on your account."}

    @app.post("/api/v1/auth/mfa/disable")
    def post_mfa_disable(
        req: MfaVerifyRequest,
        principal: AuthPrincipal = Depends(require_jwt_user),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, str]:
        if principal.user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token.")
        with get_db_connection(cfg.resolved_database_path()) as conn:
            ok = disable_user_mfa(conn, user_id=principal.user_id, username=principal.actor, code=req.code)
        if not ok:
            raise HTTPException(status_code=400, detail="Invalid authenticator code or MFA is not enabled.")
        return {"message": "TOTP Multi-Factor Authentication disabled cleanly."}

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
        principal: AuthPrincipal = Depends(require_analyst_or_admin),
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
        parsed_info = parse_device_client_info(
            user_agent=request.headers.get("user-agent", ""),
            sec_ch_model=request.headers.get("sec-ch-ua-model", ""),
            sec_ch_platform=request.headers.get("sec-ch-ua-platform", ""),
            sec_ch_platform_version=request.headers.get("sec-ch-ua-platform-version", ""),
            sec_ch_mobile=request.headers.get("sec-ch-ua-mobile", ""),
            fallback_os=req.os_platform,
            explicit_model=req.device_model,
            explicit_category=req.device_category,
            explicit_browser=req.browser_agent,
            explicit_screen=req.screen_info,
        )
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return enroll_device(
                conn,
                req,
                actor=principal.actor,
                client_ip=client_ip,
                connected_server=connected_server,
                device_model=parsed_info["device_model"],
                device_category=parsed_info["device_category"],
                browser_agent=parsed_info["browser_agent"],
                screen_info=parsed_info["screen_info"],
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
                default_port=cfg.port,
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
                sec_ch_model=request.headers.get("sec-ch-ua-model", ""),
                sec_ch_platform=request.headers.get("sec-ch-ua-platform", ""),
                sec_ch_platform_version=request.headers.get("sec-ch-ua-platform-version", ""),
                sec_ch_mobile=request.headers.get("sec-ch-ua-mobile", ""),
            )
            token_state = get_pairing_token_status(conn, token) if paired is None else "paired"
        if paired is None:
            if token_state == "paired":
                return HTMLResponse(
                    content=(
                        "<!doctype html><html><body style='background:#080c0b;color:#f8fafc;"
                        "font-family:Segoe UI,sans-serif;display:flex;align-items:center;"
                        "justify-content:center;min-height:100vh;padding:24px;text-align:center;'>"
                        "<div style='max-width:420px;background:#101816;border:1px solid #f59e0b;"
                        "border-radius:16px;padding:28px;'>"
                        "<h2 style='color:#f59e0b;margin-bottom:10px;'>Pairing Link Already Used</h2>"
                        "<p style='color:#94a3b8;font-size:14px;'>One QR code or link can pair only one device once. "
                        "Generate a new pairing QR or link from SentinelDLP Inventory to connect another device.</p>"
                        "<a href='/dashboard' style='display:inline-block;margin-top:14px;padding:10px 16px;border-radius:9px;"
                        "background:#10b981;color:#052e22;font-weight:700;text-decoration:none;font-size:13px;'>"
                        "Open SentinelDLP Console</a></div></body></html>"
                    ),
                    status_code=status.HTTP_410_GONE,
                )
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
        safe_model = html.escape(paired.device_model or paired.device_name or "Detected Endpoint")
        safe_cat = html.escape(paired.device_category or "Device")
        safe_browser = html.escape(paired.browser_agent or "Browser")
        safe_token = html.escape(token)
        safe_owner = html.escape(paired.username)
        safe_srv = html.escape(paired.connected_server or connected_server)
        safe_ip = html.escape(paired.client_ip or client_ip or "local")
        badge_color = "#10b981" if paired.is_secure else "#ef4444"
        badge_text = "DEVICE VERIFIED SECURE" if paired.is_secure else paired.security_status
        return HTMLResponse(
            headers={"Accept-CH": "Sec-CH-UA-Model, Sec-CH-UA-Platform, Sec-CH-UA-Platform-Version, Sec-CH-UA-Mobile"},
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
                f"<div>&#8226; Device Model: <strong id='detectedModelTxt' style='color:#2dd4bf;'>{safe_model}</strong> ({safe_cat})</div>"
                f"<div>&#8226; Browser / Screen: <strong id='detectedScreenTxt' style='color:#f8fafc;'>{safe_browser}</strong></div>"
                f"<div>&#8226; Connected Server: <strong style='color:#f8fafc;'>{safe_srv}</strong></div>"
                f"<div>&#8226; Endpoint IP: <strong style='color:#f8fafc;'>{safe_ip}</strong></div>"
                f"<div>&#8226; Open Critical Threats: <strong style='color:{badge_color};'>{paired.critical_alert_count}</strong></div>"
                "<div>&#8226; Notification Sent: <strong style='color:#10b981;'>Live SOC Alert Dispatched</strong></div>"
                "</div>"
                "<div style='display:flex;flex-direction:column;gap:10px;'>"
                "<a href='/dashboard' style='display:inline-block;padding:11px 18px;border-radius:10px;"
                "background:#10b981;color:#052e22;font-weight:700;text-decoration:none;font-size:14px;'>"
                "Open SentinelDLP Console (Mobile Responsive)</a>"
                + (
                    f"<a href='http://{html.escape('[' + request.url.hostname + ']' if ':' in (request.url.hostname or '') else (request.url.hostname or host_header.split(':')[0]))}:8080/' style='display:inline-block;padding:10px 16px;border-radius:10px;"
                    "border:1px solid #2dd4bf;color:#2dd4bf;font-weight:600;text-decoration:none;font-size:13px;'>"
                    "Open Flutter Mobile App UI (Port 8080)</a>"
                    if request.url.scheme == "http" and host_header
                    else ""
                )
                + "</div>"
                f"<script>(async function(){{try{{const scr=window.screen?(window.screen.width+'x'+window.screen.height):'';let mdl='',osv='',cat='';if(navigator.userAgentData&&navigator.userAgentData.getHighEntropyValues){{const h=await navigator.userAgentData.getHighEntropyValues(['model','platformVersion','mobile']);mdl=h.model||'';osv=h.platformVersion||'';cat=h.mobile===true?'Phone':'';}}if(!cat&&window.screen){{const minD=Math.min(window.screen.width,window.screen.height);cat=minD>=600&&navigator.maxTouchPoints>0?'Tablet':(navigator.maxTouchPoints>0?'Phone':'Laptop/PC');}}if(mdl||scr){{const r=await fetch('/api/v1/devices/pair-telemetry',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{token:'{safe_token}',device_model:mdl,device_category:cat,screen_info:scr,os_version:osv}})}});if(r.ok){{const d=await r.json();if(d.device_model)document.getElementById('detectedModelTxt').textContent=d.device_model;document.getElementById('detectedScreenTxt').textContent=[d.browser_agent,d.screen_info].filter(Boolean).join(' • ');}}}}}}catch(_){{}}}})();</script>"
                "</div></body></html>"
            ),
        )

    @app.post(
        "/api/v1/devices/pair-telemetry",
        response_model=DeviceSummary,
        include_in_schema=False,
    )
    def post_pair_telemetry(
        req: PairTelemetryUpdateRequest,
        cfg: Settings = Depends(get_settings),
    ) -> DeviceSummary:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            updated = update_paired_device_telemetry(
                conn,
                token=req.token,
                device_model=req.device_model,
                device_category=req.device_category,
                browser_agent=req.browser_agent,
                screen_info=req.screen_info,
                os_version=req.os_version,
            )
        if updated is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Pairing token not found")
        return updated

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
            api_port=cfg.port,
            lan_ip=_detect_lan_ip(),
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
            return poll_agent_pending_commands(
                conn,
                device_id=device_id,
                signing_secret=cfg.agent_api_key.strip(),
            )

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
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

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

    # --- Phase 6: Self-Protecting Files (.sdlp), Zero-Trust Data Access, Watermarking, Tokenization & Immutable Backups ---
    @app.post(
        "/api/v1/data-protection/protect-text",
        response_model=ProtectedFileSummary,
        status_code=status.HTTP_201_CREATED,
    )
    def post_protect_text_file(
        req: ProtectFileTextRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> ProtectedFileSummary:
        import base64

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
        with get_db_connection(cfg.resolved_database_path()) as conn:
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

    @app.post(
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

    @app.get(
        "/api/v1/data-protection/files",
        response_model=list[ProtectedFileSummary],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_protected_files_list(
        limit: int = Query(default=100, ge=1, le=200),
        cfg: Settings = Depends(get_settings),
    ) -> list[ProtectedFileSummary]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_protected_files(conn, limit=limit)

    @app.get("/api/v1/data-protection/files/{file_id}/download-spf")
    def get_download_spf_container(
        file_id: str,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> Response:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                fname, blob = export_spf_container_bytes(conn, file_id=file_id)
                _ = principal
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return Response(
            content=blob,
            media_type="application/vnd.sentineldlp.spf+json",
            headers={"Content-Disposition": f'attachment; filename="{fname}"'},
        )

    @app.post(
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
            with get_db_connection(cfg.resolved_database_path()) as conn:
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

    @app.post(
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
            raise HTTPException(status_code=400, detail="container_b64 is required to open an external .sdlp container.")
        client_ip = request.client.host if request.client else ""
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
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

    @app.post(
        "/api/v1/data-protection/spf/inspect",
        response_model=SpfInspectResponse,
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def post_inspect_spf_container(
        req: SpfInspectRequest,
        cfg: Settings = Depends(get_settings),
    ) -> SpfInspectResponse:
        import base64

        try:
            raw = base64.b64decode(req.container_b64.encode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Invalid base64 .sdlp container.") from exc
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return inspect_spf_container_service(conn, container_bytes=raw)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(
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
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return revoke_protected_file_service(
                    conn, file_id=file_id, actor=principal.actor, reason=req.reason
                )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(
        "/api/v1/data-protection/files/{file_id}/restore",
        response_model=ProtectedFileSummary,
    )
    def post_restore_protected_file(
        file_id: str,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> ProtectedFileSummary:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return restore_protected_file_service(conn, file_id=file_id, actor=principal.actor)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.put(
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
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return update_protected_file_policy_service(
                    conn, file_id=file_id, policy_req=req, actor=principal.actor
                )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(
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
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return set_vault_lock_service(
                    conn, file_id=file_id, locked=req.locked, actor=principal.actor
                )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(
        "/api/v1/data-protection/files/{file_id}/rotate-key",
        response_model=ProtectedFileSummary,
    )
    def post_rotate_protected_file_key(
        file_id: str,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> ProtectedFileSummary:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return rotate_file_key_service(
                    conn, file_id=file_id, actor=principal.actor, settings=cfg
                )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(
        "/api/v1/data-protection/tokenize",
        response_model=TokenizeTextResponse,
    )
    def post_tokenize_text(
        req: TokenizeTextRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> TokenizeTextResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return tokenize_text_service(
                conn,
                text=req.text,
                actor=principal.actor,
                settings=cfg,
                file_id=req.file_id,
            )

    @app.post(
        "/api/v1/data-protection/detokenize",
        response_model=DetokenizeResponse,
    )
    def post_detokenize_value(
        req: DetokenizeRequest,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> DetokenizeResponse:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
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

    @app.post(
        "/api/v1/data-protection/watermark/trace",
        response_model=WatermarkTraceResponse,
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def post_trace_watermark(
        req: WatermarkTraceRequest,
        cfg: Settings = Depends(get_settings),
    ) -> WatermarkTraceResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return trace_leaked_watermark_service(conn, leaked_text=req.leaked_text)

    @app.get(
        "/api/v1/data-protection/access-logs",
        response_model=list[DataAccessLogItem],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_data_access_logs(
        limit: int = Query(default=50, ge=1, le=200),
        cfg: Settings = Depends(get_settings),
    ) -> list[DataAccessLogItem]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_data_access_logs(conn, limit=limit)

    @app.get(
        "/api/v1/data-protection/backups",
        response_model=list[ImmutableBackupItem],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_immutable_backups_list(
        limit: int = Query(default=25, ge=1, le=100),
        cfg: Settings = Depends(get_settings),
    ) -> list[ImmutableBackupItem]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_immutable_backups(conn, limit=limit)

    @app.post(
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
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return verify_immutable_backup(conn, backup_id=backup_id, actor=principal.actor)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # --- Active Data Protection Engine: 60s Expiry, USB Write Protection, File Integrity, Auto-Recovery & App Gate ---
    @app.post(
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
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return grant_temporary_access_service(
                    conn, file_id=file_id, req=req, actor=principal.actor
                )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get(
        "/api/v1/active-protection/overview",
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_active_protection_status(
        cfg: Settings = Depends(get_settings),
    ) -> dict:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return get_active_protection_overview(conn)

    @app.post(
        "/api/v1/active-protection/usb/register",
        response_model=UsbDeviceItem,
        status_code=status.HTTP_201_CREATED,
    )
    def post_register_usb_device(
        req: UsbRegisterRequest,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> UsbDeviceItem:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return register_usb_device_service(conn, req=req, actor=principal.actor)

    @app.post(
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
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return set_usb_status_service(
                    conn, usb_id=usb_id, status_val=req.status, actor=principal.actor
                )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(
        "/api/v1/active-protection/usb/write-attempt",
        response_model=UsbWriteAttemptResult,
    )
    def post_usb_write_attempt(
        req: UsbWriteAttemptRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> UsbWriteAttemptResult:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return enforce_usb_write_service(conn, req=req, actor=principal.actor)

    @app.post("/api/v1/active-protection/usb/os-policy")
    def post_toggle_usb_os_policy(
        req: UsbOsPolicyToggleRequest,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> dict:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return toggle_windows_usb_os_policy_service(
                conn, enable=req.enable, actor=principal.actor
            )

    @app.post(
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
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return baseline_integrity_service(conn, req=req, settings=cfg, actor=principal.actor)
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(
        "/api/v1/active-protection/integrity/{baseline_id}/verify",
        response_model=IntegrityBaselineItem,
    )
    def post_verify_integrity(
        baseline_id: int,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> IntegrityBaselineItem:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return verify_integrity_service(conn, baseline_id=baseline_id, actor=principal.actor)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post(
        "/api/v1/active-protection/integrity/{baseline_id}/simulate-tamper",
        response_model=IntegrityBaselineItem,
    )
    def post_simulate_tamper(
        baseline_id: int,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> IntegrityBaselineItem:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return simulate_tamper_service(conn, baseline_id=baseline_id, settings=cfg, actor=principal.actor)
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(
        "/api/v1/active-protection/integrity/{baseline_id}/recover",
        response_model=IntegrityBaselineItem,
    )
    def post_recover_integrity(
        baseline_id: int,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> IntegrityBaselineItem:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return recover_integrity_service(conn, baseline_id=baseline_id, settings=cfg, actor=principal.actor)
        except (ValueError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/active-protection/apps/policy")
    def post_upsert_app_policy(
        req: AppPolicyUpsertRequest,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> dict:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return upsert_app_policy_service(conn, req=req, actor=principal.actor)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post(
        "/api/v1/active-protection/apps/check-access",
        response_model=AppAccessCheckResponse,
    )
    def post_check_app_access(
        req: AppAccessCheckRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> AppAccessCheckResponse:
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                return check_app_access_service(conn, req=req, actor=principal.actor)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- False-Positive Suppression, Data Exposure, Shadow IT, Agent Health & Browser Upload DLP ---
    @app.get(
        "/api/v1/suppressions",
        response_model=list[SuppressionRuleItem],
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_suppression_rules(
        cfg: Settings = Depends(get_settings),
    ) -> list[SuppressionRuleItem]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return list_suppression_rules(conn)

    @app.post(
        "/api/v1/suppressions",
        response_model=SuppressionRuleItem,
        status_code=status.HTTP_201_CREATED,
    )
    def post_create_suppression_rule(
        req: SuppressionCreateRequest,
        principal: AuthPrincipal = Depends(require_analyst_or_admin),
        cfg: Settings = Depends(get_settings),
    ) -> SuppressionRuleItem:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return create_suppression_rule(conn, req=req, actor=principal.actor)

    @app.delete("/api/v1/suppressions/{rule_id}")
    def delete_suppression_rule_route(
        rule_id: int,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, str]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            ok = delete_suppression_rule(conn, rule_id=rule_id, actor=principal.actor)
        if not ok:
            raise HTTPException(status_code=404, detail=f"Suppression rule #{rule_id} not found.")
        return {"message": f"Suppression rule #{rule_id} removed."}

    @app.get(
        "/api/v1/exposure/scan",
        dependencies=[Depends(require_analyst_or_admin)],
    )
    def get_exposure_discovery(
        cfg: Settings = Depends(get_settings),
    ) -> dict:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            items = scan_data_exposure(conn, protected_dirs=cfg.resolved_protected_dirs())
        return {"exposed_files": items, "total_exposed": len(items)}

    @app.get(
        "/api/v1/shadow-it/inventory",
        dependencies=[Depends(require_analyst_or_admin)],
    )
    def get_shadow_it_inventory(
        cfg: Settings = Depends(get_settings),
    ) -> dict:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return collect_shadow_it_inventory(conn)

    @app.get(
        "/api/v1/agents/health",
        dependencies=[Depends(require_mobile_or_api_key)],
    )
    def get_agents_health(
        cfg: Settings = Depends(get_settings),
    ) -> list[dict]:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return evaluate_agent_health_status(conn)

    @app.post(
        "/api/v1/browser/upload-check",
        response_model=BrowserUploadCheckResponse,
    )
    def post_browser_upload_check(
        req: BrowserUploadCheckRequest,
        principal: AuthPrincipal = Depends(require_mobile_or_api_key),
        cfg: Settings = Depends(get_settings),
    ) -> BrowserUploadCheckResponse:
        import base64

        raw = b""
        if req.content_base64:
            try:
                raw = base64.b64decode(req.content_base64.encode("utf-8"))
            except Exception as exc:
                raise HTTPException(status_code=400, detail="Invalid content_base64.") from exc
        elif req.content_text:
            raw = req.content_text.encode("utf-8")
        with get_db_connection(cfg.resolved_database_path()) as conn:
            res = evaluate_browser_upload(
                conn,
                destination_url=req.destination_url,
                file_name=req.file_name,
                content_bytes=raw,
                device_id=req.device_id,
                actor=principal.actor,
            )
        return BrowserUploadCheckResponse(**res)

    @app.post(
        "/api/v1/system/retention-purge",
        response_model=RetentionPurgeResponse,
    )
    def post_retention_purge(
        req: RetentionPurgeRequest,
        principal: AuthPrincipal = Depends(require_admin_principal),
        cfg: Settings = Depends(get_settings),
    ) -> RetentionPurgeResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return purge_old_telemetry_retention(
                conn,
                retention_days=req.retention_days,
                actor=principal.actor,
            )

    @app.websocket("/ws/telemetry")
    async def websocket_telemetry(
        websocket: WebSocket,
        token: str = Query(default=""),
        cfg: Settings = Depends(get_settings),
    ) -> None:
        try:
            principal = decode_access_token(token, cfg)
        except HTTPException:
            await websocket.close(code=1008)
            return
        await websocket.accept()
        try:
            with get_db_connection(cfg.resolved_database_path()) as conn:
                stats = get_stats(conn)
            await websocket.send_json(
                {
                    "type": "connected",
                    "actor": principal.actor,
                    "role": principal.role,
                    "open_alerts": stats.open_alerts,
                    "total_events": stats.total_events,
                }
            )
            while True:
                msg = await websocket.receive_text()
                if msg.strip().lower() == "ping":
                    with get_db_connection(cfg.resolved_database_path()) as conn:
                        stats = get_stats(conn)
                    await websocket.send_json(
                        {
                            "type": "pulse",
                            "open_alerts": stats.open_alerts,
                            "total_alerts": stats.total_alerts,
                            "total_events": stats.total_events,
                        }
                    )
        except WebSocketDisconnect:
            return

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
            return FileResponse(
                str(static_dashboard),
                media_type="text/html",
                headers={"Accept-CH": "Sec-CH-UA-Model, Sec-CH-UA-Platform, Sec-CH-UA-Platform-Version, Sec-CH-UA-Mobile"},
            )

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

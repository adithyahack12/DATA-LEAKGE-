"""FastAPI application entrypoint for the AI-DLP backend."""

from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator, Callable
from fastapi import Depends, FastAPI, HTTPException, Query, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.config import Settings, get_settings
from app.database import get_db_connection, init_db
from app.fcm_service import dispatch_alert_notification
from app.models import (
    AlertActionRequest,
    AlertActionResponse,
    AlertDetailResponse,
    AlertResponse,
    AuditLogResponse,
    DashboardAnalyticsResponse,
    DeviceEnrollmentRequest,
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    DeviceStatusActionRequest,
    DeviceSummary,
    EventIngestRequest,
    EventIngestResponse,
    EventResponse,
    StatsResponse,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.security import (
    AuthPrincipal,
    create_access_token,
    require_agent_api_key,
    require_jwt_user,
    require_mobile_or_api_key,
)
from app.services import (
    apply_alert_action,
    authenticate_user,
    enroll_device,
    get_alert_detail,
    get_dashboard_analytics,
    get_stats,
    get_user_by_id,
    ingest_event,
    list_alerts,
    list_audit_logs,
    list_devices,
    list_events,
    list_registered_fcm_tokens,
    register_user,
    update_device_status,
    upsert_device_token,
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
        allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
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
                return register_user(conn, username=req.username, password=req.password)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc

    @app.post("/api/v1/auth/login", response_model=TokenResponse)
    def post_login(
        req: UserLoginRequest,
        cfg: Settings = Depends(get_settings),
    ) -> TokenResponse:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            user = authenticate_user(conn, username=req.username, password=req.password)
        if user is None:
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
        with get_db_connection(cfg.resolved_database_path()) as conn:
            result = apply_alert_action(
                conn,
                alert_id,
                req,
                default_actor=principal.actor,
            )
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
        dependencies=[Depends(require_agent_api_key)],
    )
    def post_enroll_device(
        req: DeviceEnrollmentRequest,
        cfg: Settings = Depends(get_settings),
    ) -> DeviceSummary:
        with get_db_connection(cfg.resolved_database_path()) as conn:
            return enroll_device(conn, req)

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

    static_dashboard = Path(__file__).resolve().parent / "static" / "dashboard.html"
    web_build_dir = Path(__file__).resolve().parents[2] / "mobile_app" / "build" / "web"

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

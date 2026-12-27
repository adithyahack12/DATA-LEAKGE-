"""Pydantic v2 request and response schemas."""

from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field

EventType = Literal[
    "file_created",
    "file_modified",
    "file_moved",
    "usb_connected",
    "usb_disconnected",
    "usb_file_created",
    "usb_file_modified",
    "usb_file_moved",
    "app_activity",
    "app_policy_alert",
    "clipboard_pii_copy",
    "clipboard_malicious_link",
    "network_upload_detected",
    "file_upload_scan",
    "link_threat_scan",
    "system_prevention_scan",
]

SourceChannel = Literal[
    "protected_folder",
    "demo_folder",
    "usb_drive",
    "usb_device",
    "application",
    "clipboard",
    "network",
    "file_upload",
    "url_link",
    "system_scan",
]
AlertSeverity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal[
    "open",
    "acknowledged",
    "escalated",
    "simulated_quarantine",
    "file_quarantined",
    "false_positive",
]
AlertActionType = Literal[
    "acknowledge",
    "escalate",
    "simulate_block",
    "quarantine_file",
    "restore_file",
    "mark_false_positive",
    "contain_threat",
    "block_ip",
    "block_usb",
    "isolate_host",
]
DeviceAuthStatus = Literal["authorized", "revoked", "pending_approval"]


class MlFindingsPayload(BaseModel):
    """Redacted local ML/PII & malware threat findings computed on the endpoint."""

    pii_entity_counts: dict[str, int] = Field(default_factory=dict)
    pii_score: float = Field(default=0.0, ge=0.0, le=100.0)
    pii_findings: list[dict[str, Any]] = Field(default_factory=list)
    content_confidential_prob: float = Field(default=0.0, ge=0.0, le=1.0)
    content_top_terms: list[str] = Field(default_factory=list)
    threat_score: float = Field(default=0.0, ge=0.0, le=100.0)
    malware_detected: bool = False
    threat_category: str | None = None
    threat_findings: list[dict[str, Any]] = Field(default_factory=list)
    magic_type: str | None = None


class EventIngestRequest(BaseModel):
    """Payload sent by the Windows endpoint monitoring agent."""

    event_uuid: str | None = Field(default=None, max_length=64)
    device_id: str = Field(min_length=1, max_length=128)
    username: str = Field(min_length=1, max_length=128)
    event_type: EventType
    source_channel: SourceChannel
    file_path: str | None = Field(default=None, max_length=1024)
    dest_path: str | None = Field(default=None, max_length=1024)
    file_name: str | None = Field(default=None, max_length=255)
    file_ext: str | None = Field(default=None, max_length=32)
    file_size_bytes: int | None = Field(default=None, ge=0)
    file_sha256: str | None = Field(default=None, max_length=64)
    drive_letter: str | None = Field(default=None, max_length=16)
    extraction_status: str | None = Field(default=None, max_length=64)
    char_count: int = Field(default=0, ge=0)
    word_count: int = Field(default=0, ge=0)
    redacted_excerpt: str | None = Field(default=None, max_length=500)
    metadata: dict[str, Any] = Field(default_factory=dict)
    ml_findings: MlFindingsPayload | None = None
    occurred_at: datetime


class EventResponse(BaseModel):
    """Persisted endpoint telemetry record."""

    id: int
    event_uuid: str
    device_id: str
    username: str
    event_type: str
    source_channel: str
    file_path: str | None
    dest_path: str | None
    file_name: str | None
    file_ext: str | None
    file_size_bytes: int | None
    file_sha256: str | None
    drive_letter: str | None
    extraction_status: str | None
    char_count: int
    word_count: int
    redacted_excerpt: str | None
    metadata: dict[str, Any]
    occurred_at: str
    created_at: str


class AlertResponse(BaseModel):
    """Persisted alert generated from endpoint events."""

    id: int
    event_id: int
    device_id: str
    username: str | None = None
    file_name: str | None = None
    event_type: str | None = None
    severity: AlertSeverity
    risk_score: int = Field(ge=0, le=100)
    status: AlertStatus
    title: str
    reason: str
    evidence: dict[str, Any]
    created_at: str
    updated_at: str


class EventIngestResponse(BaseModel):
    """Response returned after ingesting an endpoint event."""

    event: EventResponse
    alert: AlertResponse | None = None


class AlertDetailResponse(BaseModel):
    """Alert along with its originating endpoint event."""

    alert: AlertResponse
    event: EventResponse


class AlertActionRequest(BaseModel):
    """Operator action on an alert."""

    action: AlertActionType
    actor: str | None = Field(default=None, min_length=1, max_length=128)
    note: str | None = Field(default=None, max_length=500)


class AlertActionResponse(BaseModel):
    """Result of an operator action on an alert."""

    alert: AlertResponse
    simulated_enforcement: bool
    message: str


class AuditLogResponse(BaseModel):
    """Audit trail entry."""

    id: int
    actor: str
    action: str
    target_type: str
    target_id: str
    details: dict[str, Any]
    created_at: str


class StatsResponse(BaseModel):
    """Aggregate summary counters for the dashboard."""

    total_events: int
    total_alerts: int
    open_alerts: int
    usb_events: int
    alerts_by_severity: dict[str, int]


class DailyRiskPoint(BaseModel):
    """Daily aggregated normal vs risky scores for the 7-day trend chart."""

    date_key: str
    date_label: str
    normal_avg_score: float
    risky_avg_score: float
    event_count: int
    alert_count: int


class RiskyUserSummary(BaseModel):
    """Top risky user leaderboard entry."""

    username: str
    max_risk_score: int
    alert_count: int
    latest_device_id: str


class DeviceSummary(BaseModel):
    """Monitored endpoint device inventory item with authorization and protection scope."""

    device_id: str
    device_name: str | None = None
    username: str
    os_platform: str = "Windows 11"
    status: DeviceAuthStatus = "authorized"
    protected_paths: list[str] = Field(default_factory=list)
    monitored_apps: list[str] = Field(default_factory=list)
    device_model: str = Field(default="", max_length=128)
    device_brand: str = Field(default="", max_length=64)
    device_category: str = Field(default="", max_length=32)
    browser_agent: str = Field(default="", max_length=128)
    screen_info: str = Field(default="", max_length=64)
    event_count: int
    alert_count: int
    usb_events: int
    last_seen_at: str
    client_ip: str = ""
    connected_server: str = ""
    device_fingerprint: str = ""
    trust_score: int = 100
    open_alert_count: int = 0
    critical_alert_count: int = 0
    avg_risk_score: float = 0.0
    max_risk_score: int = 0
    is_secure: bool = True
    security_status: Literal["SECURE", "REVOKED", "ATTENTION_REQUIRED"] = "SECURE"
    credential_prefix: str = ""
    client_cert_fingerprint: str = ""
    ws_connected: bool = False
    city_location: str = ""


class SecurityNotificationResponse(BaseModel):
    """Real persisted connection & threat security notification."""

    id: int
    device_id: str
    title: str
    message: str
    severity: str
    security_status: str
    connected_server: str = ""
    client_ip: str = ""
    checks: list[str] = Field(default_factory=list)
    is_read: bool = False
    created_at: str


class DeviceEnrollmentRequest(BaseModel):
    """Endpoint device registration and policy heartbeat payload."""

    device_id: str = Field(min_length=1, max_length=128)
    device_name: str | None = Field(default=None, max_length=128)
    owner_username: str = Field(min_length=1, max_length=128)
    os_platform: str = Field(default="Windows 11", max_length=64)
    protected_paths: list[str] = Field(default_factory=list)
    monitored_apps: list[str] = Field(default_factory=list)
    device_model: str = Field(default="", max_length=128)
    device_brand: str = Field(default="", max_length=64)
    device_category: str = Field(default="", max_length=32)
    browser_agent: str = Field(default="", max_length=128)
    screen_info: str = Field(default="", max_length=64)


class DeviceStatusActionRequest(BaseModel):
    """Authorize or revoke an endpoint device."""

    status: DeviceAuthStatus
    actor: str | None = Field(default=None, max_length=128)


class DeviceRenameRequest(BaseModel):
    """Rename a connected device with a recognizable hardware or user label (e.g. Vivo V17)."""

    device_name: str = Field(min_length=1, max_length=128)


class PairLinkRequest(BaseModel):
    """Create a one-tap / QR pairing link to connect a Phone, Tablet, or PC."""

    device_type: Literal["Phone", "Tablet", "Laptop", "Desktop"] = "Phone"
    device_name: str = Field(min_length=1, max_length=128)
    owner_username: str = Field(min_length=1, max_length=128)
    os_platform: str = Field(default="Android", max_length=64)


class PairLinkResponse(BaseModel):
    """Pairing URL and scannable SVG QR payload for connecting a device."""

    token: str
    device_id: str
    device_name: str
    pair_url: str
    qr_svg: str
    expires_at: str
    lan_host: str = ""
    server_port: int = 8000
    mobile_app_url: str = ""


class PairTelemetryUpdateRequest(BaseModel):
    """Client-side device model and viewport telemetry sent during QR/link pairing."""

    token: str = Field(min_length=4, max_length=128)
    device_name: str = Field(default="", max_length=128)
    device_model: str = Field(default="", max_length=128)
    device_brand: str = Field(default="", max_length=64)
    device_category: str = Field(default="", max_length=32)
    browser_agent: str = Field(default="", max_length=128)
    screen_info: str = Field(default="", max_length=64)
    os_version: str = Field(default="", max_length=64)


class DashboardAnalyticsResponse(BaseModel):
    """Comprehensive SOC dashboard payload matching SentinelDLP desktop and mobile views."""

    total_events: int
    total_alerts: int
    open_alerts: int
    simulated_blocked_count: int
    mttr_seconds: float
    usb_events: int
    alerts_by_severity: dict[str, int]
    risk_trend_7d: list[DailyRiskPoint]
    top_risky_users: list[RiskyUserSummary]
    devices: list[DeviceSummary]
    events_by_channel: dict[str, int] = Field(default_factory=dict)
    device_risk_breakdown: list[dict[str, Any]] = Field(default_factory=list)


class UserRegisterRequest(BaseModel):
    """Request to create a mobile analyst user."""

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=4, max_length=128)


class AdminCreateUserRequest(BaseModel):
    """Create a new user, analyst, or admin account from the Settings console."""

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=4, max_length=128)
    role: Literal["user", "analyst", "admin"] = "analyst"


class ChangePasswordRequest(BaseModel):
    """Change password for the signed-in user."""

    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=4, max_length=128)


class PolicySettingsResponse(BaseModel):
    """Non-secret runtime DLP policy and sensor configuration shown in Settings."""

    app_name: str
    env: str
    api_port: int = 8000
    lan_ip: str = ""
    allow_self_register: bool
    jwt_expire_minutes: int
    api_key_configured: bool
    jwt_configured: bool
    fcm_configured: bool
    gemini_configured: bool = False
    gemini_model: str = "gemini-4-hydrogen"
    ai_provider: str = "local_grounded"
    ai_model: str = "sqlite-ml-rules"
    quarantine_dir: str
    protected_dirs: list[str]
    risk_weights: dict[str, float]
    severity_thresholds: dict[str, str]
    active_sensors: list[str]


class WorkflowSummary(BaseModel):
    """Automated DLP response workflow / playbook."""

    id: str
    name: str
    trigger_condition: str
    action_description: str
    enabled: bool
    trigger_count: int
    last_triggered_at: str | None = None
    updated_at: str


class WorkflowToggleRequest(BaseModel):
    """Enable or disable a DLP playbook."""

    enabled: bool


class CopilotAskRequest(BaseModel):
    """Question or executable task command submitted to the SentinelDLP AI Security Copilot."""

    question: str = Field(min_length=1, max_length=500)
    execute_task: bool = False
    device_id: str | None = Field(default=None, max_length=128)


class CopilotAskResponse(BaseModel):
    """Grounded SOC Copilot response with optional executable Task Cards."""

    answer: str
    highlights: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    tasks: list[dict[str, Any]] = Field(default_factory=list)
    executed: bool = False
    provider: str = "local_grounded"
    model: str | None = None


class BulkAlertActionRequest(BaseModel):
    """Apply an alert action across multiple selected alerts at once."""

    alert_ids: list[int] = Field(min_length=1, max_length=200)
    action: AlertActionType
    note: str | None = Field(default=None, max_length=500)


class BulkAlertActionResponse(BaseModel):
    """Outcome summary of applying an action across multiple alerts."""

    processed_count: int
    failed_count: int = 0
    action: str
    message: str


class FileScanRequest(BaseModel):
    """Base64-encoded file submitted from console/mobile for threat, virus, and PII scanning."""

    file_name: str = Field(min_length=1, max_length=255)
    content_base64: str = Field(min_length=1)
    device_id: str | None = Field(default="WEB-CONSOLE", max_length=128)
    check_live_intel: bool = True


class ThreatFindingItem(BaseModel):
    """Individual virus, exploit, attack, or PII indicator detected inside a scanned file."""

    rule_id: str
    category: str
    severity: str
    points: int
    title: str
    detail: str


class FileScanResponse(BaseModel):
    """Complete malware, attack, and DLP analysis report for an uploaded file."""

    id: int
    file_name: str
    file_ext: str
    file_size_bytes: int
    sha256: str
    magic_type: str
    magic_label: str
    entropy: float
    verdict: Literal["clean", "suspicious", "malicious"]
    severity: AlertSeverity
    threat_score: int = Field(ge=0, le=100)
    threat_category: str
    findings: list[ThreatFindingItem] = Field(default_factory=list)
    pii_entity_counts: dict[str, int] = Field(default_factory=dict)
    redacted_excerpt: str | None = None
    recommendation: str
    scanned_by: str
    event_id: int | None = None
    alert_id: int | None = None
    intel_sources: list[str] = Field(default_factory=list)
    embedded_urls: list[str] = Field(default_factory=list)
    created_at: str


HistoryScope = Literal[
    "all",
    "alerts",
    "events",
    "file_scans",
    "link_scans",
    "system_scans",
    "threat_intel",
    "audit_logs",
    "workflows_stats",
]


class LinkScanRequest(BaseModel):
    """URL or link submitted to check for phishing, malware downloads, SSRF, or exploits."""

    url: str = Field(min_length=1, max_length=1024)
    device_id: str | None = Field(default="WEB-CONSOLE", max_length=128)
    check_live_intel: bool = True


class LinkScanResponse(BaseModel):
    """Threat assessment report for an inspected link/URL."""

    id: int
    url: str
    host: str
    scheme: str
    verdict: Literal["clean", "suspicious", "malicious"]
    severity: AlertSeverity
    threat_score: int = Field(ge=0, le=100)
    threat_category: str
    findings: list[ThreatFindingItem] = Field(default_factory=list)
    intel_sources: list[str] = Field(default_factory=list)
    dns_tls: dict[str, Any] = Field(default_factory=dict)
    recommendation: str
    scanned_by: str
    event_id: int | None = None
    alert_id: int | None = None
    created_at: str


class SystemScanRequest(BaseModel):
    """On-demand full host & device security sweep options."""

    device_id: str | None = Field(default=None, max_length=128)
    auto_quarantine: bool = True
    include_processes: bool = True
    include_network: bool = True
    include_startup: bool = True
    include_user_dirs: bool = False
    include_applications: bool = True


class SystemScanResponse(BaseModel):
    """Host, file-by-file, app-by-app, unwanted clutter, virus & device posture report."""

    id: int
    target_device_id: str = ""
    scan_origin: str = "host"
    pending_command_id: int | None = None
    health_score: int = Field(ge=0, le=100)
    verdict: Literal["secure", "warning", "at_risk"]
    files_scanned: int
    files_quarantined: int
    viruses_found: int = 0
    viruses_prevented: int = 0
    unwanted_files_found: int = 0
    unwanted_bytes: int = 0
    processes_scanned: int
    sockets_scanned: int
    startup_items_checked: int
    applications_audited: int = 0
    unwanted_apps_found: int = 0
    usb_drives: list[str] = Field(default_factory=list)
    devices_total: int
    devices_revoked: int
    threats_found: int
    virus_findings: list[dict[str, Any]] = Field(default_factory=list)
    flagged_files: list[dict[str, Any]] = Field(default_factory=list)
    unwanted_files: list[dict[str, Any]] = Field(default_factory=list)
    scanned_files: list[dict[str, Any]] = Field(default_factory=list)
    flagged_processes: list[dict[str, Any]] = Field(default_factory=list)
    flagged_sockets: list[dict[str, Any]] = Field(default_factory=list)
    flagged_startup: list[dict[str, Any]] = Field(default_factory=list)
    applications: list[dict[str, Any]] = Field(default_factory=list)
    quarantined_files: list[dict[str, Any]] = Field(default_factory=list)
    scanned_by: str
    alert_id: int | None = None
    created_at: str


class RemoveUnwantedRequest(BaseModel):
    """Safely remove verified unwanted clutter/temp files on host or connected endpoint."""

    device_id: str | None = Field(default=None, max_length=128)
    paths: list[str] | None = None
    include_user_dirs: bool = True


class RemoveUnwantedResponse(BaseModel):
    """Result of safe unwanted clutter removal."""

    target_device_id: str = ""
    pending_command_id: int | None = None
    removed_count: int
    bytes_freed: int
    skipped_count: int = 0
    removed_files: list[dict[str, Any]] = Field(default_factory=list)
    skipped_files: list[dict[str, Any]] = Field(default_factory=list)
    message: str
    cleaned_at: str


class AgentScanReportRequest(BaseModel):
    """Real file-by-file, app-by-app & virus sweep pushed from a remote Endpoint Agent."""

    device_id: str = Field(min_length=1, max_length=128)
    command_id: int | None = None
    files_scanned: int = Field(ge=0, default=0)
    files_quarantined: int = Field(ge=0, default=0)
    viruses_found: int = Field(ge=0, default=0)
    viruses_prevented: int = Field(ge=0, default=0)
    unwanted_files_found: int = Field(ge=0, default=0)
    unwanted_bytes: int = Field(ge=0, default=0)
    processes_scanned: int = Field(ge=0, default=0)
    sockets_scanned: int = Field(ge=0, default=0)
    startup_items_checked: int = Field(ge=0, default=0)
    applications_audited: int = Field(ge=0, default=0)
    unwanted_apps_found: int = Field(ge=0, default=0)
    usb_drives: list[str] = Field(default_factory=list)
    virus_findings: list[dict[str, Any]] = Field(default_factory=list)
    flagged_files: list[dict[str, Any]] = Field(default_factory=list)
    unwanted_files: list[dict[str, Any]] = Field(default_factory=list)
    scanned_files: list[dict[str, Any]] = Field(default_factory=list)
    flagged_processes: list[dict[str, Any]] = Field(default_factory=list)
    flagged_sockets: list[dict[str, Any]] = Field(default_factory=list)
    flagged_startup: list[dict[str, Any]] = Field(default_factory=list)
    applications: list[dict[str, Any]] = Field(default_factory=list)
    quarantined_files: list[dict[str, Any]] = Field(default_factory=list)


class AgentCommandActionResponse(BaseModel):
    """Remote endpoint agent acknowledgment for non-scan commands (e.g. remove_unwanted)."""

    command_id: int
    device_id: str
    command_type: str
    status: Literal["completed", "failed"] = "completed"
    result: dict[str, Any] = Field(default_factory=dict)


class ProcessPreventRequest(BaseModel):
    """Request to terminate a verified suspicious or policy-flagged user-mode process."""

    pid: int = Field(gt=4)


class ProcessPreventResponse(BaseModel):
    """Result of process-level threat prevention."""

    pid: int
    name: str
    action: str
    message: str


class CleanAndSecureRequest(BaseModel):
    """Guided post-scan cleaning, quarantine, process prevention, and safety verification."""

    device_id: str | None = Field(default=None, max_length=128)
    quarantine_malicious: bool = True
    terminate_flagged_processes: bool = True
    remove_unwanted_files: bool = True
    include_user_dirs: bool = False
    resolve_scan_alerts: bool = True
    clear_scan_clutter: bool = False


class CleanAndSecureResponse(BaseModel):
    """Verified protection status confirming files, data, processes, and devices are safe."""

    all_safe: bool
    safety_score: int = Field(ge=0, le=100)
    files_verified_safe: int
    files_quarantined: int
    viruses_prevented: int = 0
    unwanted_removed: int = 0
    bytes_freed: int = 0
    processes_terminated: int
    alerts_resolved: int
    devices_protected: int
    quarantined_paths: list[str] = Field(default_factory=list)
    remaining_notices: list[str] = Field(default_factory=list)
    message: str
    cleaned_at: str


class HistoryCleanupRequest(BaseModel):
    """Cleanup history across one feature or all modules at once."""

    scope: HistoryScope = "all"


class HistoryCleanupResponse(BaseModel):
    """Summary of records removed by a history cleanup operation."""

    scope: HistoryScope
    deleted: dict[str, int]
    message: str


class ThreatIntelIocItem(BaseModel):
    """Cached or custom malicious indicator stored in threat_intel_iocs."""

    id: int
    ioc_type: Literal["url", "domain", "sha256", "cve"]
    ioc_value: str
    malware_family: str
    source: str
    severity: str
    created_at: str


class ThreatIntelAddRequest(BaseModel):
    """Add a custom blocked domain, malicious URL, malware SHA-256 hash, or CVE."""

    ioc_type: Literal["url", "domain", "sha256", "cve"]
    ioc_value: str = Field(min_length=3, max_length=500)
    malware_family: str = Field(default="Custom Admin Block", min_length=2, max_length=128)
    severity: AlertSeverity = "critical"


class ThreatIntelSyncResponse(BaseModel):
    """Summary of bulk real threat-intel feed synchronization across all 4 categories."""

    urlhaus_added: int
    malwarebazaar_added: int
    cisa_kev_added: int = 0
    breach_added: int = 0
    phishing_added: int = 0
    threat_categories: dict[str, int] = Field(default_factory=dict)
    total_iocs: int
    message: str


class HoneyfileCreateRequest(BaseModel):
    """Deploy a digital honeyfile deception decoy inside protected folders."""

    decoy_type: Literal["confidential_doc", "employee_db", "financial_record", "api_credentials"] = "confidential_doc"
    file_name: str | None = Field(default=None, max_length=128)


class HoneyfileResponse(BaseModel):
    """Deployed digital honeyfile canary metadata."""

    id: int
    canary_token: str
    decoy_type: str
    file_name: str
    file_path: str
    sha256: str
    trigger_count: int
    last_triggered_at: str | None = None
    created_by: str
    created_at: str


class PredictiveEntityRisk(BaseModel):
    """Predictive 7-day risk forecast for an endpoint user or device."""

    entity_id: str
    entity_type: Literal["user", "device"]
    current_avg_risk: float
    predicted_7d_risk: int = Field(ge=0, le=100)
    trajectory: Literal["rising", "stable", "improving"]
    event_velocity_24h: int
    drivers: list[str] = Field(default_factory=list)
    recommendation: str


class PredictiveForecastResponse(BaseModel):
    """Predictive leakage risk trends, model health/drift summary, and top at-risk entities."""

    overall_predicted_risk: int = Field(ge=0, le=100)
    trend_direction: Literal["rising", "stable", "improving"]
    model_health: dict[str, Any] = Field(default_factory=dict)
    user_forecasts: list[PredictiveEntityRisk] = Field(default_factory=list)
    device_forecasts: list[PredictiveEntityRisk] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    generated_at: str


class SimulationRequest(BaseModel):
    """Controlled attack / leakage simulation scenario (strictly tagged as simulated)."""

    scenario: Literal[
        "insider_exfiltration",
        "ransomware_behavior",
        "usb_leakage",
        "cloud_exfiltration",
        "what_if_policy_test",
    ] = "insider_exfiltration"
    target_user: str = Field(default="sim_analyst", max_length=64)
    target_device_id: str = Field(default="SIM-WORKSTATION", max_length=128)
    persist_simulated_alert: bool = True


class SimulationResultResponse(BaseModel):
    """Result of a labeled controlled simulation (distinguished from confirmed real attacks)."""

    is_simulated: bool = True
    scenario: str
    predicted_risk_score: int = Field(ge=0, le=100)
    predicted_severity: AlertSeverity
    mitre_techniques: list[dict[str, str]] = Field(default_factory=list)
    shap_attribution: list[dict[str, Any]] = Field(default_factory=list)
    policy_floors_applied: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    alert_id: int | None = None
    disclaimer: str
    simulated_at: str


class AuditChainVerifyResponse(BaseModel):
    """Cryptographic hash-chain verification report for tamper-evident audit logs."""

    total_logs: int
    chained_logs: int
    intact: bool
    broken_at_id: int | None = None
    latest_hash: str = ""
    message: str


class BackupResponse(BaseModel):
    """Consistent SQLite snapshot backup status."""

    backup_path: str
    size_bytes: int
    audit_chain_intact: bool
    created_at: str
    message: str


class AlertTimelineResponse(BaseModel):
    """Correlated incident reconstruction timeline around an alert."""

    alert_id: int
    device_id: str
    username: str | None = None
    mitre_techniques: list[dict[str, str]] = Field(default_factory=list)
    shap_attribution: list[dict[str, Any]] = Field(default_factory=list)
    correlated_events: list[EventResponse] = Field(default_factory=list)
    response_audits: list[AuditLogResponse] = Field(default_factory=list)


class QuarantineFileItem(BaseModel):
    """Isolated file inside the controlled quarantine directory."""

    file_name: str
    quarantined_path: str
    file_size_bytes: int
    sha256: str
    quarantined_at: str
    linked_alert_id: int | None = None
    original_path: str | None = None


class QuarantineActionResponse(BaseModel):
    """Result of restoring or permanently deleting a file from the Quarantine Vault."""

    file_name: str
    action: str
    message: str
    restored_path: str | None = None


class UserLoginRequest(BaseModel):
    """Username, password, and optional 6-digit TOTP MFA code for JWT login."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    totp_code: str | None = Field(default=None, max_length=12)


class UserResponse(BaseModel):
    """Public user profile."""

    id: int
    username: str
    role: str
    mfa_enabled: bool = False
    created_at: str


class TokenResponse(BaseModel):
    """Signed JWT access token response."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in_seconds: int
    user: UserResponse


class DeviceRegisterRequest(BaseModel):
    """Mobile device FCM token registration payload."""

    fcm_token: str = Field(min_length=10, max_length=512)
    platform: Literal["android", "ios"] = "android"
    device_label: str | None = Field(default=None, max_length=128)


class DeviceRegisterResponse(BaseModel):
    """Registered device confirmation."""

    id: int
    user_id: int
    platform: str
    device_label: str | None
    updated_at: str


# --- Layer 1 Self-Protecting Data Intelligence & Zero-Trust Access Models ---
class ProtectionPolicyModel(BaseModel):
    """Access control, expiration, and Secure Sandbox policy attached to a .sdlp file."""

    allowed_users: list[str] = Field(default_factory=list)
    allowed_roles: list[str] = Field(default_factory=lambda: ["admin", "analyst"])
    require_registered_device: bool = True
    min_device_trust_score: int = Field(default=60, ge=0, le=100)
    expires_at: str | None = None
    allow_copy: bool = False
    allow_download: bool = False
    allow_print: bool = False
    watermark_enabled: bool = True
    auto_lock_seconds: int = Field(default=300, ge=30, le=86400)


class ProtectFileTextRequest(BaseModel):
    """Protect text or confidential files into an AES-256-GCM .sdlp container in the vault."""

    file_name: str = Field(min_length=1, max_length=160)
    content_text: str | None = Field(default=None, max_length=500_000)
    content_base64: str | None = Field(default=None, max_length=8_000_000)
    original_mime: str = Field(default="text/plain", max_length=120)
    policy: ProtectionPolicyModel | None = None
    auto_classify: bool = True


class SpfInspectRequest(BaseModel):
    """Inspect a copied .sdlp container's Zero-Trust metadata without decrypting ciphertext."""

    container_b64: str = Field(min_length=16, max_length=10_000_000)


class ProtectedFileSummary(BaseModel):
    """Metadata of an encrypted .sdlp self-protecting file in the Intelligent Data Vault."""

    file_id: str
    key_id: str
    key_version: int
    original_name: str
    original_mime: str
    original_size_bytes: int
    original_sha256: str
    classification: str
    policy: ProtectionPolicyModel
    is_revoked: bool
    revoked_by: str | None = None
    revoked_at: str | None = None
    revocation_reason: str | None = None
    is_vault_locked: bool = False
    owner_username: str
    auto_protected: bool = False
    created_at: str
    updated_at: str


class ZeroTrustCheckItem(BaseModel):
    """Individual Zero-Trust verification step before releasing file keys."""

    check: str
    passed: bool
    detail: str


class ZeroTrustOpenRequest(BaseModel):
    """Request to verify device & user identity before opening protected content."""

    device_id: str | None = Field(default=None, max_length=128)
    tokenize_output: bool = False
    container_b64: str | None = None


class SecureViewerSessionResponse(BaseModel):
    """Zero-Trust decision & Secure Workspace sandbox session with dynamic watermark."""

    allowed: bool
    file_id: str
    original_name: str
    classification: str
    checks: list[ZeroTrustCheckItem] = Field(default_factory=list)
    denial_reason: str | None = None
    session_id: str | None = None
    expires_at: str | None = None
    auto_lock_seconds: int = 300
    watermark_banner: str | None = None
    watermark_trace: str | None = None
    tokenized: bool = False
    tokens_applied: list[dict[str, str]] = Field(default_factory=list)
    restrictions: dict[str, bool] = Field(default_factory=dict)
    rendered_content: str | None = None


class RevokeFileRequest(BaseModel):
    """Revoke file access globally (even after the .sdlp file is copied)."""

    reason: str = Field(default="Revoked by administrator policy", min_length=2, max_length=256)


class LockVaultRequest(BaseModel):
    """Lock or unlock a vaulted item for Intelligent Data Vault auto-locking."""

    locked: bool = True


class SpfInspectResponse(BaseModel):
    """Metadata extracted from a portable .sdlp header without decrypting ciphertext."""

    format: str
    cipher: str
    file_id: str
    key_id: str
    key_version: int
    original_name: str
    classification: str
    owner_username: str
    policy: ProtectionPolicyModel
    backend_is_revoked: bool
    backend_registered: bool
    created_at: str


class TokenizeTextRequest(BaseModel):
    """Substitute Aadhaar, PAN, IFSC, Cards, and API secrets with reversible vault tokens."""

    text: str = Field(min_length=1, max_length=200_000)
    file_id: str | None = None


class TokenizeTextResponse(BaseModel):
    """Tokenized text payload and created token catalog."""

    tokenized_text: str
    tokens: list[dict[str, str]] = Field(default_factory=list)
    token_count: int


class DetokenizeRequest(BaseModel):
    """Request authorized resolution of a vault token back to plaintext."""

    token: str = Field(min_length=6, max_length=64)
    device_id: str | None = None


class DetokenizeResponse(BaseModel):
    """Resolved secret for authorized caller (fully audited)."""

    token: str
    entity_type: str
    original_value: str
    audited: bool = True


class WatermarkTraceRequest(BaseModel):
    """Trace a leaked document excerpt back to the watermarked user/device session."""

    leaked_text: str = Field(min_length=4, max_length=200_000)


class WatermarkTraceResponse(BaseModel):
    """Forensic match result from invisible zero-width or header watermark."""

    found: bool
    trace_id: str | None = None
    matched_access_logs: list[dict[str, Any]] = Field(default_factory=list)


class DataAccessLogItem(BaseModel):
    """Recorded allow/deny decision for protected files & token resolutions."""

    id: int
    file_id: str
    username: str
    device_id: str
    action: str
    allowed: bool
    denial_reason: str | None = None
    checks: list[dict[str, Any]] = Field(default_factory=list)
    watermark_trace: str | None = None
    client_ip: str = ""
    created_at: str


class ImmutableBackupItem(BaseModel):
    """Versioned immutable database backup with SHA-256 tamper verification."""

    id: int
    backup_name: str
    backup_path: str
    size_bytes: int
    sha256: str
    version_number: int
    audit_chain_intact: bool
    tamper_status: str
    last_verified_at: str | None = None
    created_by: str
    created_at: str
    message: str | None = None


# --- Active Data Protection Engine Models ---
class TempAccessRequest(BaseModel):
    """Grant short-lived temporary access (e.g. 60 seconds) to verify data access expiry."""

    seconds: int = Field(default=60, ge=5, le=86400)
    allowed_users: list[str] = Field(default_factory=list)


class UsbDeviceItem(BaseModel):
    """Registered or discovered removable USB drive state."""

    usb_id: str
    label: str
    drive_letter: str
    vendor_product: str
    serial_number: str
    status: Literal["approved", "blocked", "pending"]
    blocked_attempts: int = 0
    approved_by: str | None = None
    last_seen_at: str
    created_at: str


class UsbRegisterRequest(BaseModel):
    """Register or classify a USB removable drive."""

    usb_id: str = Field(min_length=2, max_length=128)
    label: str = Field(default="USB Removable Drive", max_length=128)
    drive_letter: str = Field(default="U:", max_length=8)
    vendor_product: str = Field(default="USB Flash Storage", max_length=128)
    serial_number: str = Field(default="", max_length=64)
    status: Literal["approved", "blocked"] = "blocked"


class UsbStatusRequest(BaseModel):
    """Approve or block a USB removable drive."""

    status: Literal["approved", "blocked"]


class UsbWriteAttemptRequest(BaseModel):
    """Attempt or test writing a document to a USB drive through USB Write Guard."""

    usb_id: str = Field(default="USB-UNKNOWN-99", min_length=2, max_length=128)
    drive_letter: str = Field(default="F:", max_length=8)
    file_name: str = Field(default="Customer_KYC_Aadhaar.txt", min_length=1, max_length=160)
    content_text: str = Field(default="CONFIDENTIAL Aadhaar 799273987131 PAN ABCDE1234F", max_length=200_000)
    device_id: str = Field(default="WIN-ENDPOINT", max_length=128)


class UsbWriteAttemptResult(BaseModel):
    """Result of removable USB write policy evaluation."""

    allowed: bool
    usb_id: str
    usb_status: str
    drive_letter: str
    file_name: str
    classification: str
    os_enforced: bool = False
    alert_id: int | None = None
    reason: str


class UsbOsPolicyToggleRequest(BaseModel):
    """Toggle Windows Registry StorageDevicePolicies WriteProtect."""

    enable: bool = True


class IntegrityBaselineRequest(BaseModel):
    """Register or create a SHA-256 protected baseline inside protected_files/."""

    file_name: str = Field(min_length=1, max_length=160)
    content_text: str | None = Field(default=None, max_length=300_000)
    file_path: str | None = Field(default=None, max_length=500)


class IntegrityBaselineItem(BaseModel):
    """File integrity monitoring status comparing original vs current SHA-256."""

    id: int
    file_path: str
    file_name: str
    original_sha256: str
    current_sha256: str
    size_bytes: int
    integrity_status: str
    trusted_version_num: int
    last_checked_at: str
    created_by: str
    created_at: str
    alert_id: int | None = None
    alert_title: str | None = None
    recovered_version: int | None = None
    message: str | None = None


class AppPolicyUpsertRequest(BaseModel):
    """Allow or block an application from accessing protected data."""

    app_name: str = Field(min_length=2, max_length=128)
    status: Literal["approved", "blocked"] = "approved"
    category: str = Field(default="custom", max_length=64)
    description: str = Field(default="", max_length=256)


class AppAccessCheckRequest(BaseModel):
    """Evaluate an application attempt to open/read a protected document."""

    app_name: str = Field(min_length=2, max_length=128)
    file_name: str = Field(default="Confidential_Payroll.txt", min_length=1, max_length=160)
    device_id: str = Field(default="WIN-ENDPOINT", max_length=128)
    pid: int | None = None
    terminate_if_blocked: bool = False


class AppAccessCheckResponse(BaseModel):
    """Application allowlist gate decision."""

    allowed: bool
    app_name: str
    file_name: str
    app_status: str
    enforcement_mode: str
    process_terminated: bool = False
    alert_id: int | None = None
    reason: str


# --- TOTP MFA, False-Positive Suppression, Exposure, Shadow IT, Agent Health & Browser Upload DLP Models ---
class MfaSetupResponse(BaseModel):
    """Provisioned TOTP authenticator secret and QR SVG."""

    secret: str
    otpauth_uri: str
    qr_svg: str
    mfa_enabled: bool = False


class MfaVerifyRequest(BaseModel):
    """6-digit TOTP code verification payload."""

    code: str = Field(min_length=6, max_length=12)


class SuppressionRuleItem(BaseModel):
    """False-positive allowlist suppression rule."""

    id: int
    rule_type: Literal["file_name", "sha256", "username", "domain", "app_name"]
    match_value: str
    reason: str
    created_by: str
    created_at: str


class SuppressionCreateRequest(BaseModel):
    """Create a false-positive suppression allowlist entry."""

    rule_type: Literal["file_name", "sha256", "username", "domain", "app_name"] = "file_name"
    match_value: str = Field(min_length=2, max_length=300)
    reason: str = Field(default="Verified false positive by SOC analyst", max_length=256)


class BrowserUploadCheckRequest(BaseModel):
    """Inspect a browser file upload before it leaves the endpoint."""

    destination_url: str = Field(min_length=3, max_length=500)
    file_name: str = Field(min_length=1, max_length=160)
    content_text: str | None = Field(default=None, max_length=200_000)
    content_base64: str | None = Field(default=None, max_length=1_500_000)
    device_id: str = Field(default="BROWSER-EXTENSION", max_length=128)


class BrowserUploadCheckResponse(BaseModel):
    """Inline verdict returned to Chrome/Edge extension and web console."""

    allowed: bool
    action: Literal["ALLOW", "BLOCK"]
    destination_host: str
    file_name: str
    classification: str
    shadow_cloud_detected: bool = False
    reasons: list[str] = Field(default_factory=list)
    alert_id: int | None = None


class RetentionPurgeRequest(BaseModel):
    """Data retention purge policy executing cleanup for records older than N days."""

    retention_days: int = Field(default=30, ge=1, le=3650)


class RetentionPurgeResponse(BaseModel):
    """Summary of purged telemetry records older than retention window."""

    retention_days: int
    cutoff_iso: str
    deleted: dict[str, int]
    message: str


class KernelOsPostureResponse(BaseModel):
    """Live Windows Kernel/OS security subsystem status."""

    os: str
    elevated_admin: bool = False
    security_score: int = 0
    posture_grade: str = "C"
    score_breakdown: list[dict[str, Any]] = Field(default_factory=list)
    kernel_services: list[dict[str, str]] = Field(default_factory=list)
    amsi_ready: bool = False
    defender_cli_available: bool = False
    defender_engine: dict[str, Any] = Field(default_factory=dict)
    secure_boot_enabled: bool | None = None
    driver_summary: dict[str, Any] = Field(default_factory=dict)
    defender_events: list[dict[str, Any]] = Field(default_factory=list)
    firewall_profiles: list[dict[str, str]] = Field(default_factory=list)
    active_firewall_rules: list[dict[str, str]] = Field(default_factory=list)
    usb_kernel_write_protect: bool = False
    usb_mode: str = "controlled_application_gate"
    summary: str = ""


class KernelSocketItem(BaseModel):
    """Live OS socket correlated with process and threat flags."""

    pid: int
    process_name: str
    exe_path: str = ""
    local_addr: str = ""
    remote_ip: str
    remote_port: int
    status: str = ""
    is_private: bool = False
    threat_flag: str = ""


class KernelLiveTelemetryResponse(BaseModel):
    """Live OS network socket and process telemetry snapshot."""

    total_sockets: int
    external_sockets: int
    flagged_sockets: int
    connections: list[KernelSocketItem] = Field(default_factory=list)


class SoarContainRequest(BaseModel):
    """Coordinated multi-layer OS threat containment playbook request."""

    alert_id: int | None = None
    file_path: str = Field(default="", max_length=320)
    pid: int | None = None
    remote_ip: str = Field(default="", max_length=120)
    notes: str = Field(default="", max_length=300)


class SoarContainResponse(BaseModel):
    """Structured result across Quarantine, Process Termination, WFP Block & Alert Update."""

    actions_executed: list[dict[str, Any]] = Field(default_factory=list)
    summary: str
    requires_admin_for_firewall: bool = False


class KernelDefenderScanRequest(BaseModel):
    """Run hybrid Windows Defender AV + AMSI scan against a file in protected folders."""

    file_path: str = Field(min_length=1, max_length=320)


class KernelDefenderScanResponse(BaseModel):
    """Combined Windows Defender CLI and Kernel AMSI scan verdict."""

    file_name: str
    file_path: str
    size_bytes: int
    defender_checked: bool = False
    defender_exit_code: int = -1
    defender_verdict: str = "unavailable"
    defender_detail: str = ""
    amsi_checked: bool = False
    amsi_verdict: str = "unavailable"
    amsi_result_code: int = -1
    overall_verdict: str = "clean"


class KernelFirewallBlockRequest(BaseModel):
    """Add an outbound Windows WFP firewall block rule for a malicious IP or executable."""

    target_value: str = Field(min_length=1, max_length=300)
    target_type: Literal["ip", "program"] = "ip"
    rule_label: str = Field(default="", max_length=64)


class KernelFirewallBlockResponse(BaseModel):
    """Result of Windows WFP firewall outbound containment."""

    rule_name: str
    target_type: str
    target_value: str
    enforced_in_os_kernel: bool = False
    requires_admin: bool = False
    command_preview: str = ""
    message: str


class BrowserExtensionHeartbeatRequest(BaseModel):
    """Heartbeat payload emitted by Chrome/Edge SentinelDLP Upload Guard extension."""

    extension_id: str = Field(default="CHROME-EXTENSION", min_length=1, max_length=128)
    browser_name: str = Field(default="Chrome/Edge MV3", max_length=128)
    extension_version: str = Field(default="1.0.0", max_length=32)
    backend_url: str = Field(default="", max_length=256)
    last_page_host: str = Field(default="", max_length=256)


class BrowserExtensionItem(BaseModel):
    """Registered Chrome/Edge extension or device browser upload guard instance."""

    extension_id: str
    browser_name: str
    extension_version: str
    backend_url: str = ""
    last_page_host: str = ""
    client_ip: str = ""
    scanned_uploads: int = 0
    blocked_uploads: int = 0
    health: Literal["online", "stale", "offline"] = "online"
    seconds_since_heartbeat: int = 0
    last_seen_at: str
    device_name: str = ""
    device_category: str = ""
    os_platform: str = ""
    is_mobile: bool = False


class BrowserExtensionStatusResponse(BaseModel):
    """Summary of connected browser extension guards across endpoints."""

    status: Literal["online", "stale", "offline", "not_connected"]
    online_count: int = 0
    total_registered: int = 0
    total_scanned_uploads: int = 0
    total_blocked_uploads: int = 0
    extensions: list[BrowserExtensionItem] = Field(default_factory=list)


class TlsCertStatusResponse(BaseModel):
    """Local HTTPS/TLS certificate status and SAN coverage."""

    https_active: bool = False
    cert_ready: bool = False
    cert_path: str = ""
    key_path: str = ""
    sha256_fingerprint: str = ""
    san_ips: list[str] = Field(default_factory=list)
    san_dns: list[str] = Field(default_factory=list)
    expires_at: str = ""
    lan_https_url: str = ""
    download_cert_url: str = "/download/sentinel-tls.crt"


class MobileApkStatusResponse(BaseModel):
    """Status of direct Android APK artifact and Mobile PWA fallback."""

    available: bool = False
    filename: str = "SentinelDLP-AstraSentinex.apk"
    size_bytes: int = 0
    sha256: str = ""
    download_url: str = "/download/sentineldlp.apk"
    build_command: str = "cd mobile_app && flutter build apk --release"
    pwa_url: str = ""


class AgentInviteCreateRequest(BaseModel):
    """Administrator request to generate a single-use or multi-use remote PC enrollment invitation."""

    label: str = Field(default="Remote Windows PC", min_length=1, max_length=128)
    owner_username: str = Field(default="admin", min_length=1, max_length=64)
    target_os: str = Field(default="Windows 11", max_length=64)
    max_uses: int = Field(default=1, ge=1, le=50)
    expires_in_minutes: int = Field(default=60, ge=5, le=10080)
    require_approval: bool = False


class AgentInviteResponse(BaseModel):
    """Enrollment invitation token and copy-paste onboarding CLI command for remote endpoints."""

    token: str
    label: str
    owner_username: str
    target_os: str
    max_uses: int
    uses_count: int
    require_approval: bool = False
    expires_at: str
    created_at: str
    enroll_command: str = ""


class AgentRegisterRequest(BaseModel):
    """Zero-Trust enrollment request submitted by a remote endpoint agent with an invitation token."""

    invite_token: str = Field(min_length=8, max_length=256)
    device_id: str = Field(min_length=2, max_length=128)
    device_name: str | None = Field(default=None, max_length=128)
    os_platform: str = Field(default="Windows 11", max_length=64)
    city_location: str = Field(default="", max_length=128)
    protected_paths: list[str] = Field(default_factory=list)
    monitored_apps: list[str] = Field(default_factory=list)


class AgentRegisterResponse(BaseModel):
    """Issued unique per-device credential, HMAC signing secret, X.509 certificate, and active policy."""

    device_id: str
    device_name: str
    owner_username: str
    status: DeviceAuthStatus
    credential_prefix: str
    device_token: str
    command_hmac_secret: str
    client_cert_pem: str
    client_key_pem: str
    cert_fingerprint: str
    ca_cert_pem: str = ""
    websocket_url: str = ""
    policy: dict[str, Any] = Field(default_factory=dict)


class RemoteCommandCreateRequest(BaseModel):
    """Create and sign an authorized prevention or scan command for an enrolled remote device."""

    device_id: str = Field(min_length=1, max_length=128)
    command_type: Literal[
        "system_scan",
        "remove_unwanted",
        "quarantine_file",
        "release_quarantine",
        "refresh_policy",
        "block_usb",
        "isolate_device",
    ] = "system_scan"
    include_user_dirs: bool = True
    auto_quarantine: bool = True
    paths: list[str] | None = None
    file_path: str | None = Field(default=None, max_length=512)
    quarantine_name: str | None = Field(default=None, max_length=260)
    block: bool = True
    isolate: bool = True
    reason: str = Field(default="", max_length=256)


class SystemPowerResponse(BaseModel):
    """Persistent ON / OFF master state for the SentinelDLP monitoring and prevention engine."""

    protection_enabled: bool = True
    mode: Literal["ON", "OFF"] = "ON"
    updated_by: str = "system"
    reason: str = ""
    updated_at: str = ""


class SystemPowerToggleRequest(BaseModel):
    """Turn the SentinelDLP monitoring and endpoint protection engine ON or OFF."""

    enabled: bool
    reason: str = Field(default="", max_length=256)


class NetworkPortScanRequest(BaseModel):
    """Scan local/target network ports, evaluate stability, and optionally revoke/contain attacks."""

    target_host: str = Field(default="127.0.0.1", max_length=128)
    revoke_on_attack: bool = True
    ports: list[int] | None = None


class NetworkDefenseResponse(BaseModel):
    """Combined port scan, active sockets, system stability under attack, and MTD IP/service state."""

    target_host: str
    open_ports: list[dict[str, Any]] = Field(default_factory=list)
    risky_ports_found: int = 0
    attack_detected: bool = False
    revoked_actions: list[str] = Field(default_factory=list)
    stability: dict[str, Any] = Field(default_factory=dict)
    mtd_state: dict[str, Any] = Field(default_factory=dict)
    available_ips: list[str] = Field(default_factory=list)
    scanned_at: str


class MtdRotateRequest(BaseModel):
    """Rotate service IP/port binding and endpoint credentials when under attack."""

    reason: str = Field(default="Attack-triggered IP and service endpoint rotation", max_length=256)
    target_device_id: str | None = Field(default=None, max_length=128)


class MtdRotateResponse(BaseModel):
    """Moving-Target Defense service endpoint & IP rotation outcome."""

    previous_ip: str
    active_ip: str
    previous_port: int
    active_port: int
    rotation_count: int
    credentials_rotated_device: str = ""
    available_ips: list[str] = Field(default_factory=list)
    os_command_preview: str = ""
    rotated_at: str
    message: str


class MonitoredFolderRequest(BaseModel):
    """Add or target a dedicated folder on any drive partition (e.g. D:\\Confidential)."""

    folder_path: str = Field(min_length=2, max_length=512)


class HostDrivesAndDevicesResponse(BaseModel):
    """Connected local/removable drive partitions, USB/MTP PnP hardware, and monitored folders."""

    partitions: list[dict[str, Any]] = Field(default_factory=list)
    usb_hardware: list[dict[str, Any]] = Field(default_factory=list)
    monitored_folders: list[dict[str, Any]] = Field(default_factory=list)
    platform: str = "Windows"







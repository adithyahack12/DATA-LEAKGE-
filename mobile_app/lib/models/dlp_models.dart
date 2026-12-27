// Strongly typed models mirroring the FastAPI backend responses.

class UserProfile {
  final int id;
  final String username;
  final String role;

  const UserProfile({
    required this.id,
    required this.username,
    required this.role,
  });

  factory UserProfile.fromJson(Map<String, dynamic> json) {
    return UserProfile(
      id: (json['id'] as num).toInt(),
      username: json['username'] as String,
      role: json['role'] as String,
    );
  }
}

class AuthSession {
  final String accessToken;
  final String baseUrl;
  final UserProfile user;

  const AuthSession({
    required this.accessToken,
    required this.baseUrl,
    required this.user,
  });
}

class DashboardStats {
  final int totalEvents;
  final int totalAlerts;
  final int openAlerts;
  final int usbEvents;
  final Map<String, int> alertsBySeverity;

  const DashboardStats({
    required this.totalEvents,
    required this.totalAlerts,
    required this.openAlerts,
    required this.usbEvents,
    required this.alertsBySeverity,
  });

  factory DashboardStats.fromJson(Map<String, dynamic> json) {
    final rawSev = (json['alerts_by_severity'] as Map<String, dynamic>?) ?? {};
    return DashboardStats(
      totalEvents: (json['total_events'] as num).toInt(),
      totalAlerts: (json['total_alerts'] as num).toInt(),
      openAlerts: (json['open_alerts'] as num).toInt(),
      usbEvents: (json['usb_events'] as num).toInt(),
      alertsBySeverity: rawSev.map((k, v) => MapEntry(k, (v as num).toInt())),
    );
  }
}

class AlertItem {
  final int id;
  final int eventId;
  final String deviceId;
  final String? username;
  final String? fileName;
  final String? eventType;
  final String severity;
  final int riskScore;
  final String status;
  final String title;
  final String reason;
  final Map<String, dynamic> evidence;
  final String createdAt;
  final String updatedAt;

  const AlertItem({
    required this.id,
    required this.eventId,
    required this.deviceId,
    this.username,
    this.fileName,
    this.eventType,
    required this.severity,
    required this.riskScore,
    required this.status,
    required this.title,
    required this.reason,
    required this.evidence,
    required this.createdAt,
    required this.updatedAt,
  });

  factory AlertItem.fromJson(Map<String, dynamic> json) {
    return AlertItem(
      id: (json['id'] as num).toInt(),
      eventId: (json['event_id'] as num).toInt(),
      deviceId: json['device_id'] as String,
      username: json['username'] as String?,
      fileName: json['file_name'] as String?,
      eventType: json['event_type'] as String?,
      severity: json['severity'] as String,
      riskScore: (json['risk_score'] as num).toInt(),
      status: json['status'] as String,
      title: json['title'] as String,
      reason: json['reason'] as String,
      evidence: json['evidence'] is Map
          ? Map<String, dynamic>.from(json['evidence'] as Map)
          : <String, dynamic>{},
      createdAt: json['created_at'] as String,
      updatedAt: json['updated_at'] as String,
    );
  }
}

class EndpointEventItem {
  final int id;
  final String eventUuid;
  final String deviceId;
  final String username;
  final String eventType;
  final String sourceChannel;
  final String? filePath;
  final String? destPath;
  final String? fileName;
  final String? fileExt;
  final int? fileSizeBytes;
  final String? driveLetter;
  final String? extractionStatus;
  final String? redactedExcerpt;
  final String occurredAt;

  const EndpointEventItem({
    required this.id,
    required this.eventUuid,
    required this.deviceId,
    required this.username,
    required this.eventType,
    required this.sourceChannel,
    this.filePath,
    this.destPath,
    this.fileName,
    this.fileExt,
    this.fileSizeBytes,
    this.driveLetter,
    this.extractionStatus,
    this.redactedExcerpt,
    required this.occurredAt,
  });

  factory EndpointEventItem.fromJson(Map<String, dynamic> json) {
    return EndpointEventItem(
      id: (json['id'] as num).toInt(),
      eventUuid: json['event_uuid'] as String,
      deviceId: json['device_id'] as String,
      username: json['username'] as String,
      eventType: json['event_type'] as String,
      sourceChannel: json['source_channel'] as String,
      filePath: json['file_path'] as String?,
      destPath: json['dest_path'] as String?,
      fileName: json['file_name'] as String?,
      fileExt: json['file_ext'] as String?,
      fileSizeBytes: (json['file_size_bytes'] as num?)?.toInt(),
      driveLetter: json['drive_letter'] as String?,
      extractionStatus: json['extraction_status'] as String?,
      redactedExcerpt: json['redacted_excerpt'] as String?,
      occurredAt: json['occurred_at'] as String,
    );
  }
}

class AlertDetail {
  final AlertItem alert;
  final EndpointEventItem event;

  const AlertDetail({required this.alert, required this.event});

  factory AlertDetail.fromJson(Map<String, dynamic> json) {
    return AlertDetail(
      alert: AlertItem.fromJson(json['alert'] as Map<String, dynamic>),
      event: EndpointEventItem.fromJson(json['event'] as Map<String, dynamic>),
    );
  }
}

class AlertActionResult {
  final AlertItem alert;
  final bool simulatedEnforcement;
  final String message;

  const AlertActionResult({
    required this.alert,
    required this.simulatedEnforcement,
    required this.message,
  });

  factory AlertActionResult.fromJson(Map<String, dynamic> json) {
    return AlertActionResult(
      alert: AlertItem.fromJson(json['alert'] as Map<String, dynamic>),
      simulatedEnforcement: json['simulated_enforcement'] as bool,
      message: json['message'] as String,
    );
  }
}

class AuditLogItem {
  final int id;
  final String actor;
  final String action;
  final String targetType;
  final String targetId;
  final Map<String, dynamic> details;
  final String createdAt;

  const AuditLogItem({
    required this.id,
    required this.actor,
    required this.action,
    required this.targetType,
    required this.targetId,
    required this.details,
    required this.createdAt,
  });

  factory AuditLogItem.fromJson(Map<String, dynamic> json) {
    return AuditLogItem(
      id: (json['id'] as num).toInt(),
      actor: json['actor'] as String,
      action: json['action'] as String,
      targetType: json['target_type'] as String,
      targetId: json['target_id'] as String,
      details: (json['details'] as Map<String, dynamic>?) ?? {},
      createdAt: json['created_at'] as String,
    );
  }
}

class DailyRiskPoint {
  final String dateKey;
  final String dateLabel;
  final double normalAvgScore;
  final double riskyAvgScore;
  final int eventCount;
  final int alertCount;

  const DailyRiskPoint({
    required this.dateKey,
    required this.dateLabel,
    required this.normalAvgScore,
    required this.riskyAvgScore,
    required this.eventCount,
    required this.alertCount,
  });

  factory DailyRiskPoint.fromJson(Map<String, dynamic> json) {
    return DailyRiskPoint(
      dateKey: json['date_key'] as String,
      dateLabel: json['date_label'] as String,
      normalAvgScore: (json['normal_avg_score'] as num).toDouble(),
      riskyAvgScore: (json['risky_avg_score'] as num).toDouble(),
      eventCount: (json['event_count'] as num).toInt(),
      alertCount: (json['alert_count'] as num).toInt(),
    );
  }
}

class RiskyUserSummary {
  final String username;
  final int maxRiskScore;
  final int alertCount;
  final String latestDeviceId;

  const RiskyUserSummary({
    required this.username,
    required this.maxRiskScore,
    required this.alertCount,
    required this.latestDeviceId,
  });

  factory RiskyUserSummary.fromJson(Map<String, dynamic> json) {
    return RiskyUserSummary(
      username: json['username'] as String,
      maxRiskScore: (json['max_risk_score'] as num).toInt(),
      alertCount: (json['alert_count'] as num).toInt(),
      latestDeviceId: json['latest_device_id'] as String,
    );
  }
}

class DeviceSummary {
  final String deviceId;
  final String? deviceName;
  final String deviceBrand;
  final String username;
  final String osPlatform;
  final String status;
  final List<String> protectedPaths;
  final List<String> monitoredApps;
  final int eventCount;
  final int alertCount;
  final int avgRiskScore;
  final int maxRiskScore;
  final int usbEvents;
  final String lastSeenAt;
  final String clientIp;
  final String connectedServer;
  final String deviceFingerprint;
  final String deviceModel;
  final String deviceCategory;
  final String browserAgent;
  final String screenInfo;
  final int trustScore;
  final int openAlertCount;
  final int criticalAlertCount;
  final bool isSecure;
  final String securityStatus;
  final String credentialPrefix;
  final String clientCertFingerprint;
  final bool wsConnected;
  final String cityLocation;

  const DeviceSummary({
    required this.deviceId,
    this.deviceName,
    this.deviceBrand = '',
    required this.username,
    this.osPlatform = 'Windows 11',
    this.status = 'authorized',
    this.protectedPaths = const [],
    this.monitoredApps = const [],
    required this.eventCount,
    required this.alertCount,
    this.avgRiskScore = 0,
    this.maxRiskScore = 0,
    required this.usbEvents,
    required this.lastSeenAt,
    this.clientIp = '',
    this.connectedServer = '',
    this.deviceFingerprint = '',
    this.deviceModel = '',
    this.deviceCategory = '',
    this.browserAgent = '',
    this.screenInfo = '',
    this.trustScore = 100,
    this.openAlertCount = 0,
    this.criticalAlertCount = 0,
    this.isSecure = true,
    this.securityStatus = 'SECURE',
    this.credentialPrefix = '',
    this.clientCertFingerprint = '',
    this.wsConnected = false,
    this.cityLocation = '',
  });

  factory DeviceSummary.fromJson(Map<String, dynamic> json) {
    final paths = (json['protected_paths'] as List<dynamic>?) ?? [];
    final apps = (json['monitored_apps'] as List<dynamic>?) ?? [];
    return DeviceSummary(
      deviceId: json['device_id'] as String,
      deviceName: json['device_name'] as String?,
      deviceBrand: (json['device_brand'] as String?) ?? '',
      username: json['username'] as String,
      osPlatform: (json['os_platform'] as String?) ?? 'Windows 11',
      status: (json['status'] as String?) ?? 'authorized',
      protectedPaths: paths.map((e) => e.toString()).toList(),
      monitoredApps: apps.map((e) => e.toString()).toList(),
      eventCount: (json['event_count'] as num).toInt(),
      alertCount: (json['alert_count'] as num).toInt(),
      avgRiskScore: (json['avg_risk_score'] as num?)?.toInt() ?? 0,
      maxRiskScore: (json['max_risk_score'] as num?)?.toInt() ?? 0,
      usbEvents: (json['usb_events'] as num).toInt(),
      lastSeenAt: json['last_seen_at'] as String,
      clientIp: (json['client_ip'] as String?) ?? '',
      connectedServer: (json['connected_server'] as String?) ?? '',
      deviceFingerprint: (json['device_fingerprint'] as String?) ?? '',
      deviceModel: (json['device_model'] as String?) ?? '',
      deviceCategory: (json['device_category'] as String?) ?? '',
      browserAgent: (json['browser_agent'] as String?) ?? '',
      screenInfo: (json['screen_info'] as String?) ?? '',
      trustScore: (json['trust_score'] as num?)?.toInt() ?? 100,
      openAlertCount: (json['open_alert_count'] as num?)?.toInt() ?? 0,
      criticalAlertCount: (json['critical_alert_count'] as num?)?.toInt() ?? 0,
      isSecure: (json['is_secure'] as bool?) ?? true,
      securityStatus: (json['security_status'] as String?) ?? 'SECURE',
      credentialPrefix: (json['credential_prefix'] as String?) ?? '',
      clientCertFingerprint: (json['client_cert_fingerprint'] as String?) ?? '',
      wsConnected: (json['ws_connected'] as bool?) ?? false,
      cityLocation: (json['city_location'] as String?) ?? '',
    );
  }
}

class SecurityNotificationItem {
  final int id;
  final String deviceId;
  final String title;
  final String message;
  final String severity;
  final String securityStatus;
  final String connectedServer;
  final String clientIp;
  final List<String> checks;
  final bool isRead;
  final String createdAt;

  const SecurityNotificationItem({
    required this.id,
    required this.deviceId,
    required this.title,
    required this.message,
    required this.severity,
    required this.securityStatus,
    this.connectedServer = '',
    this.clientIp = '',
    this.checks = const [],
    this.isRead = false,
    required this.createdAt,
  });

  factory SecurityNotificationItem.fromJson(Map<String, dynamic> json) {
    return SecurityNotificationItem(
      id: (json['id'] as num).toInt(),
      deviceId: (json['device_id'] as String?) ?? '',
      title: (json['title'] as String?) ?? '',
      message: (json['message'] as String?) ?? '',
      severity: (json['severity'] as String?) ?? 'safe',
      securityStatus: (json['security_status'] as String?) ?? 'SECURE',
      connectedServer: (json['connected_server'] as String?) ?? '',
      clientIp: (json['client_ip'] as String?) ?? '',
      checks: ((json['checks'] as List<dynamic>?) ?? [])
          .map((e) => e.toString())
          .toList(),
      isRead: (json['is_read'] as bool?) ?? false,
      createdAt: (json['created_at'] as String?) ?? '',
    );
  }
}

class DashboardAnalytics {
  final int totalEvents;
  final int totalAlerts;
  final int openAlerts;
  final int simulatedBlockedCount;
  final double mttrSeconds;
  final int usbEvents;
  final Map<String, int> alertsBySeverity;
  final Map<String, int> eventsByChannel;
  final List<DailyRiskPoint> riskTrend7d;
  final List<RiskyUserSummary> topRiskyUsers;
  final List<DeviceSummary> devices;
  final List<Map<String, dynamic>> deviceRiskBreakdown;

  const DashboardAnalytics({
    required this.totalEvents,
    required this.totalAlerts,
    required this.openAlerts,
    required this.simulatedBlockedCount,
    required this.mttrSeconds,
    required this.usbEvents,
    required this.alertsBySeverity,
    this.eventsByChannel = const {},
    required this.riskTrend7d,
    required this.topRiskyUsers,
    required this.devices,
    this.deviceRiskBreakdown = const [],
  });

  factory DashboardAnalytics.fromJson(Map<String, dynamic> json) {
    final rawSev = (json['alerts_by_severity'] as Map<String, dynamic>?) ?? {};
    final rawCh = (json['events_by_channel'] as Map<String, dynamic>?) ?? {};
    final trendList = (json['risk_trend_7d'] as List<dynamic>?) ?? [];
    final usersList = (json['top_risky_users'] as List<dynamic>?) ?? [];
    final devicesList = (json['devices'] as List<dynamic>?) ?? [];
    final breakdownList = ((json['device_risk_breakdown'] as List<dynamic>?) ?? [])
        .whereType<Map<String, dynamic>>()
        .toList();
    return DashboardAnalytics(
      totalEvents: (json['total_events'] as num).toInt(),
      totalAlerts: (json['total_alerts'] as num).toInt(),
      openAlerts: (json['open_alerts'] as num).toInt(),
      simulatedBlockedCount: (json['simulated_blocked_count'] as num).toInt(),
      mttrSeconds: (json['mttr_seconds'] as num).toDouble(),
      usbEvents: (json['usb_events'] as num).toInt(),
      alertsBySeverity: rawSev.map((k, v) => MapEntry(k, (v as num).toInt())),
      eventsByChannel: rawCh.map((k, v) => MapEntry(k, (v as num).toInt())),
      riskTrend7d: trendList
          .map((e) => DailyRiskPoint.fromJson(e as Map<String, dynamic>))
          .toList(),
      topRiskyUsers: usersList
          .map((e) => RiskyUserSummary.fromJson(e as Map<String, dynamic>))
          .toList(),
      devices: devicesList
          .map((e) => DeviceSummary.fromJson(e as Map<String, dynamic>))
          .toList(),
      deviceRiskBreakdown: breakdownList,
    );
  }
}

class FileThreatFinding {
  final String ruleId;
  final String category;
  final String severity;
  final int points;
  final String title;
  final String detail;

  const FileThreatFinding({
    required this.ruleId,
    required this.category,
    required this.severity,
    required this.points,
    required this.title,
    required this.detail,
  });

  factory FileThreatFinding.fromJson(Map<String, dynamic> json) {
    return FileThreatFinding(
      ruleId: json['rule_id'] as String,
      category: json['category'] as String,
      severity: json['severity'] as String,
      points: (json['points'] as num).toInt(),
      title: json['title'] as String,
      detail: json['detail'] as String,
    );
  }
}

class FileScanReport {
  final int id;
  final String fileName;
  final String magicLabel;
  final double entropy;
  final String verdict;
  final String severity;
  final int threatScore;
  final String threatCategory;
  final List<FileThreatFinding> findings;
  final String recommendation;
  final int? alertId;
  final String createdAt;

  const FileScanReport({
    required this.id,
    required this.fileName,
    required this.magicLabel,
    required this.entropy,
    required this.verdict,
    required this.severity,
    required this.threatScore,
    required this.threatCategory,
    required this.findings,
    required this.recommendation,
    this.alertId,
    required this.createdAt,
  });

  factory FileScanReport.fromJson(Map<String, dynamic> json) {
    final raw = (json['findings'] as List<dynamic>?) ?? [];
    return FileScanReport(
      id: (json['id'] as num).toInt(),
      fileName: json['file_name'] as String,
      magicLabel: (json['magic_label'] as String?) ?? 'Unknown',
      entropy: (json['entropy'] as num?)?.toDouble() ?? 0.0,
      verdict: json['verdict'] as String,
      severity: json['severity'] as String,
      threatScore: (json['threat_score'] as num).toInt(),
      threatCategory: json['threat_category'] as String,
      findings: raw
          .map((e) => FileThreatFinding.fromJson(e as Map<String, dynamic>))
          .toList(),
      recommendation: json['recommendation'] as String,
      alertId: (json['alert_id'] as num?)?.toInt(),
      createdAt: json['created_at'] as String,
    );
  }
}

class HistoryCleanupResult {
  final String scope;
  final Map<String, int> deleted;
  final String message;

  const HistoryCleanupResult({
    required this.scope,
    required this.deleted,
    required this.message,
  });

  factory HistoryCleanupResult.fromJson(Map<String, dynamic> json) {
    final rawDel = (json['deleted'] as Map<String, dynamic>?) ?? {};
    return HistoryCleanupResult(
      scope: json['scope'] as String,
      deleted: rawDel.map((k, v) => MapEntry(k, (v as num).toInt())),
      message: json['message'] as String,
    );
  }
}

class LinkScanReport {
  final int id;
  final String url;
  final String host;
  final String verdict;
  final String severity;
  final int threatScore;
  final String threatCategory;
  final String recommendation;
  final String createdAt;

  const LinkScanReport({
    required this.id,
    required this.url,
    required this.host,
    required this.verdict,
    required this.severity,
    required this.threatScore,
    required this.threatCategory,
    required this.recommendation,
    required this.createdAt,
  });

  factory LinkScanReport.fromJson(Map<String, dynamic> json) {
    return LinkScanReport(
      id: (json['id'] as num).toInt(),
      url: json['url'] as String,
      host: (json['host'] as String?) ?? '',
      verdict: json['verdict'] as String,
      severity: json['severity'] as String,
      threatScore: (json['threat_score'] as num).toInt(),
      threatCategory: (json['threat_category'] as String?) ?? 'Link Scan',
      recommendation: (json['recommendation'] as String?) ?? '',
      createdAt: (json['created_at'] as String?) ?? '',
    );
  }
}

class SystemScanReport {
  final int id;
  final String targetDeviceId;
  final String scanOrigin;
  final int? pendingCommandId;
  final int healthScore;
  final String verdict;
  final int filesScanned;
  final int filesQuarantined;
  final int virusesFound;
  final int virusesPrevented;
  final int unwantedFilesFound;
  final int unwantedBytes;
  final int processesScanned;
  final int socketsScanned;
  final int startupItemsChecked;
  final int applicationsAudited;
  final int unwantedAppsFound;
  final int devicesTotal;
  final int devicesRevoked;
  final int threatsFound;
  final List<Map<String, dynamic>> virusFindings;
  final List<Map<String, dynamic>> unwantedFiles;
  final List<Map<String, dynamic>> scannedFiles;
  final List<Map<String, dynamic>> applications;
  final List<Map<String, dynamic>> flaggedProcesses;
  final List<Map<String, dynamic>> flaggedFiles;
  final String createdAt;

  const SystemScanReport({
    required this.id,
    this.targetDeviceId = '',
    this.scanOrigin = 'host',
    this.pendingCommandId,
    required this.healthScore,
    required this.verdict,
    required this.filesScanned,
    required this.filesQuarantined,
    this.virusesFound = 0,
    this.virusesPrevented = 0,
    this.unwantedFilesFound = 0,
    this.unwantedBytes = 0,
    required this.processesScanned,
    required this.socketsScanned,
    required this.startupItemsChecked,
    this.applicationsAudited = 0,
    this.unwantedAppsFound = 0,
    required this.devicesTotal,
    required this.devicesRevoked,
    required this.threatsFound,
    this.virusFindings = const [],
    this.unwantedFiles = const [],
    this.scannedFiles = const [],
    this.applications = const [],
    this.flaggedProcesses = const [],
    this.flaggedFiles = const [],
    this.createdAt = '',
  });

  factory SystemScanReport.fromJson(Map<String, dynamic> json) {
    List<Map<String, dynamic>> parseMapList(String key) =>
        ((json[key] as List<dynamic>?) ?? [])
            .whereType<Map<String, dynamic>>()
            .toList();

    return SystemScanReport(
      id: (json['id'] as num?)?.toInt() ?? 0,
      targetDeviceId: (json['target_device_id'] as String?) ?? '',
      scanOrigin: (json['scan_origin'] as String?) ?? 'host',
      pendingCommandId: (json['pending_command_id'] as num?)?.toInt(),
      healthScore: (json['health_score'] as num?)?.toInt() ?? 100,
      verdict: (json['verdict'] as String?) ?? 'secure',
      filesScanned: (json['files_scanned'] as num?)?.toInt() ?? 0,
      filesQuarantined: (json['files_quarantined'] as num?)?.toInt() ?? 0,
      virusesFound: (json['viruses_found'] as num?)?.toInt() ?? 0,
      virusesPrevented: (json['viruses_prevented'] as num?)?.toInt() ?? 0,
      unwantedFilesFound: (json['unwanted_files_found'] as num?)?.toInt() ?? 0,
      unwantedBytes: (json['unwanted_bytes'] as num?)?.toInt() ?? 0,
      processesScanned: (json['processes_scanned'] as num?)?.toInt() ?? 0,
      socketsScanned: (json['sockets_scanned'] as num?)?.toInt() ?? 0,
      startupItemsChecked: (json['startup_items_checked'] as num?)?.toInt() ?? 0,
      applicationsAudited: (json['applications_audited'] as num?)?.toInt() ?? 0,
      unwantedAppsFound: (json['unwanted_apps_found'] as num?)?.toInt() ?? 0,
      devicesTotal: (json['devices_total'] as num?)?.toInt() ?? 0,
      devicesRevoked: (json['devices_revoked'] as num?)?.toInt() ?? 0,
      threatsFound: (json['threats_found'] as num?)?.toInt() ?? 0,
      virusFindings: parseMapList('virus_findings'),
      unwantedFiles: parseMapList('unwanted_files'),
      scannedFiles: parseMapList('scanned_files'),
      applications: parseMapList('applications'),
      flaggedProcesses: parseMapList('flagged_processes'),
      flaggedFiles: parseMapList('flagged_files'),
      createdAt: (json['created_at'] as String?) ?? '',
    );
  }
}

class RemoveUnwantedReport {
  final String targetDeviceId;
  final int? pendingCommandId;
  final int removedCount;
  final int bytesFreed;
  final int skippedCount;
  final String message;

  const RemoveUnwantedReport({
    this.targetDeviceId = '',
    this.pendingCommandId,
    required this.removedCount,
    required this.bytesFreed,
    this.skippedCount = 0,
    required this.message,
  });

  factory RemoveUnwantedReport.fromJson(Map<String, dynamic> json) {
    return RemoveUnwantedReport(
      targetDeviceId: (json['target_device_id'] as String?) ?? '',
      pendingCommandId: (json['pending_command_id'] as num?)?.toInt(),
      removedCount: (json['removed_count'] as num?)?.toInt() ?? 0,
      bytesFreed: (json['bytes_freed'] as num?)?.toInt() ?? 0,
      skippedCount: (json['skipped_count'] as num?)?.toInt() ?? 0,
      message: (json['message'] as String?) ?? '',
    );
  }
}

class CleanAndSecureReport {
  final bool allSafe;
  final int safetyScore;
  final int filesVerifiedSafe;
  final int filesQuarantined;
  final int virusesPrevented;
  final int unwantedRemoved;
  final int bytesFreed;
  final int processesTerminated;
  final int alertsResolved;
  final int devicesProtected;
  final String statusMessage;

  const CleanAndSecureReport({
    required this.allSafe,
    this.safetyScore = 100,
    required this.filesVerifiedSafe,
    required this.filesQuarantined,
    this.virusesPrevented = 0,
    this.unwantedRemoved = 0,
    this.bytesFreed = 0,
    this.processesTerminated = 0,
    required this.alertsResolved,
    this.devicesProtected = 0,
    required this.statusMessage,
  });

  factory CleanAndSecureReport.fromJson(Map<String, dynamic> json) {
    return CleanAndSecureReport(
      allSafe: (json['all_safe'] as bool?) ?? false,
      safetyScore: (json['safety_score'] as num?)?.toInt() ?? 100,
      filesVerifiedSafe: (json['files_verified_safe'] as num?)?.toInt() ?? 0,
      filesQuarantined: (json['files_quarantined'] as num?)?.toInt() ?? 0,
      virusesPrevented: (json['viruses_prevented'] as num?)?.toInt() ?? 0,
      unwantedRemoved: (json['unwanted_removed'] as num?)?.toInt() ?? 0,
      bytesFreed: (json['bytes_freed'] as num?)?.toInt() ?? 0,
      processesTerminated: (json['processes_terminated'] as num?)?.toInt() ?? 0,
      alertsResolved: (json['alerts_resolved'] as num?)?.toInt() ?? 0,
      devicesProtected: (json['devices_protected'] as num?)?.toInt() ?? 0,
      statusMessage: (json['message'] as String?) ?? (json['status_message'] as String?) ?? '',
    );
  }
}

class QuarantineVaultItem {
  final String fileName;
  final int fileSizeBytes;
  final String sha256;
  final String quarantinedAt;

  const QuarantineVaultItem({
    required this.fileName,
    required this.fileSizeBytes,
    required this.sha256,
    required this.quarantinedAt,
  });

  factory QuarantineVaultItem.fromJson(Map<String, dynamic> json) {
    return QuarantineVaultItem(
      fileName: json['file_name'] as String,
      fileSizeBytes: (json['file_size_bytes'] as num?)?.toInt() ?? 0,
      sha256: (json['sha256'] as String?) ?? '',
      quarantinedAt: (json['quarantined_at'] as String?) ?? '',
    );
  }
}

class CopilotTaskItem {
  final String taskId;
  final String title;
  final String description;
  final String endpoint;
  final String status;
  final String resultSummary;

  const CopilotTaskItem({
    required this.taskId,
    required this.title,
    required this.description,
    this.endpoint = '',
    this.status = 'ready',
    this.resultSummary = '',
  });

  factory CopilotTaskItem.fromJson(Map<String, dynamic> json) {
    final steps = ((json['steps'] as List<dynamic>?) ?? []).map((e) => e.toString()).toList();
    return CopilotTaskItem(
      taskId: (json['task_id'] as String?) ?? '',
      title: (json['title'] as String?) ?? '',
      description: (json['description'] as String?) ?? steps.join(' • '),
      endpoint: (json['endpoint'] as String?) ?? '',
      status: (json['status'] as String?) ?? 'ready',
      resultSummary: (json['result_summary'] as String?) ?? '',
    );
  }
}

class CopilotAnswer {
  final String answer;
  final List<String> highlights;
  final List<String> recommendedActions;
  final List<CopilotTaskItem> tasks;
  final Map<String, dynamic>? executed;
  final String provider;
  final String? model;

  const CopilotAnswer({
    required this.answer,
    required this.highlights,
    required this.recommendedActions,
    this.tasks = const [],
    this.executed,
    this.provider = 'local_grounded',
    this.model,
  });

  factory CopilotAnswer.fromJson(Map<String, dynamic> json) {
    final parsedTasks = ((json['tasks'] as List<dynamic>?) ?? [])
        .whereType<Map<String, dynamic>>()
        .map(CopilotTaskItem.fromJson)
        .toList();
    Map<String, dynamic>? execMap;
    final rawExec = json['executed'];
    if (rawExec is Map<String, dynamic>) {
      execMap = Map<String, dynamic>.from(rawExec);
    } else if (rawExec == true) {
      final done = parsedTasks.where((t) => t.status == 'completed').firstOrNull ?? parsedTasks.firstOrNull;
      execMap = {
        'ok': true,
        'task_id': done?.taskId ?? 'task',
        'summary': (done != null && done.resultSummary.isNotEmpty) ? done.resultSummary : (json['answer'] ?? 'Completed'),
      };
    }
    return CopilotAnswer(
      answer: (json['answer'] as String?) ?? '',
      highlights: ((json['highlights'] as List<dynamic>?) ?? [])
          .map((e) => e.toString())
          .toList(),
      recommendedActions: ((json['recommended_actions'] as List<dynamic>?) ?? [])
          .map((e) => e.toString())
          .toList(),
      tasks: parsedTasks,
      executed: execMap,
      provider: (json['provider'] as String?) ?? 'local_grounded',
      model: json['model'] as String?,
    );
  }
}

class WorkflowItem {
  final String id;
  final String name;
  final String triggerCondition;
  final String actionDescription;
  final bool enabled;
  final int triggerCount;

  const WorkflowItem({
    required this.id,
    required this.name,
    required this.triggerCondition,
    required this.actionDescription,
    required this.enabled,
    required this.triggerCount,
  });

  factory WorkflowItem.fromJson(Map<String, dynamic> json) {
    return WorkflowItem(
      id: json['id'] as String,
      name: json['name'] as String,
      triggerCondition: (json['trigger_condition'] as String?) ?? '',
      actionDescription: (json['action_description'] as String?) ?? '',
      enabled: (json['enabled'] as bool?) ?? false,
      triggerCount: (json['trigger_count'] as num?)?.toInt() ?? 0,
    );
  }
}

class ThreatIntelIocItem {
  final int id;
  final String iocType;
  final String iocValue;
  final String malwareFamily;
  final String source;
  final String severity;

  const ThreatIntelIocItem({
    required this.id,
    required this.iocType,
    required this.iocValue,
    required this.malwareFamily,
    required this.source,
    required this.severity,
  });

  factory ThreatIntelIocItem.fromJson(Map<String, dynamic> json) {
    return ThreatIntelIocItem(
      id: (json['id'] as num).toInt(),
      iocType: (json['ioc_type'] as String?) ?? 'domain',
      iocValue: (json['ioc_value'] as String?) ?? '',
      malwareFamily: (json['malware_family'] as String?) ?? '',
      source: (json['source'] as String?) ?? '',
      severity: (json['severity'] as String?) ?? 'critical',
    );
  }
}

class ThreatIntelSyncSummary {
  final int urlhausAdded;
  final int malwarebazaarAdded;
  final int breachAdded;
  final int phishingAdded;
  final Map<String, int> threatCategories;
  final int totalIocs;
  final String message;

  const ThreatIntelSyncSummary({
    required this.urlhausAdded,
    required this.malwarebazaarAdded,
    this.breachAdded = 0,
    this.phishingAdded = 0,
    this.threatCategories = const {},
    required this.totalIocs,
    required this.message,
  });

  factory ThreatIntelSyncSummary.fromJson(Map<String, dynamic> json) {
    final rawCats = (json['threat_categories'] as Map<String, dynamic>?) ?? {};
    return ThreatIntelSyncSummary(
      urlhausAdded: (json['urlhaus_added'] as num?)?.toInt() ?? 0,
      malwarebazaarAdded: (json['malwarebazaar_added'] as num?)?.toInt() ?? 0,
      breachAdded: (json['breach_added'] as num?)?.toInt() ?? 0,
      phishingAdded: (json['phishing_added'] as num?)?.toInt() ?? 0,
      threatCategories: rawCats.map((k, v) => MapEntry(k, (v as num?)?.toInt() ?? 0)),
      totalIocs: (json['total_iocs'] as num?)?.toInt() ?? 0,
      message: (json['message'] as String?) ?? '',
    );
  }
}

class PairLinkInfo {
  final String token;
  final String deviceId;
  final String deviceName;
  final String pairUrl;
  final String expiresAt;

  const PairLinkInfo({
    required this.token,
    required this.deviceId,
    required this.deviceName,
    required this.pairUrl,
    required this.expiresAt,
  });

  factory PairLinkInfo.fromJson(Map<String, dynamic> json) {
    return PairLinkInfo(
      token: (json['token'] as String?) ?? '',
      deviceId: (json['device_id'] as String?) ?? '',
      deviceName: (json['device_name'] as String?) ?? '',
      pairUrl: (json['pair_url'] as String?) ?? '',
      expiresAt: (json['expires_at'] as String?) ?? '',
    );
  }
}

class PolicySettingsInfo {
  final String appName;
  final String env;
  final bool allowSelfRegister;
  final int jwtExpireMinutes;
  final bool apiKeyConfigured;
  final bool jwtConfigured;
  final bool fcmConfigured;
  final bool geminiConfigured;
  final String geminiModel;
  final String aiProvider;
  final String aiModel;
  final String quarantineDir;
  final List<String> protectedDirs;
  final List<String> activeSensors;

  const PolicySettingsInfo({
    required this.appName,
    required this.env,
    required this.allowSelfRegister,
    required this.jwtExpireMinutes,
    required this.apiKeyConfigured,
    required this.jwtConfigured,
    required this.fcmConfigured,
    required this.geminiConfigured,
    required this.geminiModel,
    required this.aiProvider,
    required this.aiModel,
    required this.quarantineDir,
    this.protectedDirs = const [],
    this.activeSensors = const [],
  });

  factory PolicySettingsInfo.fromJson(Map<String, dynamic> json) {
    return PolicySettingsInfo(
      appName: (json['app_name'] as String?) ?? 'AstraSentinex',
      env: (json['env'] as String?) ?? 'production',
      allowSelfRegister: (json['allow_self_register'] as bool?) ?? true,
      jwtExpireMinutes: (json['jwt_expire_minutes'] as num?)?.toInt() ?? 480,
      apiKeyConfigured: (json['api_key_configured'] as bool?) ?? false,
      jwtConfigured: (json['jwt_configured'] as bool?) ?? false,
      fcmConfigured: (json['fcm_configured'] as bool?) ?? false,
      geminiConfigured: (json['gemini_configured'] as bool?) ?? false,
      geminiModel: (json['gemini_model'] as String?) ?? 'gemini-4-hydrogen',
      aiProvider: (json['ai_provider'] as String?) ?? 'local_grounded',
      aiModel: (json['ai_model'] as String?) ?? 'sqlite-ml-rules',
      quarantineDir: (json['quarantine_dir'] as String?) ?? '',
      protectedDirs: ((json['protected_dirs'] as List<dynamic>?) ?? [])
          .map((e) => e.toString())
          .toList(),
      activeSensors: ((json['active_sensors'] as List<dynamic>?) ?? [])
          .map((e) => e.toString())
          .toList(),
    );
  }
}

class HoneyfileItem {
  final int id;
  final String canaryToken;
  final String decoyType;
  final String fileName;
  final int triggerCount;

  const HoneyfileItem({
    required this.id,
    required this.canaryToken,
    required this.decoyType,
    required this.fileName,
    this.triggerCount = 0,
  });

  factory HoneyfileItem.fromJson(Map<String, dynamic> json) {
    return HoneyfileItem(
      id: (json['id'] as num?)?.toInt() ?? 0,
      canaryToken: (json['canary_token'] as String?) ?? '',
      decoyType: (json['decoy_type'] as String?) ?? '',
      fileName: (json['file_name'] as String?) ?? '',
      triggerCount: (json['trigger_count'] as num?)?.toInt() ?? 0,
    );
  }
}

class PredictiveForecastSummary {
  final int overallPredictedRisk;
  final String trendDirection;
  final List<Map<String, dynamic>> userForecasts;
  final List<String> recommendations;

  const PredictiveForecastSummary({
    required this.overallPredictedRisk,
    required this.trendDirection,
    this.userForecasts = const [],
    this.recommendations = const [],
  });

  factory PredictiveForecastSummary.fromJson(Map<String, dynamic> json) {
    return PredictiveForecastSummary(
      overallPredictedRisk: (json['overall_predicted_risk'] as num?)?.toInt() ?? 0,
      trendDirection: (json['trend_direction'] as String?) ?? 'stable',
      userForecasts: ((json['user_forecasts'] as List<dynamic>?) ?? [])
          .whereType<Map<String, dynamic>>()
          .toList(),
      recommendations: ((json['recommendations'] as List<dynamic>?) ?? [])
          .map((e) => e.toString())
          .toList(),
    );
  }
}

class SimulationResultInfo {
  final bool isSimulated;
  final String scenario;
  final int predictedRiskScore;
  final String predictedSeverity;
  final List<Map<String, dynamic>> mitreTechniques;
  final String disclaimer;

  const SimulationResultInfo({
    this.isSimulated = true,
    required this.scenario,
    required this.predictedRiskScore,
    required this.predictedSeverity,
    this.mitreTechniques = const [],
    this.disclaimer = '',
  });

  factory SimulationResultInfo.fromJson(Map<String, dynamic> json) {
    return SimulationResultInfo(
      isSimulated: (json['is_simulated'] as bool?) ?? true,
      scenario: (json['scenario'] as String?) ?? '',
      predictedRiskScore: (json['predicted_risk_score'] as num?)?.toInt() ?? 0,
      predictedSeverity: (json['predicted_severity'] as String?) ?? 'low',
      mitreTechniques: ((json['mitre_techniques'] as List<dynamic>?) ?? [])
          .whereType<Map<String, dynamic>>()
          .toList(),
      disclaimer: (json['disclaimer'] as String?) ?? '',
    );
  }
}

class ProtectedFileItem {
  final String fileId;
  final int keyVersion;
  final String originalName;
  final int originalSizeBytes;
  final String classification;
  final bool isRevoked;
  final bool isVaultLocked;
  final String ownerUsername;
  final int minDeviceTrustScore;
  final bool watermarkEnabled;
  final bool allowCopy;

  const ProtectedFileItem({
    required this.fileId,
    required this.keyVersion,
    required this.originalName,
    required this.originalSizeBytes,
    required this.classification,
    this.isRevoked = false,
    this.isVaultLocked = false,
    required this.ownerUsername,
    this.minDeviceTrustScore = 60,
    this.watermarkEnabled = true,
    this.allowCopy = false,
  });

  factory ProtectedFileItem.fromJson(Map<String, dynamic> json) {
    final pol = (json['policy'] as Map<String, dynamic>?) ?? {};
    return ProtectedFileItem(
      fileId: (json['file_id'] as String?) ?? '',
      keyVersion: (json['key_version'] as num?)?.toInt() ?? 1,
      originalName: (json['original_name'] as String?) ?? '',
      originalSizeBytes: (json['original_size_bytes'] as num?)?.toInt() ?? 0,
      classification: (json['classification'] as String?) ?? 'confidential',
      isRevoked: (json['is_revoked'] as bool?) ?? false,
      isVaultLocked: (json['is_vault_locked'] as bool?) ?? false,
      ownerUsername: (json['owner_username'] as String?) ?? '',
      minDeviceTrustScore: (pol['min_device_trust_score'] as num?)?.toInt() ?? 60,
      watermarkEnabled: (pol['watermark_enabled'] as bool?) ?? true,
      allowCopy: (pol['allow_copy'] as bool?) ?? false,
    );
  }
}

class ZeroTrustCheck {
  final String check;
  final bool passed;
  final String detail;

  const ZeroTrustCheck({required this.check, required this.passed, required this.detail});

  factory ZeroTrustCheck.fromJson(Map<String, dynamic> json) {
    return ZeroTrustCheck(
      check: (json['check'] as String?) ?? '',
      passed: (json['passed'] as bool?) ?? false,
      detail: (json['detail'] as String?) ?? '',
    );
  }
}

class SecureViewerSession {
  final bool allowed;
  final String fileId;
  final String originalName;
  final String classification;
  final List<ZeroTrustCheck> checks;
  final String? denialReason;
  final String? watermarkBanner;
  final int autoLockSeconds;
  final Map<String, bool> restrictions;
  final String? renderedContent;

  const SecureViewerSession({
    required this.allowed,
    required this.fileId,
    required this.originalName,
    required this.classification,
    this.checks = const [],
    this.denialReason,
    this.watermarkBanner,
    this.autoLockSeconds = 180,
    this.restrictions = const {},
    this.renderedContent,
  });

  factory SecureViewerSession.fromJson(Map<String, dynamic> json) {
    final rawRestr = (json['restrictions'] as Map<String, dynamic>?) ?? {};
    return SecureViewerSession(
      allowed: (json['allowed'] as bool?) ?? false,
      fileId: (json['file_id'] as String?) ?? '',
      originalName: (json['original_name'] as String?) ?? '',
      classification: (json['classification'] as String?) ?? 'confidential',
      checks: ((json['checks'] as List<dynamic>?) ?? [])
          .whereType<Map<String, dynamic>>()
          .map(ZeroTrustCheck.fromJson)
          .toList(),
      denialReason: json['denial_reason'] as String?,
      watermarkBanner: json['watermark_banner'] as String?,
      autoLockSeconds: (json['auto_lock_seconds'] as num?)?.toInt() ?? 180,
      restrictions: rawRestr.map((k, v) => MapEntry(k, v == true)),
      renderedContent: json['rendered_content'] as String?,
    );
  }
}

class TokenizeResult {
  final String tokenizedText;
  final List<Map<String, String>> tokens;
  final int tokenCount;

  const TokenizeResult({
    required this.tokenizedText,
    this.tokens = const [],
    this.tokenCount = 0,
  });

  factory TokenizeResult.fromJson(Map<String, dynamic> json) {
    final raw = (json['tokens'] as List<dynamic>?) ?? [];
    return TokenizeResult(
      tokenizedText: (json['tokenized_text'] as String?) ?? '',
      tokens: raw
          .whereType<Map<String, dynamic>>()
          .map((m) => m.map((k, v) => MapEntry(k, v.toString())))
          .toList(),
      tokenCount: (json['token_count'] as num?)?.toInt() ?? 0,
    );
  }
}

class ImmutableBackupEntry {
  final int id;
  final String backupName;
  final int sizeBytes;
  final String sha256;
  final int versionNumber;
  final String tamperStatus;
  final String? message;

  const ImmutableBackupEntry({
    required this.id,
    required this.backupName,
    required this.sizeBytes,
    required this.sha256,
    required this.versionNumber,
    required this.tamperStatus,
    this.message,
  });

  factory ImmutableBackupEntry.fromJson(Map<String, dynamic> json) {
    return ImmutableBackupEntry(
      id: (json['id'] as num?)?.toInt() ?? 0,
      backupName: (json['backup_name'] as String?) ?? '',
      sizeBytes: (json['size_bytes'] as num?)?.toInt() ?? 0,
      sha256: (json['sha256'] as String?) ?? '',
      versionNumber: (json['version_number'] as num?)?.toInt() ?? 1,
      tamperStatus: (json['tamper_status'] as String?) ?? 'clean',
      message: json['message'] as String?,
    );
  }
}

class DataAccessLogEntry {
  final int id;
  final String fileId;
  final String username;
  final String deviceId;
  final String action;
  final bool allowed;
  final String? denialReason;

  const DataAccessLogEntry({
    required this.id,
    required this.fileId,
    required this.username,
    required this.deviceId,
    required this.action,
    required this.allowed,
    this.denialReason,
  });

  factory DataAccessLogEntry.fromJson(Map<String, dynamic> json) {
    return DataAccessLogEntry(
      id: (json['id'] as num?)?.toInt() ?? 0,
      fileId: (json['file_id'] as String?) ?? '',
      username: (json['username'] as String?) ?? '',
      deviceId: (json['device_id'] as String?) ?? '',
      action: (json['action'] as String?) ?? '',
      allowed: (json['allowed'] as bool?) ?? false,
      denialReason: json['denial_reason'] as String?,
    );
  }
}

class UsbDeviceEntry {
  final String usbId;
  final String label;
  final String driveLetter;
  final String status;
  final int blockedAttempts;

  const UsbDeviceEntry({
    required this.usbId,
    required this.label,
    required this.driveLetter,
    required this.status,
    this.blockedAttempts = 0,
  });

  factory UsbDeviceEntry.fromJson(Map<String, dynamic> json) {
    return UsbDeviceEntry(
      usbId: (json['usb_id'] as String?) ?? '',
      label: (json['label'] as String?) ?? '',
      driveLetter: (json['drive_letter'] as String?) ?? 'U:',
      status: (json['status'] as String?) ?? 'blocked',
      blockedAttempts: (json['blocked_attempts'] as num?)?.toInt() ?? 0,
    );
  }
}

class IntegrityBaselineEntry {
  final int id;
  final String fileName;
  final String originalSha256;
  final String currentSha256;
  final String integrityStatus;
  final int trustedVersionNum;
  final String? alertTitle;
  final String? message;

  const IntegrityBaselineEntry({
    required this.id,
    required this.fileName,
    required this.originalSha256,
    required this.currentSha256,
    required this.integrityStatus,
    this.trustedVersionNum = 1,
    this.alertTitle,
    this.message,
  });

  factory IntegrityBaselineEntry.fromJson(Map<String, dynamic> json) {
    return IntegrityBaselineEntry(
      id: (json['id'] as num?)?.toInt() ?? 0,
      fileName: (json['file_name'] as String?) ?? '',
      originalSha256: (json['original_sha256'] as String?) ?? '',
      currentSha256: (json['current_sha256'] as String?) ?? '',
      integrityStatus: (json['integrity_status'] as String?) ?? 'trusted',
      trustedVersionNum: (json['trusted_version_num'] as num?)?.toInt() ?? 1,
      alertTitle: json['alert_title'] as String?,
      message: json['message'] as String?,
    );
  }
}

class ActiveProtectionOverview {
  final String usbPolicyMode;
  final String usbPolicyDetail;
  final List<UsbDeviceEntry> usbDevices;
  final List<IntegrityBaselineEntry> integrityBaselines;
  final List<Map<String, dynamic>> approvedApplications;
  final List<Map<String, dynamic>> appAttempts;

  const ActiveProtectionOverview({
    required this.usbPolicyMode,
    required this.usbPolicyDetail,
    this.usbDevices = const [],
    this.integrityBaselines = const [],
    this.approvedApplications = const [],
    this.appAttempts = const [],
  });

  factory ActiveProtectionOverview.fromJson(Map<String, dynamic> json) {
    final usbPol = (json['usb_policy'] as Map<String, dynamic>?) ?? {};
    return ActiveProtectionOverview(
      usbPolicyMode: (usbPol['mode'] as String?) ?? 'controlled_application_gate',
      usbPolicyDetail: (usbPol['detail'] as String?) ?? '',
      usbDevices: ((json['usb_devices'] as List<dynamic>?) ?? [])
          .whereType<Map<String, dynamic>>()
          .map(UsbDeviceEntry.fromJson)
          .toList(),
      integrityBaselines: ((json['integrity_baselines'] as List<dynamic>?) ?? [])
          .whereType<Map<String, dynamic>>()
          .map(IntegrityBaselineEntry.fromJson)
          .toList(),
      approvedApplications: ((json['approved_applications'] as List<dynamic>?) ?? [])
          .whereType<Map<String, dynamic>>()
          .toList(),
      appAttempts: ((json['app_attempts'] as List<dynamic>?) ?? [])
          .whereType<Map<String, dynamic>>()
          .toList(),
    );
  }
}

class KernelServiceEntry {
  final String name;
  final String role;
  final String status;

  const KernelServiceEntry({required this.name, required this.role, required this.status});

  factory KernelServiceEntry.fromJson(Map<String, dynamic> json) {
    return KernelServiceEntry(
      name: (json['name'] as String?) ?? '',
      role: (json['role'] as String?) ?? '',
      status: (json['status'] as String?) ?? 'unavailable',
    );
  }
}

class KernelSocketEntry {
  final int pid;
  final String processName;
  final String remoteIp;
  final int remotePort;
  final String status;
  final bool isPrivate;
  final String threatFlag;

  const KernelSocketEntry({
    required this.pid,
    required this.processName,
    required this.remoteIp,
    required this.remotePort,
    required this.status,
    required this.isPrivate,
    this.threatFlag = '',
  });

  factory KernelSocketEntry.fromJson(Map<String, dynamic> json) {
    return KernelSocketEntry(
      pid: (json['pid'] as num?)?.toInt() ?? 0,
      processName: (json['process_name'] as String?) ?? '',
      remoteIp: (json['remote_ip'] as String?) ?? '',
      remotePort: (json['remote_port'] as num?)?.toInt() ?? 0,
      status: (json['status'] as String?) ?? '',
      isPrivate: (json['is_private'] as bool?) ?? false,
      threatFlag: (json['threat_flag'] as String?) ?? '',
    );
  }
}

class KernelLiveTelemetryInfo {
  final int totalSockets;
  final int externalSockets;
  final int flaggedSockets;
  final List<KernelSocketEntry> connections;

  const KernelLiveTelemetryInfo({
    required this.totalSockets,
    required this.externalSockets,
    required this.flaggedSockets,
    this.connections = const [],
  });

  factory KernelLiveTelemetryInfo.fromJson(Map<String, dynamic> json) {
    return KernelLiveTelemetryInfo(
      totalSockets: (json['total_sockets'] as num?)?.toInt() ?? 0,
      externalSockets: (json['external_sockets'] as num?)?.toInt() ?? 0,
      flaggedSockets: (json['flagged_sockets'] as num?)?.toInt() ?? 0,
      connections: ((json['connections'] as List<dynamic>?) ?? [])
          .whereType<Map<String, dynamic>>()
          .map(KernelSocketEntry.fromJson)
          .toList(),
    );
  }
}

class KernelOsPostureInfo {
  final String os;
  final bool elevatedAdmin;
  final int securityScore;
  final String postureGrade;
  final bool amsiReady;
  final bool defenderCliAvailable;
  final bool realtimeProtection;
  final bool? secureBootEnabled;
  final int totalDrivers;
  final String usbMode;
  final String summary;
  final List<KernelServiceEntry> kernelServices;
  final List<Map<String, dynamic>> activeFirewallRules;

  const KernelOsPostureInfo({
    required this.os,
    required this.elevatedAdmin,
    required this.securityScore,
    required this.postureGrade,
    required this.amsiReady,
    required this.defenderCliAvailable,
    required this.realtimeProtection,
    required this.secureBootEnabled,
    required this.totalDrivers,
    required this.usbMode,
    required this.summary,
    this.kernelServices = const [],
    this.activeFirewallRules = const [],
  });

  factory KernelOsPostureInfo.fromJson(Map<String, dynamic> json) {
    final eng = (json['defender_engine'] as Map<String, dynamic>?) ?? {};
    final drv = (json['driver_summary'] as Map<String, dynamic>?) ?? {};
    return KernelOsPostureInfo(
      os: (json['os'] as String?) ?? 'Windows',
      elevatedAdmin: (json['elevated_admin'] as bool?) ?? false,
      securityScore: (json['security_score'] as num?)?.toInt() ?? 0,
      postureGrade: (json['posture_grade'] as String?) ?? 'C',
      amsiReady: (json['amsi_ready'] as bool?) ?? false,
      defenderCliAvailable: (json['defender_cli_available'] as bool?) ?? false,
      realtimeProtection: (eng['realtime_protection'] as bool?) ?? false,
      secureBootEnabled: json['secure_boot_enabled'] as bool?,
      totalDrivers: (drv['total_drivers'] as num?)?.toInt() ?? 0,
      usbMode: (json['usb_mode'] as String?) ?? 'controlled_application_gate',
      summary: (json['summary'] as String?) ?? '',
      kernelServices: ((json['kernel_services'] as List<dynamic>?) ?? [])
          .whereType<Map<String, dynamic>>()
          .map(KernelServiceEntry.fromJson)
          .toList(),
      activeFirewallRules: ((json['active_firewall_rules'] as List<dynamic>?) ?? [])
          .whereType<Map<String, dynamic>>()
          .toList(),
    );
  }
}




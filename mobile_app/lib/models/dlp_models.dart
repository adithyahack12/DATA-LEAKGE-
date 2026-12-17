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
      severity: json['severity'] as String,
      riskScore: (json['risk_score'] as num).toInt(),
      status: json['status'] as String,
      title: json['title'] as String,
      reason: json['reason'] as String,
      evidence: (json['evidence'] as Map<String, dynamic>?) ?? {},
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

import 'dart:convert';
import 'package:http/http.dart' as http;

import '../models/dlp_models.dart';

class ApiException implements Exception {
  final int statusCode;
  final String message;

  const ApiException(this.statusCode, this.message);

  @override
  String toString() => 'ApiException($statusCode): $message';
}

/// REST client communicating with the FastAPI AI-DLP backend using JWT Bearer auth.
class DlpApiClient {
  final String baseUrl;
  final String? accessToken;
  final http.Client _http;
  final bool usesDefaultHttp;

  DlpApiClient({
    required String baseUrl,
    this.accessToken,
    http.Client? httpClient,
  })  : baseUrl = baseUrl.replaceAll(RegExp(r'/+$'), ''),
        _http = httpClient ?? http.Client(),
        usesDefaultHttp = httpClient == null;

  Map<String, String> _headers({bool authenticated = true}) {
    final headers = <String, String>{
      'Content-Type': 'application/json',
      'Accept': 'application/json',
    };
    if (authenticated && accessToken != null && accessToken!.isNotEmpty) {
      headers['Authorization'] = 'Bearer $accessToken';
    }
    return headers;
  }

  dynamic _decodeOrThrow(http.Response response) {
    if (response.statusCode >= 200 && response.statusCode < 300) {
      if (response.body.isEmpty) return null;
      return jsonDecode(response.body);
    }
    String message = 'Request failed (${response.statusCode})';
    try {
      final decoded = jsonDecode(response.body);
      if (decoded is Map<String, dynamic> && decoded['detail'] != null) {
        message = decoded['detail'].toString();
      }
    } catch (_) {}
    throw ApiException(response.statusCode, message);
  }

  Future<AuthSession> login({
    required String username,
    required String password,
    String? totpCode,
  }) async {
    final payload = <String, dynamic>{'username': username, 'password': password};
    if (totpCode != null && totpCode.trim().isNotEmpty) {
      payload['totp_code'] = totpCode.trim();
    }
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/auth/login'),
          headers: _headers(authenticated: false),
          body: jsonEncode(payload),
        )
        .timeout(const Duration(seconds: 28));
    final body = _decodeOrThrow(resp) as Map<String, dynamic>;
    return AuthSession(
      accessToken: body['access_token'] as String,
      baseUrl: baseUrl,
      user: UserProfile.fromJson(body['user'] as Map<String, dynamic>),
    );
  }

  Future<UserProfile> register({
    required String username,
    required String password,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/auth/register'),
          headers: _headers(authenticated: false),
          body: jsonEncode({'username': username, 'password': password}),
        )
        .timeout(const Duration(seconds: 28));
    final body = _decodeOrThrow(resp) as Map<String, dynamic>;
    return UserProfile.fromJson(body);
  }

  Future<UserProfile> fetchMe() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/auth/me'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return UserProfile.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<void> registerDeviceToken({
    required String fcmToken,
    String deviceLabel = 'Android Mobile',
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/mobile/devices/register'),
          headers: _headers(),
          body: jsonEncode({
            'fcm_token': fcmToken,
            'platform': 'android',
            'device_label': deviceLabel,
          }),
        )
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  Future<DashboardStats> fetchStats() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/stats'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return DashboardStats.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<List<AlertItem>> fetchAlerts({
    String? status,
    String? severity,
    int limit = 50,
  }) async {
    final query = <String, String>{'limit': limit.toString()};
    if (status != null && status.isNotEmpty) query['status'] = status;
    if (severity != null && severity.isNotEmpty) query['severity'] = severity;

    final uri = Uri.parse('$baseUrl/api/v1/alerts').replace(queryParameters: query);
    final resp = await _http.get(uri, headers: _headers()).timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => AlertItem.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<AlertDetail> fetchAlertDetail(int alertId) async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/alerts/$alertId'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return AlertDetail.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<AlertActionResult> performAlertAction({
    required int alertId,
    required String action,
    String? note,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/alerts/$alertId/action'),
          headers: _headers(),
          body: jsonEncode({
            'action': action,
            if (note != null && note.isNotEmpty) 'note': note,
          }),
        )
        .timeout(const Duration(seconds: 8));
    return AlertActionResult.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<Map<String, dynamic>> bulkAlertAction({
    required List<int> alertIds,
    required String action,
    String note = '',
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/alerts/bulk-action'),
          headers: _headers(),
          body: jsonEncode({
            'alert_ids': alertIds,
            'action': action,
            if (note.isNotEmpty) 'note': note,
          }),
        )
        .timeout(const Duration(seconds: 12));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }

  Future<List<EndpointEventItem>> fetchEvents({
    String? sourceChannel,
    int limit = 50,
  }) async {
    final query = <String, String>{'limit': limit.toString()};
    if (sourceChannel != null && sourceChannel.isNotEmpty) {
      query['source_channel'] = sourceChannel;
    }
    final uri = Uri.parse('$baseUrl/api/v1/events').replace(queryParameters: query);
    final resp = await _http.get(uri, headers: _headers()).timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list
        .map((e) => EndpointEventItem.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  Future<List<AuditLogItem>> fetchAuditLogs({int limit = 50}) async {
    final uri = Uri.parse('$baseUrl/api/v1/audit-logs')
        .replace(queryParameters: {'limit': limit.toString()});
    final resp = await _http.get(uri, headers: _headers()).timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => AuditLogItem.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<DashboardAnalytics> fetchDashboardAnalytics() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/analytics/dashboard'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return DashboardAnalytics.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<DeviceSummary> updateDeviceStatus({
    required String deviceId,
    required String status,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/devices/$deviceId/status'),
          headers: _headers(),
          body: jsonEncode({'status': status}),
        )
        .timeout(const Duration(seconds: 8));
    return DeviceSummary.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<FileScanReport> scanFileBytes({
    required String fileName,
    required List<int> bytes,
    String? deviceId,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/scanner/scan-file'),
          headers: _headers(),
          body: jsonEncode({
            'file_name': fileName,
            'content_base64': base64Encode(bytes),
            if (deviceId != null && deviceId.trim().isNotEmpty) 'device_id': deviceId.trim(),
          }),
        )
        .timeout(const Duration(seconds: 12));
    return FileScanReport.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<List<FileScanReport>> fetchScanHistory({int limit = 25}) async {
    final uri = Uri.parse('$baseUrl/api/v1/scanner/history')
        .replace(queryParameters: {'limit': limit.toString()});
    final resp = await _http.get(uri, headers: _headers()).timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list
        .map((e) => FileScanReport.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  Future<HistoryCleanupResult> cleanupHistory(String scope) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/history/cleanup'),
          headers: _headers(),
          body: jsonEncode({'scope': scope}),
        )
        .timeout(const Duration(seconds: 8));
    return HistoryCleanupResult.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<LinkScanReport> scanLink(String url, {bool checkLiveIntel = true, String? deviceId}) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/scanner/scan-link'),
          headers: _headers(),
          body: jsonEncode({
            'url': url,
            'check_live_intel': checkLiveIntel,
            if (deviceId != null && deviceId.trim().isNotEmpty) 'device_id': deviceId.trim(),
          }),
        )
        .timeout(const Duration(seconds: 12));
    return LinkScanReport.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<List<LinkScanReport>> fetchLinkHistory({int limit = 20}) async {
    final uri = Uri.parse('$baseUrl/api/v1/scanner/link-history')
        .replace(queryParameters: {'limit': limit.toString()});
    final resp = await _http.get(uri, headers: _headers()).timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => LinkScanReport.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<SystemScanReport> runSystemScan({
    String? deviceId,
    bool autoQuarantine = true,
    bool includeUserDirs = true,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/scanner/system-scan'),
          headers: _headers(),
          body: jsonEncode({
            if (deviceId != null && deviceId.trim().isNotEmpty)
              'device_id': deviceId.trim(),
            'auto_quarantine': autoQuarantine,
            'include_processes': true,
            'include_network': true,
            'include_startup': true,
            'include_user_dirs': includeUserDirs,
            'include_applications': true,
          }),
        )
        .timeout(const Duration(seconds: 25));
    return SystemScanReport.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<RemoveUnwantedReport> removeUnwantedFiles({
    String? deviceId,
    List<String>? paths,
    bool includeUserDirs = true,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/scanner/remove-unwanted'),
          headers: _headers(),
          body: jsonEncode({
            if (deviceId != null && deviceId.trim().isNotEmpty)
              'device_id': deviceId.trim(),
            if (paths != null && paths.isNotEmpty) 'paths': paths,
            'include_user_dirs': includeUserDirs,
          }),
        )
        .timeout(const Duration(seconds: 20));
    return RemoveUnwantedReport.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<CleanAndSecureReport> cleanAndSecureSystem({
    String? deviceId,
    bool includeUserDirs = true,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/scanner/clean-and-secure'),
          headers: _headers(),
          body: jsonEncode({
            if (deviceId != null && deviceId.trim().isNotEmpty)
              'device_id': deviceId.trim(),
            'quarantine_malicious': true,
            'terminate_flagged_processes': true,
            'remove_unwanted_files': true,
            'include_user_dirs': includeUserDirs,
            'resolve_scan_alerts': true,
            'clear_scan_clutter': false,
          }),
        )
        .timeout(const Duration(seconds: 25));
    return CleanAndSecureReport.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<List<QuarantineVaultItem>> fetchQuarantineVault() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/quarantine/files'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => QuarantineVaultItem.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<void> restoreVaultFile(String fileName) async {
    final encoded = Uri.encodeComponent(fileName);
    final resp = await _http
        .post(Uri.parse('$baseUrl/api/v1/quarantine/files/$encoded/restore'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  Future<void> deleteVaultFile(String fileName) async {
    final encoded = Uri.encodeComponent(fileName);
    final resp = await _http
        .delete(Uri.parse('$baseUrl/api/v1/quarantine/files/$encoded'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  Future<CopilotAnswer> askCopilot(
    String question, {
    bool executeTask = false,
    String? deviceId,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/copilot/ask'),
          headers: _headers(),
          body: jsonEncode({
            'question': question,
            'execute_task': executeTask,
            if (deviceId != null && deviceId.trim().isNotEmpty) 'device_id': deviceId.trim(),
          }),
        )
        .timeout(const Duration(seconds: 22));
    return CopilotAnswer.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<List<SystemScanReport>> fetchSystemHistory({int limit = 15}) async {
    final uri = Uri.parse('$baseUrl/api/v1/scanner/system-history')
        .replace(queryParameters: {'limit': limit.toString()});
    final resp = await _http.get(uri, headers: _headers()).timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => SystemScanReport.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<void> preventProcess(int pid) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/scanner/prevent-process'),
          headers: _headers(),
          body: jsonEncode({'pid': pid}),
        )
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  Future<List<WorkflowItem>> fetchWorkflows() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/workflows'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => WorkflowItem.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<WorkflowItem> toggleWorkflow(String id, bool enabled) async {
    final encoded = Uri.encodeComponent(id);
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/workflows/$encoded/toggle'),
          headers: _headers(),
          body: jsonEncode({'enabled': enabled}),
        )
        .timeout(const Duration(seconds: 8));
    return WorkflowItem.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<List<ThreatIntelIocItem>> fetchThreatIntelIocs() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/threat-intel/iocs'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => ThreatIntelIocItem.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<ThreatIntelSyncSummary> syncThreatIntel() async {
    final resp = await _http
        .post(Uri.parse('$baseUrl/api/v1/threat-intel/sync'), headers: _headers())
        .timeout(const Duration(seconds: 25));
    return ThreatIntelSyncSummary.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<ThreatIntelIocItem> addThreatIntelIoc({
    required String iocType,
    required String iocValue,
    String malwareFamily = 'Custom Admin Block',
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/threat-intel/iocs'),
          headers: _headers(),
          body: jsonEncode({
            'ioc_type': iocType,
            'ioc_value': iocValue,
            'malware_family': malwareFamily,
          }),
        )
        .timeout(const Duration(seconds: 8));
    return ThreatIntelIocItem.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<void> deleteThreatIntelIoc(int id) async {
    final resp = await _http
        .delete(Uri.parse('$baseUrl/api/v1/threat-intel/iocs/$id'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  Future<PairLinkInfo> createPairLink({
    required String deviceType,
    required String deviceName,
    required String ownerUsername,
    required String osPlatform,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/devices/pair-link'),
          headers: _headers(),
          body: jsonEncode({
            'device_type': deviceType,
            'device_name': deviceName,
            'owner_username': ownerUsername,
            'os_platform': osPlatform,
          }),
        )
        .timeout(const Duration(seconds: 8));
    return PairLinkInfo.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<void> deleteDevice(String deviceId) async {
    final encoded = Uri.encodeComponent(deviceId);
    final resp = await _http
        .delete(Uri.parse('$baseUrl/api/v1/devices/$encoded'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  Future<PolicySettingsInfo> fetchPolicySettings() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/settings/policy'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return PolicySettingsInfo.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<List<UserProfile>> fetchUsers() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/auth/users'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => UserProfile.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<UserProfile> createUser({
    required String username,
    required String password,
    String role = 'analyst',
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/auth/users'),
          headers: _headers(),
          body: jsonEncode({
            'username': username,
            'password': password,
            'role': role,
          }),
        )
        .timeout(const Duration(seconds: 8));
    return UserProfile.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<void> changePassword({
    required String currentPassword,
    required String newPassword,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/auth/change-password'),
          headers: _headers(),
          body: jsonEncode({
            'current_password': currentPassword,
            'new_password': newPassword,
          }),
        )
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  Future<DeviceSummary> enrollCurrentDevice({
    required String deviceId,
    required String deviceName,
    required String ownerUsername,
    required String osPlatform,
    String deviceBrand = '',
    String deviceModel = '',
    String deviceCategory = '',
    String screenInfo = '',
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/devices/enroll'),
          headers: _headers(),
          body: jsonEncode({
            'device_id': deviceId,
            'device_name': deviceName,
            'owner_username': ownerUsername,
            'os_platform': osPlatform,
            if (deviceBrand.isNotEmpty) 'device_brand': deviceBrand,
            if (deviceModel.isNotEmpty) 'device_model': deviceModel,
            if (deviceCategory.isNotEmpty) 'device_category': deviceCategory,
            if (screenInfo.isNotEmpty) 'screen_info': screenInfo,
            'protected_paths': [],
            'monitored_apps': [],
          }),
        )
        .timeout(const Duration(seconds: 8));
    return DeviceSummary.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<DeviceSummary> renameDevice(String deviceId, String newName) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/devices/${Uri.encodeComponent(deviceId)}/rename'),
          headers: _headers(),
          body: jsonEncode({'device_name': newName}),
        )
        .timeout(const Duration(seconds: 8));
    return DeviceSummary.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<Map<String, dynamic>> issueRemoteCommand({
    required String deviceId,
    required String commandType,
    String? filePath,
    String? quarantineName,
    bool block = true,
    bool isolate = true,
    String reason = '',
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/commands'),
          headers: _headers(),
          body: jsonEncode({
            'device_id': deviceId,
            'command_type': commandType,
            if (filePath != null && filePath.isNotEmpty) 'file_path': filePath,
            if (quarantineName != null && quarantineName.isNotEmpty) 'quarantine_name': quarantineName,
            'block': block,
            'isolate': isolate,
            if (reason.isNotEmpty) 'reason': reason,
          }),
        )
        .timeout(const Duration(seconds: 10));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }

  Future<bool> fetchSystemPower() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/system/power'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    return data['protection_enabled'] as bool? ?? true;
  }

  Future<bool> setSystemPower(bool enabled) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/system/power'),
          headers: _headers(),
          body: jsonEncode({
            'enabled': enabled,
            'reason': enabled ? 'Turned ON from Flutter app' : 'Turned OFF from Flutter app',
          }),
        )
        .timeout(const Duration(seconds: 8));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    return data['protection_enabled'] as bool? ?? enabled;
  }

  Future<List<SecurityNotificationItem>> fetchNotifications({int limit = 25}) async {
    final uri = Uri.parse('$baseUrl/api/v1/notifications')
        .replace(queryParameters: {'limit': limit.toString()});
    final resp = await _http.get(uri, headers: _headers()).timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list
        .map((e) => SecurityNotificationItem.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  Future<void> markAllNotificationsRead() async {
    final resp = await _http
        .post(Uri.parse('$baseUrl/api/v1/notifications/read-all'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  Future<List<HoneyfileItem>> fetchHoneyfiles() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/honeyfiles'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => HoneyfileItem.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<HoneyfileItem> deployHoneyfile(String decoyType) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/honeyfiles'),
          headers: _headers(),
          body: jsonEncode({'decoy_type': decoyType}),
        )
        .timeout(const Duration(seconds: 8));
    return HoneyfileItem.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<void> deleteHoneyfile(int id) async {
    final resp = await _http
        .delete(Uri.parse('$baseUrl/api/v1/honeyfiles/$id'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  Future<PredictiveForecastSummary> fetchPredictiveForecast() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/predictive/forecast'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return PredictiveForecastSummary.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<SimulationResultInfo> runSimulation(String scenario) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/simulations/run'),
          headers: _headers(),
          body: jsonEncode({'scenario': scenario, 'persist_simulated_alert': true}),
        )
        .timeout(const Duration(seconds: 10));
    return SimulationResultInfo.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<String> verifyAuditChain() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/audit-logs/verify'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    return (data['message'] as String?) ?? 'Audit verification finished.';
  }

  Future<void> revokeAllSessions() async {
    final resp = await _http
        .post(Uri.parse('$baseUrl/api/v1/auth/revoke-sessions'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  // --- Layer 1 Self-Protecting Data Intelligence & Zero-Trust Access ---
  Future<List<ProtectedFileItem>> fetchProtectedFiles() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/data-protection/files'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => ProtectedFileItem.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<ProtectedFileItem> protectTextFile({
    required String fileName,
    required String contentText,
    int minDeviceTrustScore = 60,
    bool requireRegisteredDevice = true,
    bool blockCopyPrintDownload = true,
    bool watermarkEnabled = true,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/data-protection/protect-text'),
          headers: _headers(),
          body: jsonEncode({
            'file_name': fileName,
            'content_text': contentText,
            'original_mime': 'text/plain',
            'policy': {
              'require_registered_device': requireRegisteredDevice,
              'min_device_trust_score': minDeviceTrustScore,
              'allow_copy': !blockCopyPrintDownload,
              'allow_download': !blockCopyPrintDownload,
              'allow_print': !blockCopyPrintDownload,
              'watermark_enabled': watermarkEnabled,
              'auto_lock_seconds': 180,
            },
          }),
        )
        .timeout(const Duration(seconds: 10));
    return ProtectedFileItem.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<SecureViewerSession> openProtectedFile({
    required String fileId,
    String? deviceId,
    bool tokenizeOutput = false,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/data-protection/files/$fileId/open'),
          headers: _headers(),
          body: jsonEncode({
            'device_id': deviceId,
            'tokenize_output': tokenizeOutput,
          }),
        )
        .timeout(const Duration(seconds: 10));
    return SecureViewerSession.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<ProtectedFileItem> lockVaultFile(String fileId, bool locked) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/data-protection/files/$fileId/lock'),
          headers: _headers(),
          body: jsonEncode({'locked': locked}),
        )
        .timeout(const Duration(seconds: 8));
    return ProtectedFileItem.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<ProtectedFileItem> revokeProtectedFile(String fileId) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/data-protection/files/$fileId/revoke'),
          headers: _headers(),
          body: jsonEncode({'reason': 'Revoked via SentinelDLP app'}),
        )
        .timeout(const Duration(seconds: 8));
    return ProtectedFileItem.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<ProtectedFileItem> restoreProtectedFile(String fileId) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/data-protection/files/$fileId/restore'),
          headers: _headers(),
        )
        .timeout(const Duration(seconds: 8));
    return ProtectedFileItem.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<ProtectedFileItem> rotateProtectedFileKey(String fileId) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/data-protection/files/$fileId/rotate-key'),
          headers: _headers(),
        )
        .timeout(const Duration(seconds: 8));
    return ProtectedFileItem.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<TokenizeResult> tokenizeText(String text) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/data-protection/tokenize'),
          headers: _headers(),
          body: jsonEncode({'text': text}),
        )
        .timeout(const Duration(seconds: 8));
    return TokenizeResult.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<String> detokenizeValue(String token, {String? deviceId}) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/data-protection/detokenize'),
          headers: _headers(),
          body: jsonEncode({'token': token, 'device_id': deviceId}),
        )
        .timeout(const Duration(seconds: 8));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    return (data['original_value'] as String?) ?? '';
  }

  Future<List<ImmutableBackupEntry>> fetchImmutableBackups() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/data-protection/backups'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => ImmutableBackupEntry.fromJson(e as Map<String, dynamic>)).toList();
  }

  Future<ImmutableBackupEntry> verifyImmutableBackup(int backupId) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/data-protection/backups/$backupId/verify'),
          headers: _headers(),
        )
        .timeout(const Duration(seconds: 8));
    return ImmutableBackupEntry.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<String> createSystemBackup() async {
    final resp = await _http
        .post(Uri.parse('$baseUrl/api/v1/system/backup'), headers: _headers())
        .timeout(const Duration(seconds: 12));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    return (data['message'] as String?) ?? 'Backup created.';
  }

  Future<List<DataAccessLogEntry>> fetchDataAccessLogs({int limit = 25}) async {
    final uri = Uri.parse('$baseUrl/api/v1/data-protection/access-logs')
        .replace(queryParameters: {'limit': limit.toString()});
    final resp = await _http.get(uri, headers: _headers()).timeout(const Duration(seconds: 8));
    final list = _decodeOrThrow(resp) as List<dynamic>;
    return list.map((e) => DataAccessLogEntry.fromJson(e as Map<String, dynamic>)).toList();
  }

  // --- Active Data Protection Engine APIs ---
  Future<ProtectedFileItem> grantTempAccess60s(String fileId) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/data-protection/files/$fileId/grant-temp'),
          headers: _headers(),
          body: jsonEncode({'seconds': 60}),
        )
        .timeout(const Duration(seconds: 8));
    return ProtectedFileItem.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<ActiveProtectionOverview> fetchActiveProtectionOverview() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/active-protection/overview'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return ActiveProtectionOverview.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<String> testUsbWriteAttempt({
    required String usbId,
    String driveLetter = 'F:',
    String fileName = 'Customer_KYC_Aadhaar.txt',
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/active-protection/usb/write-attempt'),
          headers: _headers(),
          body: jsonEncode({
            'usb_id': usbId,
            'drive_letter': driveLetter,
            'file_name': fileName,
          }),
        )
        .timeout(const Duration(seconds: 8));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    return (data['reason'] as String?) ?? 'USB check finished.';
  }

  Future<void> setUsbDeviceStatus(String usbId, String statusVal) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/active-protection/usb/$usbId/status'),
          headers: _headers(),
          body: jsonEncode({'status': statusVal}),
        )
        .timeout(const Duration(seconds: 8));
    _decodeOrThrow(resp);
  }

  Future<IntegrityBaselineEntry> createIntegrityBaseline(String fileName) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/active-protection/integrity/baseline'),
          headers: _headers(),
          body: jsonEncode({
            'file_name': fileName,
            'content_text': 'Trusted Document $fileName - Aadhaar 799273987131.\n',
          }),
        )
        .timeout(const Duration(seconds: 8));
    return IntegrityBaselineEntry.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<IntegrityBaselineEntry> simulateTamper(int id) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/active-protection/integrity/$id/simulate-tamper'),
          headers: _headers(),
        )
        .timeout(const Duration(seconds: 8));
    return IntegrityBaselineEntry.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<IntegrityBaselineEntry> recoverIntegrity(int id) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/active-protection/integrity/$id/recover'),
          headers: _headers(),
        )
        .timeout(const Duration(seconds: 8));
    return IntegrityBaselineEntry.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<String> checkAppAccess(String appName, {String fileName = 'Confidential_Payroll.txt'}) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/active-protection/apps/check-access'),
          headers: _headers(),
          body: jsonEncode({'app_name': appName, 'file_name': fileName}),
        )
        .timeout(const Duration(seconds: 8));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    return (data['reason'] as String?) ?? 'App check finished.';
  }

  // --- MFA, False-Positive Suppression, Exposure, Shadow IT & Browser Upload Guard ---
  Future<Map<String, dynamic>> setupMfa() async {
    final resp = await _http
        .post(Uri.parse('$baseUrl/api/v1/auth/mfa/setup'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    return _decodeOrThrow(resp) as Map<String, dynamic>;
  }

  Future<String> enableMfa(String code) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/auth/mfa/enable'),
          headers: _headers(),
          body: jsonEncode({'code': code}),
        )
        .timeout(const Duration(seconds: 8));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    return (data['message'] as String?) ?? 'MFA enabled.';
  }

  Future<int> fetchExposureCount() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/exposure/scan'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    return (data['total_exposed'] as num?)?.toInt() ?? 0;
  }

  Future<int> fetchShadowAppCount() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/shadow-it/inventory'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    return ((data['shadow_apps_detected'] as List<dynamic>?) ?? []).length;
  }

  Future<String> checkBrowserUpload({
    String destinationUrl = 'https://mega.nz/upload',
    String fileName = 'Customer_Aadhaar_List.txt',
    String? deviceId,
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/browser/upload-check'),
          headers: _headers(),
          body: jsonEncode({
            'destination_url': destinationUrl,
            'file_name': fileName,
            'content_text': 'CONFIDENTIAL Customer Aadhaar 799273987131 PAN ABCDE1234F',
            if (deviceId != null && deviceId.isNotEmpty) 'device_id': deviceId,
          }),
        )
        .timeout(const Duration(seconds: 8));
    final data = _decodeOrThrow(resp) as Map<String, dynamic>;
    final act = (data['action'] as String?) ?? 'BLOCK';
    final rsn = ((data['reasons'] as List<dynamic>?) ?? []).join('; ');
    return '$act ($destinationUrl): $rsn';
  }

  Future<void> sendBrowserHeartbeat({
    required String extensionId,
    String browserName = 'Mobile Browser Upload Guard',
    String lastPageHost = '',
  }) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/browser/heartbeat'),
          headers: _headers(),
          body: jsonEncode({
            'extension_id': extensionId,
            'browser_name': browserName,
            'extension_version': '1.1.0',
            'backend_url': baseUrl,
            'last_page_host': lastPageHost,
          }),
        )
        .timeout(const Duration(seconds: 6));
    _decodeOrThrow(resp);
  }

  // --- Windows Kernel & OS Security Engine ---
  Future<KernelOsPostureInfo> fetchKernelOsPosture() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/kernel-os/posture'), headers: _headers())
        .timeout(const Duration(seconds: 12));
    return KernelOsPostureInfo.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<KernelLiveTelemetryInfo> fetchKernelLiveTelemetry() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/kernel-os/live-telemetry?limit=25'), headers: _headers())
        .timeout(const Duration(seconds: 10));
    return KernelLiveTelemetryInfo.fromJson(_decodeOrThrow(resp) as Map<String, dynamic>);
  }

  Future<String> scanKernelDefenderFile(String filePath) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/kernel-os/defender-scan'),
          headers: _headers(),
          body: jsonEncode({'file_path': filePath}),
        )
        .timeout(const Duration(seconds: 25));
    final d = _decodeOrThrow(resp) as Map<String, dynamic>;
    final v = (d['overall_verdict'] as String?) ?? 'clean';
    final defV = (d['defender_verdict'] as String?) ?? 'unavailable';
    final amsiV = (d['amsi_verdict'] as String?) ?? 'unavailable';
    return '${d['file_name']}: ${v.toUpperCase()} (Defender: $defV • AMSI: $amsiV)';
  }

  Future<String> blockKernelFirewall(String targetValue, {String targetType = 'ip'}) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/kernel-os/firewall/block'),
          headers: _headers(),
          body: jsonEncode({'target_value': targetValue, 'target_type': targetType}),
        )
        .timeout(const Duration(seconds: 10));
    final d = _decodeOrThrow(resp) as Map<String, dynamic>;
    return (d['message'] as String?) ?? 'Firewall policy processed.';
  }

  Future<String> deleteKernelFirewallRule(String ruleName) async {
    final resp = await _http
        .delete(Uri.parse('$baseUrl/api/v1/kernel-os/firewall/${Uri.encodeComponent(ruleName)}'), headers: _headers())
        .timeout(const Duration(seconds: 8));
    final d = _decodeOrThrow(resp) as Map<String, dynamic>;
    return (d['message'] as String?) ?? 'Rule updated.';
  }

  Future<Map<String, dynamic>> fetchMobileApkStatus() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/mobile/apk-status'), headers: _headers())
        .timeout(const Duration(seconds: 6));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }

  Future<Map<String, dynamic>> fetchTlsStatus() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/tls/status'), headers: _headers())
        .timeout(const Duration(seconds: 6));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }

  Future<Map<String, dynamic>> fetchNetworkDefense() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/kernel-os/network-defense'), headers: _headers())
        .timeout(const Duration(seconds: 10));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }

  Future<Map<String, dynamic>> runNetworkPortScan({bool autoRevoke = true}) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/kernel-os/network-scan'),
          headers: _headers(),
          body: jsonEncode({'target_host': '127.0.0.1', 'revoke_on_attack': autoRevoke}),
        )
        .timeout(const Duration(seconds: 18));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }

  Future<Map<String, dynamic>> rotateMtdEndpoint({String reason = 'Mobile MTD Rotation'}) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/kernel-os/mtd-rotate'),
          headers: _headers(),
          body: jsonEncode({'reason': reason}),
        )
        .timeout(const Duration(seconds: 10));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }

  Future<Map<String, dynamic>> fetchBrowserExtensionStatus() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/browser/status'), headers: _headers())
        .timeout(const Duration(seconds: 6));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }

  Future<Map<String, dynamic>> fetchHostDrivesAndUsb() async {
    final resp = await _http
        .get(Uri.parse('$baseUrl/api/v1/kernel-os/drives'), headers: _headers())
        .timeout(const Duration(seconds: 10));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }

  Future<Map<String, dynamic>> addMonitoredFolder(String folderPath) async {
    final resp = await _http
        .post(
          Uri.parse('$baseUrl/api/v1/kernel-os/drives/folders'),
          headers: _headers(),
          body: jsonEncode({'folder_path': folderPath}),
        )
        .timeout(const Duration(seconds: 10));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }

  Future<Map<String, dynamic>> removeMonitoredFolder(String folderPath) async {
    final resp = await _http
        .delete(
          Uri.parse(
            '$baseUrl/api/v1/kernel-os/drives/folders?folder_path=${Uri.encodeComponent(folderPath)}',
          ),
          headers: _headers(),
        )
        .timeout(const Duration(seconds: 10));
    return Map<String, dynamic>.from(_decodeOrThrow(resp) as Map);
  }
}



